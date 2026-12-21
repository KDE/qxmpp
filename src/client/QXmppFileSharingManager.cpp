// SPDX-FileCopyrightText: 2022 Jonah Brüchert <jbb@kaidan.im>
// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppFileSharingManager.h"

#include "QXmppBitsOfBinaryContentId.h"
#include "QXmppBitsOfBinaryData.h"
#include "QXmppClient.h"
#include "QXmppClient_p.h"
#include "QXmppConstants_p.h"
#include "QXmppE2eeMetadata.h"
#include "QXmppEncryptedFileSource.h"
#include "QXmppFallback.h"
#include "QXmppFileEncryption.h"
#include "QXmppFileMetadata.h"
#include "QXmppFileShare.h"
#include "QXmppFileShare_p.h"
#include "QXmppFileSharingManager_p.h"
#include "QXmppHashing_p.h"
#include "QXmppHttpFileSharingProvider.h"
#include "QXmppHttpFileSource.h"
#include "QXmppJid.h"
#include "QXmppJid_p.h"
#include "QXmppMessageContext.h"
#include "QXmppMessages.h"
#include "QXmppOutOfBandUrl.h"
#include "QXmppOutgoingMessages_p.h"
#include "QXmppSendResult.h"
#include "QXmppThumbnail.h"
#include "QXmppUtils.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "Async.h"
#include "StringLiterals.h"

#include <algorithm>
#include <any>
#include <array>
#include <chrono>
#include <deque>
#include <functional>
#include <map>
#include <ranges>
#include <unordered_map>
#include <utility>

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QFutureInterface>
#include <QFutureWatcher>
#include <QMimeDatabase>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QPointer>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QTimer>

#ifdef Q_OS_MACOS
#include <sys/xattr.h>
#endif

using namespace std::chrono_literals;
using namespace QXmpp;
using namespace QXmpp::Private;

using MetadataGenerator = QXmppFileSharingManager::MetadataGenerator;
using MetadataGeneratorResult = QXmppFileSharingManager::MetadataGeneratorResult;

static FileSharing::TransferError::Type transferErrorType(const QXmppError &error)
{
    using Type = FileSharing::TransferError::Type;
    if (const auto networkError = error.value<QNetworkReply::NetworkError>()) {
        switch (*networkError) {
        case QNetworkReply::SslHandshakeFailedError:
            return Type::Other;
        case QNetworkReply::ContentNotFoundError:
        case QNetworkReply::ContentGoneError:
            return Type::NotFound;
        case QNetworkReply::InternalServerError:
        case QNetworkReply::ServiceUnavailableError:
        case QNetworkReply::UnknownServerError:
            return Type::ServiceUnavailable;
        default:
            // errors of the network and of proxies
            return *networkError < QNetworkReply::ContentAccessDenied ? Type::ConnectionFailed : Type::Other;
        }
    }
    if (const auto stanzaError = error.value<QXmppStanza::Error>()) {
        if (stanzaError->fileTooLarge()) {
            return Type::FileTooLarge;
        }
        return stanzaError->type() == QXmppStanza::Error::Wait ? Type::ServiceUnavailable : Type::Other;
    }
    if (const auto sendError = error.value<SendError>()) {
        switch (*sendError) {
        case SendError::Disconnected:
        case SendError::SocketWriteError:
        case SendError::ConfirmationTimeout:
            return Type::ConnectionFailed;
        case SendError::EncryptionError:
        case SendError::NoEncryptionRecipients:
            return Type::EncryptionError;
        case SendError::Cancelled:
            return Type::Other;
        }
    }
    if (error.holdsType<TimeoutError>()) {
        return Type::ConnectionFailed;
    }
    if (error.holdsType<Encryption::UnauthenticatedDataError>()) {
        return Type::IntegrityError;
    }
    if (error.isFileError()) {
        return Type::FileError;
    }
    return Type::Other;
}

// Converts an error of uploading, downloading or sending a file into a FileSharing::TransferError
// keeping the original error as its details.
static QXmppError transferError(QXmppError &&error)
{
    if (!error.holdsType<FileSharing::TransferError>()) {
        const auto type = transferErrorType(error);
        error.error = FileSharing::TransferError { type, error.description, std::move(error.error) };
    }
    return std::move(error);
}

static QXmppError transferError(QString description, FileSharing::TransferError::Type type)
{
    return QXmppError { description, FileSharing::TransferError { type, description, {} } };
}

// The FileSharing::TransferError of an error of uploading, downloading or sending a file.
static FileSharing::TransferError toTransferError(QXmppError &&error)
{
    auto converted = transferError(std::move(error));
    return std::any_cast<FileSharing::TransferError>(std::move(converted.error));
}

// The FileSharing::TransferError of an error of sending a message with files or their sources.
static FileSharing::TransferError messageError(QXmppError &&error)
{
    auto transferError = toTransferError(std::move(error));
    transferError.stage = FileSharing::TransferError::Stage::Message;
    return transferError;
}

// The name of a file in the URL it is uploaded to.
static QString createUploadFileName(const QXmppFileMetadata &metadata, FileSharing::UploadFileName uploadFileName)
{
    using enum FileSharing::UploadFileName;

    const auto originalName = metadata.filename().value_or(QString());
    const auto randomName = generateSecureRandomName(10);
    switch (uploadFileName) {
    case Random:
        return randomName;
    case RandomWithExtension: {
        auto extension = QFileInfo(originalName).suffix();
        if (extension.isEmpty() && metadata.mediaType()) {
            extension = metadata.mediaType()->preferredSuffix();
        }
        return extension.isEmpty() ? randomName : randomName + u'.' + extension;
    }
    case Original:
        return originalName.isEmpty() ? randomName : originalName;
    }
    Q_UNREACHABLE();
}

// Calls the handler with the result of the future, unless it has been cancelled.
template<typename T, typename Handler>
static void awaitResult(const QFuture<T> &future, QObject *context, Handler handler)
{
    auto *watcher = new QFutureWatcher<T>(context);
    QObject::connect(watcher, &QFutureWatcherBase::finished, context, [watcher, handler = std::move(handler)]() mutable {
        watcher->deleteLater();
        if (!watcher->isCanceled() && watcher->future().resultCount() > 0) {
            handler(watcher->result());
        }
    });
    watcher->setFuture(future);
}

namespace {

// Runs jobs in the order they are added, with a limited number of them at the same time.
class JobQueue : public std::enable_shared_from_this<JobQueue>
{
public:
    // Jobs left in the queue when it or the context is destroyed are not run.
    JobQueue(QObject *context, std::size_t limit) : m_context(context), m_limit(limit) { }

    // Held while a job is running, the next job is started once it is released or destroyed.
    class Slot
    {
    public:
        explicit Slot(std::weak_ptr<JobQueue> queue) : m_queue(std::move(queue)) { }
        ~Slot() { release(); }
        Slot(const Slot &) = delete;
        Slot &operator=(const Slot &) = delete;

        // The next job is started via the event loop, after the handlers of the released job's
        // result, e.g. cancelling the other jobs.
        void release()
        {
            if (auto queue = std::exchange(m_queue, {}).lock()) {
                queue->m_running--;
                QMetaObject::invokeMethod(queue->m_context, [weakQueue = queue->weak_from_this()] {
                    if (auto queue = weakQueue.lock()) {
                        queue->startJobs();
                    } }, Qt::QueuedConnection);
            }
        }

    private:
        std::weak_ptr<JobQueue> m_queue;
    };
    using Job = std::function<void(std::shared_ptr<Slot>)>;

    void add(Job &&job)
    {
        m_jobs.push_back(std::move(job));
        startJobs();
    }

private:
    void startJobs()
    {
        while (m_running < m_limit && !m_jobs.empty()) {
            auto job = std::move(m_jobs.front());
            m_jobs.pop_front();
            m_running++;
            job(std::make_shared<Slot>(weak_from_this()));
        }
    }

    QObject *m_context;
    std::deque<Job> m_jobs;
    std::size_t m_limit;
    std::size_t m_running = 0;
};

}  // namespace

// The manager generates a hash with each hash algorithm
static std::vector<HashAlgorithm> hashAlgorithms()
{
    return { HashAlgorithm::Sha256, HashAlgorithm::Blake2b_256 };
}

// Adds a thumbnail to the metadata of a file, its data is sent as data blob (XEP-0231).
static void appendThumbnail(QXmppFileMetadata &metadata, QXmppBitsOfBinaryDataList &dataBlobs, const QByteArray &data, const QMimeType &mimeType, QSize size)
{
    auto blob = QXmppBitsOfBinaryData::fromByteArray(data);
    blob.setContentType(mimeType);

    QXmppThumbnail thumbnail;
    thumbnail.setMediaType(mimeType);
    thumbnail.setUri(blob.cid().toCidUrl());
    if (!size.isEmpty()) {
        thumbnail.setWidth(uint32_t(size.width()));
        thumbnail.setHeight(uint32_t(size.height()));
    }

    auto thumbnails = metadata.thumbnails();
    thumbnails.append(std::move(thumbnail));
    metadata.setThumbnails(thumbnails);
    dataBlobs.append(std::move(blob));
}

// The strong hash of a file that is verified when downloading it, the one that can be calculated
// the fastest.
static std::optional<QXmppHash> hashToVerify(const QList<QXmppHash> &hashes)
{
    using enum HashAlgorithm;
    // SHA-2 first, which is calculated via OpenSSL if available
    for (auto algorithm : { Sha256, Sha224, Blake2b_256, Blake2b_512, Sha512, Sha384, Sha3_256, Sha3_512 }) {
        Q_ASSERT(isHashingAlgorithmSecure(algorithm) && toQCryptographicHashAlgorithm(algorithm));
        const auto hash = std::ranges::find_if(hashes, [&](const QXmppHash &hash) {
            return hash.algorithm() == algorithm && !hash.hash().isEmpty();
        });
        if (hash != hashes.end()) {
            return *hash;
        }
    }
    return {};
}

// Files encrypted without authentication can only be downloaded if their integrity can be verified.
static bool needsHash(const std::any &source)
{
    const auto *encryptedSource = std::any_cast<QXmppEncryptedFileSource>(&source);
    return encryptedSource && encryptedSource->cipher() == Aes256CbcPkcs7;
}

// State of verifying a download, shared by the device writing it and the handler of its result.
struct DownloadVerification {
    QByteArray expectedHash;
    std::unique_ptr<Hasher> digest;
    // bytes that may still be written, unlimited if unset
    std::optional<quint64> remaining;
    bool sizeExceeded = false;
};

// Writes the downloaded data to the output and hashes it on the way, so the hash can be verified
// for any device without reading the data again. Fails as soon as there are more bytes than
// specified, so e.g. a server can't fill the disk.
class VerifyingDevice : public QIODevice
{
public:
    VerifyingDevice(std::unique_ptr<QIODevice> output, std::shared_ptr<DownloadVerification> verification)
        : m_output(std::move(output)), m_verification(std::move(verification))
    {
        setOpenMode(m_output->openMode());
    }

    void close() override
    {
        QIODevice::close();
        m_output->close();
    }
    qint64 readData(char *, qint64) override { return -1; }
    qint64 writeData(const char *data, qint64 len) override
    {
        auto &verification = *m_verification;
        if (verification.remaining) {
            if (quint64(len) > *verification.remaining) {
                verification.sizeExceeded = true;
                setErrorString(u"The file is larger than its specified size."_s);
                return -1;
            }
            *verification.remaining -= quint64(len);
        }
        if (m_output->write(data, len) != len) {
            setErrorString(m_output->errorString());
            return -1;
        }
        if (verification.digest) {
            verification.digest->addData(QByteArrayView(data, len));
        }
        return len;
    }

private:
    std::unique_ptr<QIODevice> m_output;
    std::shared_ptr<DownloadVerification> m_verification;
};

// Writes only the first bytes to the output and discards the rest. Fails if there are more bytes
// than allowed, so e.g. a server can't cause endless downloads.
class TruncatingDevice : public QIODevice
{
public:
    // Additional bytes up to 10 % of the size (at least 1 MiB) are allowed with
    // allowExcess, e.g. a padding hiding the size of the file.
    TruncatingDevice(std::unique_ptr<QIODevice> output, quint64 size, bool allowExcess, std::shared_ptr<bool> sizeExceeded)
        : m_output(std::move(output)), m_remaining(size), m_allowedExcess(allowExcess ? std::max(size / 10, MIN_ALLOWED_EXCESS) : 0), m_sizeExceeded(std::move(sizeExceeded))
    {
        setOpenMode(m_output->openMode());
    }

    void close() override
    {
        QIODevice::close();
        m_output->close();
    }
    qint64 readData(char *, qint64) override { return -1; }
    qint64 writeData(const char *data, qint64 len) override
    {
        const auto writtenLen = qint64(std::min(quint64(len), m_remaining));
        const auto excess = quint64(len - writtenLen);
        if (excess > m_allowedExcess) {
            *m_sizeExceeded = true;
            setErrorString(u"The file is larger than its specified size."_s);
            return -1;
        }
        if (writtenLen > 0 && m_output->write(data, writtenLen) != writtenLen) {
            setErrorString(m_output->errorString());
            return -1;
        }
        m_remaining -= quint64(writtenLen);
        m_allowedExcess -= excess;
        return len;
    }

private:
    static constexpr quint64 MIN_ALLOWED_EXCESS = 1024 * 1024;

    std::unique_ptr<QIODevice> m_output;
    quint64 m_remaining;
    quint64 m_allowedExcess;
    std::shared_ptr<bool> m_sizeExceeded;
};

class QXmppFileUploadPrivate
{
public:
    std::shared_ptr<QXmppFileSharingProvider::Upload> providerUpload;
    QFuture<HashingResultPtr> hashesFuture;
    std::optional<QXmppError> error;
    QXmppFileMetadata metadata;
    QXmppBitsOfBinaryDataList dataBlobs;
    std::any source;
    quint64 bytesSent = 0;
    quint64 bytesTotal = 0;
    bool finished = false;
    bool cancelled = false;
    bool success = false;
    // the file has been uploaded, the metadata may still be generated
    bool uploaded = false;
    // the hashes have been calculated
    bool hashed = false;
    // the handlers of QXmpp::FileSharing::GenerateMetadata have finished
    bool metadataGenerated = false;
    // the generated metadata is not waited for anymore
    bool metadataTimedOut = false;
    // the metadata including the hashes has been generated, the file may still be uploaded
    bool metadataReady = false;
    // called once the metadata is ready
    std::vector<std::function<void()>> metadataHandlers;
    // the metadata is being generated, not only queued
    bool metadataStarted = false;
    // the file is being uploaded, not only queued
    bool uploadStarted = false;
    // called once the upload has started
    std::vector<std::function<void()>> uploadStartedHandlers;
    // held while uploading, or generating the metadata
    std::shared_ptr<JobQueue::Slot> uploadSlot;
    std::shared_ptr<JobQueue::Slot> metadataSlot;
    // the file to upload
    QString filePath;
    // the name of the file in the URL, see QXmppFileSharingManager::setUploadFileName()
    QString uploadFileName;
    // the file before uploading it, to detect changes while uploading it
    qint64 fileSize = 0;
    QDateTime fileModified;

    void setGeneratedMetadata(const FileSharing::MetadataRequest &request);
};

void QXmppFileUploadPrivate::setGeneratedMetadata(const FileSharing::MetadataRequest &request)
{
    if (const auto dimensions = request.dimensions()) {
        metadata.setWidth(dimensions->width());
        metadata.setHeight(dimensions->height());
    }
    if (const auto length = request.length()) {
        metadata.setLength(*length);
    }

    const auto thumbnails = request.thumbnails();
    for (const auto &thumbnail : thumbnails) {
        appendThumbnail(metadata, dataBlobs, thumbnail.data, thumbnail.mimeType, thumbnail.size);
    }
}

namespace QXmpp::FileSharing {

struct MetadataRequest::Data {
    QString filePath;
    QMimeType mimeType;
    std::optional<QSize> dimensions;
    std::optional<uint32_t> length;
    QList<MetadataThumbnail> thumbnails;
};

/*!
    \struct QXmpp::FileSharing::GenerateMetadata
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h
    \ingroup qxmpp-hook-list

    Asynchronous hook run for each file being uploaded via QXmppFileSharingManager. Handlers set
    e.g. the dimensions and thumbnails of the file.

    The handlers are run one after another while the file is uploaded. The message with the file is
    not sent before all of them have finished, since metadata can not be added to it later. Once the
    file has been uploaded and hashed, they are waited for at most 10 seconds. After that, the file
    is sent without the metadata set by the handlers. Each handler should still finish at some
    point, also on errors. Sending can be cancelled in the meantime.

    \code
    client->hooks(this).add<QXmpp::FileSharing::GenerateMetadata>([](QXmpp::FileSharing::MetadataRequest request) {
        request.setDimensions(QImageReader(request.filePath()).size());
    });
    \endcode

    \include hook-usage.qdocinc QXmpp::FileSharing::GenerateMetadata

    \since QXmpp 1.18
*/

/*!
    \class QXmpp::FileSharing::MetadataRequest
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h
    \brief Metadata of a file, set by handlers of QXmpp::FileSharing::GenerateMetadata.

    Copies share the same data, so asynchronous handlers can keep one. Changes have no effect
    after the file has been sent.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::FileSharing::MetadataThumbnail
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h
    \brief Thumbnail of a file being sent.

    \since QXmpp 1.18
*/

/*! Creates a request for the file at \a filePath of type \a mimeType. */
MetadataRequest::MetadataRequest(const QString &filePath, const QMimeType &mimeType)
    : d(std::make_shared<Data>(Data { filePath, mimeType, {}, {}, {} }))
{
}

/*! Returns the path of the file. */
QString MetadataRequest::filePath() const { return d->filePath; }

/*!
    Returns the type of the file, determined from its name and content.

    Handlers can use it for deciding e.g. whether they can create a thumbnail of the file.
*/
QMimeType MetadataRequest::mimeType() const { return d->mimeType; }

/*! Returns the dimensions of the image or video in pixels. */
std::optional<QSize> MetadataRequest::dimensions() const { return d->dimensions; }

/*! Sets the \a dimensions of the image or video in pixels. Invalid ones are ignored. */
void MetadataRequest::setDimensions(std::optional<QSize> dimensions)
{
    d->dimensions = dimensions && !dimensions->isEmpty() ? dimensions : std::nullopt;
}

/*! Returns the duration of the audio or video in milliseconds. */
std::optional<uint32_t> MetadataRequest::length() const { return d->length; }

/*! Sets the duration of the audio or video to \a length in milliseconds. */
void MetadataRequest::setLength(std::optional<uint32_t> length) { d->length = length; }

/*! Returns the thumbnails. */
QList<MetadataThumbnail> MetadataRequest::thumbnails() const { return d->thumbnails; }

/*!
    Adds a thumbnail with \a data of type \a mimeType and \a size in pixels.

    Only JPEG thumbnails of up to 8 KiB are sent via \xep{0454}{OMEMO Media Sharing}.
*/
void MetadataRequest::addThumbnail(const QByteArray &data, const QMimeType &mimeType, QSize size)
{
    if (!data.isEmpty()) {
        d->thumbnails.append({ data, mimeType, size });
    }
}

}  // namespace QXmpp::FileSharing

/*!
    \class QXmppFileUpload
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Provides progress of stateless file sharing uploads.

    \deprecated [1.18] Use QXmpp::FileSharing::Upload, returned by
    QXmppFileSharingManager::uploadFile(const QString &, QXmpp::FileSharing::Encryption, const std::optional<QString> &).

    \since QXmpp 1.5
*/

/*!
    \struct QXmpp::FileSharing::Uploaded
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Contains QXmppFileShare of the uploaded file and possible data blobs containing
    referenced thumbnails.

    It has been named QXmppFileUpload::FileResult before, which is an alias now.

    \since QXmpp 1.18
*/

/*!
    \typealias QXmppFileUpload::FileResult

    Alias of QXmpp::FileSharing::Uploaded.
*/

/*!
    \variable QXmpp::FileSharing::Uploaded::fileShare

    \brief File share with file metadata and file shares of the uploaded file.
*/

/*!
    \variable QXmpp::FileSharing::Uploaded::dataBlobs

    \brief Data blobs of possibly in the metadata referenced thumbnails.

    The QXmppFileSharingManager may generate file thumbnails.
*/

/*!
    \typedef QXmppFileUpload::Result

    \brief Contains QXmpp::FileSharing::Uploaded (successfully finished), QXmpp::Cancelled (manually cancelled)
    or QXmppError (an error occured while uploading).
*/

QXmppFileUpload::~QXmppFileUpload()
{
    d->hashesFuture.cancel();
}

/*! Returns the current progress between 0.0 and 1.0. */
float QXmppFileUpload::progress() const
{
    return calculateProgress(d->bytesSent, d->bytesTotal);
}

/*!
    \fn QXmppFileUpload::progressChanged()

    \brief Emitted when new bytes have been transferred.
*/

/*! \brief Cancels the file transfer. finished() will be emitted. */
void QXmppFileUpload::cancel()
{
    if (d->finished) {
        return;
    }
    // The provider may report an error for the aborted upload, which is cancelled nevertheless.
    d->cancelled = true;
    // the provider may report its result while cancelling, which releases its upload
    if (auto providerUpload = d->providerUpload) {
        providerUpload->cancel();
    }
    d->hashesFuture.cancel();

    // The handlers of cancelled futures are not called and those of the metadata may take long.
    if ((!d->providerUpload || d->uploaded) && !d->finished) {
        reportFinished();
    }
}

/*! \brief Returns whether the file transfer is finished. */
bool QXmppFileUpload::isFinished() const
{
    return d->finished;
}

/*! \brief Returns the number of bytes that have been uploaded or downloaded. */
quint64 QXmppFileUpload::bytesTransferred() const
{
    return d->bytesSent;
}

/*! \brief Returns the number of bytes that totally need to be transferred. */
quint64 QXmppFileUpload::bytesTotal() const
{
    return d->bytesTotal;
}

/*!
    \brief Returns the result of the upload.

    The upload must be finished when calling this.
*/
QXmppFileUpload::Result QXmppFileUpload::result() const
{
    Q_ASSERT(d->finished);

    if (d->cancelled) {
        return Cancelled();
    }
    if (d->error) {
        return *d->error;
    }
    if (d->success) {
        QXmppFileShare fs;
        fs.setMetadata(d->metadata);
        fs.addSource(d->source);

        return FileResult { std::move(fs), d->dataBlobs };
    }

    Q_UNREACHABLE();
}

/*!
    \fn void QXmppFileUpload::finished()

    Emitted when the upload has finished.
*/

QXmppFileUpload::QXmppFileUpload()
    : d(std::make_unique<QXmppFileUploadPrivate>())
{
}

void QXmppFileUpload::reportFinished()
{
    Q_ASSERT(d->error || d->cancelled || d->success);
    if (!d->finished) {
        d->finished = true;
        // not needed anymore if the upload has failed
        d->hashesFuture.cancel();
        auto slot = std::exchange(d->uploadSlot, {});
        Q_EMIT finished();
        // after the handlers of the result, which may cancel waiting uploads
        if (slot) {
            slot->release();
        }
    }
}

class QXmppFileDownloadPrivate
{
public:
    std::shared_ptr<QXmppFileSharingProvider::Download> providerDownload;
    QXmppFileDownload::Result result;
    quint64 bytesReceived = 0;
    quint64 bytesTotal = 0;
    bool finished = false;
};

/*!
    \class QXmppFileDownload
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Provides progress of stateless file sharing downloads.

    \deprecated [1.18] Use QXmpp::FileSharing::Download, returned by
    QXmppFileSharingManager::downloadFile(const QXmppFileShare &, const QString &).

    \since QXmpp 1.5
*/

/*!
    \struct QXmppFileDownload::Downloaded
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    Indicates that the file could be downloaded.
*/

/*!
    \variable QXmppFileDownload::Downloaded::hashVerificationResult

    Describes the result of the hash verification.
*/

/*!
    \typedef QXmppFileDownload::Result

    \brief Contains QXmpp::Success (successfully finished), QXmpp::Cancelled (manually cancelled)
    or QXmppError (an error occured while downloading).
*/

QXmppFileDownload::~QXmppFileDownload() = default;

/*! Returns the current progress between 0.0 and 1.0. */
float QXmppFileDownload::progress() const
{
    return calculateProgress(d->bytesReceived, d->bytesTotal);
}

/*!
    \fn void QXmppFileDownload::progressChanged()

    \brief Emitted when new bytes have been transferred.
*/

/*! \brief Cancels the file transfer. finished() will be emitted. */
void QXmppFileDownload::cancel()
{
    // finishing the download drops the reference of d
    if (auto providerDownload = d->providerDownload) {
        providerDownload->cancel();
    }
}

/*! \brief Returns whether the file transfer is finished. */
bool QXmppFileDownload::isFinished() const
{
    return d->finished;
}

/*! \brief Returns the number of bytes that have been uploaded or downloaded. */
quint64 QXmppFileDownload::bytesTransferred() const
{
    return d->bytesReceived;
}

/*! \brief Returns the number of bytes that totally need to be transferred. */
quint64 QXmppFileDownload::bytesTotal() const
{
    return d->bytesTotal;
}

/*!
    \brief Returns the result of the download.

    The download must be finished when calling this.
*/
QXmppFileDownload::Result QXmppFileDownload::result() const
{
    Q_ASSERT(d->finished);
    return d->result;
}

/*!
    \fn void QXmppFileDownload::finished()

    Emitted when the download has finished.
*/

QXmppFileDownload::QXmppFileDownload()
    : d(std::make_unique<QXmppFileDownloadPrivate>())
{
}

void QXmppFileDownload::reportProgress(quint64 bytesReceived, quint64 bytesTotal)
{
    d->bytesReceived = bytesReceived;
    d->bytesTotal = bytesTotal;
    Q_EMIT progressChanged();
}

void QXmppFileDownload::reportFinished(Result result)
{
    d->finished = true;
    d->result = std::move(result);
    Q_EMIT finished();
}

struct FileSharing::SendingFile::Data {
    QProperty<quint64> bytesTransferred { 0 };
    QProperty<quint64> bytesTotal { 0 };
    QProperty<std::optional<FileSharing::Uploaded>> uploaded;
    QProperty<State> state { State::Queued };
    std::optional<TransferError> error;
    // input
    QString filePath;
    std::optional<QString> description;
    std::optional<QString> fileName;
    std::optional<QXmppFileShare::Disposition> disposition;
    // the metadata of the file in the message sent before by attachFiles()
    std::optional<QXmppFileMetadata> sentMetadata;
    // referenced by the message attaching the sources
    QString id;
    // set while uploading and afterwards
    std::shared_ptr<QXmppFileUpload> upload;
    // cancelled via SendingFile::cancel()
    bool cancelled = false;
    // the sources are being sent, so the file can not be cancelled anymore
    bool sourcesSending = false;
    // implements SendingFile::cancel(), set while the files are being sent
    std::function<bool()> cancel;

    void finish(State value, std::optional<TransferError> &&newError = {})
    {
        if (state.value() != State::Queued && state.value() != State::Uploading && state.value() != State::Uploaded) {
            return;
        }
        error = std::move(newError);
        state = value;
    }

    void finish(State value, QXmppError &&newError) { finish(value, toTransferError(std::move(newError))); }
};

struct FileSharing::Sending::Data {
    QProperty<State> state { State::Uploading };
    QList<SendingFile> files;
    SharedResult<Result> result;
    SharedResult<std::optional<Messages::Sent>> sentMessage;
    bool cancelled = false;
    // finish() has been called, its handlers may still be running
    bool finished = false;
    // the message with the files is being sent or has been sent
    bool messageStarted = false;

    void finishMessage(std::optional<Messages::Sent> &&value) { sentMessage.finish(std::move(value)); }

    void finish(QXmppError &&error) { finish(Result(toTransferError(std::move(error)))); }

    void finish(Result &&value)
    {
        if (std::exchange(finished, true)) {
            return;
        }
        // The states are set before the results are reported, so handlers of the results see them.
        // Files that have not failed themselves get the error of the result.
        for (const auto &file : std::as_const(files)) {
            std::visit(
                overloaded {
                    // all files have been finished before
                    [](const Sent &) {},
                    [](const PartiallySent &) {},
                    [&](const Cancelled &) { file.d->finish(SendingFile::State::Cancelled); },
                    [&](const TransferError &error) { file.d->finish(SendingFile::State::Failed, TransferError(error)); },
                },
                value);
        }
        // Not needed anymore. Their results do not change the states set above.
        for (const auto &file : std::as_const(files)) {
            if (file.d->upload && !file.d->upload->isFinished()) {
                file.d->upload->cancel();
            }
        }
        const auto newState = std::visit(
            overloaded {
                [](const Sent &) { return State::Sent; },
                [](const PartiallySent &) { return State::PartiallySent; },
                [](const Cancelled &) { return State::Cancelled; },
                [](const TransferError &) { return State::Failed; },
            },
            value);
        state = newState;
        // e.g. for attachFiles() or if the message could not be sent
        if (!sentMessage.get()) {
            finishMessage(std::nullopt);
        }
        result.finish(std::move(value));
    }
};

/*!
    \namespace QXmpp::FileSharing
    \inmodule QXmpp

    Types of \xep{0447}{Stateless file sharing}, see QXmppFileSharingManager.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::FileSharing::TransferError
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Why a file could not be uploaded, downloaded or sent.

    It is the error of QXmpp::FileSharing::Upload::Result, QXmpp::FileSharing::Download::Result,
    QXmpp::FileSharing::Sending::Result and QXmpp::FileSharing::SendingFile::error().

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::TransferError::Type

    \value ConnectionFailed The server or the service storing the file could not be reached, or the
    connection has been lost. Trying again later may succeed.
    \value ServiceUnavailable The service storing the file is temporarily unable to handle the
    request, e.g. because of an internal error. Trying again later may succeed.
    \value NoUploadService The server does not provide a service for uploading files, or no
    provider for uploading such files has been registered.
    \value FileTooLarge The file is larger than the service accepts.
    \value NotFound The file is not available anymore, e.g. because it has been deleted from the
    server.
    \value NoSupportedSource The file has no source that can be downloaded.
    \value IntegrityError The downloaded data does not match the checksums or the authentication tag
    of the file.
    \value FileError The local file could not be read or written.
    \value EncryptionError The message with the files could not be encrypted end-to-end, e.g.
    because no device of the recipients is trusted (QXmpp::SendError::NoEncryptionRecipients), or
    no key could be generated for encrypting a file.
    \value UnencryptedUpload A file uploaded without encryption (QXmpp::FileSharing::Uploaded) was
    to be sent in an end-to-end encrypted message, which would not protect it. Only reported without
    QXmpp::FileSharing::FileToSend::filePath, otherwise the file is uploaded again with encryption.
    \value Other Any other error, e.g. an untrusted certificate, an invalid response of the
    service or invalid parameters.

    Errors of sending a message are mapped to ConnectionFailed (QXmpp::SendError::Disconnected,
    QXmpp::SendError::SocketWriteError and QXmpp::SendError::ConfirmationTimeout), EncryptionError
    or Other. After QXmpp::SendError::ConfirmationTimeout, the message may have been delivered
    nevertheless, so sending it again can deliver it twice.
*/

/*!
    \enum QXmpp::FileSharing::TransferError::Stage

    \value Transfer Uploading or downloading the file failed, including reading, writing,
    encrypting or decrypting it.
    \value Message Sending the message with the files or a message attaching the sources of a file
    failed, e.g. because the message could not be encrypted end-to-end. The details are a
    QXmpp::SendError then, if the client reported one.
*/

/*!
    \variable QXmpp::FileSharing::TransferError::type
    \brief The type of the error.
*/

/*!
    \variable QXmpp::FileSharing::TransferError::stage
    \brief What failed, e.g. for telling the user whether the message or a file could not be sent.
*/

/*!
    \variable QXmpp::FileSharing::TransferError::description
    \brief A text describing the error, for logs or for showing it to the user.
*/

/*!
    \variable QXmpp::FileSharing::TransferError::details
    \brief The error causing it, if any, e.g. a QNetworkReply::NetworkError, a QXmppStanza::Error, a
    QXmpp::SendError or a QFileDevice::FileError.
*/

/*!
    Returns whether trying again later may succeed, i.e. whether the type is
    Type::ConnectionFailed or Type::ServiceUnavailable.
*/
bool FileSharing::TransferError::isTemporary() const
{
    return type == Type::ConnectionFailed || type == Type::ServiceUnavailable;
}

/*!
    \enum QXmpp::FileSharing::UploadFileName

    Name that a file gets when it is uploaded, see QXmppFileSharingManager::setUploadFileName().

    \value Random Random name, reveals nothing.
    \value RandomWithExtension Random name with the extension of the file, reveals its type.
    \value Original Name of the file.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::SendMode

    How QXmppFileSharingManager::sendFiles() sends files.

    \value UploadFirst The files are uploaded before the message is sent. The message contains
    their sources.
    \value AttachSources The message is sent once the metadata of the files has been generated,
    without waiting for uploads taking longer than a moment. The sources of each file that has not
    been uploaded until then are attached to it in an additional message once it has been
    uploaded (\xep{0447}{Stateless file sharing}). Messages sent to the same chat in the meantime
    are not held back, so they may be sent before the message.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::FileSharing::Downloaded
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief A file downloaded by QXmpp::FileSharing::Download.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::Downloaded::filePath
    \brief The path of the downloaded file.
*/

/*!
    \variable QXmpp::FileSharing::Downloaded::integrity
    \brief How the integrity of the file has been verified.
*/

/*!
    \enum QXmpp::FileSharing::Integrity

    How the integrity of a downloaded file has been verified. Files whose verification fails are not
    downloaded, so this only tells what could be verified.

    \value Unverified The file has neither a strong hash nor an authenticated encryption, it may
    have been changed e.g. by the server storing it.
    \value Authenticated The file has been encrypted with AES-GCM and its authentication tag has been
    verified, so only somebody knowing the key can have created it. Unlike a hash, the tag does not
    bind the sender to the content: a malicious sender can create data that is valid for several
    keys.
    \value HashVerified A strong hash of the file in the message has been verified.

    \since QXmpp 1.18
*/

/*!
    \class QXmpp::FileSharing::Download
    \inmodule QXmpp

    \brief Downloads a file, see QXmppFileSharingManager::downloadFile().

    Cheap to copy, all copies share the same state. The file is downloaded also if no copy is left.

    The QBindable objects returned by its functions are valid while a copy of the handle exists or
    the file is being downloaded. Notifiers added to them may outlive them.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::Download::State

    \value Downloading The file is being downloaded, decrypted or verified.
    \value Finished The file has been downloaded, see result().
    \value Cancelled The download has been cancelled.
    \value Failed The file could not be downloaded, see result().
*/

/*!
    \typedef QXmpp::FileSharing::Download::Result

    Contains QXmpp::FileSharing::Downloaded, QXmpp::Cancelled or QXmpp::FileSharing::TransferError.
*/

struct FileSharing::Download::Data {
    QProperty<State> state { State::Downloading };
    QProperty<quint64> bytesTransferred { 0 };
    QProperty<quint64> bytesTotal { 0 };
    SharedResult<Result> result;
    // name and directory of the resulting file
    QDir directory;
    QString fileName;
    // used until the file is complete
    QString partialFilePath;
    std::function<void()> cancelTransfer;
    // held while downloading, not while waiting for other downloads
    std::shared_ptr<JobQueue::Slot> slot;
    bool cancelled = false;

    ~Data() { removePartialFile(); }

    bool cancel()
    {
        if (result.get() || cancelled) {
            return false;
        }
        cancelled = true;
        // The partial file is removed afterwards, it must have been closed, e.g. on Windows.
        if (auto transfer = std::exchange(cancelTransfer, {})) {
            transfer();
        }
        finish(Cancelled());
        return true;
    }

    void removePartialFile()
    {
        if (!partialFilePath.isEmpty()) {
            QFile::remove(partialFilePath);
        }
    }

    void finish(Result &&value)
    {
        if (result.get()) {
            return;
        }
        if (!std::holds_alternative<Downloaded>(value)) {
            removePartialFile();
        }
        // the next download starts once the file has been closed and removed
        if (auto downloadSlot = std::exchange(slot, {})) {
            downloadSlot->release();
        }
        state = std::visit(
            overloaded {
                [](const Downloaded &) { return State::Finished; },
                [](const Cancelled &) { return State::Cancelled; },
                [](const TransferError &) { return State::Failed; },
            },
            value);
        result.finish(std::move(value));
    }

    void finish(QXmppError &&error) { finish(Result(toTransferError(std::move(error)))); }
};

FileSharing::Download::Download()
    : d(std::make_shared<Data>())
{
}

/*! Returns the state of the download. */
QBindable<FileSharing::Download::State> FileSharing::Download::state() const
{
    return &d->state;
}

/*! Returns the number of bytes that have been downloaded. */
QBindable<quint64> FileSharing::Download::bytesTransferred() const
{
    return &d->bytesTransferred;
}

/*! Returns the number of bytes to be downloaded or 0 if unknown. */
QBindable<quint64> FileSharing::Download::bytesTotal() const
{
    return &d->bytesTotal;
}

/*!
    Cancels the download, also if it is still waiting for other downloads. Nothing is left in the
    directory.

    Returns \c false if the download has already finished.
*/
bool FileSharing::Download::cancel()
{
    // the handlers of the result may drop the last other reference
    auto data = d;
    return data->cancel();
}

/*! Returns the result of the download. */
QXmppTask<FileSharing::Download::Result> FileSharing::Download::result() const
{
    return d->result.task();
}

/*!
    \enum QXmpp::FileSharing::Encryption

    Whether a file is uploaded encrypted, see QXmppFileSharingManager::uploadFile().

    \value None The file is uploaded unencrypted, for messages without end-to-end encryption.
    \value Encrypted The file is encrypted before uploading it, for end-to-end encrypted messages.

    \since QXmpp 1.18
*/

/*!
    \class QXmpp::FileSharing::Upload
    \inmodule QXmpp

    \brief Uploads a file, see QXmppFileSharingManager::uploadFile().

    Cheap to copy, all copies share the same state. The file is uploaded also if no copy is left.

    The QBindable objects returned by its functions are valid while a copy of the handle exists or
    the file is being uploaded. Notifiers added to them may outlive them.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::Upload::State

    \value Queued The file waits for other uploads to finish, at most three files are uploaded at
    the same time. Its hashes and metadata may already be generated.
    \value Uploading The file is being uploaded. Its metadata may still be generated.
    \value Finished The file has been uploaded, see result().
    \value Cancelled The upload has been cancelled.
    \value Failed The file could not be uploaded, see result().
*/

/*!
    \typedef QXmpp::FileSharing::Upload::Result

    Contains QXmpp::FileSharing::Uploaded, QXmpp::Cancelled or QXmpp::FileSharing::TransferError.
*/

struct FileSharing::Upload::Data {
    QProperty<State> state { State::Queued };
    QProperty<quint64> bytesTransferred { 0 };
    QProperty<quint64> bytesTotal { 0 };
    SharedResult<Result> result;
    std::shared_ptr<QXmppFileUpload> upload;

    void finish(Result &&value)
    {
        if (result.get()) {
            return;
        }
        state = std::visit(
            overloaded {
                [](const FileSharing::Uploaded &) { return State::Finished; },
                [](const Cancelled &) { return State::Cancelled; },
                [](const TransferError &) { return State::Failed; },
            },
            value);
        result.finish(std::move(value));
    }

    void finish(QXmppError &&error) { finish(Result(toTransferError(std::move(error)))); }
};

FileSharing::Upload::Upload()
    : d(std::make_shared<Data>())
{
}

/*! Returns the state of the upload. */
QBindable<FileSharing::Upload::State> FileSharing::Upload::state() const
{
    return &d->state;
}

/*! Returns the number of bytes that have been uploaded. */
QBindable<quint64> FileSharing::Upload::bytesTransferred() const
{
    return &d->bytesTransferred;
}

/*! Returns the number of bytes to be uploaded or 0 if unknown. */
QBindable<quint64> FileSharing::Upload::bytesTotal() const
{
    return &d->bytesTotal;
}

/*!
    Cancels the upload.

    Returns \c false if the upload has already finished.
*/
bool FileSharing::Upload::cancel()
{
    auto data = d;
    if (data->result.get()) {
        return false;
    }
    data->finish(Cancelled());
    if (auto upload = data->upload) {
        upload->cancel();
    }
    return true;
}

/*! Returns the result of the upload. */
QXmppTask<FileSharing::Upload::Result> FileSharing::Upload::result() const
{
    return d->result.task();
}

/*!
    \struct QXmpp::FileSharing::SourcesTarget
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief A file whose sources are attached by a received message, see
    QXmpp::FileSharing::acceptedSources().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::SourcesTarget::hashes

    The hashes of the file as received in the message it has been shared in. They decide whether
    other senders may attach sources.
*/

/*!
    \variable QXmpp::FileSharing::SourcesTarget::sameSender

    Whether the message with the file has been sent by the sender of the message attaching the
    sources. In group chats, senders should be compared via their occupant IDs
    (QXmppMessage::mucOccupantId()) in MUC rooms and their participant IDs
    (QXmppMessage::mixParticipantId()) in MIX channels, since others can take over a nickname.
*/

/*!
    \variable QXmpp::FileSharing::SourcesTarget::encrypted

    Whether the message with the file has been end-to-end encrypted.
*/

// Removes the HTTP sources without TLS.
static QList<QXmppHttpFileSource> secureHttpSources(QList<QXmppHttpFileSource> sources)
{
    sources.removeIf([](const QXmppHttpFileSource &source) { return source.url().scheme() != u"https"; });
    return sources;
}

/*!
    Returns the sources of \a sources attached to the file of \a target by a received message
    (\xep{0447}{Stateless file sharing}) that may be used for downloading it, or nothing if there
    are none.

    \a contentEncrypted is whether the content of the message attaching them has been encrypted
    end-to-end, i.e. QXmpp::Messages::Context::isContentEncrypted(). The application looks up the
    message with the file via QXmppMessage::attachId() and the file via
    QXmppFileSourcesAttachment::id(). In group chats, the ID is the stanza ID assigned by the group
    chat (\xep{0367}{Message Attaching}), otherwise the origin ID or the ID of the message.

    Sources for a file of an end-to-end encrypted message are only accepted from a message with
    encrypted content, since a server could inject them otherwise. Other senders than the one of
    the file may only attach sources if the file has a secure hash, which is verified when
    downloading the file. Without such a hash, sources using HTTP without TLS are ignored.

    \since QXmpp 1.18
*/
std::optional<QXmppFileSourcesAttachment> FileSharing::acceptedSources(const QXmppFileSourcesAttachment &sources, bool contentEncrypted, const SourcesTarget &target)
{
    if (target.encrypted && !contentEncrypted) {
        return {};
    }

    const bool hasSecureHash = std::ranges::any_of(target.hashes, [](const QXmppHash &hash) {
        return !hash.hash().isEmpty() && isHashingAlgorithmSecure(hash.algorithm());
    });
    if (!hasSecureHash && !target.sameSender) {
        return {};
    }

    auto accepted = sources;
    if (!hasSecureHash) {
        accepted.setHttpSources(secureHttpSources(sources.httpSources()));
        auto encryptedSources = sources.encryptedSources();
        for (auto &source : encryptedSources) {
            source.setHttpSources(secureHttpSources(source.httpSources()));
        }
        encryptedSources.removeIf([](const QXmppEncryptedFileSource &source) { return source.httpSources().isEmpty(); });
        accepted.setEncryptedSources(encryptedSources);
    }
    if (accepted.httpSources().isEmpty() && accepted.encryptedSources().isEmpty()) {
        return {};
    }
    return accepted;
}

/*!
    Adds a thumbnail with \a data of type \a mimeType and \a size in pixels, e.g. to an earlier
    upload sent via QXmpp::FileSharing::FileToSend.

    \since QXmpp 1.18
*/
void FileSharing::Uploaded::addThumbnail(const QByteArray &data, const QMimeType &mimeType, QSize size)
{
    auto metadata = fileShare.metadata();
    appendThumbnail(metadata, dataBlobs, data, mimeType, size);
    fileShare.setMetadata(metadata);
}

// Whether the system handles files with the extension itself when they are opened, e.g. by following
// a link or running commands, like the extensions browsers rename downloads with (e.g. Chromium).
static bool isShellIntegrated(const QString &fileName)
{
    static constexpr std::array extensions = {
        // Windows
        u"lnk", u"local", u"url", u"scf", u"library-ms", u"search-ms", u"searchconnector-ms",
        u"settingcontent-ms", u"appref-ms", u"website", u"theme", u"themepack", u"deskthemepack",
        // Linux
        u"desktop",
        // macOS
        u"fileloc", u"webloc", u"inetloc", u"terminal", u"command", u"tool"
    };
    // configure the directory on Windows
    static constexpr std::array names = { u"desktop.ini", u"autorun.inf" };

    const auto extension = QFileInfo(fileName).suffix();
    // a CLSID makes the Windows Explorer handle the file as that object
    if (extension.startsWith(u'{') && extension.endsWith(u'}')) {
        return true;
    }
    auto equals = [](const QString &string) {
        return [&](QStringView value) { return string.compare(value, Qt::CaseInsensitive) == 0; };
    };
    return std::ranges::any_of(extensions, equals(extension)) || std::ranges::any_of(names, equals(fileName));
}

// Characters not allowed in file names on Windows, macOS or Android (FAT, exFAT), or confusing
// (e.g. direction overrides and line breaks).
static bool isAllowedInFileName(char32_t c)
{
    switch (QChar::category(c)) {
    case QChar::Other_Control:
    case QChar::Other_Format:
    case QChar::Other_Surrogate:
    case QChar::Separator_Line:
    case QChar::Separator_Paragraph:
        return false;
    default:
        return c >= 0x80 || !QStringView(u"<>:\"/\\|?*").contains(QChar(c));
    }
}

// Windows ignores dots and spaces at the end of names.
static void chopDotsAndSpaces(QString &name)
{
    while (name.endsWith(u'.') || name.endsWith(u' ')) {
        name.chop(1);
    }
}

// Creates a name for a downloaded file. The name in the metadata is set by the sender, so it must
// not contain a path, hide the file, pretend to have another extension or be handled by the system
// specially, on any platform.
static QString createFileName(const QXmppFileMetadata &metadata)
{
    // Most file systems allow 255 bytes, a number and ".download" may be added.
    constexpr qsizetype MaxFileNameSize = 200;

    QString name;
    const auto originalName = metadata.filename().value_or(QString());
    for (qsizetype i = 0; i < originalName.size(); i++) {
        char32_t c = originalName.at(i).unicode();
        if (QChar::isHighSurrogate(c) && i + 1 < originalName.size() && originalName.at(i + 1).isLowSurrogate()) {
            c = QChar::surrogateToUcs4(originalName.at(i), originalName.at(i + 1));
            i++;
        }
        if (c == u'/' || c == u'\\') {
            name.clear();
        } else if (isAllowedInFileName(c)) {
            name.append(QString::fromUcs4(&c, 1));
        }
    }
    while (name.startsWith(u'.') || name.startsWith(u' ')) {
        name.removeFirst();
    }
    chopDotsAndSpaces(name);

    // The application opening the file is usually chosen by the extension.
    QString extension;
    if (const auto mediaType = metadata.mediaType(); mediaType && mediaType->isValid() && !mediaType->isDefault()) {
        const auto suffixes = mediaType->suffixes();
        const bool hasSuffix = std::ranges::any_of(suffixes, [&](const QString &suffix) {
            return name.endsWith(u'.' + suffix, Qt::CaseInsensitive);
        });
        if (!hasSuffix && !suffixes.isEmpty()) {
            extension = u'.' + mediaType->preferredSuffix();
        }
    }
    if (extension.isEmpty()) {
        if (const auto suffix = QFileInfo(name).suffix(); !suffix.isEmpty() && suffix.size() < name.size() - 1) {
            extension = u'.' + suffix;
            name.chop(extension.size());
        }
    }
    // a long "extension" is not one
    if (extension.toUtf8().size() > MaxFileNameSize / 2) {
        name += extension;
        extension.clear();
    }
    while (name.toUtf8().size() + extension.toUtf8().size() > MaxFileNameSize) {
        // whole code points
        name.chop(name.size() > 1 && name.back().isLowSurrogate() ? 2 : 1);
    }
    chopDotsAndSpaces(name);

    // device names on Windows, also with an extension
    static const QRegularExpression reservedName(u"^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\\$|conout\\$) *(\\.|$)"_s,
                                                 QRegularExpression::CaseInsensitiveOption);
    if (reservedName.match(name).hasMatch()) {
        name.prepend(u'_');
    }
    if (name.isEmpty()) {
        name = u"file"_s;
    }

    QString fileName = name + extension;
    if (isShellIntegrated(fileName)) {
        fileName += u".download"_s;
    }
    return fileName;
}

// Marks a downloaded file as coming from the internet, so the system warns before opening it, e.g.
// if it is an executable: Mark of the Web on Windows, quarantine on macOS. Fails silently, e.g. on
// file systems without alternate data streams or extended attributes.
static void markAsDownloaded(const QString &filePath)
{
#if defined(Q_OS_WIN)
    QFile zoneIdentifier(filePath + u":Zone.Identifier"_s);
    if (zoneIdentifier.open(QIODevice::WriteOnly)) {
        // the internet zone
        zoneIdentifier.write("[ZoneTransfer]\r\nZoneId=3\r\n");
    }
#elif defined(Q_OS_MACOS)
    const auto value = (u"0081;"_s + QString::number(QDateTime::currentSecsSinceEpoch(), 16) + u';' + QCoreApplication::applicationName() + u';').toUtf8();
    setxattr(QFile::encodeName(filePath).constData(), "com.apple.quarantine", value.constData(), size_t(value.size()), 0, 0);
#else
    Q_UNUSED(filePath)
#endif
}

// Moves a file to a name not used yet in the directory. Returns the path.
// Incomplete downloads left e.g. after a crash are removed after this time without changes.
constexpr auto PartialFileLifetime = std::chrono::days(7);
constexpr int PartialFileNameLength = 16;

static QString createPartialFileName()
{
    return u'.' + generateSecureRandomName(PartialFileNameLength) + u".part"_s;
}

// Removes incomplete downloads in directory that have not been changed for PartialFileLifetime.
static void removeStalePartialFiles(const QDir &directory)
{
    static const QRegularExpression partialFileName(u"^\\.[0-9a-zA-Z]{%1}\\.part$"_s.arg(PartialFileNameLength));
    const auto expiry = QDateTime::currentDateTimeUtc().addSecs(-std::chrono::duration_cast<std::chrono::seconds>(PartialFileLifetime).count());
    const auto files = directory.entryInfoList({ u".*.part"_s }, QDir::Files | QDir::Hidden | QDir::NoSymLinks);
    for (const auto &file : files) {
        if (partialFileName.match(file.fileName()).hasMatch() && file.lastModified() < expiry) {
            QFile::remove(file.absoluteFilePath());
        }
    }
}

static std::optional<QString> moveToUniqueName(const QString &filePath, const QDir &directory, const QString &fileName)
{
    const auto suffix = QFileInfo(fileName).suffix();
    const auto extension = suffix.isEmpty() ? QString() : u'.' + suffix;
    const auto baseName = fileName.chopped(extension.size());

    constexpr int MaxAttempts = 10000;
    for (int i = 0; i < MaxAttempts; i++) {
        const auto target = directory.absoluteFilePath(i == 0 ? fileName : baseName + u" ("_s + QString::number(i) + u')' + extension);
        // QFile::rename() copies the file if renaming fails, which can write to the target of a
        // dangling symbolic link
        if (QFileInfo(target).isSymLink()) {
            continue;
        }
        // does not replace a file
        if (QFile::rename(filePath, target)) {
            return target;
        }
        if (!QFileInfo::exists(target)) {
            // the file name is not the reason
            return {};
        }
    }
    return {};
}

/*!
    \struct QXmpp::FileSharing::FileToSend
    \inmodule QXmpp

    \brief A file passed to QXmppFileSharingManager::sendFiles().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::FileToSend::filePath

    The path of the file to upload. With an earlier upload (uploaded), it is only uploaded if the
    earlier upload can not be used, e.g. because it is unencrypted, but the message is encrypted.
*/

/*!
    \variable QXmpp::FileSharing::FileToSend::uploaded

    The result of an earlier upload, see QXmpp::FileSharing::SendingFile::uploaded(). The file is
    sent without uploading it again if possible.
*/

/*!
    \variable QXmpp::FileSharing::FileToSend::description

    The description of the file, e.g. an alternative text. Few clients show it, the caption of the
    files is the body of the message. It is also sent as the description of fallbacks
    (\xep{0066}{Out of Band Data}). For the result of an earlier upload, it replaces the
    description given for uploading the file, if set.
*/

/*!
    \variable QXmpp::FileSharing::FileToSend::id

    The ID of the file referenced by the message attaching its sources. If empty, the ID of an
    earlier upload is used or one is generated.

    QXmppFileSharingManager::attachFiles() needs the ID of the file in the message sent before.
    SendingFile::id() returns the ID used.
*/

/*!
    \variable QXmpp::FileSharing::FileToSend::fileName

    The name of the file shown to the recipients instead of the name of the file on disk, e.g. for
    a temporary file. For the result of an earlier upload, it replaces the name given for uploading
    the file, if set. The type of the file is still determined from its name on disk and its
    content.
*/

/*!
    \variable QXmpp::FileSharing::FileToSend::disposition

    Whether the file should be shown within the message (e.g. a voice message) or as an attachment
    (\xep{0447}{Stateless file sharing}). For the result of an earlier upload, it replaces the one
    of the earlier upload, if set.
*/

/*!
    \class QXmpp::FileSharing::Sending
    \inmodule QXmpp

    \brief Uploads files and sends them in a message, see QXmppFileSharingManager::sendFiles().

    Cheap to copy, all copies share the same state. The files are uploaded and sent also if no
    copy is left.

    The QBindable objects returned by its functions are valid while a copy of the handle exists or
    the files are being sent. Notifiers added to them may outlive them, so a notifier can be added
    via a temporary handle:

    \code
    m_notifier = manager->sendFiles(message, files).state().addNotifier([] { ... });
    \endcode

    Errors are reported once by result(). Cancelled and failed results mean that nothing has been
    sent. The files are SendingFile::State::Cancelled then if sending has been cancelled, otherwise
    SendingFile::State::Failed with their own error if their upload failed, or with the error of
    result(). With Sent or PartiallySent, the message with the files has been sent. In the second
    case, the sources of some files are missing: SendingFile::state() and SendingFile::error() of
    files() tell which files and why. They can be attached via QXmppFileSharingManager::attachFiles(),
    without uploading them again if SendingFile::uploaded() is set.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::Sending::State

    \value Uploading The files are being uploaded. With SendMode::AttachSources, the message may
    have been sent already, see sentMessage().
    \value Sending The messages are being sent.
    \value Sent The message and the sources of all files have been sent, see result().
    \value PartiallySent The message has been sent, but the sources of some files have not been,
    see files().
    \value Cancelled Sending has been cancelled before the message has been sent. Nothing has been
    sent.
    \value Failed Uploading or sending failed before the message has been sent, see result().
    Nothing has been sent.
*/

/*!
    \class QXmpp::FileSharing::SendingFile
    \inmodule QXmpp

    \brief Progress of a file uploaded by QXmpp::FileSharing::Sending.

    Cheap to copy, all copies share the same state. The QBindable objects returned by its functions
    are valid while a copy of the handle or of its QXmpp::FileSharing::Sending exists or the files
    are being sent. Notifiers added to them may outlive them.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::SendingFile::State

    \value Queued The file waits for other uploads to finish, at most three files are uploaded at
    the same time. Its hashes and metadata may already be generated.
    \value Uploading The file is being uploaded.
    \value Uploaded The file has been uploaded, its sources have not been sent yet.
    \value Sent The sources of the file have been sent.
    \value Cancelled Sending the file has been cancelled via cancel() or Sending::cancel() before
    its sources have been sent.
    \value Failed Uploading the file or sending its sources failed, or nothing has been sent because
    of another error, see error().

    A file that has been uploaded but not sent has a value in uploaded(), also if sending it has
    been cancelled or failed. It can be sent again without uploading it.
*/

/*!
    \struct QXmpp::FileSharing::Sent
    \inmodule QXmpp

    \brief The message and the sources of all files have been sent by QXmpp::FileSharing::Sending.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::Sent::message

    The message containing the files, empty for QXmppFileSharingManager::attachFiles().
*/

/*!
    \struct QXmpp::FileSharing::PartiallySent
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief The message has been sent by QXmpp::FileSharing::Sending, but the sources of some files
    have not.

    This happens with SendMode::AttachSources and QXmppFileSharingManager::attachFiles() if a file
    could not be uploaded or its sources could not be sent after the message had been sent, or if
    sending has been cancelled in the meantime. The files whose SendingFile::state() is not
    SendingFile::State::Sent are missing, see SendingFile::error(). Their sources can be attached
    later via QXmppFileSharingManager::attachFiles().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::PartiallySent::message

    The message containing the files, empty for QXmppFileSharingManager::attachFiles().
*/

/*!
    \struct QXmpp::FileSharing::AttachTarget
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief The message that QXmppFileSharingManager::attachFiles() attaches the sources of files
    to.

    It is created from the sent message via fromSent(), e.g. via
    QXmpp::FileSharing::Sending::sentMessage(). Applications store its members to continue
    attaching the sources after a restart.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::AttachTarget::chat
    \brief The JID of the chat, i.e. the recipient of the message or the group chat.

    Null for messages to the own account.
*/

/*!
    \variable QXmpp::FileSharing::AttachTarget::groupChat
    \brief Whether the message has been sent to a group chat (QXmppMessage::GroupChat).
*/

/*!
    \variable QXmpp::FileSharing::AttachTarget::id
    \brief The ID that the sources are attached to (\xep{0367}{Message Attaching}).

    In group chats, it is the stanza ID assigned by the group chat
    (QXmpp::Messages::Sent::archiveId()), which QXmppMucManagerV2 and QXmppMixManager report once
    the message is reflected. Otherwise, it is the origin ID of the message or, without one, its
    ID.
*/

/*!
    \variable QXmpp::FileSharing::AttachTarget::encryption
    \brief The namespace of the end-to-end encryption of the message, empty if it has not been
    encrypted.

    The sources are attached with the same encryption, so keys of encrypted files are never sent
    unencrypted and the recipients accept the sources.
*/

/*!
    \variable QXmpp::FileSharing::AttachTarget::files
    \brief The files as they have been sent in the message (QXmppMessage::sharedFiles()).

    Files uploaded again must have the sizes and hashes sent in the message, since the recipients
    could not verify them otherwise. If empty, this is not checked.
*/

/*!
    Returns the target for attaching the sources of the files of the \a sent message.

    In group chats, QXmpp::FileSharing::AttachTarget::id is empty if the group chat has not
    assigned a stanza ID to the message.
*/
FileSharing::AttachTarget FileSharing::AttachTarget::fromSent(const Messages::Sent &sent)
{
    const auto &message = sent.message();
    const bool groupChat = message.type() == QXmppMessage::GroupChat;
    QString id;
    if (groupChat) {
        id = sent.archiveId() ? sent.archiveId()->id : QString();
    } else {
        id = message.originId().isEmpty() ? message.id() : message.originId();
    }
    return { jidOrNull(message.to()), groupChat, id, sent.encryption(), message.sharedFiles() };
}

/*!
    \typedef QXmpp::FileSharing::Sending::Result

    Contains QXmpp::FileSharing::Sent, QXmpp::FileSharing::PartiallySent, QXmpp::Cancelled or
    QXmpp::FileSharing::TransferError. Cancelled and errors mean that nothing has been sent. Errors
    of sending the message are mapped as described for QXmpp::FileSharing::TransferError::Type.
*/

FileSharing::SendingFile::SendingFile()
    : d(std::make_shared<Data>())
{
}

/*!
    Returns the ID of the file, which messages attaching its sources refer to.

    It is QXmpp::FileSharing::FileToSend::id, the ID of an earlier upload or a generated one. It is
    set from the beginning, so applications can store it for attaching the sources via
    QXmppFileSharingManager::attachFiles() after a restart.
*/
QString FileSharing::SendingFile::id() const
{
    return d->id;
}

/*! Returns the state of the file. */
QBindable<FileSharing::SendingFile::State> FileSharing::SendingFile::state() const
{
    return &d->state;
}

/*!
    Returns why the file could not be uploaded or its sources could not be sent, if its state is
    State::Failed.
*/
std::optional<FileSharing::TransferError> FileSharing::SendingFile::error() const
{
    return d->error;
}

/*! Returns the number of bytes that have been uploaded. */
QBindable<quint64> FileSharing::SendingFile::bytesTransferred() const
{
    return &d->bytesTransferred;
}

/*!
    Returns the number of bytes to be uploaded.

    It may change while uploading, e.g. because of the encryption of the file.
*/
QBindable<quint64> FileSharing::SendingFile::bytesTotal() const
{
    return &d->bytesTotal;
}

/*!
    Returns the result of the upload, set once the file has been uploaded.

    Applications can store it and pass it to QXmppFileSharingManager::sendFiles() for sending
    the file again without uploading it again, e.g. after the message could not be sent. The
    file share contains the ID referenced by additional messages with sources of the file.
*/
QBindable<std::optional<FileSharing::Uploaded>> FileSharing::SendingFile::uploaded() const
{
    return &d->uploaded;
}

/*!
    Cancels uploading and sending this file, the other files are still sent.

    If the message has not been sent yet, the file is not contained in it. Otherwise, the message
    contains the file, but its sources are not sent and the result is
    QXmpp::FileSharing::PartiallySent. Applications may then correct the message.

    Returns \c false if nothing has been cancelled, because the sources of the file are already
    being sent or sending has finished. Without a text in the message, the last file that would be
    contained in the message can not be cancelled, Sending::cancel() cancels sending the message
    then.

    \since QXmpp 1.18
*/
bool FileSharing::SendingFile::cancel()
{
    return d->cancel && d->cancel();
}

FileSharing::Sending::Sending()
    : d(std::make_shared<Data>())
{
}

/*! Returns the state of sending. */
QBindable<FileSharing::Sending::State> FileSharing::Sending::state() const
{
    return &d->state;
}

/*! Returns the files in the order they have been passed to QXmppFileSharingManager::sendFiles(). */
QList<FileSharing::SendingFile> FileSharing::Sending::files() const
{
    return d->files;
}

/*!
    Cancels the uploads, the messages are not sent then.

    With SendMode::AttachSources, the message may have been sent already. Only the sources of the
    files uploaded until then are attached then and the result is
    QXmpp::FileSharing::PartiallySent.

    Returns \c false if nothing has been cancelled, because the messages are already being sent or
    sending has finished. The result then tells what has been sent.
*/
bool FileSharing::Sending::cancel()
{
    if (d->finished || d->cancelled || d->state.value() != State::Uploading) {
        return false;
    }
    d->cancelled = true;
    for (const auto &file : std::as_const(d->files)) {
        if (file.d->upload && !file.d->upload->isFinished()) {
            file.d->upload->cancel();
        }
    }
    return true;
}

/*!
    Returns the message containing the files once it has been sent.

    With SendMode::AttachSources, it is reported while the files are still being uploaded, e.g. for
    sending later messages of the chat after it. \c std::nullopt is reported if the message has not
    been sent: for QXmppFileSharingManager::attachFiles(), which sends no such message, or if
    sending failed or has been cancelled, see result().
*/
QXmppTask<std::optional<Messages::Sent>> FileSharing::Sending::sentMessage() const
{
    return d->sentMessage.task();
}

/*!
    Returns the result after the files have been uploaded and the messages have been sent.

    The result is reported after the delivery of the message containing the files and of the
    additional messages has been confirmed, see QXmppClient::sendMessage().
*/
QXmppTask<FileSharing::Sending::Result> FileSharing::Sending::result() const
{
    return d->result.task();
}

// The URL of a file for clients not supporting stateless file sharing. Encrypted files can not be
// downloaded via their URL.
static std::optional<QUrl> fallbackUrl(const QXmppFileShare &fileShare)
{
    if (!fileShare.httpSources().isEmpty()) {
        return fileShare.httpSources().constFirst().url();
    }
    return {};
}

// Sets the body to the URL of a file and adds Out of Band Data (XEP-0066) for clients not supporting
// stateless file sharing.
static void setFallbackBody(QXmppMessage &message, const QUrl &url, const std::optional<QString> &description)
{
    message.setBody(url.toString());

    QXmppOutOfBandUrl outOfBandUrl;
    outOfBandUrl.setUrl(url.toString());
    outOfBandUrl.setDescription(description);
    message.setOutOfBandUrls({ outOfBandUrl });

    auto markers = message.fallbackMarkers();
    markers.append(QXmppFallback(ns_sfs.toString(), { QXmppFallback::Reference { QXmppFallback::Body, {} } }));
    message.setFallbackMarkers(markers);

    // Servers may handle a body marked as fallback as if it was missing (XEP-0428), so the message
    // must be stored explicitly (XEP-0334).
    message.addHint(QXmppMessage::Store);
}

// Adds files with the data of their thumbnails to a message.
static void addFiles(QXmppMessage &message, const QList<QXmppFileShare> &fileShares, const QXmppBitsOfBinaryDataList &dataBlobs)
{
    message.setSharedFiles(fileShares);
    message.setBitsOfBinaryData(message.bitsOfBinaryData() + dataBlobs);
    // stored by the server (XEP-0334) without a body
    if (message.body().isEmpty()) {
        message.addHint(QXmppMessage::Store);
    }
}

// The ID that messages attached to a message refer to (XEP-0367, Business Rules): the stanza ID
// assigned by the group chat for groupchat messages, otherwise the origin ID or the stanza's ID.
// Empty if a groupchat message has no stanza ID of the group chat.
static QString attachToId(const QXmppMessage &message)
{
    if (message.type() == QXmppMessage::GroupChat) {
        const auto chatJid = jidOrNull(message.to()).bare().toString();
        const auto stanzaIds = message.stanzaIds();
        const auto stanzaId = std::ranges::find(stanzaIds, chatJid, &QXmppStanzaId::by);
        return stanzaId == stanzaIds.end() ? QString() : stanzaId->id;
    }
    return message.originId().isEmpty() ? message.id() : message.originId();
}

// Creates a message attaching the sources of a file to the message containing it (XEP-0447), with
// a fallback for clients not supporting stateless file sharing if the file has a URL.
static QXmppMessage createAttachment(const QXmppMessage &message, const QXmppFileShare &fileShare, bool fallbacksEnabled)
{
    QXmppFileSourcesAttachment sources;
    sources.setId(fileShare.id());
    sources.setHttpSources(fileShare.httpSources());
    sources.setEncryptedSources(fileShare.encryptedSources());

    QXmppMessage attachment;
    attachment.setTo(message.to());
    attachment.setType(message.type());
    setReflectionIds(attachment);
    attachment.setAttachId(attachToId(message));
    attachment.setFileSourcesAttachments({ sources });
    if (const auto url = fallbacksEnabled ? fallbackUrl(fileShare) : std::nullopt) {
        setFallbackBody(attachment, *url, fileShare.metadata().description());
    } else {
        attachment.addHint(QXmppMessage::Store);
    }
    return attachment;
}

// Checks that the keys of encrypted files are not sent in the clear and that files are not
// uploaded unencrypted for an encrypted message.
// Encrypted files may be sent in unencrypted messages: the server would get the file anyway if it
// was uploaded again without encryption.
static std::optional<QXmppError> checkEncryption(const QXmppFileShare &fileShare, bool encrypted)
{
    if (encrypted && !fileShare.httpSources().isEmpty()) {
        return transferError(u"The file has been uploaded unencrypted, but the message is encrypted"_s, FileSharing::TransferError::Type::UnencryptedUpload);
    }
    return {};
}

static FileSharing::ReceivedFiles receivedFileShares(const QXmppMessage &message, bool bodyOnlyEncrypted);

/*!
    \struct QXmpp::FileSharing::ReceivedFiles
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Files of a received message, see QXmpp::FileSharing::receivedFiles().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::ReceivedFiles::files
    \brief The files shared by the message.
*/

/*!
    \variable QXmpp::FileSharing::ReceivedFiles::bodyIsUrl
    \brief Whether the body only contains the URL of the file, so it is no text to be shown.
*/

/*!
    \variable QXmpp::FileSharing::ReceivedFiles::text
    \brief The text of the message to be shown.

    It is the body without the fallbacks for clients not supporting stateless file sharing, i.e.
    without the URLs of files. Other fallbacks, e.g. the quotes of replies
    (QXmppMessage::readFallbackRemovedText()), are not removed. Empty if bodyIsUrl is set.
*/

/*!
    \variable QXmpp::FileSharing::ReceivedFiles::attachedSources
    \brief Sources attached to the files of an earlier message, see acceptedSources().

    The message refers to the earlier one via QXmppMessage::attachId(). Such a message only has a
    fallback body, so it has no text to be shown.
*/

/*!
    Returns the files of the received \a message and its text to be shown.

    The files are those shared via \xep{0447}{Stateless file sharing}
    (QXmppMessage::sharedFiles()). Otherwise, the HTTP URLs of \xep{0066}{Out of Band Data} are
    returned as files, unless the sender supports stateless file sharing and shares them in another
    message. Applications should therefore use this function instead of
    QXmppMessage::sharedFiles(), and show QXmpp::FileSharing::ReceivedFiles::text instead of the
    body.

    \a bodyOnlyEncrypted is whether the message has been encrypted with an encryption protecting
    only its body (e.g. OMEMO 0, QXmpp::E2ee::ContentEncryption::BodyOnly in
    QXmpp::Messages::Context::e2eeMetadata()). Next to such an encryption, only an URL in the body
    is used, as the elements in the clear are not authenticated.

    For an encryption of only the body (e.g. OMEMO 0), a body consisting only of an \c aesgcm://
    URL and optionally a thumbnail (\xep{0454}{OMEMO Media Sharing}) is returned as encrypted file
    with the thumbnail as data URI, see QXmppFileShare::thumbnailData().

    The message itself is not changed. It must not be called for messages that are encrypted but
    could not be decrypted (e.g. QXmpp::Messages::DecryptionState::Failed): their elements may have
    been added by anyone on the path, e.g. the server.

    \since QXmpp 1.18
*/
FileSharing::ReceivedFiles FileSharing::receivedFiles(const QXmppMessage &message, bool bodyOnlyEncrypted)
{
    auto received = receivedFileShares(message, bodyOnlyEncrypted);
    if (!received.bodyIsUrl) {
        // Fallback markers in the clear next to a body-only encryption are not authenticated, they
        // could hide the text.
        received.text = bodyOnlyEncrypted ? message.body() : message.readFallbackRemovedText(QXmppFallback::Body, { ns_sfs.toString() });
    }
    if (!bodyOnlyEncrypted) {
        received.attachedSources = message.fileSourcesAttachments();
    }
    return received;
}

// The files of a received message, see FileSharing::receivedFiles().
static FileSharing::ReceivedFiles receivedFileShares(const QXmppMessage &message, bool bodyOnlyEncrypted)
{
    // Elements in the clear next to a body-only encryption are not authenticated, only an URL in
    // the body is.
    if (bodyOnlyEncrypted) {
        // XEP-0454: OMEMO Media Sharing
        if (auto fileShare = OmemoMediaSharing::parseBody(message.body())) {
            return { { *fileShare }, true };
        }
    } else {
        if (auto files = message.sharedFiles(); !files.isEmpty()) {
            return { std::move(files) };
        }
        if (!message.fileSourcesAttachments().isEmpty()) {
            return {};
        }
        // the files are contained in another message of the sender
        const auto markers = message.fallbackMarkers();
        if (std::ranges::any_of(markers, [](const QXmppFallback &marker) { return marker.forNamespace() == ns_sfs; })) {
            return {};
        }
    }

    const auto outOfBandUrls = message.outOfBandUrls();
    const auto body = message.body().trimmed();

    QList<QXmppFileShare> files;
    for (const auto &outOfBandUrl : outOfBandUrls) {
        const QUrl url(outOfBandUrl.url());
        if (!url.isValid() || (url.scheme() != u"https" && url.scheme() != u"http")) {
            continue;
        }
        if (bodyOnlyEncrypted && body != outOfBandUrl.url()) {
            continue;
        }

        QXmppFileMetadata metadata;
        if (const auto fileName = url.fileName(); !fileName.isEmpty()) {
            metadata.setFilename(fileName);
            if (const auto mimeTypes = QMimeDatabase().mimeTypesForFileName(fileName); !mimeTypes.isEmpty()) {
                metadata.setMediaType(mimeTypes.constFirst());
            }
        }
        // only the URL is authenticated by the body
        if (!bodyOnlyEncrypted && outOfBandUrl.description() && !outOfBandUrl.description()->isEmpty()) {
            metadata.setDescription(outOfBandUrl.description());
        }

        QXmppFileShare file;
        file.setMetadata(metadata);
        file.setHttpSources({ QXmppHttpFileSource(url) });
        files.append(std::move(file));
    }
    if (files.isEmpty()) {
        return {};
    }

    const bool bodyIsUrl = outOfBandUrls.size() == 1 && body == outOfBandUrls.constFirst().url();
    return { std::move(files), bodyIsUrl };
}

/*!
    Returns the files of the received \a message with its \a context.

    Unlike receivedFiles(const QXmppMessage &, bool), it checks the encryption of the message
    itself: messages that are encrypted but could not be decrypted have no files, for an encryption
    protecting only the body (QXmpp::E2ee::ContentEncryption::BodyOnly) only a URL in the body is
    used.

    \since QXmpp 1.18
*/
FileSharing::ReceivedFiles FileSharing::receivedFiles(const QXmppMessage &message, const Messages::Context &context)
{
    using enum Messages::DecryptionState;
    const auto state = context.decryptionState();
    if (state != NotEncrypted && state != Decrypted) {
        return {};
    }
    const auto &e2eeMetadata = context.e2eeMetadata();
    return receivedFiles(message, e2eeMetadata && e2eeMetadata->contentEncryption() == E2ee::ContentEncryption::BodyOnly);
}

namespace {

// Wakes up the coroutine sending files once something has changed. The coroutine is resumed via
// the event loop, not within the signal handlers notifying it, which may e.g. be called by a
// QNetworkReply that the coroutine would abort. Several changes until then wake it up once.
struct SendingEvents : std::enable_shared_from_this<SendingEvents> {
    explicit SendingEvents(QObject *context)
        : context(context)
    {
    }

    QObject *context;
    std::optional<Result<Messages::Sent>> messageResult;
    QXmppPromise<void> promise;
    bool waiting = false;
    // a wake-up has been queued
    bool scheduled = false;
    // the coroutine waits for the progress of the uploads
    bool progressWanted = false;
    // ShortUploadDuration is over
    bool shortUploadTimeout = false;

    void notify()
    {
        if (!waiting || scheduled) {
            return;
        }
        scheduled = true;
        QMetaObject::invokeMethod(context, [weakThis = weak_from_this()] {
            if (auto self = weakThis.lock()) {
                self->scheduled = false;
                if (std::exchange(self->waiting, false)) {
                    std::exchange(self->promise, {}).finish();
                }
            } }, Qt::QueuedConnection);
    }
    void notifyProgress()
    {
        if (progressWanted) {
            notify();
        }
    }
};

}  // namespace

// how long the generated metadata is waited for after uploading and hashing a file
constexpr auto MetadataTimeout = 10s;

class QXmppFileSharingManagerPrivate
{
public:
    bool fallbacksEnabled = true;
    FileSharing::UploadFileName uploadFileName = FileSharing::UploadFileName::RandomWithExtension;
    // XEP-0454 thumbnails break the parsing of aesgcm:// URLs of many clients
    bool omemoMediaSharingThumbnailsEnabled = false;
    // files being sent
    std::vector<std::weak_ptr<SendingEvents>> sendings;

    // How a message is sent to recipients of an encryption protecting only the body.
    struct BodyOnlyInfo {
        // the files are sent in additional messages or not at all, so the text can be kept
        bool keepText = false;
        // thumbnail of the attached file
        std::optional<QString> thumbnail;
    };
    // By the ID of the message being sent. The IDs may be set by the application, so several
    // messages with the same ID may be sent at the same time.
    using BodyOnlyInfos = std::multimap<QString, BodyOnlyInfo>;
    BodyOnlyInfos bodyOnlyInfos;

    void prepareBodyOnly(Messages::BodyOnlyMessage &bodyOnly);
    // deprecated, replaced by the GenerateMetadata hook
    MetadataGenerator metadataGenerator;
    std::chrono::milliseconds metadataTimeout = MetadataTimeout;
    // Uploads at the same time, e.g. so that the slots of HTTP File Upload don't expire while
    // waiting for other uploads and the bandwidth is shared by fewer files.
    std::shared_ptr<JobQueue> uploadQueue;
    // Generating the metadata, e.g. decoding videos for thumbnails, takes much memory and time.
    std::shared_ptr<JobQueue> metadataQueue;
    // Each download has an open file, e.g. a message with hundreds of files must not use up the
    // file descriptors.
    std::shared_ptr<JobQueue> downloadQueue;
    // waiting and running downloads with a function cancelling them, called when the manager is
    // destroyed
    std::vector<std::pair<std::weak_ptr<void>, std::function<void()>>> downloads;
    std::unordered_map<std::type_index, std::shared_ptr<QXmppFileSharingProvider>> providers;
};

namespace {

// Files uploaded within this time are sent with their sources in the message.
constexpr auto ShortUploadDuration = 2s;
// The duration of the uploads is estimated after having measured their progress for this time.
constexpr auto MeasuringDuration = 250ms;

}  // namespace

// Uploading, downloading and sending files, with access to the private data of the manager and of
// the files.
struct QXmpp::Private::FileSharingManagerImpl {
    using Sending = FileSharing::Sending;

    static std::shared_ptr<QXmppFileSharingProvider> uploadProvider(const QXmppFileSharingManager *manager, bool encrypted);
    // Options of uploading a file for sending it.
    struct UploadOptions {
        std::optional<QString> fileName;
        // the metadata of the file in a message sent before, which the file must still match
        std::optional<QXmppFileMetadata> sentMetadata;
    };
    static std::shared_ptr<QXmppFileUpload> startUpload(QXmppFileSharingManager *manager, std::shared_ptr<QXmppFileSharingProvider> provider, const QString &filePath, const std::optional<QString> &description, const UploadOptions &options = {});
    static void startUploading(QXmppFileSharingManager *manager, const std::shared_ptr<QXmppFileUpload> &upload, std::shared_ptr<QXmppFileSharingProvider> provider, std::function<void(quint64, quint64)> onProgress, std::function<void(QXmppFileSharingProvider::UploadResult)> onFinished);
    static std::shared_ptr<QXmppFileDownload> startDownload(QXmppFileSharingManager *manager, const QXmppFileShare &fileShare, std::unique_ptr<QIODevice> output);
    static void downloadNextSource(QXmppFileSharingManager *manager, std::shared_ptr<FileSharing::Download::Data> data, QXmppFileShare fileShare, QList<std::any> sources, std::optional<QXmppError> error);
    static void fetchSize(QXmppHttpFileSharingProvider &provider, const QUrl &url, std::function<void(std::variant<quint64, QXmppError>)> reportFinished)
    {
        provider.fetchSize(url, std::move(reportFinished));
    }
    static Sending startSending(QXmppFileSharingManager *manager, QXmppMessage &&message, QList<FileSharing::FileToSend> &&files, QXmppSendStanzaParams &&params, FileSharing::SendMode mode, bool messageSent, const QList<QXmppFileShare> &sentFiles = {});
    static QXmppTask<void> sendFilesTask(QXmppFileSharingManager *manager, std::shared_ptr<Sending::Data> sending, QXmppMessage message, QXmppSendStanzaParams params, FileSharing::SendMode mode, bool messageSent);

    using SendingFile = FileSharing::SendingFile;
    using SendingFiles = QList<SendingFile>;

    static void setMetadataTimeout(QXmppFileSharingManager &manager, std::chrono::milliseconds timeout)
    {
        manager.d->metadataTimeout = timeout;
    }

    static bool isFinished(const SendingFile &file)
    {
        return file.d->cancelled || !file.d->upload || file.d->upload->isFinished();
    }

    static bool isFailed(const SendingFile &file)
    {
        return !file.d->cancelled && file.d->upload && file.d->upload->isFinished() && !file.d->uploaded.value();
    }

    static bool isUploaded(const SendingFile &file)
    {
        return !file.d->cancelled && file.d->uploaded.value().has_value();
    }

    // Implements SendingFile::cancel() for the files of sending.
    static void enableCancellingFiles(const std::shared_ptr<Sending::Data> &sending, const std::shared_ptr<SendingEvents> &events, bool hasText)
    {
        for (const auto &file : std::as_const(sending->files)) {
            file.d->cancel = [weakSending = std::weak_ptr(sending), weakFile = std::weak_ptr(file.d), weakEvents = std::weak_ptr(events), hasText] {
                auto sending = weakSending.lock();
                auto file = weakFile.lock();
                if (!sending || !file || sending->finished || sending->cancelled || file->cancelled || file->sourcesSending) {
                    return false;
                }
                if (const auto state = file->state.value();
                    state != SendingFile::State::Queued && state != SendingFile::State::Uploading && state != SendingFile::State::Uploaded) {
                    return false;
                }
                // The message would be empty.
                if (!sending->messageStarted && !hasText &&
                    std::ranges::all_of(sending->files, [&](const SendingFile &other) { return other.d == file || other.d->cancelled; })) {
                    return false;
                }
                file->cancelled = true;
                // before cancelling the upload, so its result does not change the state
                file->finish(SendingFile::State::Cancelled);
                if (file->upload && !file->upload->isFinished()) {
                    file->upload->cancel();
                }
                if (auto events = weakEvents.lock()) {
                    events->notify();
                }
                return true;
            };
        }
    }

    // The result of a failed upload.
    static FileSharing::Sending::Result failure(const SendingFile &file)
    {
        return std::visit(
            overloaded {
                [](QXmppError &&error) -> FileSharing::Sending::Result { return toTransferError(std::move(error)); },
                [](Cancelled &&cancelled) -> FileSharing::Sending::Result { return cancelled; },
                [](FileSharing::Uploaded &&) -> FileSharing::Sending::Result { Q_UNREACHABLE(); },
            },
            file.d->upload->result());
    }

    // Updates the files with the progress and the results of their uploads.
    static void watchUploads(QObject *context, const SendingFiles &files, const std::shared_ptr<SendingEvents> &events)
    {
        for (const auto &file : files) {
            const auto &upload = file.d->upload;
            if (!upload) {
                continue;
            }
            // The upload is held by the file, so the handlers do not hold the file.
            std::weak_ptr<SendingFile::Data> weakFile = file.d;
            auto updateProgress = [weakFile, events] {
                if (auto file = weakFile.lock(); file && file->upload->bytesTotal() > 0) {
                    file->bytesTransferred = file->upload->bytesTransferred();
                    file->bytesTotal = file->upload->bytesTotal();
                }
                events->notifyProgress();
            };
            // progress may have been reported while starting the upload
            updateProgress();
            auto startUpload = [weakFile] {
                if (auto file = weakFile.lock(); file && file->state.value() == SendingFile::State::Queued) {
                    file->state = SendingFile::State::Uploading;
                }
            };
            if (upload->d->uploadStarted) {
                startUpload();
            } else {
                upload->d->uploadStartedHandlers.push_back(startUpload);
            }
            QObject::connect(upload.get(), &QXmppFileUpload::progressChanged, context, updateProgress);
            auto finishUpload = [weakFile, events] {
                if (auto file = weakFile.lock()) {
                    auto result = file->upload->result();
                    file->bytesTransferred = file->upload->bytesTransferred();
                    file->bytesTotal = file->upload->bytesTotal();
                    if (auto *fileResult = std::get_if<FileSharing::Uploaded>(&result)) {
                        fileResult->fileShare.setId(file->id);
                        fileResult->fileShare.setDisposition(file->disposition);
                        file->uploaded = std::move(*fileResult);
                        if (!file->cancelled) {
                            file->state = SendingFile::State::Uploaded;
                        }
                    } else if (auto *error = std::get_if<QXmppError>(&result)) {
                        file->finish(SendingFile::State::Failed, transferError(std::move(*error)));
                    } else {
                        file->finish(SendingFile::State::Cancelled);
                    }
                }
                events->notify();
            };
            if (upload->isFinished()) {
                finishUpload();
            } else {
                QObject::connect(upload.get(), &QXmppFileUpload::finished, context, finishUpload);
                if (!upload->d->metadataReady) {
                    upload->d->metadataHandlers.push_back([events] { events->notify(); });
                }
            }
        }
    }

    // Estimates whether the uploads are finished within ShortUploadDuration.
    class UploadEstimate
    {
    public:
        bool isShort(const SendingFiles &files, std::chrono::milliseconds elapsed)
        {
            quint64 transferred = 0;
            quint64 total = 0;
            for (const auto &file : files) {
                if (file.d->upload) {
                    transferred += file.d->bytesTransferred.value();
                    total += file.d->bytesTotal.value();
                }
            }
            if (transferred == 0) {
                return true;
            }
            if (!m_firstProgress) {
                m_firstProgress = { elapsed, transferred };
            }
            const auto measuredTime = elapsed - m_firstProgress->first;
            const auto measuredBytes = transferred - m_firstProgress->second;
            if (measuredTime < MeasuringDuration || measuredBytes == 0 || transferred >= total) {
                return true;
            }
            const auto remaining = measuredTime * (double(total - transferred) / double(measuredBytes));
            return elapsed + remaining < ShortUploadDuration;
        }

    private:
        // The measurement starts after the first progress. The time for connecting and the data only
        // buffered by the socket at the beginning would falsify it.
        std::optional<std::pair<std::chrono::milliseconds, quint64>> m_firstProgress;
    };

    // The message with the files, the sources of uploaded ones included. A body can only contain the
    // URL of one file without any text, the others are sent in additional messages with the sources of
    // the file (XEP-0447). Sets handled for the files whose sources do not need to be attached.
    static QXmppMessage createFileMessage(const QXmppMessage &message, const SendingFiles &allFiles, bool fallbacksEnabled, std::vector<bool> &handled)
    {
        // Cancelled files are not contained in the message.
        SendingFiles files;
        std::vector<size_t> indexes;
        for (size_t i = 0; i < size_t(allFiles.size()); i++) {
            if (allFiles.at(i).d->cancelled) {
                handled[i] = true;
            } else {
                files.append(allFiles.at(i));
                indexes.push_back(i);
            }
        }

        const auto fileShares = transform<QList<QXmppFileShare>>(files, [](const SendingFile &file) {
            if (const auto &uploaded = file.d->uploaded.value()) {
                return uploaded->fileShare;
            }
            // the sources are attached later
            QXmppFileShare fileShare;
            fileShare.setId(file.d->id);
            fileShare.setDisposition(file.d->disposition);
            fileShare.setMetadata(file.d->upload->d->metadata);
            return fileShare;
        });
        QXmppBitsOfBinaryDataList dataBlobs;
        for (const auto &file : files) {
            const auto &uploaded = file.d->uploaded.value();
            dataBlobs.append(uploaded ? uploaded->dataBlobs : file.d->upload->d->dataBlobs);
        }

        auto fileMessage = message;
        const bool urlInBody = files.size() == 1 && isUploaded(files.constFirst()) && message.body().isEmpty();
        for (qsizetype i = 0; i < files.size(); i++) {
            if (!isUploaded(files.at(i))) {
                continue;
            }
            const auto &fileShare = fileShares.at(i);
            const auto url = fallbacksEnabled ? fallbackUrl(fileShare) : std::nullopt;
            if (url && urlInBody) {
                setFallbackBody(fileMessage, *url, fileShare.metadata().description());
            }
            handled[indexes.at(size_t(i))] = !url || urlInBody;
        }
        addFiles(fileMessage, fileShares, dataBlobs);
        return fileMessage;
    }
};

/*!
    \class QXmppFileSharingProvider
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingProvider.h

    Base class for Stateless File Sharing providers

    A provider defines the way that files can be uploaded and downloaded.

    To use it, implement all the pure virtual functions, and add a using
    declaration for the type of source you want to handle.
    \code
    using SourceType = QXmppHttpFileSource;
    \endcode

    An example is the QXmppHttpFileSharingProvider, which uses HTTP File Upload.

    \since QXmpp 1.5
*/

/*!
    \class QXmppFileSharingManager
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h
    \ingroup qxmpp-managers

    The file sharing manager allows to easily send and retrieve files in a chat.

    \section1 Sending files

    sendFiles() uploads files and sends them in a message (\xep{0447}{Stateless file sharing}).
    For clients without stateless file sharing, the message contains the URL of a single file as
    body. If it contains several files or a text, each file is sent in an additional message with
    its sources attached to the message (QXmppMessage::setFileSourcesAttachments()) and the URL as
    body. Encrypted files have no URL that such clients could use, but see
    \l {Encryptions protecting only the body}. setFallbacksEnabled() disables the fallbacks.

    With QXmpp::FileSharing::SendMode::AttachSources, the message is sent before the files have
    been uploaded, as soon as their metadata has been generated. The sources of the files are
    attached afterwards. Messages sent in the meantime are not held back: applications that want
    the message to keep its place among them can send them after
    QXmpp::FileSharing::Sending::sentMessage() has been reported.

    The additional messages refer to the message with the files (\xep{0367}{Message Attaching}).
    In group chats, they use the stanza ID assigned by the group chat, which QXmppMucManagerV2 and
    QXmppMixManager report once the message has been reflected
    (QXmpp::Messages::Sent::archiveId()). Without it, the sources of files uploaded after sending
    the message can not be attached and the fallbacks of the other files are not sent.

    \code
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s),
                                      { { u"/home/me/beach.jpg"_s }, { u"/home/me/sunset.jpg"_s } });
    m_progressNotifier = sending.files().constFirst().bytesTransferred().addNotifier([] { ... });
    sending.result().then(this, [](QXmpp::FileSharing::Sending::Result &&result) { ... });
    \endcode

    uploadFile() only uploads a file, e.g. for sending it later via sendFiles().

    Handlers of the hook QXmpp::FileSharing::GenerateMetadata add e.g. thumbnails to the files.

    At most three files are uploaded, three downloaded and the metadata of at most two files is
    generated at the same time, the other files wait. A file that is changed while uploading it fails with
    QXmpp::FileSharing::TransferError::Type::FileError, since it would not match its size and
    hashes.

    The registered providers and the QXmppHttpUploadManager they use must not be removed or
    destroyed while files are transferred, the transfers would not finish then.

    \section1 Interrupted transfers

    Downloads via HTTP are interrupted if no data is received for 20 seconds, uploads if no data is
    sent for 5 minutes, unless a transfer timeout is set on the QNetworkAccessManager
    (QNetworkAccessManager::setTransferTimeout()). The progress of uploads is only reported once the
    data is written into the send buffer of the socket, which can take long on slow connections.
    Transfers are also interrupted as soon as the network changes or is lost, if a QNetworkInformation
    backend has been loaded, e.g. by QXmppNetworkMonitor.

    Interrupted downloads are continued where they stopped (via HTTP range requests if the server
    supports them), once the network is available again. They fail with
    QXmpp::FileSharing::TransferError::Type::ConnectionFailed after several attempts without
    receiving any data, or if the network is not available within a minute. Interrupted uploads fail
    with that error right away. Applications can then start them again.

    \section1 Receiving files

    downloadFile() downloads a file into a directory.

    QXmpp::FileSharing::receivedFiles() returns the files of a received message, also those sent
    via \xep{0066}{Out of Band Data} by clients without stateless file sharing.

    \section1 Encryptions protecting only the body

    Recipients of an encryption protecting only the body of messages (e.g. OMEMO 0) do not receive
    the elements of shared files (\xep{0447}{Stateless file sharing}). For them, the manager
    replaces the body by the \c aesgcm:// URL of a file (\xep{0454}{OMEMO Media Sharing}) via
    QXmpp::Messages::PrepareBodyOnly and removes all encrypted file sources, which contain the keys.
    This requires an encrypted source with QXmpp::Aes256GcmNoPad and an HTTPS URL, see
    QXmppEncryptedFileSharingProvider::setCipher(). The URL contains a random name with the
    extension of the file by default, see setUploadFileName(). If the fallbacks are disabled via
    setFallbacksEnabled(), the body is not replaced.

    Such a body can only contain one file and optionally its thumbnail (only JPEG up to 8 KiB, see
    setOmemoMediaSharingThumbnailsEnabled()), but no text. sendFiles() therefore sends additional
    messages with the files to those recipients and keeps a text. With
    QXmpp::FileSharing::SendMode::AttachSources, a message without a text is not sent to them. If it
    can not be sent to any recipient therefore, it is sent after the files have been uploaded.

    Messages with unencrypted file sources are never sent end-to-end encrypted, since the files would
    not be protected. Encrypted file sources may be sent in unencrypted messages.

    For messages with files not sent via sendFiles(), a text is not sent to those recipients. If
    the message contains several files, the one whose URL is the body is used, otherwise the first
    one.

    For received messages encrypted that way, QXmpp::FileSharing::receivedFiles() returns the file
    of a body consisting only of an \c aesgcm:// URL (and optionally a thumbnail).

    \include hook-usage.qdocinc QXmppFileSharingManager

    \since QXmpp 1.5
*/

// Checks all files of a message, also if it is not sent via sendFiles(). Returns an error of sending
// the message.
static std::optional<QXmppError> checkEncryption(const QXmppMessage &message, bool encrypted)
{
    auto files = message.sharedFiles();
    const auto attachments = message.fileSourcesAttachments();
    for (const auto &attachment : attachments) {
        QXmppFileShare file;
        file.setHttpSources(attachment.httpSources());
        file.setEncryptedSourecs(attachment.encryptedSources());
        files.append(file);
    }
    for (const auto &file : std::as_const(files)) {
        if (auto error = checkEncryption(file, encrypted)) {
            return QXmppError { error->description, SendError::EncryptionError };
        }
    }
    return {};
}

// The largest thumbnail sent in a body. XEP-0454 recommends about 5 KiB.
constexpr qsizetype MaxBodyThumbnailSize = 8 * 1024;

static bool hasAesGcmUrl(const QXmppFileShare &fileShare)
{
    const auto sources = fileShare.encryptedSources();
    return std::ranges::any_of(sources, [](const auto &source) { return OmemoMediaSharing::aesGcmUrl(source).has_value(); });
}

// XEP-0454: the data URI of a thumbnail, only JPEG is allowed
static std::optional<QString> thumbnailDataUri(const QXmppFileShare &fileShare, const QXmppBitsOfBinaryDataList &dataBlobs)
{
    const auto thumbnails = fileShare.metadata().thumbnails();
    for (const auto &thumbnail : thumbnails) {
        const auto data = dataBlobs.find(QXmppBitsOfBinaryContentId::fromCidUrl(thumbnail.uri()));
        if (data && data->contentType().name() == u"image/jpeg" && data->data().size() <= MaxBodyThumbnailSize) {
            return u"data:image/jpeg;base64,"_s + QString::fromLatin1(data->data().toBase64());
        }
    }
    return {};
}

// XEP-0454: the aesgcm:// URL and the thumbnail replacing the body
static std::optional<QString> aesGcmBody(const QXmppMessage &message, bool withThumbnail, const std::optional<QString> &attachmentThumbnail)
{
    struct Source {
        QXmppEncryptedFileSource source;
        std::optional<QString> thumbnail;
    };
    QList<Source> sources;
    const auto files = message.sharedFiles();
    const auto dataBlobs = message.bitsOfBinaryData();
    for (const auto &file : files) {
        const auto thumbnail = withThumbnail ? thumbnailDataUri(file, dataBlobs) : std::nullopt;
        for (const auto &source : file.encryptedSources()) {
            sources.append({ source, thumbnail });
        }
    }
    const auto attachments = message.fileSourcesAttachments();
    for (const auto &attachment : attachments) {
        for (const auto &source : attachment.encryptedSources()) {
            sources.append({ source, withThumbnail ? attachmentThumbnail : std::nullopt });
        }
    }

    const auto body = message.body().trimmed();
    std::optional<QString> firstBody;
    for (const auto &[source, thumbnail] : std::as_const(sources)) {
        const auto url = OmemoMediaSharing::aesGcmUrl(source);
        if (!url) {
            continue;
        }
        const auto aesGcmBody = thumbnail ? *url + u'\n' + *thumbnail : *url;
        const auto httpSources = source.httpSources();
        if (body == *url || std::ranges::any_of(httpSources, [&](const auto &httpSource) { return QUrl(body) == httpSource.url(); })) {
            return aesGcmBody;
        }
        if (!firstBody) {
            firstBody = aesGcmBody;
        }
    }
    return firstBody;
}

void QXmppFileSharingManagerPrivate::prepareBodyOnly(Messages::BodyOnlyMessage &bodyOnly)
{
    auto &message = bodyOnly.message();
    BodyOnlyInfo info { .keepText = !fallbacksEnabled };
    // With several messages of the same ID, a text is rather kept than replaced.
    if (auto [itr, end] = bodyOnlyInfos.equal_range(message.id()); itr != end) {
        info = itr->second;
        for (; itr != end; ++itr) {
            info.keepText = info.keepText || itr->second.keepText;
            if (!info.thumbnail) {
                info.thumbnail = itr->second.thumbnail;
            }
        }
    }

    if (auto body = info.keepText ? std::nullopt : aesGcmBody(message, omemoMediaSharingThumbnailsEnabled, info.thumbnail)) {
        message.setBody(*body);
        // the markers of the body refer to the previous one
        auto markers = message.fallbackMarkers();
        for (auto &marker : markers) {
            auto references = marker.references();
            references.removeIf([](const QXmppFallback::Reference &reference) {
                return reference.element == QXmppFallback::Body;
            });
            marker.setReferences(references);
        }
        markers.removeIf([](const QXmppFallback &marker) { return marker.references().isEmpty(); });
        message.setFallbackMarkers(markers);
    }

    // must not be sent in the clear, even if an application allows the namespace
    auto files = message.sharedFiles();
    files.removeIf([](const auto &file) { return !file.encryptedSources().isEmpty(); });
    message.setSharedFiles(files);
    auto attachments = message.fileSourcesAttachments();
    attachments.removeIf([](const auto &attachment) { return !attachment.encryptedSources().isEmpty(); });
    message.setFileSourcesAttachments(attachments);
}

QXmppFileSharingManager::QXmppFileSharingManager()
    : d(std::make_unique<QXmppFileSharingManagerPrivate>())
{
    d->uploadQueue = std::make_shared<JobQueue>(this, 3);
    d->metadataQueue = std::make_shared<JobQueue>(this, 2);
    d->downloadQueue = std::make_shared<JobQueue>(this, 3);
    // after handlers of applications changing the message
    hooks().add<Messages::Prepare>([this](Messages::OutgoingMessage &message) {
        // The encryption of the deprecated encryption extension is not known before encrypting, its
        // messages are not checked.
        if (auto error = checkEncryption(message.message(), !message.encryption().isEmpty())) {
            message.setError(std::move(*error));
            return HookResult::Stop;
        }
        return HookResult::Continue;
    },
                                   HookSequence::Late);
    // before handlers of applications, so they can adapt the result
    hooks().add<Messages::PrepareBodyOnly>([this](Messages::BodyOnlyMessage &message) { d->prepareBodyOnly(message); }, HookSequence::Early);
}

QXmppFileSharingManager::~QXmppFileSharingManager()
{
    // A waiting coroutine owns the promise it is waiting for, so it must be destroyed explicitly.
    for (const auto &sending : std::exchange(d->sendings, {})) {
        if (auto events = sending.lock()) {
            auto promise = std::exchange(events->promise, {});
        }
    }
    // nothing would report their results anymore
    for (const auto &[data, cancel] : std::exchange(d->downloads, {})) {
        if (!data.expired()) {
            cancel();
        }
    }
}

/*!
    \typedef QXmppFileSharingManager::MetadataGenerator
    \deprecated [1.18] Use the hook QXmpp::FileSharing::GenerateMetadata.

    The function signature of a metadata \a generator function

    \a generator.
*/

/*!
    Returns whether fallbacks are sent for clients without stateless file sharing.

    \since QXmpp 1.18
*/
bool QXmppFileSharingManager::fallbacksEnabled() const
{
    return d->fallbacksEnabled;
}

/*!
    Sets whether fallbacks are sent for clients without stateless file sharing to \a enabled, by
    default \c true.

    If disabled, clients without stateless file sharing and recipients of an encryption protecting
    only the body (e.g. OMEMO 0) do not receive any files. Additional
    messages are only sent by sendFiles() for attaching the sources of files uploaded after sending
    the message.

    Files already being sent via sendFiles() are not affected.

    \since QXmpp 1.18
*/
void QXmppFileSharingManager::setFallbacksEnabled(bool enabled)
{
    d->fallbacksEnabled = enabled;
}

/*!
    Returns which names uploaded files get.

    \since QXmpp 1.18
*/
FileSharing::UploadFileName QXmppFileSharingManager::uploadFileName() const
{
    return d->uploadFileName;
}

/*!
    Sets which names uploaded files get to \a uploadFileName, by default
    QXmpp::FileSharing::UploadFileName::RandomWithExtension.

    The name is part of the URL of the file, so the server and everybody knowing the URL see it.
    Recipients supporting \xep{0447}{Stateless file sharing} get the original name in the message.
    Other recipients only know the URL, e.g. clients without stateless file sharing and recipients
    of an encryption protecting only the body (e.g. OMEMO 0). Without an extension, their clients
    may not display e.g. images.

    Files already being uploaded are not affected.

    \since QXmpp 1.18
*/
void QXmppFileSharingManager::setUploadFileName(FileSharing::UploadFileName uploadFileName)
{
    d->uploadFileName = uploadFileName;
}

/*!
    Returns whether thumbnails are added to the \c aesgcm:// URLs of files sent to recipients of
    an encryption protecting only the body (e.g. OMEMO 0) via \xep{0454}{OMEMO Media Sharing}.

    \since QXmpp 1.18
*/
bool QXmppFileSharingManager::omemoMediaSharingThumbnailsEnabled() const
{
    return d->omemoMediaSharingThumbnailsEnabled;
}

/*!
    Sets whether thumbnails are added to the \c aesgcm:// URLs of files sent to recipients of an
    encryption protecting only the body (e.g. OMEMO 0) to \a enabled, by default \c false.

    Those recipients do not receive the elements of shared files (\xep{0447}{Stateless file
    sharing}), only a body with the URL of a file (\xep{0454}{OMEMO Media Sharing}), see
    \l {Encryptions protecting only the body}. The XEP allows a JPEG thumbnail as data URI in the
    line after the URL. However, many clients do not parse such a body: Dino and Gajim show it as
    text including the key, Conversations can not download files that are not downloaded
    automatically. Only small JPEG thumbnails (up to 8 KiB) are sent.

    \since QXmpp 1.18
*/
void QXmppFileSharingManager::setOmemoMediaSharingThumbnailsEnabled(bool enabled)
{
    d->omemoMediaSharingThumbnailsEnabled = enabled;
}

/*!
    \deprecated [1.18] Use the hook QXmpp::FileSharing::GenerateMetadata.

    \brief Register a function that is called when metadata needs to be gererated for a file.

    The function is passed a QIODevice, so if you need the path of the file on disk,
    you can dynamically cast it to a QFile and access the fileName.
    When doing that, make sure to check the result,
    as in the future this function might be passed other QIODevices than QFile.

    \a generator.
*/
void QXmppFileSharingManager::setMetadataGenerator(MetadataGenerator &&generator)
{
    d->metadataGenerator = std::move(generator);
}

static QXmppError noUploadProviderError(bool encrypted)
{
    return transferError(encrypted ? u"No provider for uploading encrypted files has been registered"_s : u"No provider for uploading files has been registered"_s,
                         FileSharing::TransferError::Type::NoUploadService);
}

/*!
    \brief Upload a file in a way that it can be attached to a message.

    \a provider is the provider class that decides how the file is uploaded. \a filePath is the
    path to a file that should be uploaded. \a description is an optional description of the
    file.

    Returns an object that allows to track the progress of the upload.
    Once the upload is finished, the finished signal is emitted on it.

    \deprecated [1.18] Use uploadFile(const QString &, QXmpp::FileSharing::Encryption, const std::optional<QString> &),
    which selects the provider.
*/
std::shared_ptr<QXmppFileUpload> QXmppFileSharingManager::uploadFile(std::shared_ptr<QXmppFileSharingProvider> provider,
                                                                     const QString &filePath,
                                                                     const std::optional<QString> &description)
{
    return QXmpp::Private::FileSharingManagerImpl::startUpload(this, std::move(provider), filePath, description);
}

/*!
    Uploads the file at \a filePath with an optional \a description, e.g. for sending it later via
    sendFiles() (QXmpp::FileSharing::FileToSend).

    The application decides via \a encryption whether the file is encrypted. With
    QXmpp::FileSharing::Encryption::Encrypted, the file is uploaded via the provider registered for
    QXmppEncryptedFileSource, otherwise via the one for QXmppHttpFileSource. The metadata is
    generated as for files sent via sendFiles().

    A file uploaded without encryption can not be sent in an end-to-end encrypted message later,
    sendFiles() fails then, since the file would not be protected. If the chat is encrypted in the
    meantime, the file must be uploaded again. An encrypted file can be sent in an unencrypted
    message, but only clients supporting \xep{0448}{Encryption for stateless file sharing} can
    download it then.

    \code
    auto upload = manager->uploadFile(u"/home/me/beach.jpg"_s, QXmpp::FileSharing::Encryption::Encrypted);
    m_progressNotifier = upload.bytesTransferred().addNotifier([] { ... });
    upload.result().then(this, [](QXmpp::FileSharing::Upload::Result &&result) { ... });
    \endcode

    \since QXmpp 1.18
*/
FileSharing::Upload QXmppFileSharingManager::uploadFile(const QString &filePath, FileSharing::Encryption encryption, const std::optional<QString> &description)
{
    FileSharing::Upload upload;
    auto data = upload.d;
    const bool encrypted = encryption == FileSharing::Encryption::Encrypted;
    auto provider = QXmpp::Private::FileSharingManagerImpl::uploadProvider(this, encrypted);
    if (!provider) {
        data->finish(noUploadProviderError(encrypted));
        return upload;
    }
    data->bytesTotal = quint64(std::max<qint64>(QFileInfo(filePath).size(), 0));

    auto transfer = QXmpp::Private::FileSharingManagerImpl::startUpload(this, std::move(provider), filePath, description);
    auto finish = [this, data] {
        auto transfer = std::exchange(data->upload, {});
        if (!transfer) {
            return;
        }
        data->bytesTransferred = transfer->bytesTransferred();
        data->bytesTotal = transfer->bytesTotal();
        auto result = transfer->result();
        if (auto *file = std::get_if<FileSharing::Uploaded>(&result)) {
            data->finish(std::move(*file));
        } else if (auto *error = std::get_if<QXmppError>(&result)) {
            data->finish(std::move(*error));
        } else {
            data->finish(Cancelled());
        }
        // The upload holds this handler, so it must not be destroyed while running it.
        QMetaObject::invokeMethod(this, [transfer] { }, Qt::QueuedConnection);
    };
    data->upload = transfer;
    if (transfer->isFinished()) {
        finish();
        return upload;
    }
    connect(transfer.get(), &QXmppFileUpload::progressChanged, this, [data] {
        if (const auto &transfer = data->upload; transfer && transfer->bytesTotal() > 0) {
            data->bytesTransferred = transfer->bytesTransferred();
            data->bytesTotal = transfer->bytesTotal();
        }
    });
    connect(transfer.get(), &QXmppFileUpload::finished, this, finish);
    auto startUpload = [data] {
        if (data->state.value() == FileSharing::Upload::State::Queued) {
            data->state = FileSharing::Upload::State::Uploading;
        }
    };
    if (transfer->d->uploadStarted) {
        startUpload();
    } else {
        transfer->d->uploadStartedHandlers.push_back(startUpload);
    }
    return upload;
}

std::shared_ptr<QXmppFileSharingProvider> QXmpp::Private::FileSharingManagerImpl::uploadProvider(const QXmppFileSharingManager *manager, bool encrypted)
{
    const auto &sourceType = encrypted ? typeid(QXmppEncryptedFileSource) : typeid(QXmppHttpFileSource);
    if (auto itr = manager->d->providers.find(std::type_index(sourceType)); itr != manager->d->providers.end()) {
        return itr->second;
    }
    return {};
}

// Whether a file has the size and the hashes of the metadata, if the metadata has them.
static bool matchesMetadata(qint64 size, const QList<QXmppHash> &hashes, const QXmppFileMetadata &metadata)
{
    if (metadata.size() && *metadata.size() != size) {
        return false;
    }
    const auto expectedHashes = metadata.hashes();
    return std::ranges::all_of(hashes, [&](const QXmppHash &hash) {
        const auto expected = std::ranges::find(expectedHashes, hash.algorithm(), &QXmppHash::algorithm);
        return expected == expectedHashes.end() || expected->hash() == hash.hash();
    });
}

static QXmppError changedSinceSentError()
{
    return QXmppError { u"The file has been changed since it was sent"_s, QFileDevice::ReadError };
}

std::shared_ptr<QXmppFileUpload> QXmpp::Private::FileSharingManagerImpl::startUpload(QXmppFileSharingManager *manager, std::shared_ptr<QXmppFileSharingProvider> provider, const QString &filePath, const std::optional<QString> &description, const UploadOptions &options)
{
    QFileInfo fileInfo(filePath);
    auto metadata = QXmppFileMetadata::fromFileInfo(fileInfo);
    metadata.setDescription(description);
    if (options.fileName) {
        metadata.setFilename(*options.fileName);
    }
    // The metadata has been sent already, only the sources are sent.
    const bool generateMetadata = !options.sentMetadata;

    std::shared_ptr<QXmppFileUpload> upload(new QXmppFileUpload());
    upload->d->uploadFileName = createUploadFileName(metadata, manager->d->uploadFileName);
    upload->d->metadata = std::move(metadata);
    upload->d->filePath = fileInfo.absoluteFilePath();
    upload->d->fileSize = fileInfo.size();
    upload->d->fileModified = fileInfo.lastModified();

    if (!fileInfo.exists()) {
        upload->d->error = QXmppError { u"The file does not exist"_s, QFileDevice::OpenError };
        upload->reportFinished();
        return upload;
    }
    // Recipients could not verify a file changed since sending it.
    if (options.sentMetadata && !matchesMetadata(fileInfo.size(), {}, *options.sentMetadata)) {
        upload->d->error = changedSinceSentError();
        upload->reportFinished();
        return upload;
    }
    upload->d->metadataGenerated = !generateMetadata;

    std::unique_ptr<QIODevice> metadataIoDevice;
    if (generateMetadata && manager->d->metadataGenerator) {
        auto device = std::make_unique<QFile>(upload->d->filePath);
        if (!device->open(QIODevice::ReadOnly)) {
            upload->d->error = QXmppError::fromFileDevice(*device);
            upload->reportFinished();
            return upload;
        }
        metadataIoDevice = std::move(device);
    }

    // The file is read for hashing and uploading separately, since the hashes may be sent before
    // the file has been uploaded. It is opened only when a thread is free for hashing it.
    upload->d->hashesFuture = calculateHashes(std::make_unique<QFile>(upload->d->filePath), hashAlgorithms());
    // nothing waits for the result anymore
    QObject::connect(manager, &QObject::destroyed, upload.get(), [upload = upload.get()] { upload->d->hashesFuture.cancel(); });

    // Both reads are complete, a file changed in the meantime would not match its hashes or size.
    auto finishSuccessfully = [](QXmppFileUpload &upload) {
        const QFileInfo fileInfo(upload.d->filePath);
        if (fileInfo.size() != upload.d->fileSize || fileInfo.lastModified() != upload.d->fileModified) {
            upload.d->error = QXmppError { u"The file has been changed while uploading it"_s, QFileDevice::ReadError };
        } else {
            upload.d->success = true;
        }
        upload.reportFinished();
    };

    // The metadata is generated independently of the upload, so it can be sent before the file
    // has been uploaded.
    auto completeMetadata = [weakUpload = std::weak_ptr(upload), finishSuccessfully]() {
        auto upload = weakUpload.lock();
        if (!upload || upload->d->finished || upload->d->metadataReady || !upload->d->hashed ||
            !(upload->d->metadataGenerated || upload->d->metadataTimedOut)) {
            return;
        }
        upload->d->metadataReady = true;
        for (auto &handler : std::exchange(upload->d->metadataHandlers, {})) {
            handler();
        }
        if (upload->d->uploaded && !upload->d->finished) {
            finishSuccessfully(*upload);
        }
    };
    // The generated metadata is only waited for a limited time once everything else is done and
    // generating it has started.
    // Called by the provider, which may outlive the manager.
    auto startMetadataTimeout = [manager = QPointer(manager), weakUpload = std::weak_ptr(upload), completeMetadata]() {
        auto upload = weakUpload.lock();
        if (!manager || !upload || upload->d->finished || upload->d->metadataReady || upload->d->metadataGenerated ||
            !upload->d->hashed || !upload->d->uploaded || !upload->d->metadataStarted) {
            return;
        }
        QTimer::singleShot(manager->d->metadataTimeout, manager, [manager, weakUpload, completeMetadata]() {
            auto upload = weakUpload.lock();
            if (!upload || upload->d->finished || upload->d->metadataReady) {
                return;
            }
            manager->warning(u"Generating the metadata of an uploaded file has timed out, it is sent without it"_s);
            upload->d->metadataTimedOut = true;
            // the handlers may still be running, but the next file must not wait for them
            if (auto slot = std::exchange(upload->d->metadataSlot, {})) {
                slot->release();
            }
            completeMetadata();
        });
    };

    auto onProgress = [upload](quint64 sent, quint64 total) {
        upload->d->bytesSent = sent;
        upload->d->bytesTotal = total;
        Q_EMIT upload->progressChanged();
    };
    auto onFinished = [upload, startMetadataTimeout, finishSuccessfully](QXmppFileSharingProvider::UploadResult uploadResult) {
        // free memory
        upload->d->providerUpload.reset();
        // the slot is released once the upload has finished, or here if the metadata is missing
        auto releaseSlot = qScopeGuard([&] {
            if (auto slot = std::exchange(upload->d->uploadSlot, {})) {
                slot->release();
            }
        });
        if (upload->d->finished) {
            return;
        }
        if (std::holds_alternative<std::any>(uploadResult)) {
            upload->d->source = std::get<std::any>(std::move(uploadResult));
            upload->d->uploaded = true;
            if (upload->d->metadataReady) {
                finishSuccessfully(*upload);
            } else {
                startMetadataTimeout();
            }
        } else if (std::holds_alternative<Cancelled>(uploadResult)) {
            upload->d->cancelled = true;
            upload->reportFinished();
        } else if (std::holds_alternative<QXmppError>(uploadResult)) {
            upload->d->error = std::get<QXmppError>(std::move(uploadResult));
            upload->reportFinished();
        }
    };

    // The handlers don't keep the upload alive, so destroying it stops hashing the file.
    awaitResult(upload->d->hashesFuture, manager, [weakUpload = std::weak_ptr(upload), completeMetadata, startMetadataTimeout, sentMetadata = options.sentMetadata](HashingResultPtr hashResult) {
        auto upload = weakUpload.lock();
        if (!upload || upload->d->finished) {
            return;
        }
        auto &hashValue = hashResult->result;
        if (auto *hashes = std::get_if<std::vector<QXmppHash>>(&hashValue)) {
            auto hashList = transform<QList<QXmppHash>>(std::move(*hashes), [](auto &&hash) { return hash; });
            if (!sentMetadata || matchesMetadata(upload->d->fileSize, hashList, *sentMetadata)) {
                upload->d->metadata.setHashes(std::move(hashList));
                upload->d->hashed = true;
                completeMetadata();
                startMetadataTimeout();
                return;
            }
            upload->d->error = changedSinceSentError();
        } else if (std::holds_alternative<Cancelled>(hashValue)) {
            upload->d->cancelled = true;
        } else if (auto *error = std::get_if<QXmppError>(&hashValue)) {
            upload->d->error = std::move(*error);
        }
        // finished before, so the provider reporting the cancelled upload does not change the result
        auto providerUpload = upload->d->providerUpload;
        upload->reportFinished();
        if (providerUpload) {
            providerUpload->cancel();
        }
    });

    auto onMetadata = [weakUpload = std::weak_ptr(upload), completeMetadata](const FileSharing::MetadataRequest &request) {
        auto upload = weakUpload.lock();
        if (!upload || upload->d->finished || upload->d->metadataTimedOut) {
            return;
        }
        upload->d->setGeneratedMetadata(request);
        upload->d->metadataGenerated = true;
        completeMetadata();
    };

    if (!generateMetadata) {
        startUploading(manager, upload, std::move(provider), std::move(onProgress), std::move(onFinished));
        return upload;
    }

    // The slot is held until the handlers have finished, also if the upload has been cancelled.
    FileSharing::MetadataRequest request(upload->d->filePath, upload->d->metadata.mediaType().value_or(QMimeType()));
    auto runHook = [manager, onMetadata, request](std::shared_ptr<JobQueue::Slot> slot) {
        manager->hooks().run<FileSharing::GenerateMetadata>(request).then(manager, [onMetadata, request, slot]() {
            slot->release();
            onMetadata(request);
        });
    };
    manager->d->metadataQueue->add([manager, weakUpload = std::weak_ptr(upload), runHook, startMetadataTimeout, metadataIoDevice = std::make_shared<std::unique_ptr<QIODevice>>(std::move(metadataIoDevice)), request](std::shared_ptr<JobQueue::Slot> slot) mutable {
        auto upload = weakUpload.lock();
        if (!upload || upload->d->finished) {
            return;
        }
        upload->d->metadataStarted = true;
        upload->d->metadataSlot = slot;
        startMetadataTimeout();
        if (!*metadataIoDevice) {
            runHook(std::move(slot));
            return;
        }
        // deprecated generator
        awaitResult(manager->d->metadataGenerator(std::move(*metadataIoDevice)), manager, [request, runHook, slot](std::shared_ptr<MetadataGeneratorResult> result) mutable {
            if (result) {
                request.setDimensions(result->dimensions);
                request.setLength(result->length);
                for (const auto &thumbnail : std::as_const(result->thumbnails)) {
                    request.addThumbnail(thumbnail.data, thumbnail.mimeType, QSize(int(thumbnail.width), int(thumbnail.height)));
                }
            }
            runHook(std::move(slot));
        });
    });

    startUploading(manager, upload, std::move(provider), std::move(onProgress), std::move(onFinished));
    return upload;
}

void QXmpp::Private::FileSharingManagerImpl::startUploading(QXmppFileSharingManager *manager, const std::shared_ptr<QXmppFileUpload> &upload, std::shared_ptr<QXmppFileSharingProvider> provider, std::function<void(quint64, quint64)> onProgress, std::function<void(QXmppFileSharingProvider::UploadResult)> onFinished)
{
    manager->d->uploadQueue->add([upload, provider = std::move(provider), onProgress = std::move(onProgress), onFinished = std::move(onFinished)](std::shared_ptr<JobQueue::Slot> slot) mutable {
        // cancelled or failed while waiting
        if (upload->d->finished) {
            return;
        }
        upload->d->uploadStarted = true;
        for (auto &handler : std::exchange(upload->d->uploadStartedHandlers, {})) {
            handler();
        }
        auto device = std::make_unique<QFile>(upload->d->filePath);
        if (!device->open(QIODevice::ReadOnly)) {
            upload->d->error = QXmppError::fromFileDevice(*device);
            upload->reportFinished();
            return;
        }
        upload->d->uploadSlot = std::move(slot);
        // the provider uploads the file with this name
        auto metadata = upload->d->metadata;
        metadata.setFilename(upload->d->uploadFileName);
        auto providerUpload = provider->uploadFile(std::move(device), metadata, std::move(onProgress), std::move(onFinished));
        // The provider may have reported the result already. The upload would then hold the
        // provider's upload, which holds the handlers holding the upload.
        if (!upload->d->finished && !upload->d->uploaded) {
            upload->d->providerUpload = std::move(providerUpload);
        }
    });
}

/*!
    \brief Download a file from a QXmppFileShare

    Make sure to register the provider
    that handles the sources used in this file share before calling this function.

    \a fileShare is the file share object which you want to download. \a output is an open
    QIODevice that the data should be written into, in most cases a QFile.

    The data is written to \a output before it has been verified completely. It must not be used
    unless the result is QXmppFileDownload::Downloaded. If \a output is a QFile, it is truncated
    to its previous size if the download fails.

    The strong hash of the file is verified while downloading (QXmppFileDownload::HashVerified).
    Files encrypted with QXmpp::Aes256CbcPkcs7 are only downloaded with such a hash, since the
    encryption does not authenticate the data. Downloads of unencrypted files fail if the size of
    the file differs from the one in the metadata.

    Decrypted files larger than the size in the metadata of the file share are cut off
    (\xep{0448}{Encryption for stateless file sharing}). The download fails if the additional bytes
    are more than 10 % of the size and more than 1 MiB, or if the file has no strong hash (e.g.
    files shared via \xep{0454}{OMEMO Media Sharing} or with a size from fetchSize()).

    Returns an object that allows to track the progress of the download.
*/
std::shared_ptr<QXmppFileDownload> QXmppFileSharingManager::downloadFile(
    const QXmppFileShare &fileShare,
    std::unique_ptr<QIODevice> output)
{
    return QXmpp::Private::FileSharingManagerImpl::startDownload(this, fileShare, std::move(output));
}

/*!
    Downloads a file into \a directory, which is created if needed.

    The file is named as in the metadata of \a fileShare. A number is added if such a file already
    exists and characters that are not allowed are removed. The file does not appear before it has
    been downloaded, decrypted and verified completely.

    On Windows and macOS, the file is marked as downloaded from the internet (Mark of the Web,
    quarantine), so the system warns before opening e.g. an executable.

    If the file has several sources, the next one is used if downloading fails.

    At most three files are downloaded at the same time, the others wait in the order they have
    been passed and report QXmpp::FileSharing::Download::State::Downloading without progress
    meanwhile. The directory is created and the file opened only once the download starts.
    Downloads that are waiting or running when the manager is destroyed are cancelled.

    While downloading, the data is written into a hidden file ending with \c .part in
    \a directory. It is removed if the download fails or is cancelled. Such files left e.g. after
    a crash are removed by later downloads into \a directory once they have not been changed for
    seven days.

    \code
    auto download = manager->downloadFile(message.sharedFiles().constFirst(), directory);
    m_progressNotifier = download.bytesTransferred().addNotifier([] { ... });
    download.result().then(this, [](QXmpp::FileSharing::Download::Result &&result) { ... });
    \endcode

    \since QXmpp 1.18
*/
FileSharing::Download QXmppFileSharingManager::downloadFile(const QXmppFileShare &fileShare, const QString &directory)
{
    FileSharing::Download download;
    auto &data = *download.d;
    data.bytesTotal = fileShare.metadata().size().value_or(0);
    data.directory = QDir(directory);
    data.fileName = createFileName(fileShare.metadata());

    QList<std::any> sources;
    fileShare.visitSources([&](const std::any &source) {
        if (providerForSource(source)) {
            sources.append(source);
        }
        return false;
    });
    if (sources.isEmpty()) {
        data.finish(transferError(u"The file has no source that can be downloaded"_s, FileSharing::TransferError::Type::NoSupportedSource));
        return download;
    }

    std::erase_if(d->downloads, [](const auto &download) { return download.first.expired(); });
    d->downloads.emplace_back(download.d, [weakData = std::weak_ptr(download.d)] {
        if (auto data = weakData.lock()) {
            data->cancel();
        }
    });

    // Nothing is created in the directory before the download starts.
    d->downloadQueue->add([manager = this, data = download.d, fileShare, sources = std::move(sources)](std::shared_ptr<JobQueue::Slot> slot) mutable {
        // cancelled while waiting
        if (data->result.get()) {
            return;
        }
        data->slot = std::move(slot);
        if (!data->directory.mkpath(u"."_s)) {
            data->finish(transferError(u"The directory for the file could not be created"_s, FileSharing::TransferError::Type::FileError));
            return;
        }
        removeStalePartialFiles(data->directory);
        data->partialFilePath = data->directory.absoluteFilePath(createPartialFileName());
        QXmpp::Private::FileSharingManagerImpl::downloadNextSource(manager, std::move(data), std::move(fileShare), std::move(sources), std::nullopt);
    });
    return download;
}

/*!
    Fetches the size of the file of \a fileShare from the server, e.g. for files without a size in
    their metadata like those received via \xep{0066}{Out of Band Data} or \xep{0454}{OMEMO Media
    Sharing}. The first source that can be downloaded via HTTP is used.

    The size can be set in the metadata of \a fileShare (QXmppFileMetadata::setSize()) before
    downloading it with downloadFile(). Then the download fails if the server sends more data, see
    downloadFile(). That allows applications to decide about downloading large files, e.g. to ask
    the user.

    For files encrypted with AES-GCM, the authentication tag appended to the encrypted data is not
    counted (\xep{0454}{OMEMO Media Sharing}). For files encrypted with AES-CBC, it is the size of
    the encrypted data, which is up to 16 bytes larger than the file because of the padding.

    \since QXmpp 1.18
*/
QXmppTask<std::variant<quint64, FileSharing::TransferError>> QXmppFileSharingManager::fetchSize(const QXmppFileShare &fileShare)
{
    using Result = std::variant<quint64, FileSharing::TransferError>;

    // the first source with a URL that the registered HTTP provider can download
    std::shared_ptr<QXmppHttpFileSharingProvider> httpProvider;
    QUrl url;
    bool tagAppended = false;
    fileShare.visitSources([&](const std::any &source) {
        if (!providerForSource(source)) {
            return false;
        }
        if (const auto *httpSource = std::any_cast<QXmppHttpFileSource>(&source)) {
            url = httpSource->url();
        } else if (const auto *encryptedSource = std::any_cast<QXmppEncryptedFileSource>(&source); encryptedSource && !encryptedSource->httpSources().isEmpty()) {
            url = encryptedSource->httpSources().constFirst().url();
            tagAppended = encryptedSource->cipher() == Aes128GcmNoPad || encryptedSource->cipher() == Aes256GcmNoPad;
        } else {
            return false;
        }
        httpProvider = std::dynamic_pointer_cast<QXmppHttpFileSharingProvider>(providerForSource(QXmppHttpFileSource(url)));
        return bool(httpProvider);
    });
    if (!httpProvider) {
        return makeReadyTask<Result>(toTransferError(transferError(u"The file has no source whose size can be fetched"_s, FileSharing::TransferError::Type::NoSupportedSource)));
    }

    QXmppPromise<Result> promise;
    auto task = promise.task();
    QXmpp::Private::FileSharingManagerImpl::fetchSize(*httpProvider, url, [promise = std::move(promise), tagAppended](std::variant<quint64, QXmppError> result) mutable {
        if (auto *size = std::get_if<quint64>(&result)) {
            constexpr quint64 GcmTagSize = 16;
            if (!tagAppended) {
                promise.finish(*size);
            } else if (*size >= GcmTagSize) {
                promise.finish(*size - GcmTagSize);
            } else {
                promise.finish(toTransferError(transferError(u"The encrypted file is too small to contain an authentication tag"_s, FileSharing::TransferError::Type::IntegrityError)));
            }
        } else {
            promise.finish(toTransferError(std::get<QXmppError>(std::move(result))));
        }
    });
    return task;
}

// Downloads a file into output, verifying its hash.
std::shared_ptr<QXmppFileDownload> QXmpp::Private::FileSharingManagerImpl::startDownload(QXmppFileSharingManager *manager, const QXmppFileShare &fileShare, std::unique_ptr<QIODevice> output)
{
    std::shared_ptr<QXmppFileDownload> download(new QXmppFileDownload());

    auto verification = std::make_shared<DownloadVerification>();
    if (const auto hash = hashToVerify(fileShare.metadata().hashes())) {
        verification->expectedHash = hash->hash();
        verification->digest = std::make_unique<Hasher>(hash->algorithm());
    }

    // unverified data must not stay in a file
    std::optional<std::pair<QString, qint64>> fileToRestore;
    if (auto *file = dynamic_cast<QFile *>(output.get())) {
        fileToRestore = { file->fileName(), file->size() };
    }

    auto onProgress = [download](quint64 received, quint64 total) {
        download->reportProgress(received, total);
    };
    // set if the decrypted file is larger than allowed by its size
    auto sizeExceeded = std::make_shared<bool>(false);

    auto onFinished = [download, verification, fileToRestore, sizeExceeded](QXmppFileSharingProvider::DownloadResult result) mutable {
        // reduce ref count
        download->d->providerDownload.reset();

        auto finish = [&](QXmppFileDownload::Result &&result) {
            if (fileToRestore && !std::holds_alternative<QXmppFileDownload::Downloaded>(result)) {
                QFile::resize(fileToRestore->first, fileToRestore->second);
            }
            download->reportFinished(std::move(result));
        };

        if (*sizeExceeded) {
            finish(transferError(u"The file is larger than its specified size."_s, FileSharing::TransferError::Type::IntegrityError));
            return;
        }
        if (verification->sizeExceeded) {
            finish(transferError(u"The file is larger than its specified size."_s, FileSharing::TransferError::Type::IntegrityError));
            return;
        }
        if (std::holds_alternative<Cancelled>(result)) {
            finish(Cancelled());
            return;
        }
        // Files encrypted with AES-GCM do not need to end with the authentication tag if a hash of the
        // file is known (XEP-0448).
        std::optional<QXmppError> unauthenticatedError;
        if (auto *error = std::get_if<QXmppError>(&result)) {
            if (!verification->digest || !error->holdsType<Encryption::UnauthenticatedDataError>()) {
                finish(std::move(*error));
                return;
            }
            unauthenticatedError = std::move(*error);
        }
        if (verification->remaining && *verification->remaining > 0) {
            finish(transferError(u"The file is smaller than its specified size."_s, FileSharing::TransferError::Type::IntegrityError));
            return;
        }
        if (!verification->digest) {
            finish(QXmppFileDownload::Downloaded { QXmppFileDownload::NoStrongHashes });
            return;
        }
        if (verification->digest->result() != verification->expectedHash) {
            finish(unauthenticatedError ? std::move(*unauthenticatedError) : transferError(u"Checksum does not match"_s, FileSharing::TransferError::Type::IntegrityError));
            return;
        }
        finish(QXmppFileDownload::Downloaded { QXmppFileDownload::HashVerified });
    };

    bool hasProvider = false;
    bool hashMissing = false;
    fileShare.visitSources([&](const std::any &source) {
        auto provider = manager->providerForSource(source);
        if (!provider) {
            return false;
        }
        if (needsHash(source) && !verification->digest) {
            hashMissing = true;
            return false;
        }
        const auto size = fileShare.metadata().size();
        const bool encrypted = source.type() == typeid(QXmppEncryptedFileSource);
        // The size of encrypted files may differ, e.g. by a padding.
        if (size && !encrypted) {
            verification->remaining = *size;
        }
        std::unique_ptr<QIODevice> target = std::make_unique<VerifyingDevice>(std::move(output), verification);
        // Additional bytes of decrypted files must be cut off (XEP-0448), e.g. a padding. Without a
        // hash (e.g. OMEMO Media Sharing or a size from fetchSize()), the size is exact.
        if (size && encrypted) {
            target = std::make_unique<TruncatingDevice>(std::move(target), *size, bool(verification->digest), sizeExceeded);
        }
        hasProvider = true;
        auto providerDownload = provider->downloadFile(source, std::move(target), std::move(onProgress), std::move(onFinished));
        if (!download->d->finished) {
            download->d->providerDownload = std::move(providerDownload);
        }
        return true;
    });
    if (!hasProvider) {
        download->reportFinished(hashMissing ? transferError(u"The file is encrypted without authentication and has no strong hash to verify it"_s, FileSharing::TransferError::Type::IntegrityError)
                                             : transferError(u"The file has no source that can be downloaded"_s, FileSharing::TransferError::Type::NoSupportedSource));
    }

    return download;
}

// Downloads a file from the first source, or the next one if that fails.
void QXmpp::Private::FileSharingManagerImpl::downloadNextSource(QXmppFileSharingManager *manager, std::shared_ptr<FileSharing::Download::Data> data, QXmppFileShare fileShare, QList<std::any> sources, std::optional<QXmppError> error)
{
    if (sources.isEmpty()) {
        data->finish(std::move(*error));
        return;
    }

    // the file of an earlier source is replaced, an existing file or symbolic link is not used
    if (QFile::exists(data->partialFilePath)) {
        QFile::remove(data->partialFilePath);
    }
    auto output = std::make_unique<QFile>(data->partialFilePath);
    if (!output->open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
        data->finish(QXmppError::fromFileDevice(*output));
        return;
    }
    // also the incomplete file, e.g. if it is left after a crash; the mark is kept when renaming it
    markAsDownloaded(data->partialFilePath);

    const auto nextSource = sources.takeFirst();
    // AES-GCM authenticates the data, downloads without a valid authentication tag fail unless
    // the hash is verified
    const auto *encryptedSource = std::any_cast<QXmppEncryptedFileSource>(&nextSource);
    const bool authenticated = encryptedSource && (encryptedSource->cipher() == Aes128GcmNoPad || encryptedSource->cipher() == Aes256GcmNoPad);
    QXmppFileShare source;
    source.setMetadata(fileShare.metadata());
    source.addSource(nextSource);
    auto transfer = startDownload(manager, source, std::move(output));

    std::weak_ptr<QXmppFileDownload> weakTransfer = transfer;
    auto onFinished = [manager, data, weakTransfer, fileShare, sources, authenticated]() {
        const auto transfer = weakTransfer.lock();
        data->cancelTransfer = {};
        if (data->cancelled) {
            data->finish(Cancelled());
            return;
        }
        const auto result = transfer->result();
        if (auto *downloaded = std::get_if<QXmppFileDownload::Downloaded>(&result)) {
            if (auto filePath = moveToUniqueName(data->partialFilePath, data->directory, data->fileName)) {
                auto integrity = FileSharing::Integrity::Unverified;
                if (downloaded->hashVerificationResult == QXmppFileDownload::HashVerified) {
                    integrity = FileSharing::Integrity::HashVerified;
                } else if (authenticated) {
                    integrity = FileSharing::Integrity::Authenticated;
                }
                data->finish(FileSharing::Downloaded { *filePath, integrity });
            } else {
                data->finish(transferError(u"The downloaded file could not be renamed"_s, FileSharing::TransferError::Type::FileError));
            }
        } else if (auto *error = std::get_if<QXmppError>(&result)) {
            downloadNextSource(manager, data, fileShare, sources, *error);
        } else {
            data->finish(Cancelled());
        }
    };
    if (transfer->isFinished()) {
        onFinished();
        return;
    }

    QObject::connect(transfer.get(), &QXmppFileDownload::progressChanged, manager, [weakTransfer, data]() {
        if (const auto transfer = weakTransfer.lock()) {
            data->bytesTransferred = transfer->bytesTransferred();
            if (transfer->bytesTotal() > 0) {
                data->bytesTotal = transfer->bytesTotal();
            }
        }
    });
    QObject::connect(transfer.get(), &QXmppFileDownload::finished, manager, onFinished);
    // also keeps the transfer alive
    data->cancelTransfer = [transfer] {
        transfer->cancel();
    };
}

/*!
    Uploads \a files and sends them in \a message, see \l {Sending files}.

    The message is sent with QXmppClient::sendMessage(), its body is a text for the files, e.g.
    a caption. The end-to-end encryption is selected via QXmpp::Messages::SelectEncryption
    before uploading, unless \a params force one (QXmppSendStanzaParams::setForcedEncryption()).
    With an encryption, the files are uploaded via the provider registered for
    QXmppEncryptedFileSource, otherwise via the one for QXmppHttpFileSource. The messages are sent
    with the selected encryption, even if the selection has changed in the meantime.

    With \a mode QXmpp::FileSharing::SendMode::UploadFirst, the message is sent after all files
    have been uploaded. With QXmpp::FileSharing::SendMode::AttachSources, it is sent before and the
    sources of the files are attached to it once they have been uploaded. If the application is
    closed in the meantime, attachFiles() uploads the remaining files and attaches their sources.
    For this, applications store QXmpp::FileSharing::AttachTarget::fromSent() of the message
    reported by QXmpp::FileSharing::Sending::sentMessage().

    Files of an earlier upload that have been uploaded without encryption are not sent in an
    end-to-end encrypted message, they are uploaded again from
    QXmpp::FileSharing::FileToSend::filePath if set. Encrypted files can be sent in unencrypted messages, but only
    clients supporting \xep{0448}{Encryption for stateless file sharing} can download them then
    and their keys are visible to the servers.

    \since QXmpp 1.18
*/
FileSharing::Sending QXmppFileSharingManager::sendFiles(QXmppMessage message, QList<FileSharing::FileToSend> files, FileSharing::SendMode mode, QXmppSendStanzaParams params)
{
    return QXmpp::Private::FileSharingManagerImpl::startSending(this, std::move(message), std::move(files), std::move(params), mode, false);
}

/*!
    Uploads \a files and attaches their sources to the message of \a target, which has already
    been sent with the files, e.g. via sendFiles() with QXmpp::FileSharing::SendMode::AttachSources
    before the application was closed.

    The IDs of the files (QXmpp::FileSharing::FileToSend::id) must be the ones in the message. The
    sources are sent with the encryption of the message (QXmpp::FileSharing::AttachTarget::encryption),
    a forced encryption of \a params is replaced by it.

    Only the sources of the files are sent, their metadata has been sent with the message.
    QXmpp::FileSharing::GenerateMetadata is not run for them and their descriptions and names
    (QXmpp::FileSharing::FileToSend::description, QXmpp::FileSharing::FileToSend::fileName) are
    ignored. Files uploaded again must still have the sizes and hashes in
    QXmpp::FileSharing::AttachTarget::files. Otherwise they fail with
    QXmpp::FileSharing::TransferError::Type::FileError, since the recipients could not verify them.

    \since QXmpp 1.18
*/
FileSharing::Sending QXmppFileSharingManager::attachFiles(const FileSharing::AttachTarget &target, QList<FileSharing::FileToSend> files, QXmppSendStanzaParams params)
{
    // The reference only carries what the attachments need (see attachToId()).
    QXmppMessage reference;
    reference.setTo(target.chat.toString());
    if (target.groupChat) {
        reference.setType(QXmppMessage::GroupChat);
        if (!target.id.isEmpty()) {
            reference.setStanzaIds({ QXmppStanzaId { target.id, target.chat.bare().toString() } });
        }
    } else {
        reference.setType(QXmppMessage::Chat);
        reference.setId(target.id);
    }
    params.setForcedEncryption(target.encryption);
    return QXmpp::Private::FileSharingManagerImpl::startSending(this, std::move(reference), std::move(files), std::move(params), FileSharing::SendMode::AttachSources, true, target.files);
}

FileSharing::Sending QXmpp::Private::FileSharingManagerImpl::startSending(QXmppFileSharingManager *manager, QXmppMessage &&message, QList<FileSharing::FileToSend> &&files, QXmppSendStanzaParams &&params, FileSharing::SendMode mode, bool messageSent, const QList<QXmppFileShare> &sentFiles)
{
    FileSharing::Sending sending;
    for (auto &file : files) {
        FileSharing::SendingFile sendingFile;
        auto &data = *sendingFile.d;
        data.id = std::move(file.id);
        if (data.id.isEmpty() && file.uploaded) {
            data.id = file.uploaded->fileShare.id();
        }
        // also for uploading the file again if the earlier upload can not be used
        data.filePath = std::move(file.filePath);
        data.description = file.description;
        data.fileName = file.fileName;
        if (!file.uploaded) {
            data.bytesTotal = quint64(std::max<qint64>(QFileInfo(data.filePath).size(), 0));
        }
        // the ID in a message sent before can not be generated
        if (data.id.isEmpty() && !messageSent) {
            data.id = QXmppUtils::generateStanzaUuid();
        }
        // The metadata has been sent already. A file uploaded again must still match it.
        if (messageSent) {
            const auto sentFile = std::ranges::find(sentFiles, data.id, &QXmppFileShare::id);
            data.sentMetadata = sentFile == sentFiles.end() ? QXmppFileMetadata() : sentFile->metadata();
        }
        data.disposition = file.disposition;
        if (auto &uploaded = file.uploaded) {
            uploaded->fileShare.setId(data.id);
            if (file.disposition) {
                uploaded->fileShare.setDisposition(file.disposition);
            }
            if (file.description || file.fileName) {
                auto metadata = uploaded->fileShare.metadata();
                if (file.description) {
                    metadata.setDescription(std::move(file.description));
                }
                if (file.fileName) {
                    metadata.setFilename(std::move(*file.fileName));
                }
                uploaded->fileShare.setMetadata(metadata);
            }
            data.uploaded = std::move(*uploaded);
            data.state = FileSharing::SendingFile::State::Uploaded;
        }
        sending.d->files.append(std::move(sendingFile));
    }
    sendFilesTask(manager, sending.d, std::move(message), std::move(params), mode, messageSent);
    return sending;
}

void QXmpp::Private::setMetadataTimeout(QXmppFileSharingManager &manager, std::chrono::milliseconds timeout)
{
    FileSharingManagerImpl::setMetadataTimeout(manager, timeout);
}

QXmppTask<void> QXmpp::Private::FileSharingManagerImpl::sendFilesTask(QXmppFileSharingManager *manager, std::shared_ptr<FileSharing::Sending::Data> sending, QXmppMessage message, QXmppSendStanzaParams params, FileSharing::SendMode mode, bool messageSent)
{
    using State = FileSharing::Sending::State;
    using SendingFile = FileSharing::SendingFile;
    using Steps = Private::FileSharingManagerImpl;
    const bool attachSources = mode == FileSharing::SendMode::AttachSources;
    const bool fallbacksEnabled = manager->d->fallbacksEnabled;
    const auto &files = sending->files;

    auto events = std::make_shared<SendingEvents>(manager);
    std::erase_if(manager->d->sendings, [](const auto &sending) { return sending.expired(); });
    manager->d->sendings.push_back(events);

    auto onMessageResult = [events](Result<Messages::Sent> &&result) {
        events->messageResult = std::move(result);
        events->notify();
    };
    // takes a FileSharing::Sending::Result or a QXmppError
    auto fail = [&](auto &&result) {
        sending->finish(std::forward<decltype(result)>(result));
    };
    auto wait = [events] {
        events->waiting = true;
        return events->promise.task();
    };

    if (files.isEmpty()) {
        fail(QXmppError { u"No files to send"_s, {} });
        co_return;
    }
    sending->messageStarted = messageSent;
    Steps::enableCancellingFiles(sending, events, !message.body().isEmpty());
    if (messageSent && attachToId(message).isEmpty()) {
        fail(messageError(QXmppError { u"The message to attach the files to has no ID, or no stanza ID of the group chat"_s, {} }));
        co_return;
    }
    if (messageSent && std::ranges::any_of(files, [](const auto &file) { return file.d->id.isEmpty(); })) {
        fail(QXmppError { u"The files to attach have no IDs"_s, {} });
        co_return;
    }

    // The encryption is selected once, so the files are uploaded for it.
    QString encryption;
    if (auto forced = params.forcedEncryption()) {
        encryption = *forced;
    } else {
        auto to = Jid::fromString(message.to().isEmpty() ? manager->client()->configuration().jidBare() : message.to());
        if (!to) {
            fail(messageError(QXmppError { u"Invalid recipient"_s, {} }));
            co_return;
        }
        Messages::EncryptionSelection selection(message, *to, params.isEncryptionRequired());
        co_await manager->hooks().run<Messages::SelectEncryption>(selection).withContext(manager);
        encryption = selection.encryption();
    }
    if (encryption.isEmpty() && params.isEncryptionRequired()) {
        fail(messageError(QXmppError { u"No end-to-end encryption has been selected for a message that must be encrypted"_s, SendError::EncryptionError }));
        co_return;
    }
    if (sending->cancelled) {
        fail(Cancelled());
        co_return;
    }
    params.setForcedEncryption(encryption);
    const bool encrypted = !encryption.isEmpty();

    // files of an earlier upload
    for (const auto &file : files) {
        if (const auto &uploaded = file.d->uploaded.value()) {
            if (auto error = checkEncryption(uploaded->fileShare, encrypted)) {
                if (file.d->filePath.isEmpty()) {
                    fail(std::move(*error));
                    co_return;
                }
                // uploaded again with the encryption of the message
                file.d->uploaded = std::nullopt;
                file.d->state = SendingFile::State::Queued;
                file.d->bytesTotal = quint64(std::max<qint64>(QFileInfo(file.d->filePath).size(), 0));
            }
        }
    }

    QElapsedTimer uploadTimer;
    uploadTimer.start();

    // upload all files at once
    std::shared_ptr<QXmppFileSharingProvider> provider;
    for (const auto &file : files) {
        if (file.d->uploaded.value()) {
            continue;
        }
        if (!provider) {
            provider = uploadProvider(manager, encrypted);
            if (!provider) {
                fail(noUploadProviderError(encrypted));
                co_return;
            }
        }
        file.d->upload = startUpload(manager, provider, file.d->filePath, file.d->description, { file.d->fileName, file.d->sentMetadata });
    }
    Steps::watchUploads(manager, files, events);

    if (!messageSent) {
        auto isReady = [&](const SendingFile &file) {
            return Steps::isFinished(file) || (attachSources && file.d->upload->d->metadataReady);
        };
        while (!std::ranges::all_of(files, isReady) && std::ranges::none_of(files, Steps::isFailed)) {
            co_await wait().withContext(manager);
        }

        // Waiting for short uploads saves the messages attaching the sources.
        if (attachSources && !std::ranges::all_of(files, Steps::isFinished)) {
            const auto elapsed = std::chrono::milliseconds(uploadTimer.elapsed());
            QTimer::singleShot(std::max(ShortUploadDuration - elapsed, 0ms), manager, [events] {
                events->shortUploadTimeout = true;
                events->notify();
            });
            Steps::UploadEstimate estimate;
            events->progressWanted = true;
            while (!std::ranges::all_of(files, Steps::isFinished) && std::ranges::none_of(files, Steps::isFailed) && !events->shortUploadTimeout &&
                   estimate.isShort(files, std::chrono::milliseconds(uploadTimer.elapsed()))) {
                co_await wait().withContext(manager);
            }
            events->progressWanted = false;
        }

        // nothing has been sent yet, so no file is sent if one could not be uploaded
        // A cancelled upload may have failed while it was being aborted.
        if (sending->cancelled) {
            fail(Cancelled());
            co_return;
        }
        if (auto failed = std::ranges::find_if(files, Steps::isFailed); failed != files.end()) {
            fail(Steps::failure(*failed));
            co_return;
        }
    }

    const auto fileCount = size_t(files.size());
    // files whose sources do not need to be attached anymore
    std::vector<bool> handled(fileCount, false);
    std::vector<std::optional<QXmppTask<Result<Messages::Sent>>>> attachmentTasks(fileCount);
    // entries of bodyOnlyInfos for the messages attaching the sources
    std::vector<std::optional<QXmppFileSharingManagerPrivate::BodyOnlyInfos::iterator>> attachmentInfos(fileCount);

    // files whose sources are contained in the message, so attaching them is only a fallback
    std::vector<bool> inMessage(fileCount, false);

    // files cancelled before the message has been sent, which it does not contain
    std::vector<bool> removed(fileCount, false);
    auto isUploadedOrCancelled = [](const SendingFile &file) { return Steps::isUploaded(file) || file.d->cancelled; };

    if (messageSent && std::ranges::all_of(files, isUploadedOrCancelled)) {
        sending->state = State::Sending;
    }
    while (!messageSent) {
        const bool allUploaded = std::ranges::all_of(files, isUploadedOrCancelled);
        if (allUploaded) {
            sending->state = State::Sending;
        }

        setReflectionIds(message);
        handled.assign(fileCount, false);
        for (size_t i = 0; i < fileCount; i++) {
            inMessage[i] = Steps::isUploaded(files.at(i));
            removed[i] = files.at(i).d->cancelled;
            files.at(i).d->sourcesSending = inMessage[i];
        }
        sending->messageStarted = true;
        auto fileMessage = Steps::createFileMessage(message, files, fallbacksEnabled, handled);

        // files only to be attached for recipients of an encryption protecting only the body
        const bool hasText = !message.body().isEmpty();
        std::vector<bool> attachedForBodyOnly(fileCount, false);
        // the body is used by the text or the URL of a file
        bool bodyUsed = hasText;
        for (size_t i = 0; i < fileCount && fallbacksEnabled && encrypted; i++) {
            const auto &uploaded = files.at(i).d->uploaded.value();
            if (uploaded && !removed[i] && hasAesGcmUrl(uploaded->fileShare)) {
                // without a text, the first file is the body
                attachedForBodyOnly[i] = bodyUsed;
                bodyUsed = true;
            }
        }

        const auto bodyOnlyInfo = manager->d->bodyOnlyInfos.insert({ message.id(), { .keepText = hasText || !fallbacksEnabled } });
        events->messageResult.reset();
        manager->client()->sendMessage(std::move(fileMessage), params).then(manager, onMessageResult);
        while (!events->messageResult) {
            co_await wait().withContext(manager);
        }
        manager->d->bodyOnlyInfos.erase(bodyOnlyInfo);

        if (auto *error = std::get_if<QXmppError>(&*events->messageResult)) {
            // With an encryption protecting only the body, a message without a text can not be sent
            // until it contains the URL of a file.
            const auto sendError = error->value<SendError>();
            const bool needsUrl = fallbacksEnabled && encrypted && !bodyUsed && !allUploaded &&
                (sendError == SendError::EncryptionError || sendError == SendError::NoEncryptionRecipients);
            if (!needsUrl) {
                fail(messageError(QXmppError(*error)));
                co_return;
            }
            while (!std::ranges::all_of(files, Steps::isFinished) && std::ranges::none_of(files, Steps::isFailed)) {
                co_await wait().withContext(manager);
            }
            // A cancelled upload may have failed while it was being aborted.
            if (sending->cancelled) {
                fail(Cancelled());
                co_return;
            }
            if (auto failed = std::ranges::find_if(files, Steps::isFailed); failed != files.end()) {
                fail(Steps::failure(*failed));
                co_return;
            }
            // nothing has been sent
            sending->messageStarted = false;
            continue;
        }
        const auto &sent = std::get<Messages::Sent>(*events->messageResult);
        if (sent.contentEncryption() == E2ee::ContentEncryption::BodyOnly) {
            for (size_t i = 0; i < fileCount; i++) {
                if (attachedForBodyOnly[i]) {
                    handled[i] = false;
                }
            }
        }
        // Messages are attached to groupchat messages via the stanza ID assigned by the group chat
        // (XEP-0367), reported by e.g. QXmppMucManagerV2 or QXmppMixManager once it is reflected.
        if (const auto &archiveId = sent.archiveId();
            archiveId && message.type() == QXmppMessage::GroupChat) {
            message.setStanzaIds({ *archiveId });
        }
        for (size_t i = 0; i < fileCount; i++) {
            if (handled[i]) {
                files.at(i).d->finish(SendingFile::State::Sent);
            }
        }
        // after the states of the files, so handlers of the result see them
        sending->finishMessage(sent);
        break;
    }

    // sent after the message they are attached to, once the file has been uploaded
    while (true) {
        for (size_t i = 0; i < fileCount; i++) {
            const auto &file = files.at(i);
            if (handled[i] || !Steps::isFinished(file)) {
                continue;
            }
            handled[i] = true;
            if (const auto &uploaded = file.d->uploaded.value(); uploaded && !file.d->cancelled) {
                if (attachToId(message).isEmpty()) {
                    // Without a stanza ID of the group chat, only the fallback of a file contained in
                    // the message is missing.
                    if (inMessage[i]) {
                        file.d->finish(SendingFile::State::Sent);
                    } else {
                        file.d->finish(SendingFile::State::Failed, messageError(QXmppError { u"The sources can not be attached, since the group chat has not assigned a stanza ID to the message"_s, {} }));
                    }
                    continue;
                }
                file.d->sourcesSending = true;
                auto attachment = createAttachment(message, uploaded->fileShare, fallbacksEnabled);
                if (encrypted) {
                    attachmentInfos[i] = manager->d->bodyOnlyInfos.insert({ attachment.id(), { .keepText = !fallbacksEnabled, .thumbnail = thumbnailDataUri(uploaded->fileShare, uploaded->dataBlobs) } });
                }
                attachmentTasks[i] = manager->client()->sendMessage(std::move(attachment), params);
            }
            // otherwise the upload failed or has been cancelled, which is the state of the file
        }
        if (std::ranges::all_of(handled, std::identity())) {
            break;
        }
        co_await wait().withContext(manager);
    }

    sending->state = State::Sending;
    for (size_t i = 0; i < fileCount; i++) {
        if (attachmentTasks[i]) {
            auto result = co_await attachmentTasks[i]->withContext(manager);
            if (attachmentInfos[i]) {
                manager->d->bodyOnlyInfos.erase(*attachmentInfos[i]);
            }
            if (auto *error = std::get_if<QXmppError>(&result)) {
                files.at(i).d->finish(SendingFile::State::Failed, messageError(std::move(*error)));
            } else {
                files.at(i).d->finish(SendingFile::State::Sent);
            }
        }
    }

    auto isSent = [](const SendingFile &file) { return file.d->state.value() == SendingFile::State::Sent; };
    if (messageSent && std::ranges::none_of(files, isSent)) {
        // nothing has been sent by attachFiles()
        if (auto failed = std::ranges::find_if(files, [](const SendingFile &file) { return file.d->error.has_value(); });
            failed != files.end()) {
            sending->finish(FileSharing::Sending::Result(*failed->d->error));
        } else {
            sending->finish(Cancelled());
        }
        co_return;
    }
    std::optional<Messages::Sent> sentMessage;
    if (!messageSent) {
        sentMessage = *sending->sentMessage.get();
    }
    if (std::ranges::all_of(std::views::iota(size_t(0), fileCount), [&](size_t i) { return removed[i] || isSent(files.at(i)); })) {
        sending->finish(FileSharing::Sent { std::move(sentMessage) });
    } else {
        sending->finish(FileSharing::PartiallySent { std::move(sentMessage) });
    }
}

void QXmppFileSharingManager::internalRegisterProvider(std::type_index index, std::shared_ptr<QXmppFileSharingProvider> provider)
{
    d->providers.insert_or_assign(index, provider);
}

std::shared_ptr<QXmppFileSharingProvider> QXmppFileSharingManager::providerForSource(const std::any &source) const
{
    if (auto provider = d->providers.find(std::type_index(source.type()));
        provider != d->providers.cend()) {
        return provider->second;
    }
    return {};
}
