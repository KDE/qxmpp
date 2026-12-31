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
#include "QXmppDiscoveryManager.h"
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
#include "QXmppHttpTransfers_p.h"
#include "QXmppHttpUploadManager.h"
#include "QXmppJid.h"
#include "QXmppJid_p.h"
#include "QXmppLocalNetwork_p.h"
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
#include <limits>
#include <map>
#include <ranges>
#include <unordered_map>
#include <utility>

#include <QBuffer>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QDomElement>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QMimeDatabase>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QPointer>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QTimer>
#include <QXmlStreamWriter>

#ifdef Q_OS_MACOS
#include <sys/xattr.h>
#endif

// The deprecated types are implemented here, on top of the jobs used by the new API.
QT_WARNING_DISABLE_DEPRECATED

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
        case QNetworkReply::ContentAccessDenied:
        case QNetworkReply::AuthenticationRequiredError:
            return Type::NotAllowed;
        case QNetworkReply::InternalServerError:
        case QNetworkReply::ServiceUnavailableError:
        case QNetworkReply::UnknownServerError:
            return Type::ServiceUnavailable;
        default:
            // errors of the network and of proxies
            return isConnectionError(*networkError) ? Type::ConnectionFailed : Type::Other;
        }
    }
    if (const auto uploadError = error.value<HttpUpload::Error>()) {
        switch (uploadError->type) {
        case HttpUpload::Error::Type::NoService:
            return Type::NoUploadService;
        case HttpUpload::Error::Type::FileTooLarge:
            return Type::FileTooLarge;
        }
    }
    if (const auto stanzaError = error.value<QXmppStanza::Error>()) {
        if (stanzaError->fileTooLarge()) {
            return Type::FileTooLarge;
        }
        // XEP-0363, 4. Error conditions: e.g. the user is not allowed to upload files
        switch (stanzaError->condition()) {
        case QXmppStanza::Error::Forbidden:
        case QXmppStanza::Error::NotAllowed:
        case QXmppStanza::Error::NotAuthorized:
            return Type::NotAllowed;
        default:
            break;
        }
        return stanzaError->type() == QXmppStanza::Error::Wait ? Type::ServiceUnavailable : Type::Other;
    }
    if (const auto sendError = error.value<SendError>()) {
        switch (*sendError) {
        case SendError::Disconnected:
        case SendError::SocketWriteError:
            return Type::ConnectionFailed;
        case SendError::ConfirmationTimeout:
            // TODO: Look up the message in the archive of the group chat (XEP-0313 with the IDs of
            // the messages) to find out whether it has been delivered, see issue #738.
            return Type::DeliveryUnconfirmed;
        case SendError::EncryptionError:
        case SendError::NoEncryptionRecipients:
            return Type::EncryptionError;
        case SendError::Cancelled:
            return Type::Other;
        }
    }
    if (error.holdsType<TimeoutError>() || error.holdsType<HttpDownloadRestartRequired>()) {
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
static QXmppError withTransferError(QXmppError &&error)
{
    if (!error.holdsType<FileSharing::TransferError>()) {
        const auto type = transferErrorType(error);
        error.error = FileSharing::TransferError { .type = type, .description = error.description, .details = std::move(error.error) };
    }
    return std::move(error);
}

// A QXmppError with a FileSharing::TransferError of type as its details.
static QXmppError makeTransferError(QString description, FileSharing::TransferError::Type type)
{
    return FileSharing::TransferError { .type = type, .description = std::move(description) }.toError();
}

// The FileSharing::TransferError of an error of uploading, downloading or sending a file.
static FileSharing::TransferError toTransferError(QXmppError &&error)
{
    auto converted = withTransferError(std::move(error));
    return std::any_cast<FileSharing::TransferError>(std::move(converted.error));
}

// The FileSharing::TransferError of an error of sending a message with files or their sources.
static FileSharing::TransferError toMessageTransferError(QXmppError &&error)
{
    auto converted = toTransferError(std::move(error));
    converted.stage = FileSharing::TransferError::Stage::Message;
    return converted;
}

// The name of a file in the URL it is uploaded to.
static QString createUploadFilename(const QXmppFileMetadata &metadata, FileSharing::UploadFilename uploadFilename)
{
    using enum FileSharing::UploadFilename;

    const auto originalName = metadata.filename().value_or(QString());
    const auto randomName = generateSecureRandomName(10);
    switch (uploadFilename) {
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

namespace {

// The message that messages attaching sources refer to (XEP-0367)
struct AttachReference {
    QString to;
    bool groupChat = false;
    // The ID to attach to (XEP-0367, Business Rules): the stanza ID assigned by the group chat for
    // groupchat messages, otherwise the origin ID or the stanza's ID, see attachToId(). Empty if a
    // group chat has not assigned a stanza ID to the message.
    QString id;
};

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
                later(queue->m_context, [weakQueue = queue->weak_from_this()] {
                    if (auto queue = weakQueue.lock()) {
                        queue->startJobs();
                    }
                });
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
// TODO: Limit the total size of the thumbnails of a message, so it does not exceed the stanza size
// limits of servers, see issue #738.
static void appendThumbnail(QXmppFileMetadata &metadata, QXmppBitsOfBinaryDataList &dataBlobs, const QByteArray &data, const QMimeType &mediaType, QSize dimensions)
{
    auto blob = QXmppBitsOfBinaryData::fromByteArray(data);
    blob.setContentType(mediaType);

    QXmppThumbnail thumbnail;
    thumbnail.setMediaType(mediaType);
    thumbnail.setUri(blob.cid().toCidUrl());
    if (!dimensions.isEmpty()) {
        thumbnail.setWidth(uint32_t(dimensions.width()));
        thumbnail.setHeight(uint32_t(dimensions.height()));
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
    for (auto algorithm : SecureHashAlgorithms) {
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
// size of the file, 0 if it does not exist
static quint64 fileSizeOrZero(const QString &path)
{
    return quint64(std::max<qint64>(QFileInfo(path).size(), 0));
}

static bool needsHash(const std::any &source)
{
    const auto *encryptedSource = std::any_cast<QXmppEncryptedFileSource>(&source);
    return encryptedSource && encryptedSource->cipher() == Aes256CbcPkcs7;
}

// AES-GCM appends a tag of 16 bytes, AES-CBC a padding of at most 16 bytes.
constexpr quint64 MaxEncryptionOverhead = 16;

static QXmppError localNetworkError(const QUrl &url)
{
    return FileSharing::TransferError { .type = FileSharing::TransferError::Type::LocalNetwork, .description = u"The file is stored within the local network"_s, .details = url }.toError();
}

static QXmppError hostNotFoundError()
{
    return { u"The host of the file could not be found"_s, QNetworkReply::HostNotFoundError };
}

constexpr QStringView FileTooLargeText = u"The file is larger than allowed.";
constexpr QStringView SizeExceededText = u"The file is larger than its specified size.";

static QXmppError fileTooLargeError()
{
    return makeTransferError(FileTooLargeText.toString(), FileSharing::TransferError::Type::FileTooLarge);
}

// State of verifying a download, shared by the device writing it and the handler of its result.
struct DownloadVerification {
    QByteArray expectedHash;
    std::unique_ptr<Hasher> digest;
    // bytes that may still be written, unlimited if unset
    std::optional<quint64> remaining;
    bool sizeExceeded = false;
    // the same for DownloadOptions::maxSize
    std::optional<quint64> maxRemaining;
    bool maxSizeExceeded = false;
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
        if (verification.maxRemaining) {
            if (quint64(len) > *verification.maxRemaining) {
                verification.maxSizeExceeded = true;
                setErrorString(FileTooLargeText.toString());
                return -1;
            }
            *verification.maxRemaining -= quint64(len);
        }
        if (verification.remaining) {
            if (quint64(len) > *verification.remaining) {
                verification.sizeExceeded = true;
                setErrorString(SizeExceededText.toString());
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

// Writes into a device owned by someone else, e.g. for downloading a file into it several times.
class ForwardingDevice : public QIODevice
{
public:
    explicit ForwardingDevice(QIODevice *output)
        : m_output(output)
    {
        setOpenMode(QIODevice::WriteOnly);
    }

    qint64 readData(char *, qint64) override { return -1; }
    qint64 writeData(const char *data, qint64 len) override
    {
        const auto written = m_output->write(data, len);
        if (written < 0) {
            setErrorString(m_output->errorString());
        }
        return written;
    }

private:
    QIODevice *m_output;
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
            setErrorString(SizeExceededText.toString());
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

namespace {

using Handlers = std::vector<std::function<void()>>;

static void notify(const Handlers &handlers)
{
    // a handler may add handlers
    const auto copy = handlers;
    for (const auto &handler : copy) {
        handler();
    }
}

// Hashes a file, generates its metadata and uploads it. The deprecated QXmppFileUpload and the
// handles of uploads and of files being sent only observe it.
class UploadJob : public std::enable_shared_from_this<UploadJob>
{
public:
    using Result = std::variant<FileSharing::Uploaded, Cancelled, QXmppError>;

    ~UploadJob() { m_hashesFuture.cancel(); }

    // Set before starting the job.
    QXmppFileMetadata metadata;
    QString filePath;
    // the name of the file in the URL, see QXmppFileSharingManager::setUploadFilename()
    QString uploadFilename;
    // the file before uploading it, to detect changes while uploading it
    qint64 fileSize = 0;
    QDateTime fileModified;
    // the metadata of the file in a message sent before, which the file must still match
    std::optional<QXmppFileMetadata> sentMetadata;

    // the data of the thumbnails in the metadata
    QXmppBitsOfBinaryDataList dataBlobs;
    quint64 bytesSent = 0;
    quint64 bytesTotal = 0;

    // Called when the progress changes, when the file is being uploaded (not only queued), when the
    // metadata including the hashes is ready (the file may still be uploaded) and when the job has
    // finished. They are removed once the job has finished.
    Handlers progressHandlers;
    Handlers startedHandlers;
    Handlers metadataReadyHandlers;
    Handlers finishedHandlers;

    bool isFinished() const { return m_result.has_value(); }
    // The job must be finished when calling this.
    const Result &result() const { return *m_result; }
    bool isStarted() const { return m_transfer != Transfer::Queued; }
    bool isMetadataReady() const { return m_hashed && (m_metadata == Metadata::Generated || m_metadata == Metadata::TimedOut); }

    void start(QXmppFileSharingManagerPrivate &manager, std::shared_ptr<QXmppFileSharingProvider> provider);
    void cancel();
    void fail(QXmppError &&error)
    {
        m_error = std::move(error);
        finish();
    }

private:
    enum class Metadata {
        Queued,
        // the handlers of QXmpp::FileSharing::GenerateMetadata are running
        Generating,
        // also if it is not generated, since it has been sent already
        Generated,
        // not waited for anymore
        TimedOut,
    };
    enum class Transfer {
        Queued,
        Uploading,
        // the metadata may still be generated
        Uploaded,
    };

    void startTransfer(std::shared_ptr<QXmppFileSharingProvider> provider, std::shared_ptr<JobQueue::Slot> slot);
    void onHashed(std::variant<std::vector<QXmppHash>, Cancelled, QXmppError> &&result);
    void onMetadataGenerated(const FileSharing::MetadataRequest &request);
    void onUploaded(QXmppFileSharingProvider::UploadResult &&result);
    void onMetadataChanged();
    void startMetadataTimeoutIfDue();
    void finishSuccessfully();
    void finish();

    QPointer<QXmppFileSharingManager> m_manager;
    std::chrono::milliseconds m_metadataTimeout {};
    std::shared_ptr<QXmppFileSharingProvider::Upload> m_providerUpload;
    QFuture<HashingResultPtr> m_hashesFuture;
    // held while uploading, or generating the metadata
    std::shared_ptr<JobQueue::Slot> m_uploadSlot;
    std::shared_ptr<JobQueue::Slot> m_metadataSlot;
    std::any m_source;
    bool m_hashed = false;
    Metadata m_metadata = Metadata::Queued;
    Transfer m_transfer = Transfer::Queued;
    bool m_metadataTimeoutStarted = false;
    // The provider may report an error for the aborted upload, which is cancelled nevertheless.
    bool m_cancelled = false;
    std::optional<QXmppError> m_error;
    std::optional<Result> m_result;
};

}  // namespace

class QXmppFileUploadPrivate
{
public:
    std::shared_ptr<UploadJob> job;
};

namespace QXmpp::FileSharing {

/*!
    \struct QXmpp::FileSharing::GenerateMetadata
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h
    \ingroup qxmpp-hook-list
    \brief Hook for generating metadata of files being sent, e.g. thumbnails.

    Asynchronous hook run for each file being uploaded via QXmppFileSharingManager.

    The handlers are run one after another while the file is uploaded, usually for at most two files
    at the same time (handlers still running after the timeout below do not count). The message
    with the file is not sent before all of them have finished, since metadata can not be added to
    it later. Once the file has been uploaded and hashed and its handlers have been started, they
    are waited for at most 10 seconds. After that, the file is sent without the metadata set by the
    handlers. Each handler should still finish at some point, also on errors. Sending can be
    cancelled in the meantime.

    Handlers are called in the thread of the client. Expensive work, e.g. decoding images or videos,
    should be done in another thread. The handler then returns a QXmppTask that finishes
    afterwards. The request stays valid until the task of the handler has finished, also after the
    timeout, so the metadata can be set once it has been generated. It must be set in the thread of
    the client. Changes after the task has finished or the handlers have timed out have no effect.

    Thumbnails are sent in the message with the file (\xep{0231}{Bits of Binary}), which recommends
    at most 8 KiB per thumbnail. Servers limit the size of stanzas (often to 64 to 256 KiB) and may
    close the connection if a message exceeds it, so thumbnails should be small, especially if
    many files are sent in one message. JPEG or WebP images of about 64 to 128 pixels and 2 to 5 KiB
    are a good choice. Only JPEG thumbnails of up to 8 KiB can be sent via
    \xep{0454}{OMEMO Media Sharing}.

    A synchronous handler:

    \code
    client->hooks(this).add<QXmpp::FileSharing::GenerateMetadata>([](QXmpp::FileSharing::MetadataRequest &request) {
        request.setDimensions(QImageReader(request.filePath()).size());
    });
    \endcode

    An asynchronous handler creating a thumbnail in another thread, \c createThumbnail() being a
    function of the application returning a QXmpp::FileSharing::MetadataThumbnail:

    \code
    client->hooks(this).add<QXmpp::FileSharing::GenerateMetadata>([this](QXmpp::FileSharing::MetadataRequest &request) {
        auto promise = std::make_shared<QXmppPromise<void>>();
        auto *watcher = new QFutureWatcher<QXmpp::FileSharing::MetadataThumbnail>(this);
        connect(watcher, &QFutureWatcherBase::finished, this, [watcher, promise, &request] {
            // in the thread of the client, the request is still valid
            const auto thumbnail = watcher->result();
            request.addThumbnail(thumbnail.data, thumbnail.mediaType, thumbnail.dimensions);
            promise->finish();
            watcher->deleteLater();
        });
        watcher->setFuture(QtConcurrent::run(createThumbnail, request.filePath()));
        return promise->task();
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

    Handlers get a reference that stays valid until their task has finished. Changes made after
    the task has finished, or after the handlers have timed out, have no effect.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::FileSharing::MetadataThumbnail
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h
    \brief Thumbnail of a file being sent.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::MetadataThumbnail::data
    \brief The encoded image.
*/

/*!
    \variable QXmpp::FileSharing::MetadataThumbnail::mediaType
    \brief The type of the image, e.g. \c image/jpeg.
*/

/*!
    \variable QXmpp::FileSharing::MetadataThumbnail::dimensions
    \brief The dimensions of the image in pixels.
*/

/*! Creates a request for the file at \a filePath of type \a mediaType. */
MetadataRequest::MetadataRequest(const QString &filePath, const QMimeType &mediaType)
    : m_filePath(filePath), m_mediaType(mediaType)
{
}

/*! Returns the path of the file. */
QString MetadataRequest::filePath() const { return m_filePath; }

/*!
    Returns the type of the file, determined from its name and content.
*/
QMimeType MetadataRequest::mediaType() const { return m_mediaType; }

/*! Returns the dimensions of the image or video in pixels. */
std::optional<QSize> MetadataRequest::dimensions() const { return m_dimensions; }

/*! Sets the \a dimensions of the image or video in pixels. Invalid ones are ignored. */
void MetadataRequest::setDimensions(std::optional<QSize> dimensions)
{
    m_dimensions = dimensions && !dimensions->isEmpty() ? dimensions : std::nullopt;
}

/*! Returns the duration of the audio or video in milliseconds. */
std::optional<uint32_t> MetadataRequest::length() const { return m_length; }

/*! Sets the duration of the audio or video to \a length in milliseconds. */
void MetadataRequest::setLength(std::optional<uint32_t> length) { m_length = length; }

/*! Returns the thumbnails. */
QList<MetadataThumbnail> MetadataRequest::thumbnails() const { return m_thumbnails; }

/*!
    Adds a thumbnail with \a data of type \a mediaType with \a dimensions in pixels.

    The thumbnail is sent in the message with the file and should be small, see
    QXmpp::FileSharing::GenerateMetadata. Only JPEG thumbnails of up to 8 KiB are sent via
    \xep{0454}{OMEMO Media Sharing}, and only if enabled via
    QXmppFileSharingManager::setOmemoMediaSharingThumbnailsEnabled().
*/
void MetadataRequest::addThumbnail(const QByteArray &data, const QMimeType &mediaType, QSize dimensions)
{
    if (!data.isEmpty()) {
        m_thumbnails.append({ data, mediaType, dimensions });
    }
}

}  // namespace QXmpp::FileSharing

/*!
    \class QXmppFileUpload
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Provides progress of stateless file sharing uploads.

    \deprecated [1.18] Use QXmpp::FileSharing::Upload, returned by
    \l {QXmppFileSharingManager::uploadFile(const QString &, QXmpp::FileSharing::UploadEncryption, const QXmpp::FileSharing::UploadOptions &)}{uploadFile()}.

    \since QXmpp 1.5
*/

/*!
    \struct QXmpp::FileSharing::Uploaded
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief An uploaded file with its sources and the data of its thumbnails.

    Received files have the same form, see QXmpp::FileSharing::StoredFile::file.

    It has been named QXmppFileUpload::FileResult before, which is an alias now.

    An upload can be stored via toXml() and fromDom(), e.g. to send the file after a restart without
    uploading it again via QXmpp::FileSharing::FileToSend::uploaded. Later versions of QXmpp keep
    reading the stored XML.

    \since QXmpp 1.18
*/

/*!
    \typealias QXmppFileUpload::FileResult

    Alias of QXmpp::FileSharing::Uploaded.
*/

/*!
    \variable QXmpp::FileSharing::Uploaded::fileShare

    \brief The file share with the metadata and the sources of the uploaded file.
*/

/*!
    \variable QXmpp::FileSharing::Uploaded::dataBlobs

    \brief Data of the thumbnails referenced by the metadata (\xep{0231}{Bits of Binary}).

    Thumbnails are added by handlers of QXmpp::FileSharing::GenerateMetadata or via addThumbnail().
    They are sent in the message with the file.
*/

/*!
    \typealias QXmppFileUpload::Result

    \brief Contains QXmpp::FileSharing::Uploaded (successfully finished), QXmpp::Cancelled (manually cancelled)
    or QXmppError (an error occurred while uploading).
*/

QXmppFileUpload::~QXmppFileUpload() = default;

/*! Returns the current progress between 0.0 and 1.0. */
float QXmppFileUpload::progress() const
{
    return calculateProgress(d->job->bytesSent, d->job->bytesTotal);
}

/*!
    \fn QXmppFileUpload::progressChanged()

    \brief Emitted when new bytes have been transferred.
*/

/*! \brief Cancels the file transfer. finished() will be emitted. */
void QXmppFileUpload::cancel()
{
    d->job->cancel();
}

/*! \brief Returns whether the file transfer is finished. */
bool QXmppFileUpload::isFinished() const
{
    return d->job->isFinished();
}

/*! \brief Returns the number of bytes that have been uploaded or downloaded. */
quint64 QXmppFileUpload::bytesTransferred() const
{
    return d->job->bytesSent;
}

/*! \brief Returns the number of bytes that totally need to be transferred. */
quint64 QXmppFileUpload::bytesTotal() const
{
    return d->job->bytesTotal;
}

/*!
    \brief Returns the result of the upload.

    The upload must be finished when calling this.
*/
QXmppFileUpload::Result QXmppFileUpload::result() const
{
    Q_ASSERT(d->job->isFinished());
    return d->job->result();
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
    Q_EMIT finished();
}

namespace {

// Downloads a file from one source and verifies it. The deprecated QXmppFileDownload and
// QXmpp::FileSharing::Download only observe it.
class DownloadJob
{
public:
    using Result = std::variant<FileSharing::Integrity, Cancelled, QXmppError>;

    quint64 bytesReceived = 0;
    quint64 bytesTotal = 0;
    std::shared_ptr<QXmppFileSharingProvider::Download> providerDownload;
    // removed once the job has finished
    Handlers progressHandlers;
    Handlers finishedHandlers;

    bool isFinished() const { return m_result.has_value(); }
    // The job must be finished when calling this.
    const Result &result() const { return *m_result; }

    void cancel()
    {
        // finishing the download releases the provider's download
        if (auto download = providerDownload) {
            download->cancel();
        }
    }
    void reportProgress(quint64 received, quint64 total)
    {
        bytesReceived = received;
        bytesTotal = total;
        notify(progressHandlers);
    }
    void finish(Result &&result)
    {
        if (isFinished()) {
            return;
        }
        m_result = std::move(result);
        progressHandlers.clear();
        notify(std::exchange(finishedHandlers, {}));
    }

private:
    std::optional<Result> m_result;
};

}  // namespace

class QXmppFileDownloadPrivate
{
public:
    std::shared_ptr<DownloadJob> job;
};

/*!
    \class QXmppFileDownload
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Provides progress of stateless file sharing downloads.

    \deprecated [1.18] Use QXmpp::FileSharing::Download, returned by
    \l {QXmppFileSharingManager::downloadFile(const QXmppFileShare &, const QString &, const QXmpp::FileSharing::DownloadOptions &)}{downloadFile()}
    or QXmppFileSharingManager::downloadToDevice().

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
    \typealias QXmppFileDownload::Result

    \brief Contains QXmppFileDownload::Downloaded (successfully finished), QXmpp::Cancelled
    (manually cancelled) or QXmppError (an error occurred while downloading).
*/

QXmppFileDownload::~QXmppFileDownload() = default;

/*! Returns the current progress between 0.0 and 1.0. */
float QXmppFileDownload::progress() const
{
    return calculateProgress(d->job->bytesReceived, d->job->bytesTotal);
}

/*!
    \fn void QXmppFileDownload::progressChanged()

    \brief Emitted when new bytes have been transferred.
*/

/*! \brief Cancels the file transfer. finished() will be emitted. */
void QXmppFileDownload::cancel()
{
    d->job->cancel();
}

/*! \brief Returns whether the file transfer is finished. */
bool QXmppFileDownload::isFinished() const
{
    return d->job->isFinished();
}

/*! \brief Returns the number of bytes that have been uploaded or downloaded. */
quint64 QXmppFileDownload::bytesTransferred() const
{
    return d->job->bytesReceived;
}

/*! \brief Returns the number of bytes that totally need to be transferred. */
quint64 QXmppFileDownload::bytesTotal() const
{
    return d->job->bytesTotal;
}

/*!
    \brief Returns the result of the download.

    The download must be finished when calling this.
*/
QXmppFileDownload::Result QXmppFileDownload::result() const
{
    Q_ASSERT(d->job->isFinished());
    return std::visit(
        overloaded {
            [](FileSharing::Integrity integrity) -> Result {
                return Downloaded { integrity == FileSharing::Integrity::HashVerified ? HashVerified : NoStrongHashes };
            },
            [](const Cancelled &cancelled) -> Result { return cancelled; },
            [](const QXmppError &error) -> Result { return error; },
        },
        d->job->result());
}

/*!
    \fn void QXmppFileDownload::finished()

    Emitted when the download has finished.
*/

QXmppFileDownload::QXmppFileDownload()
    : d(std::make_unique<QXmppFileDownloadPrivate>())
{
}

void QXmppFileDownload::reportProgress(quint64, quint64)
{
    Q_EMIT progressChanged();
}

void QXmppFileDownload::reportFinished(Result)
{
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
    std::optional<QString> filename;
    std::optional<QXmppFileShare::Disposition> disposition;
    // the metadata of the file in the message sent before by attachSources()
    std::optional<QXmppFileMetadata> sentMetadata;
    // referenced by the message attaching the sources
    QString id;
    // set while uploading and afterwards
    std::shared_ptr<UploadJob> upload;
    // cancelled via SendingFile::cancel()
    bool cancelled = false;
    // the sources are being sent, so the file can not be cancelled anymore
    bool sourcesSending = false;
    // the message that attached the sources, see SendingFile::sourcesMessageId()
    QString sourcesMessageId;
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
    // instead of the one of the manager, see SendOptions
    std::optional<UploadFilename> uploadFilename;
    QList<SendingFile> files;
    SharedResult<Result> result;
    SharedResult<std::optional<Messages::Sent>> sentMessage;
    bool cancelled = false;
    // finish() has been called, its handlers may still be running
    bool finished = false;
    // the message with the files is being sent or has been sent
    bool messageStarted = false;
    // the message with the files as it has been passed to the client
    std::optional<QXmppMessage> preparedMessage;
    // the delivery of the message has not been confirmed
    bool unconfirmed = false;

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
                    [](const FilesSent &) {},
                    [](const FilesPartiallySent &) {},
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
                [](const FilesSent &) { return State::Sent; },
                [](const FilesPartiallySent &) { return State::PartiallySent; },
                [](const Cancelled &) { return State::Cancelled; },
                [](const TransferError &) { return State::Failed; },
            },
            value);
        state = newState;
        // e.g. for attachSources() or if the message could not be sent
        if (!sentMessage.get()) {
            finishMessage(std::nullopt);
        }
        result.finish(std::move(value));
    }
};

/*!
    \namespace QXmpp::FileSharing
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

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
    \value DeliveryUnconfirmed The message has been sent, but its delivery has not been confirmed
    (QXmpp::SendError::ConfirmationTimeout), e.g. because a group chat did not reflect it in time.
    It may have been delivered nevertheless, so sending it again can deliver it twice.
    \value NotAllowed The user is not allowed to upload or download the file, e.g. because the
    upload service rejected the request (HTTP status 401 or 403, or the stanza errors \c forbidden,
    \c not-allowed and \c not-authorized).
    \value NoUploadService The server does not provide a service for uploading files, or no
    provider for uploading such files has been registered.
    \value FileTooLarge The file is larger than the service accepts, or than
    QXmpp::FileSharing::DownloadOptions::maxSize or maxSizeIfUnknown when downloading it.
    \value NotFound The file is not available anymore, e.g. because it has been deleted from the
    server.
    \value NoSupportedSource The file has no source that can be downloaded, or only sources without
    TLS and either no strong hash or QXmpp::FileSharing::DownloadOptions::requireTls is set.
    \value IntegrityError The downloaded data does not match the checksums, the authentication tag or
    the size of the file, or the file can not be verified at all (AES-CBC without a strong hash).
    \value FileError The local file could not be read or written.
    \value EncryptionError The message with the files could not be encrypted end-to-end, e.g.
    because no device of the recipients is trusted (QXmpp::SendError::NoEncryptionRecipients), or
    no key could be generated for encrypting a file.
    \value UnencryptedUpload A file uploaded without encryption (QXmpp::FileSharing::Uploaded) was
    to be sent in an end-to-end encrypted message, which would not protect it. Only reported without
    QXmpp::FileSharing::FileToSend::filePath, otherwise the file is uploaded again with encryption.
    \value LocalNetwork The file is stored on this device or within the local network, see
    QXmpp::FileSharing::DownloadOptions::rejectLocalNetwork. The details are the QUrl of the file.
    \value Other Any other error, e.g. an untrusted certificate, an invalid response of the
    service or invalid parameters.

    Errors of sending a message are mapped to ConnectionFailed (QXmpp::SendError::Disconnected and
    QXmpp::SendError::SocketWriteError), DeliveryUnconfirmed (QXmpp::SendError::ConfirmationTimeout),
    EncryptionError or Other. QXmpp::SendError::Cancelled, i.e. a handler of
    QXmpp::Messages::Prepare prevented sending the message, is Other with the QXmpp::SendError as
    details.

    Later versions may add more types, so applications should handle unknown ones, e.g. via a
    \c default branch.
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
    \brief A text describing the error, for logs. It is not translated, applications show their own
    texts for the type and the stage.
*/

/*!
    \variable QXmpp::FileSharing::TransferError::details
    \brief The error causing it, if any, e.g. a QNetworkReply::NetworkError, a QXmppStanza::Error, a
    QXmpp::HttpUpload::Error, a QXmpp::SendError or a QFileDevice::FileError.
*/

/*!
    \fn template<typename T> bool QXmpp::FileSharing::TransferError::holdsType() const

    Returns whether the details are of type \c T.
*/

/*!
    \fn template<typename T> std::optional<T> QXmpp::FileSharing::TransferError::value() const

    Returns the details if they are of type \c T, e.g. a QNetworkReply::NetworkError.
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
    Returns a QXmppError with the description and this error as details, e.g. for reporting it
    via APIs using QXmpp::Result.
*/
QXmppError FileSharing::TransferError::toError() const
{
    return QXmppError { description, *this };
}

/*!
    \enum QXmpp::FileSharing::UploadFilename

    Name that a file gets when it is uploaded, see QXmppFileSharingManager::setUploadFilename().

    \value Random Random name, reveals nothing.
    \value RandomWithExtension Random name with the extension of the file, reveals its type.
    \value Original Name of the file shown to the recipients.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::FileSharing::SendOptions
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Options for QXmppFileSharingManager::sendFiles().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::SendOptions::mode
    \brief Whether the message is sent before the files have been uploaded.
*/

/*!
    \variable QXmpp::FileSharing::SendOptions::uploadFilename
    \brief The names of the uploaded files instead of
    QXmppFileSharingManager::uploadFilename().

    Messages attaching sources later via QXmppFileSharingManager::attachSources() use the setting of
    the manager.
*/

/*!
    \variable QXmpp::FileSharing::SendOptions::correctedArchiveId
    \brief The stanza ID that the group chat has assigned to the corrected message, for sending a
    correction (QXmppMessage::replaceId()) to a group chat.

    The sources of the files are attached to the corrected message, since receivers refer to it.
    Without its stanza ID, QXmpp::FileSharing::SendMode::UploadFirst is used.
*/

/*!
    \struct QXmpp::FileSharing::UploadOptions
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Options for QXmppFileSharingManager::uploadFile().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::UploadOptions::description
    \brief The description of the file, see QXmpp::FileSharing::FileToSend::description.
*/

/*!
    \variable QXmpp::FileSharing::UploadOptions::filename
    \brief The name of the file shown to the recipients, see
    QXmpp::FileSharing::FileToSend::filename.
*/

/*!
    \variable QXmpp::FileSharing::UploadOptions::uploadFilename
    \brief The name of the uploaded file instead of QXmppFileSharingManager::uploadFilename().
*/

/*!
    \enum QXmpp::FileSharing::SendMode

    How QXmppFileSharingManager::sendFiles() sends files.

    \value UploadFirst The files are uploaded before the message is sent. The message contains
    their sources.
    \value AttachSources The message is sent once the files have been hashed, which takes some time
    for large files, and the handlers of QXmpp::FileSharing::GenerateMetadata have finished. Uploads that are expected to finish within
    2 seconds are waited for. Slow handlers delay the message, at most until 10 seconds after the
    file has been uploaded. The sources of each file that has not been uploaded until then are
    attached to it in an additional message once it has been uploaded
    (\xep{0447}{Stateless file sharing}). Messages sent to the same chat in the meantime are not
    held back, so they may be sent before the message. Group chats that do not assign stanza IDs
    use UploadFirst instead, see \l {QXmppFileSharingManager#Group chats}{Group chats}.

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
    \brief The path of the downloaded file, empty for
    QXmppFileSharingManager::downloadToDevice().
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
    \struct QXmpp::FileSharing::DownloadOptions
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Options for QXmppFileSharingManager::downloadFile() and
    QXmppFileSharingManager::downloadToDevice().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::DownloadOptions::filename
    \brief The name of the file instead of the one in the metadata, e.g. chosen by the user.

    Characters that are not allowed are removed and a number is added if such a file already
    exists, as for names from the metadata. It is not used by
    QXmppFileSharingManager::downloadToDevice().
*/

/*!
    \variable QXmpp::FileSharing::DownloadOptions::maxSize
    \brief The maximum size of the file in bytes, e.g. for downloading files automatically.

    The size in the metadata is only a claim of the sender. The download fails with
    TransferError::Type::FileTooLarge if that size is larger, or as soon as the server reports a
    larger size or sends more data. Other sources are not tried then. The limit applies to the
    decrypted data, the transferred data of encrypted files may be larger by a padding.
*/

/*!
    \variable QXmpp::FileSharing::DownloadOptions::maxSizeIfUnknown
    \brief The maximum size of the file in bytes if neither the metadata nor the server tells its
    size.

    The user can not know how large such a file is before downloading it, and the server could send
    data without an end. The download fails with TransferError::Type::FileTooLarge once more data
    has been received. Other sources are not tried then.
*/

/*!
    \variable QXmpp::FileSharing::DownloadOptions::requireTls
    \brief Whether sources using HTTP without TLS are ignored also if the file has a strong hash.

    It should be set for files that are downloaded automatically, so the request can not be observed
    or answered by others within the network of the user.
*/

/*!
    \variable QXmpp::FileSharing::DownloadOptions::rejectLocalNetwork
    \brief Whether files stored on this device or within the local network are not downloaded.

    The sender chooses the URL, so it could make the application send requests that trigger actions
    on devices that are not reachable from the internet. Therefore, it is set by default. If the user
    requests a download, it can fail with TransferError::Type::LocalNetwork first and be started
    again with this option disabled once the user has confirmed it. Sources on the internet are
    tried before the download fails with that error.

    The host is resolved before the request, so that also names with a local address are found. Hosts
    accessed via a proxy are only checked if the URL contains an IP address, since the proxy resolves
    them. While the client is connected to an XMPP server within the local network, the option has
    no effect, since the files are usually stored there as well.

    Independently of this option, a download from a server on the internet is never continued
    within the local network: neither redirections into it are followed, nor interrupted downloads
    continued there if the host name resolves to a local address afterwards. That is checked for all
    redirect policies of the QNetworkAccessManager except QNetworkRequest::ManualRedirectPolicy, which
    does not follow redirections.

    The addresses checked are not necessarily the ones the request is sent to: a host name that
    resolves differently within a short time (DNS rebinding) can still reach the local network if
    QNetworkAccessManager resolves it again for its request.
*/

/*!
    \variable QXmpp::FileSharing::DownloadOptions::useThirdPartySources
    \brief Whether the sources in QXmpp::FileSharing::StoredFile::thirdPartySources are used if the
    file is not available from its sender.

    Their servers are chosen by someone else and learn the IP address of the user, so it should only
    be set if the user requested the download. They are only used if the file has a strong hash,
    since its content could be chosen by a third party otherwise.
*/

/*!
    \class QXmpp::FileSharing::Download
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Downloads a file, see QXmppFileSharingManager::downloadFile().

    Cheap to copy, all copies share the same state. The file is downloaded also if no copy is left.

    The QBindable objects returned by its functions are valid while a copy of the handle exists or
    the file is being downloaded. Notifiers added to them may outlive them.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::Download::State

    \value Queued The file waits for other downloads to finish.
    \value Downloading The file is being downloaded, decrypted or verified. This includes waiting
    for the network after an interruption.
    \value Finished The file has been downloaded, see result().
    \value Cancelled The download has been cancelled.
    \value Failed The file could not be downloaded, see result().
*/

/*!
    \typealias QXmpp::FileSharing::Download::Result

    Contains QXmpp::FileSharing::Downloaded, QXmpp::Cancelled or QXmpp::FileSharing::TransferError.
*/

struct FileSharing::Download::Data {
    QProperty<State> state { State::Queued };
    QProperty<quint64> bytesTransferred { 0 };
    QProperty<quint64> bytesTotal { 0 };
    SharedResult<Result> result;
    std::optional<quint64> maxSize;
    std::optional<quint64> maxSizeIfUnknown;
    bool rejectLocalNetwork = false;
    // reported if no other source is available
    std::optional<QXmppError> localNetworkError;
    // name and directory of the resulting file
    QDir directory;
    QString filename;
    // used until the file is complete
    QString partialFilePath;
    // the device of downloadToDevice() and its position before downloading
    std::unique_ptr<QIODevice> output;
    qint64 outputStart = 0;
    // data has been written into the device, so another attempt needs to start again
    bool outputUsed = false;
    std::function<void()> cancelTransfer;
    // held while downloading, not while waiting for other downloads
    std::shared_ptr<JobQueue::Slot> slot;
    // downloads started again since they could not be continued
    int restarts = 0;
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

    // Removes data written into the device of downloadToDevice(), unverified data must not stay.
    bool resetOutput()
    {
        if (!output || !outputUsed) {
            return true;
        }
        if (output->isSequential() || !output->seek(outputStart)) {
            return false;
        }
        if (auto *file = qobject_cast<QFile *>(output.get())) {
            return file->resize(outputStart);
        }
        if (auto *buffer = qobject_cast<QBuffer *>(output.get())) {
            buffer->buffer().truncate(outputStart);
        }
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
            resetOutput();
        }
        // e.g. a QFile is closed before the result is reported
        output.reset();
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
    return &std::as_const(d->state);
}

/*!
    Returns the number of bytes that have been downloaded. For encrypted files, it is the size of the
    encrypted data.

    It starts again at 0 if the download is started again or continues with another source.
*/
QBindable<quint64> FileSharing::Download::bytesTransferred() const
{
    return &std::as_const(d->bytesTransferred);
}

/*!
    Returns the number of bytes to be downloaded or 0 if unknown.

    It is the size from the metadata until the server reports the size of its response, which is
    slightly larger for encrypted files. The server can report any size, so it must not be used for
    limiting downloads, see DownloadOptions::maxSize.
*/
QBindable<quint64> FileSharing::Download::bytesTotal() const
{
    return &std::as_const(d->bytesTotal);
}

/*!
    Cancels the download, also if it is still waiting for other downloads. Nothing is left in the
    directory.

    Returns \c false if the download has already finished. The result is reported before this
    function returns.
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
    \enum QXmpp::FileSharing::UploadEncryption

    Whether a file is uploaded encrypted, see QXmppFileSharingManager::uploadFile().

    \value None The file is uploaded unencrypted, for messages without end-to-end encryption.
    \value Encrypted The file is encrypted before uploading it, for end-to-end encrypted messages.

    \since QXmpp 1.18
*/

/*!
    \class QXmpp::FileSharing::Upload
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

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
    \typealias QXmpp::FileSharing::Upload::Result

    Contains QXmpp::FileSharing::Uploaded, QXmpp::Cancelled or QXmpp::FileSharing::TransferError.
*/

struct FileSharing::Upload::Data {
    QProperty<State> state { State::Queued };
    QProperty<quint64> bytesTransferred { 0 };
    QProperty<quint64> bytesTotal { 0 };
    SharedResult<Result> result;
    std::shared_ptr<UploadJob> upload;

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
    return &std::as_const(d->state);
}

/*! Returns the number of bytes that have been uploaded. */
QBindable<quint64> FileSharing::Upload::bytesTransferred() const
{
    return &std::as_const(d->bytesTransferred);
}

/*! Returns the number of bytes to be uploaded or 0 if unknown. */
QBindable<quint64> FileSharing::Upload::bytesTotal() const
{
    return &std::as_const(d->bytesTotal);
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
    It must be \c false if a sender or its ID is unknown, e.g. if
    QXmpp::Messages::Context::senderJid() is \c std::nullopt: two missing senders are not the same.
*/

/*!
    \variable QXmpp::FileSharing::SourcesTarget::encrypted

    Whether the message with the file has been end-to-end encrypted, with any encryption, also one
    protecting only the body. Sources are then only accepted from a message whose whole content
    has been encrypted (QXmpp::Messages::Context::isFullyEncrypted()).
*/

/*!
    \struct QXmpp::FileSharing::AcceptedSources
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Sources that may be used for downloading a file, returned by
    QXmpp::FileSharing::acceptedSources().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::AcceptedSources::sources
    \brief The accepted sources.
*/

/*!
    \variable QXmpp::FileSharing::AcceptedSources::fromThirdParty
    \brief Whether the sources have been attached by someone else than the sender of the file.

    The downloaded file is the same, since its hash is verified. But the server of such a source
    is chosen by someone else, e.g. any participant of a group chat, and learns the IP address of
    everyone downloading from it. QXmpp::FileSharing::StoredFile keeps such sources separately.
*/

/*!
    \struct QXmpp::FileSharing::ThirdPartySources
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Sources of a file attached by someone else than its sender, see
    QXmpp::FileSharing::StoredFile.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::ThirdPartySources::senderId
    \brief Identifies who attached the sources, as passed to
    QXmpp::FileSharing::StoredFile::addSources().
*/

/*!
    \variable QXmpp::FileSharing::ThirdPartySources::sources
    \brief The sources. QXmppFileSourcesAttachment::id() is not set.
*/

/*!
    \struct QXmpp::FileSharing::StoredFile
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief A sent or received file with all of its sources, e.g. for storing it in a database.

    The sources of the sender are contained in the file share. Those attached by third parties are
    kept separately, as they are only used for downloads if
    QXmpp::FileSharing::DownloadOptions::useThirdPartySources is set and must not be sent as own
    ones.

    \code
    if (auto accepted = QXmpp::FileSharing::acceptedSources(sources, encryption, target)) {
        file.addSources(*accepted, senderId, messageId);
    }
    \endcode

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::StoredFile::file
    \brief The file share with the metadata and the sources of the sender, and the data of
    thumbnails.

    For a sent file, it is the uploaded file (QXmpp::FileSharing::SendingFile::uploaded()). Received
    files are returned by QXmpp::FileSharing::receivedFiles().
*/

/*!
    \variable QXmpp::FileSharing::StoredFile::thirdPartySources
    \brief The sources attached by others, one entry for each of them.
*/

/*!
    \variable QXmpp::FileSharing::StoredFile::sourcesMessageIds
    \brief The IDs of the messages of the sender of the file that attached sources to it, as used
    for retracting them (\xep{0424}{Message Retraction}).

    They are retracted together with the message containing the file, see
    \l {QXmppFileSharingManager#Corrections and retractions}{Corrections and retractions}. For sent
    files, they are reported by QXmpp::FileSharing::SendingFile::sourcesMessageId(), for received
    ones added via addSources().
*/

// Removes the HTTP sources without TLS.
static QList<QXmppHttpFileSource> secureHttpSources(QList<QXmppHttpFileSource> sources)
{
    sources.removeIf([](const QXmppHttpFileSource &source) { return !isHttpsUrl(source.url()); });
    return sources;
}

// XEP-0447: Stateless file sharing, 6. Security Considerations: sources using unsecure protocols
// must be ignored for files without a supported hash. Returns the source without them.
static std::optional<std::any> secureSource(const std::any &source, bool allowInsecure)
{
    if (allowInsecure) {
        return source;
    }
    if (const auto *httpSource = std::any_cast<QXmppHttpFileSource>(&source)) {
        if (!isHttpsUrl(httpSource->url())) {
            return {};
        }
    } else if (const auto *encryptedSource = std::any_cast<QXmppEncryptedFileSource>(&source)) {
        auto httpSources = secureHttpSources(encryptedSource->httpSources());
        if (httpSources.isEmpty()) {
            return {};
        }
        auto secure = *encryptedSource;
        secure.setHttpSources(httpSources);
        return secure;
    }
    return source;
}

/*!
    Returns the sources of \a sources attached to the file of \a target by a received message
    (\xep{0447}{Stateless file sharing}) that may be used for downloading it, or nothing if there
    are none.

    \a encryption is how the message attaching them has been encrypted end-to-end
    (QXmpp::E2ee::ContentEncryption of QXmpp::Messages::Context::e2eeMetadata()), or
    \c std::nullopt if it has not been encrypted. For received messages, prefer the overload taking
    the QXmpp::Messages::Context. \a encryption must be \c std::nullopt unless the message has been
    decrypted (QXmpp::Messages::DecryptionState::Decrypted). The application looks up the
    message with the file via QXmppMessage::attachId() and the file via
    QXmppFileSourcesAttachment::id(). In group chats, the ID is the stanza ID assigned by the group
    chat (\xep{0367}{Message Attaching}), otherwise the origin ID or the ID of the message.

    Sources for a file of an end-to-end encrypted message are only accepted from a message whose
    content has been encrypted (QXmpp::E2ee::ContentEncryption::Sce), since a server could inject
    them otherwise. For a received message, pass QXmpp::E2ee::ContentEncryption::Sce only if
    QXmpp::Messages::Context::isFullyEncrypted() is \c true. A message that is encrypted but
    could not be decrypted must not be passed with its encryption.

    \code
    auto accepted = QXmpp::FileSharing::acceptedSources(sources, encryption, {
        .hashes = file.hashes,
        .sameSender = file.sender == attachingSender,
        .encrypted = file.messageEncrypted,
    });
    \endcode

    Other senders than the one of the file may only attach sources if the file has a strong hash,
    which is verified when downloading the file (see
    \l {QXmppFileSharingManager#Verifying downloads}{Verifying downloads}). Without such a hash,
    sources using HTTP without TLS are ignored. AcceptedSources::fromThirdParty is set for sources
    of other senders, which should not be used for downloading files automatically. The sources can
    be added to a QXmpp::FileSharing::StoredFile.

    Messages attaching sources may arrive before the message with the file, e.g. when fetching the
    history. Applications should keep them until the file is known.

    \since QXmpp 1.18
*/
std::optional<FileSharing::AcceptedSources> FileSharing::acceptedSources(const QXmppFileSourcesAttachment &sources, std::optional<E2ee::ContentEncryption> encryption, const SourcesTarget &target)
{
    if (target.encrypted && encryption != E2ee::ContentEncryption::Sce) {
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
    return AcceptedSources { std::move(accepted), !target.sameSender };
}

/*!
    Returns the sources of \a sources attached to the file of \a target by the received message of
    \a context that may be used for downloading it, or nothing if there are none.

    As the other overload, with the encryption of the message only if its whole content has been
    decrypted (QXmpp::Messages::Context::isFullyEncrypted()), e.g. in a handler of
    QXmpp::Messages::Received:

    \code
    for (const auto &sources : context.message().fileSourcesAttachments()) {
        auto accepted = QXmpp::FileSharing::acceptedSources(sources, context, target);
    }
    \endcode

    \since QXmpp 1.18
*/
std::optional<FileSharing::AcceptedSources> FileSharing::acceptedSources(const QXmppFileSourcesAttachment &sources, const Messages::Context &context, const SourcesTarget &target)
{
    return acceptedSources(sources, context.isFullyEncrypted() ? std::make_optional(E2ee::ContentEncryption::Sce) : std::nullopt, target);
}

/*!
    Adds a thumbnail with \a data of type \a mediaType with \a dimensions in pixels, e.g. to an earlier
    upload sent via QXmpp::FileSharing::FileToSend.
*/
void FileSharing::Uploaded::addThumbnail(const QByteArray &data, const QMimeType &mediaType, QSize dimensions)
{
    auto metadata = fileShare.metadata();
    appendThumbnail(metadata, dataBlobs, data, mediaType, dimensions);
    fileShare.setMetadata(metadata);
}

/*!
    Parses an upload serialized via toXml() from \a el. The document must have been parsed with
    QDomDocument::ParseOption::UseNamespaceProcessing.

    Returns \c std::nullopt if \a el is not a valid serialized upload.
*/
std::optional<FileSharing::Uploaded> FileSharing::Uploaded::fromDom(const QDomElement &el)
{
    if (el.tagName() != u"uploaded" || el.namespaceURI() != ns_qxmpp_file_sharing) {
        return {};
    }

    Uploaded uploaded;
    if (!uploaded.fileShare.parse(firstChildElement<QXmppFileShare>(el))) {
        return {};
    }
    uploaded.dataBlobs.parse(el);
    return uploaded;
}

/*!
    Serializes the upload to XML via \a writer, e.g. to store it.

    The output contains the keys of encrypted sources, so it must be stored as securely as the
    messages.
*/
void FileSharing::Uploaded::toXml(QXmlStreamWriter *writer) const
{
    writer->writeStartElement(u"uploaded"_s);
    writer->writeDefaultNamespace(ns_qxmpp_file_sharing.toString());
    fileShare.toXml(writer);
    dataBlobs.toXml(writer);
    writer->writeEndElement();
}

static QList<QUrl> sourceUrls(const QXmppHttpFileSource &source)
{
    return { source.url() };
}

static QList<QUrl> sourceUrls(const QXmppEncryptedFileSource &source)
{
    return transform<QList<QUrl>>(source.httpSources(), &QXmppHttpFileSource::url);
}
// The URL that is downloaded, empty for other sources.
static QUrl firstSourceUrl(const std::any &source)
{
    if (const auto *httpSource = std::any_cast<QXmppHttpFileSource>(&source)) {
        return httpSource->url();
    }
    if (const auto *encryptedSource = std::any_cast<QXmppEncryptedFileSource>(&source)) {
        return sourceUrls(*encryptedSource).value(0);
    }
    return {};
}

// Whether all URLs of the source are contained in the sources.
template<typename Source>
static bool containsSource(const QList<Source> &sources, const Source &source)
{
    return std::ranges::all_of(sourceUrls(source), [&](const QUrl &url) {
        return std::ranges::any_of(sources, [&](const Source &other) { return sourceUrls(other).contains(url); });
    });
}

// Returns the sources with those of the new ones that they do not contain yet.
template<typename Source>
static QList<Source> withNewSources(QList<Source> sources, const QList<Source> &newSources)
{
    for (const auto &source : newSources) {
        if (!containsSource(sources, source)) {
            sources.append(source);
        }
    }
    return sources;
}

// Returns the sources that are not contained in the other ones.
template<typename Source>
static QList<Source> withoutSources(QList<Source> sources, const QList<Source> &others)
{
    sources.removeIf([&](const Source &source) { return containsSource(others, source); });
    return sources;
}

/*!
    Adds the \a accepted sources, which have been attached by \a senderId. Known sources are not
    added again.

    \a senderId is chosen by the application. In group chats, it should be the occupant ID or the
    participant ID (MIX), since nicknames can be used by others later. It is only stored for sources
    of third parties (QXmpp::FileSharing::AcceptedSources::fromThirdParty).

    Sources of the sender of the file replace those of third parties with the same URL, as the latter
    could contain another key. Therefore, sources of third parties with a URL that the sender of the
    file has attached are ignored.

    \a messageId is the ID of the message that attached the sources, as used for retracting it
    (\xep{0424}{Message Retraction}): the stanza ID assigned by the group chat in group chats,
    otherwise its origin ID or, without one, its ID. For sources of the sender of the file, it is
    added to sourcesMessageIds, e.g. for messages of other clients of the user.
*/
void FileSharing::StoredFile::addSources(const AcceptedSources &accepted, const QString &senderId, const QString &messageId)
{
    auto &fileShare = file.fileShare;
    const auto &sources = accepted.sources;

    if (accepted.fromThirdParty) {
        auto entry = std::ranges::find(thirdPartySources, senderId, &ThirdPartySources::senderId);
        if (entry == thirdPartySources.end()) {
            entry = thirdPartySources.insert(thirdPartySources.end(), { senderId, {} });
        }
        entry->sources.setHttpSources(withNewSources(entry->sources.httpSources(), sources.httpSources()));
        entry->sources.setEncryptedSources(withNewSources(entry->sources.encryptedSources(), sources.encryptedSources()));
    } else {
        fileShare.setHttpSources(withNewSources(fileShare.httpSources(), sources.httpSources()));
        fileShare.setEncryptedSources(withNewSources(fileShare.encryptedSources(), sources.encryptedSources()));
        if (!messageId.isEmpty() && !sourcesMessageIds.contains(messageId)) {
            sourcesMessageIds.append(messageId);
        }
    }

    for (auto &entry : thirdPartySources) {
        entry.sources.setHttpSources(withoutSources(entry.sources.httpSources(), fileShare.httpSources()));
        entry.sources.setEncryptedSources(withoutSources(entry.sources.encryptedSources(), fileShare.encryptedSources()));
    }
    thirdPartySources.removeIf([](const ThirdPartySources &entry) {
        return entry.sources.httpSources().isEmpty() && entry.sources.encryptedSources().isEmpty();
    });
}

/*!
    Parses a file serialized via toXml() from \a el. The document must have been parsed with
    QDomDocument::ParseOption::UseNamespaceProcessing.

    Returns \c std::nullopt if \a el is not a valid serialized file.
*/
std::optional<FileSharing::StoredFile> FileSharing::StoredFile::fromDom(const QDomElement &el)
{
    if (el.tagName() != u"stored-file" || el.namespaceURI() != ns_qxmpp_file_sharing) {
        return {};
    }
    auto uploaded = Uploaded::fromDom(firstChildElement(el, u"uploaded", ns_qxmpp_file_sharing));
    if (!uploaded) {
        return {};
    }

    StoredFile stored { std::move(*uploaded), {} };
    for (const auto &sourcesEl : iterChildElements(el, u"third-party-sources", ns_qxmpp_file_sharing)) {
        ThirdPartySources entry { sourcesEl.attribute(u"sender"_s), {} };
        entry.sources.setHttpSources(parseChildElements<QList<QXmppHttpFileSource>>(sourcesEl));
        entry.sources.setEncryptedSources(parseChildElements<QList<QXmppEncryptedFileSource>>(sourcesEl));
        stored.thirdPartySources.append(std::move(entry));
    }
    for (const auto &messageEl : iterChildElements(el, u"sources-message", ns_qxmpp_file_sharing)) {
        if (auto id = messageEl.attribute(u"id"_s); !id.isEmpty()) {
            stored.sourcesMessageIds.append(std::move(id));
        }
    }
    return stored;
}

/*!
    Serializes the file to XML via \a writer, e.g. to store it in a database. Later versions of QXmpp
    keep reading it via fromDom().

    The output contains the keys of encrypted sources, so it must be stored as securely as the
    messages.
*/
void FileSharing::StoredFile::toXml(QXmlStreamWriter *writer) const
{
    writer->writeStartElement(u"stored-file"_s);
    writer->writeDefaultNamespace(ns_qxmpp_file_sharing.toString());
    file.toXml(writer);
    for (const auto &[senderId, sources] : thirdPartySources) {
        writer->writeStartElement(u"third-party-sources"_s);
        writer->writeAttribute(u"sender"_s, senderId);
        for (const auto &source : sources.httpSources()) {
            source.toXml(writer);
        }
        for (const auto &source : sources.encryptedSources()) {
            source.toXml(writer);
        }
        writer->writeEndElement();
    }
    for (const auto &messageId : sourcesMessageIds) {
        writer->writeStartElement(u"sources-message"_s);
        writer->writeAttribute(u"id"_s, messageId);
        writer->writeEndElement();
    }
    writer->writeEndElement();
}

// Whether the system handles files with the extension itself when they are opened, e.g. by following
// a link or running commands, like the extensions browsers rename downloads with (e.g. Chromium).
static bool isShellIntegrated(const QString &filename)
{
    static constexpr std::array extensions = {
        // Windows
        u"lnk", u"local", u"url", u"scf", u"library-ms", u"search-ms", u"searchconnector-ms",
        u"settingcontent-ms", u"appref-ms", u"application", u"website", u"theme", u"themepack",
        u"deskthemepack",
        // Linux, kdelnk is the old name of desktop entries still read by KDE
        u"desktop", u"kdelnk",
        // macOS
        u"fileloc", u"webloc", u"inetloc", u"terminal", u"command", u"tool"
    };
    // configure the directory on Windows
    static constexpr std::array names = { u"desktop.ini", u"autorun.inf" };

    const auto extension = QFileInfo(filename).suffix();
    // a CLSID makes the Windows Explorer handle the file as that object
    if (extension.startsWith(u'{') && extension.endsWith(u'}')) {
        return true;
    }
    auto equals = [](const QString &string) {
        return [&](QStringView value) { return string.compare(value, Qt::CaseInsensitive) == 0; };
    };
    return std::ranges::any_of(extensions, equals(extension)) || std::ranges::any_of(names, equals(filename));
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

/*!
    Returns the name that a received file with \a metadata is stored with by
    QXmppFileSharingManager::downloadFile(), except for a number added if the name is already used.

    The name in the metadata is chosen by the sender. The returned one contains no path, does not
    hide the file, has an extension matching the media type and is not handled by the system
    specially, on any platform. Invisible characters are removed, e.g. those changing the text
    direction, which can make \c exe look like the beginning of the name instead of its extension.

    Applications should show this name before a file is downloaded instead of
    QXmppFileMetadata::filename(), and the name of the stored file afterwards. Otherwise, users may
    open a file of another type than the shown one.

    \since QXmpp 1.18
*/
QString FileSharing::safeFilename(const QXmppFileMetadata &metadata)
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

    QString filename = name + extension;
    if (isShellIntegrated(filename)) {
        filename += u".download"_s;
    }
    return filename;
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

// Incomplete downloads left e.g. after a crash are removed after this time without changes.
constexpr auto PartialFileLifetime = std::chrono::days(7);
// how often an interrupted download that can not be continued is started again
constexpr int MaxDownloadRestarts = 3;
// Each URL of the sources is requested, so their number is limited.
constexpr qsizetype MaxDownloadSources = 8;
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

// Moves a file to a name not used yet in the directory. Returns the path.
static std::optional<QString> moveToUniqueName(const QString &filePath, const QDir &directory, const QString &filename)
{
    const auto suffix = QFileInfo(filename).suffix();
    const auto extension = suffix.isEmpty() ? QString() : u'.' + suffix;
    const auto baseName = filename.chopped(extension.size());

    constexpr int MaxAttempts = 10000;
    for (int i = 0; i < MaxAttempts; i++) {
        const auto target = directory.absoluteFilePath(i == 0 ? filename : baseName + u" ("_s + QString::number(i) + u')' + extension);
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
    \inheaderfile QXmppFileSharingManager.h

    \brief A file passed to QXmppFileSharingManager::sendFiles().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::FileToSend::filePath

    The path of the file to upload. With an earlier upload (uploaded), it is only uploaded if the
    earlier upload can not be used, e.g. because it is unencrypted, but the message is encrypted.

    A temporary file must be kept until the file is SendingFile::State::Sent, or as long as the
    application may continue sending it later, e.g. via QXmppFileSharingManager::attachSources().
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

    The ID of the file referenced by the message attaching its sources. If empty, the ID of the file
    share of uploaded is used, which is set for the results of SendingFile::uploaded(), otherwise
    one is generated. The IDs of the files of a message must differ, otherwise sending them fails.

    QXmppFileSharingManager::attachSources() needs the ID of the file in the message sent before.
    SendingFile::id() returns the ID used.
*/

/*!
    \variable QXmpp::FileSharing::FileToSend::filename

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
    \inheaderfile QXmppFileSharingManager.h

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
    sent, except TransferError::Type::DeliveryUnconfirmed: the message may have been delivered then.
    The files are SendingFile::State::Cancelled then if sending has been cancelled, otherwise
    SendingFile::State::Failed with their own error if their upload failed, or with the error of
    result(). If the delivery is unconfirmed, the files that have not been uploaded yet are still
    uploaded before result() is reported, see unconfirmedMessage(). With FilesSent or
    FilesPartiallySent, the message with the files has been sent. In the second case, some files
    have not been sent completely: SendingFile::state() and SendingFile::error() of files() tell
    which files and why, see QXmpp::FileSharing::FilesPartiallySent.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::Sending::State

    \value Uploading The files are being uploaded. With SendMode::AttachSources, the message may
    have been sent already, see sentMessage().
    \value Sending The messages are being sent.
    \value Sent The message and the sources of all files have been sent, see result().
    \value PartiallySent The message has been sent, but some files have not been sent completely,
    see QXmpp::FileSharing::FilesPartiallySent and files().
    \value Cancelled Sending has been cancelled before the message has been sent. Nothing has been
    sent.
    \value Failed Uploading or sending the message failed, see result(). Nothing has been sent,
    except for TransferError::Type::DeliveryUnconfirmed: the message may have been delivered then,
    see unconfirmedMessage().
*/

/*!
    \class QXmpp::FileSharing::SendingFile
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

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
    \struct QXmpp::FileSharing::FilesSent
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief The message and the sources of all files have been sent by QXmpp::FileSharing::Sending.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::FilesSent::message

    The message containing the files, empty for QXmppFileSharingManager::attachSources().
*/

/*!
    \struct QXmpp::FileSharing::FilesPartiallySent
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief The message has been sent by QXmpp::FileSharing::Sending, but some files have not been
    sent completely.

    With SendMode::AttachSources and QXmppFileSharingManager::attachSources(), the sources of some
    files are missing, because uploading them or sending them failed or has been cancelled after the
    message had been sent. Their sources can be attached later via
    QXmppFileSharingManager::attachSources(), without uploading them again if
    SendingFile::uploaded() is set.

    With SendMode::UploadFirst, the message contains the sources of all files, but an additional
    message failed: one with the URL of a file for clients without stateless file sharing, or one
    with the file for recipients of an encryption protecting only the body. Such files have the
    state SendingFile::State::Sent, since clients supporting stateless file sharing got them, and
    SendingFile::error() tells why the additional message failed.

    The files whose SendingFile::state() is not SendingFile::State::Sent or that have an error are
    affected, see SendingFile::error().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::FilesPartiallySent::message

    The message containing the files, empty for QXmppFileSharingManager::attachSources().
*/

// The ID that messages attached to a message refer to (XEP-0367, Business Rules): the stanza ID
// assigned by the group chat for groupchat messages, otherwise the origin ID or the stanza's ID.
// Empty if a groupchat message has no stanza ID of the group chat.
// Sources of a correction (XEP-0308) are attached to the corrected message, which receivers refer
// to: its ID in other chats. The stanza ID that a group chat assigned to it is unknown here.
static QString attachToId(const QXmppMessage &message)
{
    if (!message.replaceId().isEmpty()) {
        return message.type() == QXmppMessage::GroupChat ? QString() : message.replaceId();
    }
    if (message.type() == QXmppMessage::GroupChat) {
        const auto chatJid = jidBare(message.to());
        if (chatJid.isEmpty()) {
            return {};
        }
        const auto stanzaIds = message.stanzaIds();
        const auto stanzaId = std::ranges::find(stanzaIds, chatJid, &QXmppStanzaId::by);
        return stanzaId == stanzaIds.end() ? QString() : stanzaId->id;
    }
    return message.originId().isEmpty() ? message.id() : message.originId();
}

/*!
    \struct QXmpp::FileSharing::AttachTarget
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief The message that QXmppFileSharingManager::attachSources() attaches the sources of files
    to.

    It is created from the sent message via fromSent(), e.g. via
    QXmpp::FileSharing::Sending::sentMessage(), or via fromMessage(), e.g. for a message whose
    delivery has not been confirmed (QXmpp::FileSharing::Sending::unconfirmedMessage()).
    Applications store its members to continue attaching the sources after a restart.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::AttachTarget::chat
    \brief The JID of the chat, i.e. the recipient of the message or the group chat.

    \c std::nullopt for messages to the own account.
*/

/*!
    \variable QXmpp::FileSharing::AttachTarget::groupChat
    \brief Whether the message has been sent to a group chat (QXmppMessage::GroupChat).
*/

/*!
    \variable QXmpp::FileSharing::AttachTarget::id
    \brief The ID that the sources are attached to (\xep{0367}{Message Attaching}).

    In group chats, it is the stanza ID assigned by the group chat
    (QXmpp::Messages::Sent::archiveId()), which QXmpp::MucManager and QXmppMixManager report once
    the message is reflected. Otherwise, it is the origin ID of the message or, without one, its
    ID.
*/

/*!
    \variable QXmpp::FileSharing::AttachTarget::encryption
    \brief The namespace of the end-to-end encryption of the message, empty if it has not been
    encrypted.

    The sources are attached with the same encryption, so keys of encrypted files are never sent
    unencrypted and the recipients accept the sources. It must be set, also for messages that have
    not been encrypted, since leaving it out by mistake would send the keys unencrypted.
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
    assigned a stanza ID to the message. It is also empty for corrections in group chats
    (QXmppMessage::replaceId()), since the sources are attached to the corrected message: use
    fromMessage() with the stanza ID of the corrected message for them.
*/
FileSharing::AttachTarget FileSharing::AttachTarget::fromSent(const Messages::Sent &sent)
{
    const auto &message = sent.message();
    // the stanza ID of a correction is not the one of the corrected message
    const bool correction = !message.replaceId().isEmpty();
    return fromMessage(message, sent.encryption(), correction ? std::nullopt : sent.archiveId());
}

/*!
    Returns the target for attaching the sources of the files of \a message, which has been sent
    by this client with \a encryption, the namespace of its end-to-end encryption or empty if it
    has not been encrypted.

    In group chats, the sources are attached to \a archiveId, the stanza ID that the group chat has
    assigned to the message, e.g. found once the message has been received from the archive
    (\xep{0313}{Message Archive Management}). Without it, the stanza ID of the group chat in
    \a message is used and QXmpp::FileSharing::AttachTarget::id is empty if there is none.

    The sources of a correction (QXmppMessage::replaceId(), \xep{0308}{Last Message Correction})
    are attached to the corrected message, since receivers refer to it. In group chats,
    \a archiveId must be the stanza ID of the corrected message then.

    It can be used for a message whose delivery has not been confirmed
    (QXmpp::FileSharing::Sending::unconfirmedMessage()) once it turns out to have been delivered.

    \since QXmpp 1.18
*/
FileSharing::AttachTarget FileSharing::AttachTarget::fromMessage(const QXmppMessage &message, const QString &encryption, const std::optional<QXmppStanzaId> &archiveId)
{
    const bool groupChat = message.type() == QXmppMessage::GroupChat;
    const auto id = groupChat && archiveId ? archiveId->id : attachToId(message);
    return { Jid::fromString(message.to()), groupChat, id, encryption, message.sharedFiles() };
}

/*!
    \typealias QXmpp::FileSharing::Sending::Result

    Contains QXmpp::FileSharing::FilesSent, QXmpp::FileSharing::FilesPartiallySent, QXmpp::Cancelled or
    QXmpp::FileSharing::TransferError. Cancelled and errors mean that nothing has been sent, except
    QXmpp::FileSharing::TransferError::Type::DeliveryUnconfirmed. Errors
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
    QXmppFileSharingManager::attachSources() after a restart.
*/
QString FileSharing::SendingFile::id() const
{
    return d->id;
}

/*! Returns the state of the file. */
QBindable<FileSharing::SendingFile::State> FileSharing::SendingFile::state() const
{
    return &std::as_const(d->state);
}

/*!
    Returns why the file could not be uploaded or its sources could not be sent, if its state is
    State::Failed.

    With SendMode::UploadFirst, it is also set for a file with the state State::Sent if only the
    additional message with its URL for clients without stateless file sharing failed, see
    QXmpp::FileSharing::FilesPartiallySent.

    If sending failed before the message had been sent, all files that have not failed themselves
    have the error of Sending::result(). Files that have been uploaded still have uploaded() set.

    It is set before the state changes, so it can be read by notifiers of state().
*/
std::optional<FileSharing::TransferError> FileSharing::SendingFile::error() const
{
    return d->error;
}

/*! Returns the number of bytes that have been uploaded. */
QBindable<quint64> FileSharing::SendingFile::bytesTransferred() const
{
    return &std::as_const(d->bytesTransferred);
}

/*!
    Returns the number of bytes to be uploaded.

    It may change while uploading, e.g. because of the encryption of the file. It is 0 for the result
    of an earlier upload that is not uploaded again.
*/
QBindable<quint64> FileSharing::SendingFile::bytesTotal() const
{
    return &std::as_const(d->bytesTotal);
}

/*!
    Returns the result of the upload, set once the file has been uploaded.

    Applications can store it and pass it to QXmppFileSharingManager::sendFiles() for sending
    the file again without uploading it again, e.g. after the message could not be sent. The
    file share contains the ID referenced by additional messages with sources of the file.
*/
QBindable<std::optional<FileSharing::Uploaded>> FileSharing::SendingFile::uploaded() const
{
    return &std::as_const(d->uploaded);
}

/*!
    Returns the ID of the message that attached the sources of the file to the message containing
    it (\xep{0367}{Message Attaching}), as used for retracting it (\xep{0424}{Message Retraction}):
    the stanza ID assigned by the group chat in group chats, otherwise its origin ID.

    It is set before the state changes to State::Sent, also if the delivery of the message has not
    been confirmed in other chats than group chats. It is empty if no such message has been sent,
    e.g. the sources are contained in the message, or if the group chat has not reported the stanza
    ID. Applications store it in QXmpp::FileSharing::StoredFile::sourcesMessageIds for retracting
    the message together with the one containing the file.
*/
QString FileSharing::SendingFile::sourcesMessageId() const
{
    return d->sourcesMessageId;
}

/*!
    Cancels uploading and sending this file, the other files are still sent.

    If the message has not been sent yet, the file is not contained in it. Otherwise, the message
    contains the file, but its sources are not sent and the result is
    QXmpp::FileSharing::FilesPartiallySent. Applications may then correct the message.

    Returns \c false if nothing has been cancelled, because the sources of the file are already
    being sent or sending has finished. Without a text in the message, the last file that would be
    contained in the message can not be cancelled, Sending::cancel() cancels sending the message
    then.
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
    return &std::as_const(d->state);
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
    QXmpp::FileSharing::FilesPartiallySent.

    Returns \c false if nothing has been cancelled, because the messages are already being sent or
    sending has finished. The result then tells what has been sent. Messages that have already been
    passed to QXmppClient::sendMessage() are still sent.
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
    been sent: for QXmppFileSharingManager::attachSources(), which sends no such message, or if
    sending failed or has been cancelled, see result(). It is also reported if the delivery has not
    been confirmed, see unconfirmedMessage().
*/
QXmppTask<std::optional<Messages::Sent>> FileSharing::Sending::sentMessage() const
{
    return d->sentMessage.task();
}

/*!
    Returns the message containing the files if it has been sent but its delivery has not been
    confirmed (TransferError::Type::DeliveryUnconfirmed), e.g. because a group chat did not reflect
    it in time.

    It is available once sentMessage() has reported \c std::nullopt. With SendMode::AttachSources,
    the remaining files are still uploaded then and result() reports the error afterwards. The
    uploaded files are available via SendingFile::uploaded(). Their sources are attached to the
    message, except in group chats, since the stanza ID assigned by the group chat is unknown.
    Applications can attach them via QXmppFileSharingManager::attachSources() if the message turns
    out to have been delivered, e.g. once it is received from the archive, using its stanza ID
    (QXmpp::FileSharing::AttachTarget::fromMessage()).
*/
std::optional<QXmppMessage> FileSharing::Sending::unconfirmedMessage() const
{
    return d->unconfirmed ? d->preparedMessage : std::nullopt;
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
    // XEP-0363, 4. Requesting a slot: e.g. spaces and non-ASCII characters must be percent-encoded
    const auto encodedUrl = url.toString(QUrl::FullyEncoded);
    message.setBody(encodedUrl);

    QXmppOutOfBandUrl outOfBandUrl;
    outOfBandUrl.setUrl(encodedUrl);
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

// Creates a message attaching the sources of a file to the message containing it (XEP-0447), with
// a fallback for clients not supporting stateless file sharing if the file has a URL.
static QXmppMessage createAttachment(const AttachReference &reference, const QXmppFileShare &fileShare, bool fallbacksEnabled)
{
    QXmppFileSourcesAttachment sources;
    sources.setId(fileShare.id());
    sources.setHttpSources(fileShare.httpSources());
    sources.setEncryptedSources(fileShare.encryptedSources());

    QXmppMessage attachment;
    attachment.setTo(reference.to);
    // XEP-0280, 6.1 Recommended Rules: messages of type "normal" without a body are not copied to
    // the other clients of the user, so they would not get the sources.
    attachment.setType(reference.groupChat ? QXmppMessage::GroupChat : QXmppMessage::Chat);
    setReflectionIds(attachment);
    attachment.setAttachId(reference.id);
    attachment.setFileSourcesAttachments({ sources });
    if (const auto url = fallbacksEnabled ? fallbackUrl(fileShare) : std::nullopt) {
        setFallbackBody(attachment, *url, fileShare.metadata().description());
    } else {
        attachment.addHint(QXmppMessage::Store);
    }
    return attachment;
}

static bool hasAesGcmUrl(const QXmppFileShare &fileShare)
{
    const auto sources = fileShare.encryptedSources();
    return std::ranges::any_of(sources, [](const auto &source) { return OmemoMediaSharing::aesGcmUrl(source).has_value(); });
}

// Checks that the keys of encrypted files are not sent in the clear and that files are not
// uploaded unencrypted for an encrypted message.
// Encrypted files may be sent in unencrypted messages: the server would get the file anyway if it
// was uploaded again without encryption.
static std::optional<QXmppError> checkEncryption(const QXmppFileShare &fileShare, bool encrypted)
{
    if (encrypted && !fileShare.httpSources().isEmpty()) {
        return makeTransferError(u"The file has been uploaded unencrypted, but the message is encrypted"_s, FileSharing::TransferError::Type::UnencryptedUpload);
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
    \brief The files shared by the message, each with the data of its thumbnails sent in the
    message (\xep{0231}{Bits of Binary}).

    They can be stored as they are, sources attached later are added via
    QXmpp::FileSharing::StoredFile::addSources().
*/

/*!
    \variable QXmpp::FileSharing::ReceivedFiles::bodyIsUrl
    \brief Whether the body only contains the URL of a file sent via \xep{0066}{Out of Band Data}
    or \xep{0454}{OMEMO Media Sharing}, so it is no text to be shown.

    A fallback body of \xep{0447}{Stateless file sharing} is removed from text instead.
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
    (QXmppMessage::sharedFiles()). Otherwise, the HTTPS URLs of \xep{0066}{Out of Band Data} are
    returned as files, unless the sender supports stateless file sharing and shares them in another
    message. Applications should therefore use this function instead of
    QXmppMessage::sharedFiles(), and show QXmpp::FileSharing::ReceivedFiles::text instead of the
    body.

    \a encryption is how the message has been encrypted end-to-end (the
    QXmpp::E2ee::ContentEncryption of QXmpp::Messages::Context::e2eeMetadata()), or
    \c std::nullopt if it has not been encrypted, e.g. stored by the application. Next to an
    encryption protecting only the body (QXmpp::E2ee::ContentEncryption::BodyOnly, e.g. OMEMO 0),
    only an \xep{0066}{Out of Band Data} URL that is also the whole body is used, as the elements
    in the clear are not authenticated.

    For an encryption of only the body (e.g. OMEMO 0), a body consisting only of an \c aesgcm://
    URL and optionally a thumbnail (\xep{0454}{OMEMO Media Sharing}) is returned as encrypted file
    with the thumbnail as data URI, see QXmppFileShare::thumbnailData().

    The message itself is not changed. It must not be called for messages that are encrypted but
    could not be decrypted (e.g. QXmpp::Messages::DecryptionState::Failed): their elements may have
    been added by anyone on the path, e.g. the server.

    \since QXmpp 1.18
*/
FileSharing::ReceivedFiles FileSharing::receivedFiles(const QXmppMessage &message, std::optional<E2ee::ContentEncryption> encryption)
{
    const bool bodyOnlyEncrypted = encryption == E2ee::ContentEncryption::BodyOnly;
    auto received = receivedFileShares(message, bodyOnlyEncrypted);
    if (!received.bodyIsUrl) {
        // Fallback markers in the clear next to a body-only encryption are not authenticated, they
        // could hide the text.
        received.text = bodyOnlyEncrypted ? message.body() : message.readFallbackRemovedText(QXmppFallback::Body, { ns_sfs.toString() });
    }
    if (!bodyOnlyEncrypted) {
        received.attachedSources = message.fileSourcesAttachments();
        // Dino sends the URL as body without marking it as fallback
        const QUrl url(received.text.trimmed());
        if (std::ranges::any_of(received.attachedSources, [&](const QXmppFileSourcesAttachment &attachment) {
                return contains(attachment.httpSources(), url, &QXmppHttpFileSource::url);
            })) {
            received.text.clear();
        }
    }
    return received;
}

// The file with the data of its thumbnails contained in the message (XEP-0231).
static FileSharing::StoredFile receivedFile(QXmppFileShare &&fileShare, const QXmppBitsOfBinaryDataList &dataBlobs = {})
{
    QXmppBitsOfBinaryDataList fileBlobs;
    const auto thumbnails = fileShare.metadata().thumbnails();
    for (const auto &thumbnail : thumbnails) {
        const auto cid = QXmppBitsOfBinaryContentId::fromCidUrl(thumbnail.uri());
        if (!cid.isValid() || fileBlobs.find(cid)) {
            continue;
        }
        if (auto data = dataBlobs.find(cid)) {
            fileBlobs.append(std::move(*data));
        }
    }
    return { { std::move(fileShare), std::move(fileBlobs) }, {} };
}

// The files of a received message, see FileSharing::receivedFiles().
static FileSharing::ReceivedFiles receivedFileShares(const QXmppMessage &message, bool bodyOnlyEncrypted)
{
    // Elements in the clear next to a body-only encryption are not authenticated, only a URL in
    // the body is.
    if (bodyOnlyEncrypted) {
        // XEP-0454: OMEMO Media Sharing
        if (auto fileShare = OmemoMediaSharing::parseBody(message.body())) {
            return { { receivedFile(std::move(*fileShare)) }, true };
        }
    } else {
        if (auto fileShares = message.sharedFiles(); !fileShares.isEmpty()) {
            const auto dataBlobs = message.bitsOfBinaryData();
            QList<FileSharing::StoredFile> files;
            for (auto &fileShare : fileShares) {
                files.append(receivedFile(std::move(fileShare), dataBlobs));
            }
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

    QList<FileSharing::StoredFile> files;
    for (const auto &outOfBandUrl : outOfBandUrls) {
        const QUrl url(outOfBandUrl.url());
        // only URLs protected by TLS, a URL without it can be changed by anybody on the way
        if (!url.isValid() || !isHttpsUrl(url)) {
            continue;
        }
        if (bodyOnlyEncrypted && body != outOfBandUrl.url()) {
            continue;
        }

        QXmppFileMetadata metadata;
        if (const auto filename = url.fileName(); !filename.isEmpty()) {
            metadata.setFilename(filename);
            if (const auto mimeTypes = QMimeDatabase().mimeTypesForFileName(filename); !mimeTypes.isEmpty()) {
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
        files.append(receivedFile(std::move(file)));
    }
    if (files.isEmpty()) {
        return {};
    }

    const bool bodyIsUrl = outOfBandUrls.size() == 1 && body == outOfBandUrls.constFirst().url();
    return { std::move(files), bodyIsUrl };
}

/*!
    Returns the files of the received message of \a context (QXmpp::Messages::Context::message()).

    Unlike receivedFiles(const QXmppMessage &, std::optional<QXmpp::E2ee::ContentEncryption>), it
    checks the encryption of the message itself: messages that are encrypted but have not been
    decrypted have no files and no text, also those sent by this device
    (QXmpp::Messages::DecryptionState::SentByThisDevice), since the elements in the clear may have
    been added by the server, and those with QXmpp::Messages::DecryptionState::AlreadyDecrypted.
    The application takes the files of such messages from its stored copy, e.g. of the sent
    message. For an encryption protecting only the body
    (QXmpp::E2ee::ContentEncryption::BodyOnly), only a URL that is the whole body is used.

    \since QXmpp 1.18
*/
FileSharing::ReceivedFiles FileSharing::receivedFiles(const Messages::Context &context)
{
    using enum Messages::DecryptionState;
    const auto state = context.decryptionState();
    if (state != NotEncrypted && state != Decrypted) {
        return {};
    }
    const auto &e2eeMetadata = context.e2eeMetadata();
    return receivedFiles(context.message(), e2eeMetadata ? std::optional(e2eeMetadata->contentEncryption()) : std::nullopt);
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
        later(context, [weakThis = weak_from_this()] {
            if (auto self = weakThis.lock()) {
                self->scheduled = false;
                if (std::exchange(self->waiting, false)) {
                    std::exchange(self->promise, {}).finish();
                }
            }
        });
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

namespace {

// Files uploaded within this time are sent with their sources in the message.
constexpr auto ShortUploadDuration = 2s;
// The duration of the uploads is estimated after having measured their progress for this time.
constexpr auto MeasuringDuration = 250ms;

}  // namespace

// Uploads, downloads and sends files, with access to the private data of the files.
class QXmppFileSharingManagerPrivate
{
public:
    explicit QXmppFileSharingManagerPrivate(QXmppFileSharingManager *q)
        : q(q)
    {
    }

    static QXmppFileSharingManagerPrivate &get(QXmppFileSharingManager &manager) { return *manager.d; }

    QXmppFileSharingManager *q;
    bool fallbacksEnabled = true;
    FileSharing::UploadFilename uploadFilename = FileSharing::UploadFilename::RandomWithExtension;
    // XEP-0454 thumbnails break the parsing of aesgcm:// URLs of many clients
    bool omemoMediaSharingThumbnailsEnabled = false;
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

    // The state of a file while sending it, by its index in the files of the sending.
    struct FileProgress {
        // cancelled before the message has been sent, which does not contain it
        bool removed = false;
        // its sources are contained in the message, so attaching them is only a fallback
        bool inMessage = false;
        // its sources do not need to be attached (anymore)
        bool handled = false;
        // attached only for recipients of an encryption protecting only the body
        bool attachedForBodyOnly = false;
        // the message attaching the sources and its entry of bodyOnlyInfos
        std::optional<QXmppTask<Result<Messages::Sent>>> attachment;
        std::optional<BodyOnlyInfos::iterator> attachmentInfo;
        // the ID of the message attaching the sources if known before sending it, i.e. not in group
        // chats
        QString attachmentId;
    };

    void prepareBodyOnly(Messages::BodyOnlyMessage &bodyOnly);
    // deprecated, replaced by the GenerateMetadata hook
    MetadataGenerator metadataGenerator;
    QXmppTask<void> runMetadataGenerator(FileSharing::MetadataRequest &request);
    std::chrono::milliseconds metadataTimeout = MetadataTimeout;
    // Uploads at the same time, e.g. so that the slots of HTTP File Upload don't expire while
    // waiting for other uploads and the bandwidth is shared by fewer files.
    std::shared_ptr<JobQueue> uploadQueue;
    // Generating the metadata, e.g. decoding videos for thumbnails, takes much memory and time.
    std::shared_ptr<JobQueue> metadataQueue;
    // Each download has an open file, e.g. a message with hundreds of files must not use up the
    // file descriptors.
    std::shared_ptr<JobQueue> downloadQueue;
    // unfinished sendings, uploads and downloads with a function finishing them, called when the
    // manager is destroyed
    std::vector<std::pair<std::weak_ptr<void>, std::function<void()>>> transfers;
    std::unordered_map<std::type_index, std::shared_ptr<QXmppFileSharingProvider>> providers;

    using Sending = FileSharing::Sending;

    std::shared_ptr<QXmppFileSharingProvider> uploadProvider(bool encrypted) const;
    // Options of uploading a file for sending it.
    struct StartUploadOptions {
        std::optional<QString> filename;
        // the metadata of the file in a message sent before, which the file must still match
        std::optional<QXmppFileMetadata> sentMetadata;
        // instead of the one of the manager
        std::optional<FileSharing::UploadFilename> uploadFilename;
    };
    std::shared_ptr<UploadJob> createUpload(std::shared_ptr<QXmppFileSharingProvider> provider, const QString &filePath, const std::optional<QString> &description, const StartUploadOptions &options = {});
    void warning(const QString &message) { q->warning(message); }
    QXmpp::Hooks hooks() const { return q->hooks(); }
    std::shared_ptr<DownloadJob> startDownload(const QXmppFileShare &fileShare, std::unique_ptr<QIODevice> output, std::optional<quint64> maxSize = {}, std::optional<quint64> maxSizeIfUnknown = {});
    void queueDownload(const std::shared_ptr<FileSharing::Download::Data> &data, const FileSharing::StoredFile &file, const FileSharing::DownloadOptions &options);
    static void addFileSource(QXmppFileShare &fileShare, const std::any &source) { fileShare.addSource(source); }
    // Registers a transfer that is finished via finish when the manager is destroyed.
    void addTransfer(std::weak_ptr<void> data, std::function<void()> finish)
    {
        std::erase_if(transfers, [](const auto &transfer) { return transfer.first.expired(); });
        transfers.emplace_back(std::move(data), std::move(finish));
    }
    void tryNextSource(std::shared_ptr<FileSharing::Download::Data> data, QXmppFileShare fileShare, QList<std::any> sources, std::optional<QXmppError> error);
    void downloadFromSource(std::shared_ptr<FileSharing::Download::Data> data, QXmppFileShare fileShare, QList<std::any> sources, std::optional<QXmppError> error);
    void fetchSize(QNetworkAccessManager *manager, const QUrl &url, bool rejectLocalNetwork, std::function<void(std::variant<quint64, QXmppError>)> onFinished);
    // The provider registered for QXmppHttpFileSource, if it is the built-in one. Its network access
    // manager is used for fetching sizes and for resolving hosts.
    std::shared_ptr<QXmppHttpFileSharingProvider> httpProvider;
    QNetworkAccessManager *httpNetworkManager() const { return httpProvider ? httpProvider->networkAccessManager() : nullptr; }
    // Sends the files in message, or attaches them to the message of sentReference.
    Sending startSending(QXmppMessage &&message, QList<FileSharing::FileToSend> &&files, QXmppSendStanzaParams &&params, const FileSharing::SendOptions &options, std::optional<AttachReference> sentReference = {}, const QList<QXmppFileShare> &sentFiles = {});
    // The manager may be used without a client, e.g. for downloads only.
    bool isServerInLocalNetwork() const { return q->client() && q->client()->d->isServerInLocalNetwork(); }
    QXmppTask<bool> assignsStanzaIds(const QString &chatJid);
    QXmppTask<std::variant<QString, FileSharing::TransferError>> selectEncryption(QXmppMessage message, QXmppSendStanzaParams params);
    std::optional<Sending::Result> startUploads(const Sending::Data &sending, bool encrypted);
    QXmppTask<void> sendFilesTask(std::shared_ptr<Sending::Data> sending, QXmppMessage message, QXmppSendStanzaParams params, FileSharing::SendOptions options, std::optional<AttachReference> reference);

    using SendingFile = FileSharing::SendingFile;
    using SendingFiles = QList<SendingFile>;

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
            UploadJob::Result(file.d->upload->result()));
    }

    // Updates the files with the progress and the results of their uploads.
    static void watchUploads(QObject *context, const SendingFiles &files, const std::shared_ptr<SendingEvents> &events)
    {
        for (const auto &file : files) {
            auto *job = file.d->upload.get();
            if (!job) {
                continue;
            }
            // The job is held by the file, so the handlers do not hold the file.
            std::weak_ptr<SendingFile::Data> weakFile = file.d;
            auto updateProgress = [context = QPointer(context), weakFile, events, job] {
                if (!context) {
                    return;
                }
                if (auto file = weakFile.lock(); file && job->bytesTotal > 0) {
                    file->bytesTransferred = job->bytesSent;
                    file->bytesTotal = job->bytesTotal;
                }
                events->notifyProgress();
            };
            // progress may have been reported while starting the upload
            updateProgress();
            auto markUploading = [weakFile] {
                if (auto file = weakFile.lock(); file && file->state.value() == SendingFile::State::Queued) {
                    file->state = SendingFile::State::Uploading;
                }
            };
            if (job->isStarted()) {
                markUploading();
            } else {
                job->startedHandlers.push_back(markUploading);
            }
            job->progressHandlers.push_back(updateProgress);
            auto finishUpload = [context = QPointer(context), weakFile, events, job] {
                if (!context) {
                    return;
                }
                if (auto file = weakFile.lock()) {
                    auto result = job->result();
                    file->bytesTransferred = job->bytesSent;
                    file->bytesTotal = job->bytesTotal;
                    if (auto *fileResult = std::get_if<FileSharing::Uploaded>(&result)) {
                        fileResult->fileShare.setId(file->id);
                        fileResult->fileShare.setDisposition(file->disposition);
                        file->uploaded = std::move(*fileResult);
                        if (!file->cancelled) {
                            file->state = SendingFile::State::Uploaded;
                        }
                    } else if (auto *error = std::get_if<QXmppError>(&result)) {
                        file->finish(SendingFile::State::Failed, withTransferError(std::move(*error)));
                    } else {
                        file->finish(SendingFile::State::Cancelled);
                    }
                }
                events->notify();
            };
            if (job->isFinished()) {
                finishUpload();
            } else {
                job->finishedHandlers.push_back(finishUpload);
                if (!job->isMetadataReady()) {
                    job->metadataReadyHandlers.push_back([events] { events->notify(); });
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
    // the file (XEP-0447). Marks the files whose sources do not need to be attached as handled.
    static QXmppMessage createFileMessage(const QXmppMessage &message, const SendingFiles &allFiles, bool fallbacksEnabled, std::span<FileProgress> progress)
    {
        // Cancelled files are not contained in the message.
        SendingFiles files;
        std::vector<size_t> indexes;
        for (size_t i = 0; i < size_t(allFiles.size()); i++) {
            if (allFiles.at(i).d->cancelled) {
                progress[i].handled = true;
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
            fileShare.setMetadata(file.d->upload->metadata);
            return fileShare;
        });
        QXmppBitsOfBinaryDataList dataBlobs;
        for (const auto &file : files) {
            const auto &uploaded = file.d->uploaded.value();
            dataBlobs.append(uploaded ? uploaded->dataBlobs : file.d->upload->dataBlobs);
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
            progress[indexes.at(size_t(i))].handled = !url || urlInBody;
        }
        addFiles(fileMessage, fileShares, dataBlobs);
        return fileMessage;
    }

    // Marks the files only attached for recipients of an encryption protecting only the body, whose
    // body can contain the URL of one file without any text. Returns whether the body is used by the
    // text or the URL of a file.
    static bool markAttachedForBodyOnly(const SendingFiles &files, std::span<FileProgress> progress, bool hasText)
    {
        bool bodyUsed = hasText;
        for (size_t i = 0; i < progress.size(); i++) {
            const auto &uploaded = files.at(i).d->uploaded.value();
            if (uploaded && !progress[i].removed && hasAesGcmUrl(uploaded->fileShare)) {
                // without a text, the first file is the body
                progress[i].attachedForBodyOnly = bodyUsed;
                bodyUsed = true;
            }
        }
        return bodyUsed;
    }

    // Checks the files before uploading them.
    static std::optional<Sending::Result> validateFiles(const SendingFiles &files, const std::optional<AttachReference> &reference)
    {
        if (reference && reference->id.isEmpty()) {
            return toMessageTransferError(QXmppError { u"The message to attach the files to has no ID, or no stanza ID of the group chat"_s, {} });
        }
        if (reference && std::ranges::any_of(files, [](const auto &file) { return file.d->id.isEmpty(); })) {
            return toTransferError(QXmppError { u"The files to attach have no IDs"_s, {} });
        }
        // XEP-0447, 4.2 Multiple files: the IDs must differ, so the sources can be attached
        if (std::ranges::any_of(files, [&](const auto &file) {
                return std::ranges::count(files, file.d->id, [](const auto &other) { return other.d->id; }) > 1;
            })) {
            return toTransferError(QXmppError { u"The files have the same ID"_s, {} });
        }
        return {};
    }

    // Resets the files of an earlier upload that can not be sent with the encryption of the message,
    // so they are uploaded again with it.
    static std::optional<Sending::Result> resetMismatchedUploads(const SendingFiles &files, bool encrypted)
    {
        for (const auto &file : files) {
            if (const auto &uploaded = file.d->uploaded.value()) {
                if (auto error = checkEncryption(uploaded->fileShare, encrypted)) {
                    if (file.d->filePath.isEmpty()) {
                        return toTransferError(std::move(*error));
                    }
                    file.d->uploaded = std::nullopt;
                    file.d->state = SendingFile::State::Queued;
                    file.d->bytesTotal = fileSizeOrZero(file.d->filePath);
                }
            }
        }
        return {};
    }

    // The result if a file could not be uploaded before the message has been sent, which is then not
    // sent.
    static std::optional<Sending::Result> uploadFailure(const Sending::Data &sending)
    {
        // A cancelled upload may have failed while it was being aborted.
        if (sending.cancelled) {
            return Cancelled();
        }
        if (auto failed = std::ranges::find_if(sending.files, isFailed); failed != sending.files.end()) {
            return failure(*failed);
        }
        return {};
    }

    // Finishes a sending when the manager is destroyed.
    static void finishOnManagerDestroyed(Sending::Data &sending, bool attachToSentMessage)
    {
        if (sending.finished) {
            return;
        }
        auto unconfirmed = makeTransferError(u"The manager has been destroyed before the delivery of the message was confirmed"_s, FileSharing::TransferError::Type::DeliveryUnconfirmed);
        if (const auto *sentMessage = sending.sentMessage.get(); sentMessage && *sentMessage) {
            // only the sources of some files are missing
            for (const auto &file : std::as_const(sending.files)) {
                if (file.d->sourcesSending) {
                    file.d->finish(SendingFile::State::Failed, QXmppError(unconfirmed));
                } else {
                    file.d->finish(SendingFile::State::Cancelled);
                }
            }
            sending.finish(FileSharing::FilesPartiallySent { *sentMessage });
        } else if (sending.state.value() == Sending::State::Sending || (sending.messageStarted && !attachToSentMessage)) {
            sending.unconfirmed = sending.preparedMessage.has_value();
            sending.finish(std::move(unconfirmed));
        } else {
            sending.finish(Cancelled());
        }
    }

    // The result once all files have been sent, or could not be.
    static Sending::Result finalResult(Sending::Data &sending, std::span<const FileProgress> progress, bool attachToSentMessage)
    {
        const auto &files = sending.files;
        auto isSent = [](const SendingFile &file) { return file.d->state.value() == SendingFile::State::Sent; };
        if (attachToSentMessage && std::ranges::none_of(files, isSent)) {
            // nothing has been sent by attachSources()
            if (auto failed = std::ranges::find_if(files, [](const SendingFile &file) { return file.d->error.has_value(); });
                failed != files.end()) {
                return *failed->d->error;
            }
            return Cancelled();
        }
        std::optional<Messages::Sent> sentMessage;
        if (!attachToSentMessage) {
            sentMessage = *sending.sentMessage.get();
        }
        bool complete = true;
        for (size_t i = 0; i < progress.size(); i++) {
            complete = complete && (progress[i].removed || (isSent(files.at(i)) && !files.at(i).d->error));
        }
        if (complete) {
            return FileSharing::FilesSent { std::move(sentMessage) };
        }
        return FileSharing::FilesPartiallySent { std::move(sentMessage) };
    }
};

/*!
    \class QXmppFileSharingProvider
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingProvider.h

    \brief Base class for Stateless File Sharing providers.

    A provider defines the way that files can be uploaded and downloaded.

    To use it, implement all the pure virtual functions, and add a using
    declaration for the type of source you want to handle.
    \code
    using SourceType = QXmppHttpFileSource;
    \endcode

    An example is the QXmppHttpFileSharingProvider, which uses HTTP File Upload.

    The file name in the metadata passed to uploadFile() is the name for the upload, see
    QXmpp::FileSharing::UploadFilename. By default, it is random with the extension of the file,
    not the name of the file.

    The manager relies on the following behavior:
    \list
    \li The result is reported exactly once, also after cancelling the transfer. Otherwise, the
    transfer never finishes and blocks others waiting for it. It may already be reported before
    uploadFile() or downloadFile() return, which can return \c nullptr then.
    \li The device passed to downloadFile() is closed before the result is reported.
    \li Progress is reported with a total of 0 if the size is unknown. The total should be
    reported before data is received, so files that are too large are not downloaded.
    \li The callbacks are called in the thread of the client. The provider may outlive the
    manager.
    \li The details of errors (QXmppError::error) are a QNetworkReply::NetworkError, a
    QXmpp::HttpUpload::Error, a QXmppStanza::Error, a QXmpp::SendError, a QXmpp::TimeoutError, a
    QFileDevice::FileError or a QXmpp::FileSharing::TransferError. They determine the
    QXmpp::FileSharing::TransferError::Type, all others are
    QXmpp::FileSharing::TransferError::Type::Other.
    \endlist

    Only the source types QXmppHttpFileSource and QXmppEncryptedFileSource are supported, since
    QXmppFileShare can not contain others.

    \since QXmpp 1.5
*/

/*!
    \class QXmppFileSharingManager
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h
    \ingroup qxmpp-managers

    Uploads files and sends them in messages, and downloads received files
    (\xep{0447}{Stateless file sharing}, \xep{0448}{Encryption for stateless file sharing},
    \xep{0454}{OMEMO Media Sharing}).

    \section1 Setup

    The manager uploads and downloads files via providers, one per type of file source. The usual
    setup uploads files via \xep{0363}{HTTP File Upload} and encrypts them for end-to-end encrypted
    messages:

    \code
    auto *uploadManager = client->addNewExtension<QXmppHttpUploadManager>(networkManager);
    auto *fileSharing = client->addNewExtension<QXmppFileSharingManager>();
    auto httpProvider = std::make_shared<QXmppHttpFileSharingProvider>(uploadManager, networkManager);
    fileSharing->registerProvider(httpProvider);
    fileSharing->registerProvider(std::make_shared<QXmppEncryptedFileSharingProvider>(fileSharing, httpProvider));
    \endcode

    Files sent in end-to-end encrypted messages are uploaded via the provider for
    QXmppEncryptedFileSource, the others via the one for QXmppHttpFileSource. Without a provider,
    transfers fail with QXmpp::FileSharing::TransferError::Type::NoUploadService or
    QXmpp::FileSharing::TransferError::Type::NoSupportedSource.

    The registered providers and the QXmppHttpUploadManager they use must not be removed or
    destroyed while files are transferred, the transfers would not finish then.

    \section1 Sending files

    sendFiles() uploads files and sends them in a message. The text of the message (its body) is
    shown to everyone, e.g. as a caption of the files. QXmpp::FileSharing::FileToSend::description
    describes a single file, e.g. as alternative text, and is shown by few clients.

    \code
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s),
                                      { { .filePath = u"/home/me/beach.jpg"_s },
                                        { .filePath = u"/home/me/sunset.jpg"_s } });
    m_progressNotifier = sending.files().constFirst().bytesTransferred().addNotifier([] { ... });
    sending.result().then(this, [](QXmpp::FileSharing::Sending::Result &&result) { ... });
    \endcode

    The handles QXmpp::FileSharing::Sending, QXmpp::FileSharing::Upload and
    QXmpp::FileSharing::Download provide their state as read-only bindable properties, see
    \l {Reactive Properties}.

    The IDs of the message and of the files are generated if they are not set. Applications that
    want to continue sending after a restart, e.g. attach the sources of files whose upload has
    failed, set them before calling sendFiles() and store them. The sent message is reported by
    QXmpp::FileSharing::Sending::sentMessage().

    For clients without stateless file sharing, the message contains the URL of a single file as
    body. If it contains several files or a text, each file is sent in an additional message with
    its sources attached to the message (QXmppMessage::setFileSourcesAttachments()) and the URL as
    body. Encrypted files have no URL that such clients could use, but see
    \l {Encryptions protecting only the body}. setFallbacksEnabled() disables the fallbacks.

    With QXmpp::FileSharing::SendMode::AttachSources, the message is sent before the files have
    been uploaded, as soon as their metadata has been generated. The sources of the files are
    attached afterwards. Messages sent in the meantime are not held back: applications that want
    the message to keep its place among them can send them after
    QXmpp::FileSharing::Sending::sentMessage() has been reported. The metadata, e.g. the hashes, is
    then already in the sent message, otherwise it is available via
    QXmpp::FileSharing::SendingFile::uploaded() once a file has been uploaded.

    uploadFile() only uploads a file, e.g. for sending it later via sendFiles().

    Handlers of the hook QXmpp::FileSharing::GenerateMetadata add e.g. thumbnails to the files.

    At most three files are uploaded, three downloaded and the metadata of at most two files is
    generated at the same time, the other files wait. A file that is changed while uploading it
    fails with QXmpp::FileSharing::TransferError::Type::FileError, since it would not match its
    size and hashes.

    Sending a message with unencrypted file sources end-to-end encrypted fails with
    QXmpp::SendError::EncryptionError, since the files would not be protected. This applies to all
    messages sent via QXmppClient while the manager is added, except those encrypted via the
    deprecated QXmppE2eeExtension. Encrypted file sources may be sent in unencrypted messages.

    \section1 Group chats

    The additional messages refer to the message with the files (\xep{0367}{Message Attaching}).
    In group chats, they use the stanza ID assigned by the group chat
    (\xep{0359}{Unique and Stable Stanza IDs}), which QXmpp::MucManager and QXmppMixManager report
    once the message has been reflected (QXmpp::Messages::Sent::archiveId()). Files are therefore
    sent with QXmpp::FileSharing::SendMode::UploadFirst to group chats that do not announce
    stanza IDs, an archive or MIX via service discovery, even if
    QXmpp::FileSharing::SendMode::AttachSources is requested. Without the stanza ID, e.g. in group
    chats joined via the deprecated QXmppMucManager, the fallbacks of the files are not sent.

    \section1 Receiving files

    QXmpp::FileSharing::receivedFiles() returns the files of a received message, also those sent
    via \xep{0066}{Out of Band Data} by clients without stateless file sharing, and the text of the
    message to be shown, which does not contain the URLs of the files. It takes the
    QXmpp::Messages::Context of the message, e.g. in a handler of QXmpp::Messages::Received:

    \code
    client->hooks(this).add<QXmpp::Messages::Received>([this](QXmpp::Messages::Context &context) {
        auto received = QXmpp::FileSharing::receivedFiles(context);
        showMessage(context.message(), received.text, received.files);
        return QXmpp::HookResult::Continue;
    });
    \endcode

    Files may be sent without sources, which are attached by a later message
    (QXmpp::FileSharing::ReceivedFiles::attachedSources, \xep{0367}{Message Attaching}). The
    application stores the files (QXmpp::FileSharing::StoredFile, e.g. via
    QXmpp::FileSharing::StoredFile::toXml()) and adds the sources returned by
    QXmpp::FileSharing::acceptedSources() to them.

    downloadFile() downloads a file into a directory, downloadToDevice() into a QIODevice, e.g.
    into memory. The URLs are chosen by the sender. Applications downloading files without a request
    by the user should limit that:

    \code
    auto download = manager->downloadFile(file, directory, { .maxSize = 10 * 1024 * 1024, .requireTls = true });
    \endcode

    \section1 Corrections and retractions

    The sources of files sent in a correction (\xep{0308}{Last Message Correction}) are attached to
    the corrected message, see sendFiles().

    A message with files is retracted (\xep{0424}{Message Retraction}) together with the messages
    that attached sources to its files. Their fallback bodies show the URLs of the files to clients
    without stateless file sharing and servers keep them in their archives. Their IDs, as used for
    retracting them, are reported by QXmpp::FileSharing::SendingFile::sourcesMessageId(). They are
    stored in QXmpp::FileSharing::StoredFile::sourcesMessageIds, also those of other clients of the
    user, which are added via QXmpp::FileSharing::StoredFile::addSources(). Receivers of a
    retraction remove the sources that its sender attached to the files of the retracted message as
    well.

    \section1 Verifying downloads

    The hash of a file is verified while downloading it if it uses one of the algorithms SHA-224,
    SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512, BLAKE2b-256 or BLAKE2b-512. Hashes using SHA-1 or
    MD5 are not verified, since different files with the same such hash can be created. Files with
    only such hashes are handled like files without a hash.

    The authentication tag of files encrypted with AES-GCM (QXmpp::Aes128GcmNoPad and
    QXmpp::Aes256GcmNoPad) is verified as well. Files encrypted with QXmpp::Aes256CbcPkcs7 are only
    downloaded if they have a hash using one of these algorithms, since that encryption does not
    authenticate the data. Without such a hash, sources using HTTP without TLS are ignored.
    QXmpp::FileSharing::Downloaded::integrity tells what has been verified, see
    QXmpp::FileSharing::Integrity.

    \section1 Errors

    Uploads, downloads and sendings report their errors as QXmpp::FileSharing::TransferError,
    contained in the QXmppError of their result. Its type tells what went wrong, its details the
    original error, e.g. a QNetworkReply::NetworkError. With
    QXmpp::FileSharing::TransferError::isTemporary(), applications can decide whether to try again
    later, e.g. once the network is available again. The stage tells whether the transfer of a file
    or sending a message failed.

    A sending that failed has sent nothing, except with
    QXmpp::FileSharing::TransferError::Type::DeliveryUnconfirmed: its message may have been
    delivered then, see QXmpp::FileSharing::Sending::unconfirmedMessage(). Sending it again could
    deliver it twice. Files whose sources could not be attached to a sent message are reported by
    QXmpp::FileSharing::FilesPartiallySent.

    \section1 Interrupted transfers

    Downloads via HTTP are interrupted if no data is received for 20 seconds, uploads if no data is
    sent for 5 minutes, unless a transfer timeout is set on the QNetworkAccessManager
    (QNetworkAccessManager::setTransferTimeout()). The progress of uploads is only reported once the
    data is written into the send buffer of the socket, which can take long on slow connections.
    Transfers are also interrupted as soon as the network changes or is lost, if a
    QNetworkInformation backend has been loaded, e.g. by QXmppNetworkMonitor. Otherwise, they are
    only interrupted by the timeouts.

    Interrupted downloads are continued where they stopped (via HTTP range requests if the server
    supports them), once the network is available again. They fail with
    QXmpp::FileSharing::TransferError::Type::ConnectionFailed after five retries in a row without
    receiving any data (with increasing delays of 1 to 16 seconds), or if the network is not
    available within a minute. If the server does not allow continuing a download (no strong
    validator, RFC 9110), it is started again from the beginning at most three times.
    Interrupted uploads fail with that error right away. Applications can then start them again.

    Transfers do not depend on the connection to the XMPP server, they continue if it is lost.
    Messages are not held back until the client is connected again: sending them fails with
    QXmpp::FileSharing::TransferError::Type::ConnectionFailed, unless the stream is resumed.
    Applications can then send the files again without uploading them another time
    (QXmpp::FileSharing::FileToSend::uploaded), or attach the missing sources via attachSources() if
    the message has already been sent.

    When the manager is destroyed, the transfers that have not finished are finished: uploads and
    downloads are cancelled, sendings report QXmpp::Cancelled,
    QXmpp::FileSharing::TransferError::Type::DeliveryUnconfirmed if their message is being sent, or
    QXmpp::FileSharing::FilesPartiallySent if it has been sent but sources of files are missing.
    Their handles stay valid.

    \section1 Threads

    The manager, the handles returned by it and the requests of the hook
    QXmpp::FileSharing::GenerateMetadata are used in the thread of the client. Handlers that
    generate the metadata in another thread set it in the thread of the client. The functions
    QXmpp::FileSharing::receivedFiles() for a QXmppMessage, QXmpp::FileSharing::acceptedSources(),
    QXmpp::FileSharing::safeFilename() and the functions of the values, e.g.
    QXmpp::FileSharing::StoredFile, can be used in any thread.

    \section1 Encryptions protecting only the body

    Recipients of an encryption protecting only the body of messages (e.g. OMEMO 0) do not receive
    the elements of shared files (\xep{0447}{Stateless file sharing}). For them, the manager
    replaces the body by the \c aesgcm:// URL of a file (\xep{0454}{OMEMO Media Sharing}) via
    QXmpp::Messages::PrepareBodyOnly and removes all shared files, their thumbnails and all attached
    sources, which would be sent in the clear (e.g. keys, names and hashes). This requires an
    encrypted source with QXmpp::Aes256GcmNoPad and an HTTPS URL, see
    QXmppEncryptedFileSharingProvider::setCipher(). Other files are not sent to those recipients,
    so a message containing only such files and no text fails with an encryption error. The URL
    contains a random name with the extension of the file by default, see setUploadFilename(). If
    the fallbacks are disabled via setFallbacksEnabled(), the body is not replaced.

    Such a body can only contain one file and optionally its thumbnail (only JPEG up to 8 KiB, see
    setOmemoMediaSharingThumbnailsEnabled()), but no text. sendFiles() therefore sends additional
    messages with the files to those recipients and keeps a text. With
    QXmpp::FileSharing::SendMode::AttachSources, a message without a text is not sent to them. If it
    can not be sent to any recipient therefore, it is sent after the files have been uploaded.

    For messages with files not sent via sendFiles(), a text is not sent to those recipients if one
    of the files can be sent as \c aesgcm:// URL. If the message contains several files, the one
    whose URL is the body is used, otherwise the first one.

    For received messages encrypted that way, QXmpp::FileSharing::receivedFiles() returns the file
    of a body consisting only of an \c aesgcm:// URL (and optionally a thumbnail). Applications
    must not make other \c aesgcm:// URLs in the text clickable, since they contain the key.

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
        file.setEncryptedSources(attachment.encryptedSources());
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

    // Must not be sent in the clear, even if an application allows the namespaces: keys, but also
    // the metadata of files without sources (e.g. names and hashes) and their thumbnails.
    const auto files = message.sharedFiles();
    auto dataBlobs = message.bitsOfBinaryData();
    for (const auto &file : files) {
        for (const auto &thumbnail : file.metadata().thumbnails()) {
            const auto cid = QXmppBitsOfBinaryContentId::fromCidUrl(thumbnail.uri());
            dataBlobs.removeIf([&](const QXmppBitsOfBinaryData &data) { return cid.isValid() && data.cid() == cid; });
        }
    }
    message.setBitsOfBinaryData(dataBlobs);
    message.setSharedFiles({});
    message.setFileSourcesAttachments({});
}

QXmppFileSharingManager::QXmppFileSharingManager()
    : d(std::make_unique<QXmppFileSharingManagerPrivate>(this))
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

    // the deprecated generator runs first, like before the hook existed
    hooks().add<FileSharing::GenerateMetadata>([this](FileSharing::MetadataRequest &request) { return d->runMetadataGenerator(request); }, HookSequence::First);

    // before handlers of applications, so they can adapt the result
    hooks().add<Messages::PrepareBodyOnly>([this](Messages::BodyOnlyMessage &message) { d->prepareBodyOnly(message); }, HookSequence::Early);

    // XEP-0300: Use of Cryptographic Hash Functions in XMPP, 5. Determining Support
    // The features of BLAKE2b use the names of the 'algo' attribute (blake2b-256), not the
    // registered ones (id-blake2b256), see https://github.com/xsf/xeps/pull/1603.
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << staticString(ns_hashes);
        for (auto algorithm : SecureHashAlgorithms) {
            features << u"urn:xmpp:hash-function-text-names:" + Enums::toString(algorithm);
        }
    });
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
    for (const auto &[data, finish] : std::exchange(d->transfers, {})) {
        if (!data.expired()) {
            finish();
        }
    }
}

/*!
    \typealias QXmppFileSharingManager::MetadataGenerator
    \deprecated [1.18] Use the hook QXmpp::FileSharing::GenerateMetadata.

    Function generating the metadata of a file from a device reading it.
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
FileSharing::UploadFilename QXmppFileSharingManager::uploadFilename() const
{
    return d->uploadFilename;
}

/*!
    Sets which names uploaded files get to \a uploadFilename, by default
    QXmpp::FileSharing::UploadFilename::RandomWithExtension.

    The name is part of the URL of the file, so the server and everybody knowing the URL see it.
    Recipients supporting \xep{0447}{Stateless file sharing} get the original name in the message.
    Other recipients only know the URL, e.g. clients without stateless file sharing and recipients
    of an encryption protecting only the body (e.g. OMEMO 0). Without an extension, their clients
    may not display e.g. images.

    Files already passed to sendFiles() or uploadFile() are not affected.

    \since QXmpp 1.18
*/
void QXmppFileSharingManager::setUploadFilename(FileSharing::UploadFilename uploadFilename)
{
    d->uploadFilename = uploadFilename;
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
    line after the URL. However, several widespread clients do not parse such a body and show it as
    text including the key, or can not download the file. Only small JPEG thumbnails (up to 8 KiB)
    are sent.

    \since QXmpp 1.18
*/
void QXmppFileSharingManager::setOmemoMediaSharingThumbnailsEnabled(bool enabled)
{
    d->omemoMediaSharingThumbnailsEnabled = enabled;
}

/*!
    \deprecated [1.18] Use the hook QXmpp::FileSharing::GenerateMetadata.

    \brief Registers a \a generator that is called when metadata needs to be generated for a file.

    The function is passed a QIODevice, so if you need the path of the file on disk,
    you can dynamically cast it to a QFile and access the fileName.
    When doing that, make sure to check the result,
    as in the future this function might be passed other QIODevices than QFile.
*/
void QXmppFileSharingManager::setMetadataGenerator(MetadataGenerator &&generator)
{
    d->metadataGenerator = std::move(generator);
}

// Runs the deprecated metadata generator as a handler of QXmpp::FileSharing::GenerateMetadata.
QXmppTask<void> QXmppFileSharingManagerPrivate::runMetadataGenerator(FileSharing::MetadataRequest &request)
{
    if (!metadataGenerator) {
        return makeReadyTask();
    }
    auto file = std::make_unique<QFile>(request.filePath());
    // The file fails to be uploaded as well.
    if (!file->open(QIODevice::ReadOnly)) {
        return makeReadyTask();
    }
    // The request is kept until the handlers have finished.
    QXmppPromise<void> promise;
    auto task = promise.task();
    await(metadataGenerator(std::move(file)), q, [&request, promise = std::move(promise)](std::shared_ptr<MetadataGeneratorResult> result) mutable {
        if (result) {
            request.setDimensions(result->dimensions);
            request.setLength(result->length);
            for (const auto &thumbnail : std::as_const(result->thumbnails)) {
                request.addThumbnail(thumbnail.data, thumbnail.mimeType, QSize(int(thumbnail.width), int(thumbnail.height)));
            }
        }
        promise.finish();
    });
    return task;
}

static QXmppError noUploadProviderError(bool encrypted)
{
    return makeTransferError(encrypted ? u"No provider for uploading encrypted files has been registered"_s : u"No provider for uploading files has been registered"_s,
                             FileSharing::TransferError::Type::NoUploadService);
}

/*!
    \brief Upload a file in a way that it can be attached to a message.

    \a provider is the provider class that decides how the file is uploaded. \a filePath is the
    path to a file that should be uploaded. \a description is an optional description of the
    file.

    Returns an object that allows to track the progress of the upload.
    Once the upload is finished, the finished signal is emitted on it.

    \deprecated [1.18] Use
    \l {QXmppFileSharingManager::uploadFile(const QString &, QXmpp::FileSharing::UploadEncryption, const QXmpp::FileSharing::UploadOptions &)}{uploadFile()},
    which selects the provider.
*/
std::shared_ptr<QXmppFileUpload> QXmppFileSharingManager::uploadFile(std::shared_ptr<QXmppFileSharingProvider> provider,
                                                                     const QString &filePath,
                                                                     const std::optional<QString> &description)
{
    auto job = d->createUpload(std::move(provider), filePath, description);
    std::shared_ptr<QXmppFileUpload> upload(new QXmppFileUpload());
    upload->d->job = job;
    if (!job->isFinished()) {
        // Destroying the upload stops hashing the file unless the job is used otherwise.
        job->progressHandlers.push_back([upload = QPointer(upload.get())] {
            if (upload) {
                Q_EMIT upload->progressChanged();
            }
        });
        job->finishedHandlers.push_back([upload = QPointer(upload.get())] {
            if (upload) {
                upload->reportFinished();
            }
        });
    }
    return upload;
}

/*!
    Uploads the file at \a filePath, e.g. for sending it later via sendFiles()
    (QXmpp::FileSharing::FileToSend), with the description and names of \a options.

    With QXmpp::FileSharing::UploadEncryption::Encrypted as \a encryption, the file is uploaded via the provider registered for
    QXmppEncryptedFileSource, otherwise via the one for QXmppHttpFileSource. The metadata is
    generated as for files sent via sendFiles().

    A file uploaded without encryption can not be sent in an end-to-end encrypted message later,
    since the file would not be protected. If the chat is encrypted in the meantime, sendFiles()
    uploads the file again from QXmpp::FileSharing::FileToSend::filePath, or fails with
    QXmpp::FileSharing::TransferError::Type::UnencryptedUpload without it. An encrypted file can be
    sent in an unencrypted message, but only clients supporting
    \xep{0448}{Encryption for stateless file sharing} can download it then.

    \code
    auto upload = manager->uploadFile(u"/home/me/beach.jpg"_s, QXmpp::FileSharing::UploadEncryption::Encrypted);
    m_progressNotifier = upload.bytesTransferred().addNotifier([] { ... });
    upload.result().then(this, [](QXmpp::FileSharing::Upload::Result &&result) { ... });
    \endcode

    \since QXmpp 1.18
*/
FileSharing::Upload QXmppFileSharingManager::uploadFile(const QString &filePath, FileSharing::UploadEncryption encryption, const FileSharing::UploadOptions &options)
{
    FileSharing::Upload upload;
    auto data = upload.d;
    const bool encrypted = encryption == FileSharing::UploadEncryption::Encrypted;
    auto provider = d->uploadProvider(encrypted);
    if (!provider) {
        data->finish(noUploadProviderError(encrypted));
        return upload;
    }
    data->bytesTotal = fileSizeOrZero(filePath);

    auto job = d->createUpload(std::move(provider), filePath, options.description, { .filename = options.filename, .sentMetadata = {}, .uploadFilename = options.uploadFilename });
    // The handlers hold the data until the job has finished.
    auto finish = [data] {
        auto job = std::exchange(data->upload, {});
        if (!job) {
            return;
        }
        data->bytesTransferred = job->bytesSent;
        data->bytesTotal = job->bytesTotal;
        std::visit([&](auto result) { data->finish(std::move(result)); }, job->result());
    };
    data->upload = job;
    if (job->isFinished()) {
        finish();
        return upload;
    }
    d->addTransfer(data, [weakData = std::weak_ptr(data)] {
        if (auto data = weakData.lock()) {
            data->finish(Cancelled());
            if (auto job = std::exchange(data->upload, {})) {
                job->cancel();
            }
        }
    });
    job->progressHandlers.push_back([data, job = job.get()] {
        if (job->bytesTotal > 0) {
            data->bytesTransferred = job->bytesSent;
            data->bytesTotal = job->bytesTotal;
        }
    });
    job->finishedHandlers.push_back(finish);
    auto markUploading = [data] {
        if (data->state.value() == FileSharing::Upload::State::Queued) {
            data->state = FileSharing::Upload::State::Uploading;
        }
    };
    if (job->isStarted()) {
        markUploading();
    } else {
        job->startedHandlers.push_back(markUploading);
    }
    return upload;
}

std::shared_ptr<QXmppFileSharingProvider> QXmppFileSharingManagerPrivate::uploadProvider(bool encrypted) const
{
    const auto &sourceType = encrypted ? typeid(QXmppEncryptedFileSource) : typeid(QXmppHttpFileSource);
    if (auto itr = providers.find(std::type_index(sourceType)); itr != providers.end()) {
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

// Starts hashing the file, generating its metadata and uploading it via provider.
void UploadJob::start(QXmppFileSharingManagerPrivate &manager, std::shared_ptr<QXmppFileSharingProvider> provider)
{
    auto *q = manager.q;
    m_manager = q;
    m_metadataTimeout = manager.metadataTimeout;
    // The metadata has been sent already, only the sources are sent.
    if (sentMetadata) {
        m_metadata = Metadata::Generated;
    }

    // The file is read for hashing and uploading separately, since the hashes may be sent before
    // the file has been uploaded. It is opened only when a thread is free for hashing it.
    m_hashesFuture = calculateHashes(std::make_unique<QFile>(filePath), hashAlgorithms());
    // nothing waits for the result anymore
    QObject::connect(q, &QObject::destroyed, [weakJob = weak_from_this()] {
        if (auto job = weakJob.lock()) {
            job->m_hashesFuture.cancel();
        }
    });
    // The handlers don't keep the job alive, so destroying it stops hashing the file.
    await(m_hashesFuture, q, [weakJob = weak_from_this()](HashingResultPtr hashResult) {
        // The future keeps the result, but the file must not stay open. It could not be removed on
        // Windows.
        hashResult->data.reset();
        if (auto job = weakJob.lock()) {
            job->onHashed(std::move(hashResult->result));
        }
    });

    if (!sentMetadata) {
        // kept until the handlers have finished, also after the timeout
        auto request = std::make_shared<FileSharing::MetadataRequest>(filePath, metadata.mediaType().value_or(QMimeType()));
        manager.metadataQueue->add([q, weakJob = weak_from_this(), request](std::shared_ptr<JobQueue::Slot> slot) {
            auto job = weakJob.lock();
            if (!job || job->isFinished()) {
                return;
            }
            job->m_metadata = Metadata::Generating;
            job->m_metadataSlot = slot;
            job->startMetadataTimeoutIfDue();
            // The slot is held until the handlers have finished, also if the upload has been
            // cancelled.
            QXmppFileSharingManagerPrivate::get(*q).hooks().run<FileSharing::GenerateMetadata>(*request).then(q, [weakJob, request, slot] {
                slot->release();
                if (auto job = weakJob.lock()) {
                    job->onMetadataGenerated(*request);
                }
            });
        });
    }

    manager.uploadQueue->add([job = shared_from_this(), provider = std::move(provider)](std::shared_ptr<JobQueue::Slot> slot) mutable {
        job->startTransfer(std::move(provider), std::move(slot));
    });
}

void UploadJob::startTransfer(std::shared_ptr<QXmppFileSharingProvider> provider, std::shared_ptr<JobQueue::Slot> slot)
{
    // cancelled or failed while waiting
    if (isFinished()) {
        return;
    }
    m_transfer = Transfer::Uploading;
    notify(startedHandlers);
    auto device = std::make_unique<QFile>(filePath);
    if (!device->open(QIODevice::ReadOnly)) {
        fail(QXmppError::fromFileDevice(*device));
        return;
    }
    m_uploadSlot = std::move(slot);
    // the provider uploads the file with this name
    auto providerMetadata = metadata;
    providerMetadata.setFilename(uploadFilename);
    // The provider may outlive the manager.
    auto providerUpload = provider->uploadFile(
        std::move(device),
        providerMetadata,
        [job = shared_from_this()](quint64 sent, quint64 total) {
            job->bytesSent = sent;
            job->bytesTotal = total;
            notify(job->progressHandlers);
        },
        [job = shared_from_this()](QXmppFileSharingProvider::UploadResult result) {
            job->onUploaded(std::move(result));
        });
    // The provider may have reported the result already. The job would then hold the provider's
    // upload, which holds the handlers holding the job.
    if (!isFinished() && m_transfer != Transfer::Uploaded) {
        m_providerUpload = std::move(providerUpload);
    }
}

void UploadJob::onHashed(std::variant<std::vector<QXmppHash>, Cancelled, QXmppError> &&result)
{
    if (isFinished()) {
        return;
    }
    if (auto *hashes = std::get_if<std::vector<QXmppHash>>(&result)) {
        auto hashList = transform<QList<QXmppHash>>(std::move(*hashes), [](auto &&hash) { return hash; });
        if (!sentMetadata || matchesMetadata(fileSize, hashList, *sentMetadata)) {
            metadata.setHashes(std::move(hashList));
            m_hashed = true;
            onMetadataChanged();
            return;
        }
        m_error = changedSinceSentError();
    } else if (std::holds_alternative<Cancelled>(result)) {
        m_cancelled = true;
    } else if (auto *error = std::get_if<QXmppError>(&result)) {
        m_error = std::move(*error);
    }
    // finished before, so the provider reporting the cancelled upload does not change the result
    auto providerUpload = m_providerUpload;
    finish();
    if (providerUpload) {
        providerUpload->cancel();
    }
}

void UploadJob::onMetadataGenerated(const FileSharing::MetadataRequest &request)
{
    if (isFinished() || m_metadata == Metadata::TimedOut) {
        return;
    }
    if (const auto dimensions = request.dimensions()) {
        metadata.setWidth(dimensions->width());
        metadata.setHeight(dimensions->height());
    }
    if (const auto length = request.length()) {
        metadata.setLength(*length);
    }
    const auto thumbnails = request.thumbnails();
    for (const auto &thumbnail : thumbnails) {
        appendThumbnail(metadata, dataBlobs, thumbnail.data, thumbnail.mediaType, thumbnail.dimensions);
    }
    m_metadata = Metadata::Generated;
    onMetadataChanged();
}

void UploadJob::onUploaded(QXmppFileSharingProvider::UploadResult &&result)
{
    // breaks the reference cycle of the provider's upload, its callbacks and the job
    m_providerUpload.reset();
    // the slot is released once the job has finished, or here if the metadata is missing
    auto releaseSlot = qScopeGuard([this] {
        if (auto slot = std::exchange(m_uploadSlot, {})) {
            slot->release();
        }
    });
    if (isFinished()) {
        return;
    }
    if (auto *source = std::get_if<std::any>(&result)) {
        m_source = std::move(*source);
        m_transfer = Transfer::Uploaded;
        if (isMetadataReady()) {
            finishSuccessfully();
        } else {
            startMetadataTimeoutIfDue();
        }
    } else if (std::holds_alternative<Cancelled>(result)) {
        m_cancelled = true;
        finish();
    } else if (auto *error = std::get_if<QXmppError>(&result)) {
        fail(std::move(*error));
    }
}

// Called when the file has been hashed or the generated metadata is complete.
void UploadJob::onMetadataChanged()
{
    if (!isMetadataReady()) {
        startMetadataTimeoutIfDue();
        return;
    }
    notify(std::exchange(metadataReadyHandlers, {}));
    if (m_transfer == Transfer::Uploaded && !isFinished()) {
        finishSuccessfully();
    }
}

// The generated metadata is only waited for a limited time once everything else is done and
// generating it has started.
void UploadJob::startMetadataTimeoutIfDue()
{
    if (!m_manager || isFinished() || m_metadataTimeoutStarted || !m_hashed || m_transfer != Transfer::Uploaded || m_metadata != Metadata::Generating) {
        return;
    }
    m_metadataTimeoutStarted = true;
    QTimer::singleShot(m_metadataTimeout, m_manager, [manager = m_manager, weakJob = weak_from_this()] {
        auto job = weakJob.lock();
        if (!job || job->isFinished() || job->isMetadataReady()) {
            return;
        }
        QXmppFileSharingManagerPrivate::get(*manager).warning(u"Generating the metadata of an uploaded file has timed out, it is sent without it"_s);
        job->m_metadata = Metadata::TimedOut;
        // the handlers may still be running, but the next file must not wait for them
        if (auto slot = std::exchange(job->m_metadataSlot, {})) {
            slot->release();
        }
        job->onMetadataChanged();
    });
}

// Both reads are complete, a file changed in the meantime would not match its hashes or size.
void UploadJob::finishSuccessfully()
{
    const QFileInfo fileInfo(filePath);
    if (fileInfo.size() != fileSize || fileInfo.lastModified() != fileModified) {
        m_error = QXmppError { u"The file has been changed while uploading it"_s, QFileDevice::ReadError };
    }
    finish();
}

void UploadJob::finish()
{
    if (isFinished()) {
        return;
    }
    if (m_cancelled) {
        m_result = Cancelled();
    } else if (m_error) {
        m_result = std::move(*m_error);
    } else {
        QXmppFileShare fileShare;
        fileShare.setMetadata(metadata);
        QXmppFileSharingManagerPrivate::addFileSource(fileShare, m_source);
        m_result = FileSharing::Uploaded { std::move(fileShare), dataBlobs };
    }
    // not needed anymore if the upload has failed
    m_hashesFuture.cancel();
    auto slot = std::exchange(m_uploadSlot, {});
    // The handlers may hold the observers, which hold the job.
    progressHandlers.clear();
    startedHandlers.clear();
    metadataReadyHandlers.clear();
    notify(std::exchange(finishedHandlers, {}));
    // after the handlers of the result, which may cancel waiting uploads
    if (slot) {
        slot->release();
    }
}

void UploadJob::cancel()
{
    if (isFinished()) {
        return;
    }
    m_cancelled = true;
    // the provider may report its result while cancelling, which releases its upload
    if (auto providerUpload = m_providerUpload) {
        providerUpload->cancel();
    }
    m_hashesFuture.cancel();

    // The handlers of cancelled futures are not called and those of the metadata may take long.
    if (!m_providerUpload || m_transfer == Transfer::Uploaded) {
        finish();
    }
}

std::shared_ptr<UploadJob> QXmppFileSharingManagerPrivate::createUpload(std::shared_ptr<QXmppFileSharingProvider> provider, const QString &filePath, const std::optional<QString> &description, const StartUploadOptions &options)
{
    QFileInfo fileInfo(filePath);
    // TODO: Optionally remove metadata of the file before uploading it, e.g. Exif tags of images
    // with the location and time, see issue #738 (metadata privacy).
    auto metadata = QXmppFileMetadata::fromFileInfo(fileInfo);
    metadata.setDescription(description);
    if (options.filename) {
        metadata.setFilename(*options.filename);
    }

    auto job = std::make_shared<UploadJob>();
    job->uploadFilename = createUploadFilename(metadata, options.uploadFilename.value_or(uploadFilename));
    job->metadata = std::move(metadata);
    job->filePath = fileInfo.absoluteFilePath();
    job->fileSize = fileInfo.size();
    job->fileModified = fileInfo.lastModified();
    job->sentMetadata = options.sentMetadata;

    if (!fileInfo.exists()) {
        job->fail(QXmppError { u"The file does not exist"_s, QFileDevice::OpenError });
        return job;
    }
    // Recipients could not verify a file changed since sending it.
    if (options.sentMetadata && !matchesMetadata(fileInfo.size(), {}, *options.sentMetadata)) {
        job->fail(changedSinceSentError());
        return job;
    }
    job->start(*this, std::move(provider));
    return job;
}

/*!
    \brief Download a file from a QXmppFileShare

    \deprecated [1.18] Use
    \l {QXmppFileSharingManager::downloadFile(const QXmppFileShare &, const QString &, const QXmpp::FileSharing::DownloadOptions &)}{downloadFile()}
    or downloadToDevice().

    Make sure to register the provider
    that handles the sources used in this file share before calling this function.

    \a fileShare is the file share object which you want to download. \a output is an open
    QIODevice that the data should be written into, in most cases a QFile.

    The data is written to \a output before it has been verified completely. It must not be used
    unless the result is QXmppFileDownload::Downloaded. If \a output is a QFile, it is truncated
    to its previous size if the download fails.

    The strong hash of the file is verified while downloading (QXmppFileDownload::HashVerified).
    Files encrypted with QXmpp::Aes256CbcPkcs7 are only downloaded with such a hash, since the
    encryption does not authenticate the data. Without a strong hash, sources using HTTP without TLS
    are ignored (\xep{0447}{Stateless file sharing}). Downloads of unencrypted files fail if the
    size of the file differs from the one in the metadata.

    Decrypted files larger than the size in the metadata of the file share are cut off
    (\xep{0448}{Encryption for stateless file sharing}). The download fails if the additional bytes
    are more than 10 % of the size and more than 1 MiB, or if there are any and the file has no
    strong hash (e.g. files shared via \xep{0454}{OMEMO Media Sharing} or with a size from
    fetchSize()).

    Returns an object that allows to track the progress of the download.
*/
std::shared_ptr<QXmppFileDownload> QXmppFileSharingManager::downloadFile(
    const QXmppFileShare &fileShare,
    std::unique_ptr<QIODevice> output)
{
    auto job = d->startDownload(fileShare, std::move(output));
    std::shared_ptr<QXmppFileDownload> download(new QXmppFileDownload());
    download->d->job = job;
    if (!job->isFinished()) {
        job->progressHandlers.push_back([download = QPointer(download.get())] {
            if (download) {
                download->reportProgress({}, {});
            }
        });
        job->finishedHandlers.push_back([download = QPointer(download.get())] {
            if (download) {
                download->reportFinished({});
            }
        });
    }
    return download;
}

/*!
    Downloads a file into \a directory, which is created if needed.

    The file is named as in the metadata of \a fileShare, or as
    QXmpp::FileSharing::DownloadOptions::filename of \a options. A number is added if such a file
    already exists and characters that are not allowed are removed. The file only gets its name
    once it has been downloaded, decrypted and verified completely, see
    \l {QXmppFileSharingManager#Verifying downloads}{Verifying downloads}.

    On Windows and macOS, the file is marked as downloaded from the internet (Mark of the Web,
    quarantine), so the system warns before opening e.g. an executable.

    If the file has several sources, the next one is used if downloading fails. At most eight
    sources are tried, so a sender can not make many clients send requests to many servers.
    Without a strong hash, sources using HTTP without TLS are ignored
    (\xep{0447}{Stateless file sharing}).
    Downloads of unencrypted files fail if their size differs from the size in the metadata, as soon
    as they exceed it. Decrypted files are cut off at that size
    (\xep{0448}{Encryption for stateless file sharing}), the download fails if the additional bytes
    are more than 10 % of the size and more than 1 MiB, or if there are any and the file has no
    strong hash.

    Downloads of files without a size in the metadata are only limited by the Content-Length of
    the HTTP response. Responses without it are written until the server closes the connection,
    the application can cancel such downloads, e.g. via
    QXmpp::FileSharing::Download::bytesTransferred().

    At most three files are downloaded at the same time, the others wait in the order they have
    been passed (QXmpp::FileSharing::Download::State::Queued). The directory is created and the file opened only once the download starts.
    Downloads that are waiting or running when the manager is destroyed are cancelled.

    While downloading, the data is written into a hidden file ending with \c .part in
    \a directory. It is removed if the download fails or is cancelled. Such files left e.g. after
    a crash are removed by later downloads into \a directory once they have not been changed for
    seven days.

    \code
    auto download = manager->downloadFile(QXmpp::FileSharing::receivedFiles(context).files.constFirst(), directory);
    m_progressNotifier = download.bytesTransferred().addNotifier([] { ... });
    download.result().then(this, [](QXmpp::FileSharing::Download::Result &&result) { ... });
    \endcode

    \since QXmpp 1.18
*/
FileSharing::Download QXmppFileSharingManager::downloadFile(const QXmppFileShare &fileShare, const QString &directory, const FileSharing::DownloadOptions &options)
{
    return downloadFile(FileSharing::StoredFile { { fileShare, {} }, {} }, directory, options);
}

/*!
    Downloads \a file into \a directory like
    \l {QXmppFileSharingManager::downloadFile(const QXmppFileShare &, const QString &, const QXmpp::FileSharing::DownloadOptions &)}{downloadFile()}
    with a file share.

    The sources of the sender are tried first, then those of third parties if
    QXmpp::FileSharing::DownloadOptions::useThirdPartySources is set in \a options.

    \since QXmpp 1.18
*/
FileSharing::Download QXmppFileSharingManager::downloadFile(const FileSharing::StoredFile &file, const QString &directory, const FileSharing::DownloadOptions &options)
{
    const auto &fileShare = file.file.fileShare;
    FileSharing::Download download;
    auto &data = *download.d;
    data.directory = QDir(directory);
    auto metadata = fileShare.metadata();
    if (options.filename) {
        metadata.setFilename(*options.filename);
    }
    data.filename = FileSharing::safeFilename(metadata);
    data.maxSize = options.maxSize;
    data.maxSizeIfUnknown = options.maxSizeIfUnknown;
    data.rejectLocalNetwork = options.rejectLocalNetwork;
    d->queueDownload(download.d, file, options);
    return download;
}

/*!
    Downloads the file of \a fileShare into \a output, which must be open for writing.

    Unlike downloadFile(), the data is written into \a output before it has been verified
    completely, so it must not be used unless the result is QXmpp::FileSharing::Downloaded, whose
    file path is empty then. If the download fails or is cancelled, the data written is removed
    again from a QFile or a QBuffer, other devices may keep it.

    If the file has several sources, the next one is used if downloading fails, as long as the
    position of \a output can be reset (QIODevice::seek()). The device is destroyed once the
    download has finished, also if it was successful, so a QTemporaryFile would be removed. Data
    used by the device must exist until then, also if no copy of the handle is left.

    A QBuffer writing into a QByteArray of the application downloads into memory:
    \code
    auto buffer = std::make_unique<QBuffer>(&m_data);
    buffer->open(QIODevice::WriteOnly);
    auto download = manager->downloadToDevice(fileShare, std::move(buffer));
    \endcode

    Otherwise it works like downloadFile(), e.g. the verification, the download queue and
    QXmpp::FileSharing::DownloadOptions::maxSize of \a options.

    \since QXmpp 1.18
*/
FileSharing::Download QXmppFileSharingManager::downloadToDevice(const QXmppFileShare &fileShare, std::unique_ptr<QIODevice> output, const FileSharing::DownloadOptions &options)
{
    return downloadToDevice(FileSharing::StoredFile { { fileShare, {} }, {} }, std::move(output), options);
}

/*!
    Downloads \a file into \a output like
    \l {QXmppFileSharingManager::downloadToDevice(const QXmppFileShare &, std::unique_ptr<QIODevice>, const QXmpp::FileSharing::DownloadOptions &)}{downloadToDevice()}
    with a file share.

    The sources of the sender are tried first, then those of third parties if
    QXmpp::FileSharing::DownloadOptions::useThirdPartySources is set in \a options.

    \since QXmpp 1.18
*/
FileSharing::Download QXmppFileSharingManager::downloadToDevice(const FileSharing::StoredFile &file, std::unique_ptr<QIODevice> output, const FileSharing::DownloadOptions &options)
{
    FileSharing::Download download;
    auto &data = *download.d;
    if (!output || !output->isWritable()) {
        data.finish(makeTransferError(u"The device for the file is not open for writing"_s, FileSharing::TransferError::Type::FileError));
        return download;
    }
    data.outputStart = output->isSequential() ? 0 : output->pos();
    data.output = std::move(output);
    data.maxSize = options.maxSize;
    data.maxSizeIfUnknown = options.maxSizeIfUnknown;
    data.rejectLocalNetwork = options.rejectLocalNetwork;
    d->queueDownload(download.d, file, options);
    return download;
}

void QXmppFileSharingManagerPrivate::queueDownload(const std::shared_ptr<FileSharing::Download::Data> &downloadData, const FileSharing::StoredFile &file, const FileSharing::DownloadOptions &options)
{
    const auto &fileShare = file.file.fileShare;
    auto &data = *downloadData;
    data.bytesTotal = fileShare.metadata().size().value_or(0);
    if (data.maxSize && data.bytesTotal.value() > *data.maxSize) {
        data.finish(fileTooLargeError());
        return;
    }

    const bool hasHash = hashToVerify(fileShare.metadata().hashes()).has_value();
    bool insecureSources = false;
    QList<std::any> sources;
    auto addSource = [&](const std::any &source) {
        if (q->providerForSource(source)) {
            if (auto secure = secureSource(source, hasHash && !options.requireTls)) {
                // each URL of an encrypted source is tried
                if (const auto *encryptedSource = std::any_cast<QXmppEncryptedFileSource>(&*secure)) {
                    for (const auto &httpSource : encryptedSource->httpSources()) {
                        auto singleSource = *encryptedSource;
                        singleSource.setHttpSources({ httpSource });
                        sources.append(std::any(std::move(singleSource)));
                    }
                } else {
                    sources.append(std::move(*secure));
                }
            } else {
                insecureSources = true;
            }
        }
        // false continues with the next source of visitSources()
        return false;
    };
    fileShare.visitSources(addSource);
    if (options.useThirdPartySources && hasHash) {
        for (const auto &entry : file.thirdPartySources) {
            std::ranges::for_each(entry.sources.httpSources(), addSource);
            std::ranges::for_each(entry.sources.encryptedSources(), addSource);
        }
    }
    if (sources.size() > MaxDownloadSources) {
        sources.resize(MaxDownloadSources);
    }
    if (sources.isEmpty()) {
        data.finish(makeTransferError(insecureSources ? u"The file has only sources without TLS, which are not allowed or need a strong hash"_s : u"The file has no source that can be downloaded"_s,
                                      FileSharing::TransferError::Type::NoSupportedSource));
        return;
    }

    addTransfer(downloadData, [weakData = std::weak_ptr(downloadData)] {
        if (auto data = weakData.lock()) {
            data->cancel();
        }
    });

    // Nothing is created in the directory before the download starts.
    downloadQueue->add([this, data = downloadData, fileShare, sources = std::move(sources)](std::shared_ptr<JobQueue::Slot> slot) mutable {
        // cancelled while waiting
        if (data->result.get()) {
            return;
        }
        data->slot = std::move(slot);
        data->state = FileSharing::Download::State::Downloading;
        // cancelled by a handler of the state
        if (data->result.get()) {
            return;
        }
        if (data->output) {
            tryNextSource(std::move(data), std::move(fileShare), std::move(sources), std::nullopt);
            return;
        }
        if (!data->directory.mkpath(u"."_s)) {
            data->finish(makeTransferError(u"The directory for the file could not be created"_s, FileSharing::TransferError::Type::FileError));
            return;
        }
        removeStalePartialFiles(data->directory);
        data->partialFilePath = data->directory.absoluteFilePath(createPartialFileName());
        tryNextSource(std::move(data), std::move(fileShare), std::move(sources), std::nullopt);
    });
}

/*!
    Fetches the size of the file of \a fileShare from the server, e.g. for files without a size in
    their metadata like those received via \xep{0066}{Out of Band Data} or \xep{0454}{OMEMO Media
    Sharing}. The first source that can be downloaded via HTTP is used. Without a strong hash,
    sources using HTTP without TLS are ignored, as by downloadFile().

    The size can be set in the metadata of \a fileShare (QXmppFileMetadata::setSize()) before
    downloading it with downloadFile(). Then the download fails if the server sends more data, see
    downloadFile(). That allows applications to decide about downloading large files, e.g. to ask
    the user.

    For files encrypted with AES-GCM, the authentication tag appended to the encrypted data is not
    counted (\xep{0454}{OMEMO Media Sharing}). For files encrypted with AES-CBC, it is the size of
    the encrypted data, which is up to 16 bytes larger than the file because of the padding.

    The request tells the server chosen by the sender the IP address of the user and that the message
    has been received. If it is sent without a request by the user, e.g. only for trusted contacts,
    QXmpp::FileSharing::DownloadOptions::requireTls should be set in \a options.
    QXmpp::FileSharing::DownloadOptions::rejectLocalNetwork is used as well, the other options are
    not.

    \since QXmpp 1.18
*/
QXmppTask<std::variant<quint64, FileSharing::TransferError>> QXmppFileSharingManager::fetchSize(const QXmppFileShare &fileShare, const FileSharing::DownloadOptions &options)
{
    using Result = std::variant<quint64, FileSharing::TransferError>;

    // the first source with a URL that the registered HTTP provider can download
    auto *networkManager = d->httpNetworkManager();
    QUrl url;
    bool tagAppended = false;
    bool insecureSources = false;
    const bool hasHash = hashToVerify(fileShare.metadata().hashes()).has_value();
    fileShare.visitSources([&](const std::any &anySource) {
        if (!providerForSource(anySource)) {
            return false;
        }
        const auto secure = secureSource(anySource, hasHash && !options.requireTls);
        if (!secure) {
            insecureSources = true;
            return false;
        }
        const auto &source = *secure;
        url = firstSourceUrl(source);
        if (url.isEmpty()) {
            return false;
        }
        if (const auto *encryptedSource = std::any_cast<QXmppEncryptedFileSource>(&source)) {
            tagAppended = encryptedSource->cipher() == Aes128GcmNoPad || encryptedSource->cipher() == Aes256GcmNoPad;
        }
        return true;
    });
    if (!networkManager || url.isEmpty()) {
        return makeReadyTask<Result>(toTransferError(makeTransferError(insecureSources ? u"The file has no strong hash and only sources without TLS"_s : u"The file has no source whose size can be fetched"_s,
                                                                       FileSharing::TransferError::Type::NoSupportedSource)));
    }

    // shared, since the callback is stored in a std::function, which must be copyable
    auto promise = std::make_shared<QXmppPromise<Result>>();
    auto task = promise->task();
    d->fetchSize(networkManager, url, options.rejectLocalNetwork, [promise, tagAppended](std::variant<quint64, QXmppError> result) {
        if (auto *size = std::get_if<quint64>(&result)) {
            constexpr quint64 GcmTagSize = 16;
            if (!tagAppended) {
                promise->finish(*size);
            } else if (*size >= GcmTagSize) {
                promise->finish(*size - GcmTagSize);
            } else {
                promise->finish(toTransferError(makeTransferError(u"The encrypted file is too small to contain an authentication tag"_s, FileSharing::TransferError::Type::IntegrityError)));
            }
        } else {
            promise->finish(toTransferError(std::get<QXmppError>(std::move(result))));
        }
    });
    return task;
}

void QXmppFileSharingManagerPrivate::fetchSize(QNetworkAccessManager *manager, const QUrl &url, bool rejectLocalNetwork, std::function<void(std::variant<quint64, QXmppError>)> onFinished)
{
    if (!rejectLocalNetwork || isServerInLocalNetwork()) {
        fetchHttpSize(*manager, url, std::move(onFinished));
        return;
    }
    locateHost(manager, url, q, [manager = QPointer(manager), url, onFinished = std::move(onFinished)](HostLocation location) {
        if (!manager) {
            onFinished(QXmppError { u"The network access manager has been destroyed"_s, {} });
            return;
        }
        switch (location) {
        case HostLocation::Internet:
            fetchHttpSize(*manager, url, onFinished);
            break;
        case HostLocation::LocalNetwork:
            onFinished(localNetworkError(url));
            break;
        case HostLocation::Unknown:
            onFinished(hostNotFoundError());
            break;
        }
    });
}

// Downloads a file into output, verifying its hash.
std::shared_ptr<DownloadJob> QXmppFileSharingManagerPrivate::startDownload(const QXmppFileShare &fileShare, std::unique_ptr<QIODevice> output, std::optional<quint64> maxSize, std::optional<quint64> maxSizeIfUnknown)
{
    auto download = std::make_shared<DownloadJob>();

    auto verification = std::make_shared<DownloadVerification>();
    verification->maxRemaining = maxSize;
    if (const auto hash = hashToVerify(fileShare.metadata().hashes())) {
        verification->expectedHash = hash->hash();
        verification->digest = std::make_unique<Hasher>(hash->algorithm());
    }

    // unverified data must not stay in a file
    std::optional<std::pair<QString, qint64>> fileToRestore;
    if (auto *file = dynamic_cast<QFile *>(output.get())) {
        fileToRestore = { file->fileName(), file->size() };
    }

    // The transferred data of encrypted files contains an authentication tag or a padding.
    std::optional<quint64> maxTransferSize = maxSize;
    if (maxSize && !fileShare.encryptedSources().isEmpty() && *maxSize <= std::numeric_limits<quint64>::max() - MaxEncryptionOverhead) {
        *maxTransferSize += MaxEncryptionOverhead;
    }
    if (fileShare.metadata().size()) {
        maxSizeIfUnknown.reset();
    }
    auto onProgress = [download, verification, maxTransferSize, maxSizeIfUnknown](quint64 received, quint64 total) {
        if ((maxTransferSize && std::max(received, total) > *maxTransferSize) || (maxSizeIfUnknown && total == 0 && received > *maxSizeIfUnknown)) {
            verification->maxSizeExceeded = true;
            download->cancel();
            return;
        }
        download->reportProgress(received, total);
    };
    // set if the decrypted file is larger than allowed by its size
    auto sizeExceeded = std::make_shared<bool>(false);

    // AES-GCM authenticates the data, downloads without a valid authentication tag fail unless the
    // hash is verified
    auto authenticated = std::make_shared<bool>(false);

    auto onFinished = [download, verification, fileToRestore, sizeExceeded, authenticated](QXmppFileSharingProvider::DownloadResult result) mutable {
        // breaks the reference cycle of the provider's download, its callbacks and the download
        download->providerDownload.reset();

        auto finish = [&](DownloadJob::Result &&result) {
            if (fileToRestore && !std::holds_alternative<FileSharing::Integrity>(result)) {
                QFile::resize(fileToRestore->first, fileToRestore->second);
            }
            download->finish(std::move(result));
        };

        if (verification->maxSizeExceeded) {
            finish(fileTooLargeError());
            return;
        }
        if (*sizeExceeded) {
            finish(makeTransferError(SizeExceededText.toString(), FileSharing::TransferError::Type::IntegrityError));
            return;
        }
        if (verification->sizeExceeded) {
            finish(makeTransferError(SizeExceededText.toString(), FileSharing::TransferError::Type::IntegrityError));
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
            finish(makeTransferError(u"The file is smaller than its specified size."_s, FileSharing::TransferError::Type::IntegrityError));
            return;
        }
        if (!verification->digest) {
            finish(*authenticated ? FileSharing::Integrity::Authenticated : FileSharing::Integrity::Unverified);
            return;
        }
        if (verification->digest->result() != verification->expectedHash) {
            finish(unauthenticatedError ? std::move(*unauthenticatedError) : makeTransferError(u"Checksum does not match"_s, FileSharing::TransferError::Type::IntegrityError));
            return;
        }
        finish(FileSharing::Integrity::HashVerified);
    };

    bool hasProvider = false;
    bool hashMissing = false;
    bool insecureSources = false;
    fileShare.visitSources([&](const std::any &anySource) {
        auto provider = q->providerForSource(anySource);
        if (!provider) {
            return false;
        }
        if (needsHash(anySource) && !verification->digest) {
            hashMissing = true;
            return false;
        }
        auto secure = secureSource(anySource, bool(verification->digest));
        if (!secure) {
            insecureSources = true;
            return false;
        }
        const auto &source = *secure;
        const auto size = fileShare.metadata().size();
        const auto *encryptedSource = std::any_cast<QXmppEncryptedFileSource>(&source);
        const bool encrypted = encryptedSource != nullptr;
        *authenticated = encrypted && (encryptedSource->cipher() == Aes128GcmNoPad || encryptedSource->cipher() == Aes256GcmNoPad);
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
        if (!download->isFinished()) {
            download->providerDownload = std::move(providerDownload);
        }
        return true;
    });
    if (!hasProvider) {
        if (hashMissing) {
            download->finish(makeTransferError(u"The file is encrypted without authentication and has no strong hash to verify it"_s, FileSharing::TransferError::Type::IntegrityError));
        } else {
            download->finish(makeTransferError(insecureSources ? u"The file has no strong hash and only sources without TLS"_s : u"The file has no source that can be downloaded"_s,
                                               FileSharing::TransferError::Type::NoSupportedSource));
        }
    }

    return download;
}

// Downloads a file from the first source, or the next one if that fails.
void QXmppFileSharingManagerPrivate::tryNextSource(std::shared_ptr<FileSharing::Download::Data> data, QXmppFileShare fileShare, QList<std::any> sources, std::optional<QXmppError> error)
{
    if (sources.isEmpty()) {
        // the application can allow it
        data->finish(data->localNetworkError ? std::move(*data->localNetworkError) : std::move(*error));
        return;
    }

    const auto url = firstSourceUrl(sources.constFirst());
    if (!data->rejectLocalNetwork || url.isEmpty() || isServerInLocalNetwork()) {
        downloadFromSource(std::move(data), std::move(fileShare), std::move(sources), std::move(error));
        return;
    }

    locateHost(httpNetworkManager(), url, q, [=, this](HostLocation location) {
        // cancelled while resolving the host
        if (data->result.get()) {
            return;
        }
        switch (location) {
        case HostLocation::Internet:
            downloadFromSource(data, fileShare, sources, error);
            break;
        case HostLocation::LocalNetwork: {
            data->localNetworkError = localNetworkError(url);
            tryNextSource(data, fileShare, sources.mid(1), data->localNetworkError);
            break;
        }
        case HostLocation::Unknown:
            tryNextSource(data, fileShare, sources.mid(1), hostNotFoundError());
            break;
        }
    });
}

// Downloads a file from the first of the sources.
void QXmppFileSharingManagerPrivate::downloadFromSource(std::shared_ptr<FileSharing::Download::Data> data, QXmppFileShare fileShare, QList<std::any> sources, std::optional<QXmppError> error)
{
    std::unique_ptr<QIODevice> output;
    if (data->output) {
        // the data of an earlier source is replaced
        if (!data->resetOutput()) {
            data->finish(std::move(*error));
            return;
        }
        data->outputUsed = true;
        output = std::make_unique<ForwardingDevice>(data->output.get());
    } else {
        // the file of an earlier source is replaced, an existing file or symbolic link is not used
        if (QFile::exists(data->partialFilePath)) {
            QFile::remove(data->partialFilePath);
        }
        auto file = std::make_unique<QFile>(data->partialFilePath);
        if (!file->open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
            data->finish(QXmppError::fromFileDevice(*file));
            return;
        }
        // also the incomplete file, e.g. if it is left after a crash; the mark is kept when renaming it
        markAsDownloaded(data->partialFilePath);
        output = std::move(file);
    }

    const auto nextSource = sources.takeFirst();
    QXmppFileShare source;
    source.setMetadata(fileShare.metadata());
    source.addSource(nextSource);
    auto transfer = startDownload(source, std::move(output), data->maxSize, data->maxSizeIfUnknown);

    // The handlers are held by the job, so they do not hold it.
    auto onFinished = [this, context = QPointer(q), data, job = transfer.get(), fileShare, sources, nextSource]() {
        if (!context) {
            return;
        }
        data->cancelTransfer = {};
        if (data->cancelled) {
            data->finish(Cancelled());
            return;
        }
        const auto &result = job->result();
        if (const auto *integrity = std::get_if<FileSharing::Integrity>(&result)) {
            if (data->output) {
                data->finish(FileSharing::Downloaded { {}, *integrity });
            } else if (auto filePath = moveToUniqueName(data->partialFilePath, data->directory, data->filename)) {
                data->finish(FileSharing::Downloaded { *filePath, *integrity });
            } else {
                data->finish(makeTransferError(u"The downloaded file could not be renamed"_s, FileSharing::TransferError::Type::FileError));
            }
        } else if (auto *error = std::get_if<QXmppError>(&result)) {
            // an interrupted download that can not be continued is started again with the same source
            if (error->holdsType<HttpDownloadRestartRequired>() && data->restarts < MaxDownloadRestarts) {
                data->restarts++;
                auto remainingSources = sources;
                remainingSources.prepend(nextSource);
                tryNextSource(data, fileShare, std::move(remainingSources), *error);
                return;
            }
            if (const auto transferError = error->value<FileSharing::TransferError>();
                transferError && transferError->type == FileSharing::TransferError::Type::FileTooLarge) {
                data->finish(QXmppError(*error));
                return;
            }
            tryNextSource(data, fileShare, sources, *error);
        } else {
            data->finish(Cancelled());
        }
    };
    if (transfer->isFinished()) {
        onFinished();
        return;
    }

    transfer->progressHandlers.push_back([context = QPointer(q), data, job = transfer.get()]() {
        if (!context) {
            return;
        }
        data->bytesTransferred = job->bytesReceived;
        if (job->bytesTotal > 0) {
            data->bytesTotal = job->bytesTotal;
        }
    });
    transfer->finishedHandlers.push_back(onFinished);
    // also keeps the transfer alive
    data->cancelTransfer = [transfer] {
        transfer->cancel();
    };
}

/*!
    Uploads \a files and sends them in \a message, see \l {QXmppFileSharingManager#Sending files}{Sending files}.

    The message is sent with QXmppClient::sendMessage(), its body is a text for the files, e.g.
    a caption. The end-to-end encryption is selected via QXmpp::Messages::SelectEncryption
    before uploading, unless \a params force one (QXmppSendStanzaParams::setForcedEncryption()).
    With an encryption, the files are uploaded via the provider registered for
    QXmppEncryptedFileSource, otherwise via the one for QXmppHttpFileSource. The messages are sent
    with the selected encryption, even if the selection has changed in the meantime.

    With QXmpp::FileSharing::SendOptions::mode QXmpp::FileSharing::SendMode::UploadFirst of
    \a options, the message is sent after all files have been uploaded. With QXmpp::FileSharing::SendMode::AttachSources, it is sent before and the
    sources of the files are attached to it once they have been uploaded. If the application is
    closed in the meantime, attachSources() uploads the remaining files and attaches their sources.
    For this, applications store QXmpp::FileSharing::AttachTarget::fromSent() of the message
    reported by QXmpp::FileSharing::Sending::sentMessage().

    Messages attaching sources are of the type \c chat, or \c groupchat for messages to group
    chats, so that the other clients of the user get them via \xep{0280}{Message Carbons}. The
    message itself should have one of these types as well: servers usually do not copy messages
    of the type \c normal without a body, e.g. those without a caption and a fallback.

    For a correction (QXmppMessage::replaceId(), \xep{0308}{Last Message Correction}), the sources
    are attached to the corrected message, since receivers refer to it. In group chats, its stanza
    ID is set via QXmpp::FileSharing::SendOptions::correctedArchiveId. The correction replaces all
    files of the corrected message, so it contains all files that are kept with the sources received
    in the meantime, e.g. via QXmpp::FileSharing::FileToSend::uploaded set to
    QXmpp::FileSharing::StoredFile::file. Their IDs stay the same, so sources attached to the
    corrected message still match them.

    Files of an earlier upload that have been uploaded without encryption are not sent in an
    end-to-end encrypted message, they are uploaded again from
    QXmpp::FileSharing::FileToSend::filePath if set. Encrypted files can be sent in unencrypted
    messages, but only clients supporting \xep{0448}{Encryption for stateless file sharing} can
    download them then and their keys are visible to the servers.

    \since QXmpp 1.18
*/
FileSharing::Sending QXmppFileSharingManager::sendFiles(QXmppMessage message, QList<FileSharing::FileToSend> files, const FileSharing::SendOptions &options, QXmppSendStanzaParams params)
{
    return d->startSending(std::move(message), std::move(files), std::move(params), options);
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
    (QXmpp::FileSharing::FileToSend::description, QXmpp::FileSharing::FileToSend::filename) are
    ignored. Files uploaded again must still have the sizes and hashes in
    QXmpp::FileSharing::AttachTarget::files. Otherwise they fail with
    QXmpp::FileSharing::TransferError::Type::FileError, since the recipients could not verify them.

    \since QXmpp 1.18
*/
FileSharing::Sending QXmppFileSharingManager::attachSources(const FileSharing::AttachTarget &target, QList<FileSharing::FileToSend> files, QXmppSendStanzaParams params)
{
    params.setForcedEncryption(target.encryption.value());
    AttachReference reference { target.chat ? target.chat->toString() : QString(), target.groupChat, target.id };
    return d->startSending({}, std::move(files), std::move(params), { .mode = FileSharing::SendMode::AttachSources }, std::move(reference), target.files);
}

FileSharing::Sending QXmppFileSharingManagerPrivate::startSending(QXmppMessage &&message, QList<FileSharing::FileToSend> &&files, QXmppSendStanzaParams &&params, const FileSharing::SendOptions &options, std::optional<AttachReference> sentReference, const QList<QXmppFileShare> &sentFiles)
{
    const bool attachToSentMessage = sentReference.has_value();
    FileSharing::Sending sending;
    sending.d->uploadFilename = options.uploadFilename;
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
        data.filename = file.filename;
        if (!file.uploaded) {
            data.bytesTotal = fileSizeOrZero(data.filePath);
        }
        // the ID in a message sent before can not be generated
        if (data.id.isEmpty() && !attachToSentMessage) {
            data.id = QXmppUtils::generateStanzaUuid();
        }
        // The metadata has been sent already. A file uploaded again must still match it.
        if (attachToSentMessage) {
            const auto sentFile = std::ranges::find(sentFiles, data.id, &QXmppFileShare::id);
            data.sentMetadata = sentFile == sentFiles.end() ? QXmppFileMetadata() : sentFile->metadata();
        }
        data.disposition = file.disposition;
        if (auto &uploaded = file.uploaded) {
            uploaded->fileShare.setId(data.id);
            if (file.disposition) {
                uploaded->fileShare.setDisposition(file.disposition);
            }
            if (file.description || file.filename) {
                auto metadata = uploaded->fileShare.metadata();
                if (file.description) {
                    metadata.setDescription(std::move(file.description));
                }
                if (file.filename) {
                    metadata.setFilename(std::move(*file.filename));
                }
                uploaded->fileShare.setMetadata(metadata);
            }
            data.uploaded = std::move(*uploaded);
            data.state = FileSharing::SendingFile::State::Uploaded;
        }
        sending.d->files.append(std::move(sendingFile));
    }
    sendFilesTask(sending.d, std::move(message), std::move(params), options, std::move(sentReference));
    return sending;
}

void QXmpp::Private::setMetadataTimeout(QXmppFileSharingManager &manager, std::chrono::milliseconds timeout)
{
    QXmppFileSharingManagerPrivate::get(manager).metadataTimeout = timeout;
}

void QXmpp::Private::addFileSource(QXmppFileShare &fileShare, const std::any &source)
{
    QXmppFileSharingManagerPrivate::addFileSource(fileShare, source);
}

// Whether the group chat assigns stanza IDs (XEP-0359), which the sources can be attached to
QXmppTask<bool> QXmppFileSharingManagerPrivate::assignsStanzaIds(const QString &chatJid)
{
    auto *disco = q->client()->findExtension<QXmppDiscoveryManager>();
    if (!disco) {
        co_return false;
    }
    auto result = co_await disco->info(chatJid).withContext(q);
    if (hasError(result)) {
        co_return false;
    }
    // MIX channels archive all messages (XEP-0369, Archive of Messages) and archived messages
    // get stanza IDs (XEP-0313, Communicating the archive ID)
    const auto &features = getValue(result).features();
    co_return features.contains(ns_sid) || features.contains(ns_mam) || features.contains(ns_mix);
}

// Selects the end-to-end encryption of the message once, so the files are uploaded for it.
QXmppTask<std::variant<QString, FileSharing::TransferError>> QXmppFileSharingManagerPrivate::selectEncryption(QXmppMessage message, QXmppSendStanzaParams params)
{
    QString encryption;
    if (auto forced = params.forcedEncryption()) {
        encryption = *forced;
    } else {
        auto to = Jid::fromString(message.to().isEmpty() ? q->client()->configuration().jidBare() : message.to());
        if (!to) {
            co_return toMessageTransferError(QXmppError { u"Invalid recipient"_s, {} });
        }
        Messages::EncryptionSelection selection(message, *to, params.isEncryptionRequired());
        co_await q->hooks().run<Messages::SelectEncryption>(selection).withContext(q);
        encryption = selection.encryption();
    }
    if (encryption.isEmpty() && params.isEncryptionRequired()) {
        co_return toMessageTransferError(QXmppError { u"No end-to-end encryption has been selected for a message that must be encrypted"_s, SendError::EncryptionError });
    }
    co_return encryption;
}

// Starts uploading all files at once that have not been uploaded before.
std::optional<FileSharing::Sending::Result> QXmppFileSharingManagerPrivate::startUploads(const Sending::Data &sending, bool encrypted)
{
    std::shared_ptr<QXmppFileSharingProvider> provider;
    for (const auto &file : sending.files) {
        if (file.d->uploaded.value()) {
            continue;
        }
        if (!provider) {
            provider = uploadProvider(encrypted);
            if (!provider) {
                return toTransferError(noUploadProviderError(encrypted));
            }
        }
        file.d->upload = createUpload(provider, file.d->filePath, file.d->description, { .filename = file.d->filename, .sentMetadata = file.d->sentMetadata, .uploadFilename = sending.uploadFilename });
    }
    return {};
}

QXmppTask<void> QXmppFileSharingManagerPrivate::sendFilesTask(std::shared_ptr<FileSharing::Sending::Data> sending, QXmppMessage message, QXmppSendStanzaParams params, FileSharing::SendOptions options, std::optional<AttachReference> reference)
{
    using State = FileSharing::Sending::State;
    // reference is set for a message sent before, see attachSources()
    const bool attachToSentMessage = reference.has_value();
    bool sourcesLater = options.mode == FileSharing::SendMode::AttachSources;
    const bool groupChat = attachToSentMessage ? reference->groupChat : message.type() == QXmppMessage::GroupChat;
    const bool correction = !attachToSentMessage && !message.replaceId().isEmpty();
    const bool fallbacksEnabled = this->fallbacksEnabled;
    const auto &files = sending->files;

    auto events = std::make_shared<SendingEvents>(q);
    std::erase_if(sendings, [](const auto &sending) { return sending.expired(); });
    sendings.push_back(events);
    addTransfer(sending, [weakSending = std::weak_ptr(sending), attachToSentMessage] {
        if (auto sending = weakSending.lock()) {
            finishOnManagerDestroyed(*sending, attachToSentMessage);
        }
    });

    auto wait = [events] {
        events->waiting = true;
        return events->promise.task();
    };

    if (files.isEmpty()) {
        sending->finish(QXmppError { u"No files to send"_s, {} });
        co_return;
    }
    sending->messageStarted = attachToSentMessage;
    enableCancellingFiles(sending, events, !message.body().isEmpty());
    if (auto error = validateFiles(files, reference)) {
        sending->finish(std::move(*error));
        co_return;
    }
    // The ID of a new message is set once it is sent. For new groupchat messages, it is the stanza
    // ID that the group chat assigns to the message.
    if (!reference) {
        reference = AttachReference { message.to(), groupChat, correction && groupChat ? options.correctedArchiveId : QString() };
    }

    auto selectedEncryption = co_await selectEncryption(message, params);
    if (auto *error = std::get_if<FileSharing::TransferError>(&selectedEncryption)) {
        sending->finish(std::move(*error));
        co_return;
    }
    if (sending->cancelled) {
        sending->finish(Cancelled());
        co_return;
    }
    const auto encryption = std::get<QString>(std::move(selectedEncryption));
    params.setForcedEncryption(encryption);
    const bool encrypted = !encryption.isEmpty();

    // XEP-0367, 4 Business Rules: messages in group chats without stanza IDs can not be
    // attached to
    if (sourcesLater && !attachToSentMessage && groupChat) {
        if (correction) {
            // the corrected message has a stanza ID if it is known
            sourcesLater = !reference->id.isEmpty();
        } else {
            sourcesLater = co_await assignsStanzaIds(jidBare(message.to()));
        }
        if (sending->cancelled) {
            sending->finish(Cancelled());
            co_return;
        }
    }

    if (auto error = resetMismatchedUploads(files, encrypted)) {
        sending->finish(std::move(*error));
        co_return;
    }

    QElapsedTimer uploadTimer;
    uploadTimer.start();
    if (auto error = startUploads(*sending, encrypted)) {
        sending->finish(std::move(*error));
        co_return;
    }
    watchUploads(q, files, events);

    if (!attachToSentMessage) {
        auto isReady = [&](const SendingFile &file) {
            return isFinished(file) || (sourcesLater && file.d->upload->isMetadataReady());
        };
        while (!std::ranges::all_of(files, isReady) && std::ranges::none_of(files, isFailed)) {
            co_await wait().withContext(q);
        }

        // Waiting for short uploads saves the messages attaching the sources.
        if (sourcesLater && !std::ranges::all_of(files, isFinished)) {
            const auto elapsed = std::chrono::milliseconds(uploadTimer.elapsed());
            QTimer::singleShot(std::max(ShortUploadDuration - elapsed, 0ms), q, [events] {
                events->shortUploadTimeout = true;
                events->notify();
            });
            UploadEstimate estimate;
            events->progressWanted = true;
            while (!std::ranges::all_of(files, isFinished) && std::ranges::none_of(files, isFailed) && !events->shortUploadTimeout &&
                   estimate.isShort(files, std::chrono::milliseconds(uploadTimer.elapsed()))) {
                co_await wait().withContext(q);
            }
            events->progressWanted = false;
        }

        // nothing has been sent yet, so no file is sent if one could not be uploaded
        if (auto error = uploadFailure(*sending)) {
            sending->finish(std::move(*error));
            co_return;
        }
    }

    std::vector<FileProgress> progress(size_t(files.size()));
    auto isUploadedOrCancelled = [](const SendingFile &file) { return isUploaded(file) || file.d->cancelled; };
    if (attachToSentMessage && std::ranges::all_of(files, isUploadedOrCancelled)) {
        sending->state = State::Sending;
    }

    // set if the message may not have been delivered, reported once all files have been uploaded
    std::optional<FileSharing::TransferError> unconfirmedError;

    while (!attachToSentMessage) {
        const bool allUploaded = std::ranges::all_of(files, isUploadedOrCancelled);
        if (allUploaded) {
            sending->state = State::Sending;
        }

        setReflectionIds(message);
        if (!groupChat) {
            reference->id = attachToId(message);
        }
        for (size_t i = 0; i < progress.size(); i++) {
            const auto &file = files.at(i);
            progress[i] = { .removed = file.d->cancelled, .inMessage = isUploaded(file) };
            file.d->sourcesSending = progress[i].inMessage;
        }
        sending->messageStarted = true;
        auto fileMessage = createFileMessage(message, files, fallbacksEnabled, progress);

        const bool hasText = !message.body().isEmpty();
        const bool bodyUsed = fallbacksEnabled && encrypted ? markAttachedForBodyOnly(files, progress, hasText) : hasText;

        const auto bodyOnlyInfo = bodyOnlyInfos.insert({ message.id(), { .keepText = hasText || !fallbacksEnabled } });
        events->messageResult.reset();
        sending->preparedMessage = fileMessage;
        q->client()->sendMessage(std::move(fileMessage), params).then(q, [events](Result<Messages::Sent> &&result) {
            events->messageResult = std::move(result);
            events->notify();
        });
        while (!events->messageResult) {
            co_await wait().withContext(q);
        }
        bodyOnlyInfos.erase(bodyOnlyInfo);

        if (auto *error = std::get_if<QXmppError>(&*events->messageResult)) {
            const auto sendError = error->value<SendError>();
            if (sendError == SendError::ConfirmationTimeout) {
                // The message may have been delivered, so the missing sources are still needed.
                unconfirmedError = toMessageTransferError(QXmppError(*error));
                sending->unconfirmed = true;
                for (auto &fileProgress : progress) {
                    fileProgress.handled = fileProgress.handled || fileProgress.inMessage;
                }
                sending->finishMessage(std::nullopt);
                break;
            }
            // With an encryption protecting only the body, a message without a text can not be sent
            // until it contains the URL of a file.
            const bool needsUrl = fallbacksEnabled && encrypted && !bodyUsed && !allUploaded &&
                (sendError == SendError::EncryptionError || sendError == SendError::NoEncryptionRecipients);
            if (!needsUrl) {
                sending->finish(toMessageTransferError(QXmppError(*error)));
                co_return;
            }
            while (!std::ranges::all_of(files, isFinished) && std::ranges::none_of(files, isFailed)) {
                co_await wait().withContext(q);
            }
            if (auto error = uploadFailure(*sending)) {
                sending->finish(std::move(*error));
                co_return;
            }
            // nothing has been sent
            sending->messageStarted = false;
            continue;
        }
        const auto &sent = std::get<Messages::Sent>(*events->messageResult);
        if (sent.contentEncryption() == E2ee::ContentEncryption::BodyOnly) {
            for (auto &fileProgress : progress) {
                fileProgress.handled = fileProgress.handled && !fileProgress.attachedForBodyOnly;
            }
        }
        // Messages are attached to groupchat messages via the stanza ID assigned by the group chat
        // (XEP-0367), reported by e.g. QXmpp::MucManager or QXmppMixManager once it is reflected.
        if (const auto &archiveId = sent.archiveId(); archiveId && groupChat && !correction) {
            reference->id = archiveId->id;
        }
        for (size_t i = 0; i < progress.size(); i++) {
            if (progress[i].handled) {
                files.at(i).d->finish(SendingFile::State::Sent);
            }
        }
        // after the states of the files, so handlers of the result see them
        sending->finishMessage(sent);
        break;
    }

    // sent after the message they are attached to, once the file has been uploaded
    while (true) {
        for (size_t i = 0; i < progress.size(); i++) {
            const auto &file = files.at(i);
            auto &fileProgress = progress[i];
            if (fileProgress.handled || !isFinished(file)) {
                continue;
            }
            fileProgress.handled = true;
            if (const auto &uploaded = file.d->uploaded.value(); uploaded && !file.d->cancelled) {
                if (reference->id.isEmpty()) {
                    // the file gets the error of the result
                    if (unconfirmedError) {
                        continue;
                    }
                    // Without a stanza ID of the group chat, only the fallback of a file contained in
                    // the message is missing.
                    if (fileProgress.inMessage) {
                        file.d->finish(SendingFile::State::Sent);
                    } else {
                        file.d->finish(SendingFile::State::Failed, toMessageTransferError(QXmppError { u"The sources can not be attached, since the group chat has not assigned a stanza ID to the message"_s, {} }));
                    }
                    continue;
                }
                file.d->sourcesSending = true;
                auto attachment = createAttachment(*reference, uploaded->fileShare, fallbacksEnabled);
                if (!groupChat) {
                    fileProgress.attachmentId = attachToId(attachment);
                }
                if (encrypted) {
                    fileProgress.attachmentInfo = bodyOnlyInfos.insert({ attachment.id(), { .keepText = !fallbacksEnabled, .thumbnail = thumbnailDataUri(uploaded->fileShare, uploaded->dataBlobs) } });
                }
                fileProgress.attachment = q->client()->sendMessage(std::move(attachment), params);
            }
            // otherwise the upload failed or has been cancelled, which is the state of the file
        }
        if (std::ranges::all_of(progress, &FileProgress::handled)) {
            break;
        }
        co_await wait().withContext(q);
    }

    sending->state = State::Sending;
    for (size_t i = 0; i < progress.size(); i++) {
        auto &fileProgress = progress[i];
        if (!fileProgress.attachment) {
            continue;
        }
        auto result = co_await fileProgress.attachment->withContext(q);
        if (fileProgress.attachmentInfo) {
            bodyOnlyInfos.erase(*fileProgress.attachmentInfo);
        }
        if (auto *error = std::get_if<QXmppError>(&result)) {
            // The message may have been delivered, so it can be retracted.
            if (error->value<SendError>() == SendError::ConfirmationTimeout) {
                files.at(i).d->sourcesMessageId = fileProgress.attachmentId;
            }
            // Clients supporting stateless file sharing got the sources via the message with
            // the files, only the fallback for others is missing.
            files.at(i).d->finish(fileProgress.inMessage ? SendingFile::State::Sent : SendingFile::State::Failed, toMessageTransferError(std::move(*error)));
        } else {
            // XEP-0424: groupchat messages are retracted via the stanza ID of the group chat
            const auto &sent = std::get<Messages::Sent>(result);
            files.at(i).d->sourcesMessageId = groupChat ? (sent.archiveId() ? sent.archiveId()->id : QString()) : fileProgress.attachmentId;
            files.at(i).d->finish(SendingFile::State::Sent);
        }
    }

    if (unconfirmedError) {
        sending->finish(std::move(*unconfirmedError));
        co_return;
    }
    sending->finish(finalResult(*sending, progress, attachToSentMessage));
}

void QXmppFileSharingManager::internalRegisterProvider(std::type_index index, std::shared_ptr<QXmppFileSharingProvider> provider)
{
    if (index == std::type_index(typeid(QXmppHttpFileSource))) {
        d->httpProvider = std::dynamic_pointer_cast<QXmppHttpFileSharingProvider>(provider);
    }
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
