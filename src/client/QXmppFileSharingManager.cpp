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
#include "QXmppHashing_p.h"
#include "QXmppHttpFileSource.h"
#include "QXmppJid.h"
#include "QXmppMamManager.h"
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
#include <chrono>
#include <functional>
#include <unordered_map>
#include <utility>

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QFutureInterface>
#include <QFutureWatcher>
#include <QMimeDatabase>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QRegularExpression>
#include <QTimer>

using namespace std::chrono_literals;
using namespace QXmpp;
using namespace QXmpp::Private;

using MetadataGenerator = QXmppFileSharingManager::MetadataGenerator;
using MetadataGeneratorResult = QXmppFileSharingManager::MetadataGeneratorResult;

// The manager generates a hash with each hash algorithm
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

static std::vector<HashAlgorithm> hashAlgorithms()
{
    return { HashAlgorithm::Sha256, HashAlgorithm::Blake2b_256 };
}

// Writes only the first bytes to the output and discards the rest. Fails if there are far more bytes
// than expected, so e.g. a server can't cause endless downloads. Some are allowed, since files may be
// padded to hide their size.
class TruncatingDevice : public QIODevice
{
public:
    TruncatingDevice(std::unique_ptr<QIODevice> output, quint64 size)
        : m_output(std::move(output)), m_remaining(size), m_allowedExcess(std::max(size / 10, MIN_ALLOWED_EXCESS))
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
            setErrorString(u"The file is much larger than its specified size."_s);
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
    // the metadata including the hashes has been generated, the file may still be uploaded
    bool metadataReady = false;
    // called once the metadata is ready
    std::vector<std::function<void()>> metadataHandlers;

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

    QList<QXmppThumbnail> thumbnails;
    const auto generatedThumbnails = request.thumbnails();
    for (const auto &generated : generatedThumbnails) {
        auto data = QXmppBitsOfBinaryData::fromByteArray(generated.data);
        data.setContentType(generated.mimeType);

        QXmppThumbnail thumbnail;
        thumbnail.setWidth(generated.size.width());
        thumbnail.setHeight(generated.size.height());
        thumbnail.setMediaType(generated.mimeType);
        thumbnail.setUri(data.cid().toCidUrl());

        thumbnails.append(std::move(thumbnail));
        dataBlobs.append(std::move(data));
    }
    if (!thumbnails.isEmpty()) {
        metadata.setThumbnails(thumbnails);
    }
}

namespace QXmpp::FileSharing {

struct MetadataRequest::Data {
    QString filePath;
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
    not sent until all of them have finished, since metadata can not be added to it later. So each
    handler must finish at some point, also on errors. Sending can be cancelled in the meantime.

    \code
    client->hooks(this).add<QXmpp::FileSharing::GenerateMetadata>([](QXmpp::FileSharing::MetadataRequest request) {
        request.setDimensions(QImageReader(request.filePath()).size());
    });
    \endcode

    \include hook-usage.qdocinc QXmpp::FileSharing::GenerateMetadata

    \sa QXmpp::FileSharing::addKioMetadataGenerator()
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

/*! Creates a request for the file at \a filePath. */
MetadataRequest::MetadataRequest(const QString &filePath)
    : d(std::make_shared<Data>(Data { filePath, {}, {}, {} }))
{
}

/*! Returns the path of the file. */
QString MetadataRequest::filePath() const { return d->filePath; }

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

    \since QXmpp 1.5
*/

/*!
    \class QXmppFileUpload::FileResult
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Contains QXmppFileShare of the uploaded file and possible data blobs containing
    referenced thumbnails.
*/

/*!
    \variable QXmppFileUpload::FileResult::fileShare

    \brief File share with file metadata and file shares of the uploaded file.
*/

/*!
    \variable QXmppFileUpload::FileResult::dataBlobs

    \brief Data blobs of possibly in the metadata referenced thumbnails.

    The QXmppFileSharingManager may generate file thumbnails.
*/

/*!
    \typedef QXmppFileUpload::Result

    \brief Contains FileResult (successfully finished), QXmpp::Cancelled (manually cancelled)
    or QXmppError (an error occured while uploading).
*/

QXmppFileUpload::~QXmppFileUpload() = default;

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
    if (d->providerUpload) {
        d->providerUpload->cancel();
    }
    d->hashesFuture.cancel();
    // only the metadata is missing, its handlers may take long
    if (d->uploaded && !d->finished) {
        d->cancelled = true;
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

    if (d->error) {
        return *d->error;
    }
    if (d->cancelled) {
        return Cancelled();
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
        Q_EMIT finished();
    }
}

class QXmppFileDownloadPrivate
{
public:
    std::shared_ptr<QXmppFileSharingProvider::Download> providerDownload;
    QFuture<HashVerificationResultPtr> hashesFuture;
    QList<QXmppHash> hashes;
    QXmppFileDownload::Result result;
    quint64 bytesReceived = 0;
    quint64 bytesTotal = 0;
    bool finished = false;
};

/*!
    \class QXmppFileDownload
    \inmodule QXmpp
    \inheaderfile QXmppFileSharingManager.h

    \brief Provides progress of stateless file sharing uploads.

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
    if (d->providerDownload) {
        d->providerDownload->cancel();
    }
    d->hashesFuture.cancel();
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
    QProperty<std::optional<QXmppFileUpload::FileResult>> uploaded;
    QProperty<State> state { State::Uploading };
    std::optional<QXmppError> error;
    // input
    QString filePath;
    std::optional<QString> description;
    // referenced by the message attaching the sources
    QString id;
    // set while uploading and afterwards
    std::shared_ptr<QXmppFileUpload> upload;

    void finish(State value, std::optional<QXmppError> &&newError = {})
    {
        if (state.value() != State::Uploading && state.value() != State::Uploaded) {
            return;
        }
        error = std::move(newError);
        state = value;
    }
};

struct FileSharing::Sending::Data {
    QProperty<State> state { State::Uploading };
    QList<SendingFile> files;
    std::optional<Result> result;
    QList<QXmppPromise<Result>> waiting;
    std::optional<QXmpp::Result<Messages::Sent>> messageResult;
    std::vector<QXmppPromise<QXmpp::Result<Messages::Sent>>> messageWaiting;
    bool cancelled = false;

    void finishMessage(QXmpp::Result<Messages::Sent> &&value)
    {
        if (messageResult) {
            return;
        }
        messageResult = std::move(value);
        for (auto &promise : std::exchange(messageWaiting, {})) {
            promise.finish(QXmpp::Result<Messages::Sent>(*messageResult));
        }
    }

    void finish(Result &&value)
    {
        if (result) {
            return;
        }
        if (!messageResult) {
            finishMessage(std::visit(
                overloaded {
                    [](const Sent &) -> QXmpp::Result<Messages::Sent> { return QXmppError { u"No message has been sent"_s, {} }; },
                    [](const Cancelled &) -> QXmpp::Result<Messages::Sent> { return QXmppError { u"Sending has been cancelled"_s, SendError::Cancelled }; },
                    [](const QXmppError &error) -> QXmpp::Result<Messages::Sent> { return error; },
                },
                value));
        }
        result = std::move(value);
        for (const auto &file : std::as_const(files)) {
            std::visit(
                overloaded {
                    // all files have been finished before
                    [](const Sent &) {},
                    [&](const Cancelled &) { file.d->finish(SendingFile::State::Cancelled); },
                    [&](const QXmppError &error) { file.d->finish(SendingFile::State::Failed, QXmppError(error)); },
                },
                *result);
        }
        auto waitingPromises = std::exchange(waiting, {});
        for (auto &promise : waitingPromises) {
            promise.finish(Result(*result));
        }
        state = std::visit(
            overloaded {
                [](const Sent &) { return State::Sent; },
                [](const Cancelled &) { return State::Cancelled; },
                [](const QXmppError &) { return State::Failed; },
            },
            *result);
    }
};

/*!
    \namespace QXmpp::FileSharing
    \inmodule QXmpp

    Types of \xep{0447}{Stateless file sharing}, see QXmppFileSharingManager.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::SendMode

    How QXmppFileSharingManager::sendFiles() sends files.

    \value UploadFirst The files are uploaded before the message is sent. The message contains
    their sources.
    \value AttachSources The message is sent once the metadata of the files has been generated,
    without waiting for uploads taking longer than a moment. The sources of each file that has not
    been uploaded until then are attached to it in an additional message once it has been uploaded (\xep{0447}{Stateless file sharing}). Messages sent to the
    same chat afterwards are sent after the message, even if the files are still being uploaded.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::FileSharing::Downloaded
    \inmodule QXmpp

    \brief A file downloaded by QXmpp::FileSharing::Download.

    \since QXmpp 1.18
*/

/*!
    \class QXmpp::FileSharing::Download
    \inmodule QXmpp

    \brief Downloads a file, see QXmppFileSharingManager::downloadFile().

    Cheap to copy, all copies share the same state. The file is downloaded also if no copy is left.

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

    Contains QXmpp::FileSharing::Downloaded, QXmpp::Cancelled or QXmppError.
*/

struct FileSharing::Download::Data {
    QProperty<State> state { State::Downloading };
    QProperty<quint64> bytesTransferred { 0 };
    QProperty<quint64> bytesTotal { 0 };
    std::optional<Result> result;
    std::vector<QXmppPromise<Result>> waiting;
    // name and directory of the resulting file
    QDir directory;
    QString fileName;
    // used until the file is complete
    QString partialFilePath;
    std::function<void()> cancelTransfer;

    ~Data() { removePartialFile(); }

    void removePartialFile()
    {
        if (!partialFilePath.isEmpty()) {
            QFile::remove(partialFilePath);
        }
    }

    void finish(Result &&value)
    {
        if (result) {
            return;
        }
        if (!std::holds_alternative<Downloaded>(value)) {
            removePartialFile();
        }
        result = std::move(value);
        state = std::visit(
            overloaded {
                [](const Downloaded &) { return State::Finished; },
                [](const Cancelled &) { return State::Cancelled; },
                [](const QXmppError &) { return State::Failed; },
            },
            *result);
        for (auto &promise : std::exchange(waiting, {})) {
            promise.finish(Result(*result));
        }
    }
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

/*! Cancels the download. Nothing is left in the directory. */
void FileSharing::Download::cancel()
{
    auto data = d;
    if (data->result) {
        return;
    }
    data->finish(Cancelled());
    if (auto cancelTransfer = std::exchange(data->cancelTransfer, {})) {
        cancelTransfer();
    }
}

/*! Returns the result of the download. */
QXmppTask<FileSharing::Download::Result> FileSharing::Download::result() const
{
    if (d->result) {
        return makeReadyTask(Result(*d->result));
    }
    d->waiting.emplace_back();
    return d->waiting.back().task();
}

/*!
    Returns the data of the first thumbnail of \a fileShare contained in \a dataBlobs, e.g. for a
    received message its QXmppMessage::bitsOfBinaryData().

    \since QXmpp 1.18
*/
std::optional<QByteArray> FileSharing::thumbnailData(const QXmppFileShare &fileShare, const QXmppBitsOfBinaryDataList &dataBlobs)
{
    const auto thumbnails = fileShare.metadata().thumbnails();
    for (const auto &thumbnail : thumbnails) {
        if (const auto blob = dataBlobs.find(QXmppBitsOfBinaryContentId::fromCidUrl(thumbnail.uri()))) {
            return blob->data();
        }
    }
    return {};
}

/*!
    Adds a thumbnail with \a data of type \a mimeType and \a size in pixels to \a file, e.g. an
    earlier upload sent via QXmpp::FileSharing::FileToSend.

    \since QXmpp 1.18
*/
void FileSharing::addThumbnail(QXmppFileUpload::FileResult &file, const QByteArray &data, const QMimeType &mimeType, QSize size)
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

    auto metadata = file.fileShare.metadata();
    auto thumbnails = metadata.thumbnails();
    thumbnails.append(std::move(thumbnail));
    metadata.setThumbnails(thumbnails);
    file.fileShare.setMetadata(metadata);
    file.dataBlobs.append(std::move(blob));
}

// Creates a name for a downloaded file. The name in the metadata is set by the sender, so it must
// not contain a path, hide the file or pretend to have another extension.
static QString createFileName(const QXmppFileMetadata &metadata)
{
    // Most file systems allow 255 bytes, a number may be added.
    constexpr qsizetype MaxFileNameSize = 200;

    QString name;
    const auto originalName = metadata.filename().value_or(QString());
    for (const auto c : originalName) {
        if (c == u'/' || c == u'\\') {
            name.clear();
        } else if (c.category() != QChar::Other_Control && c.category() != QChar::Other_Format && !QStringView(u"<>:\"|?*").contains(c)) {
            name.append(c);
        }
    }
    while (name.startsWith(u'.') || name.startsWith(u' ')) {
        name.removeFirst();
    }
    // not supported by Windows
    while (name.endsWith(u'.') || name.endsWith(u' ')) {
        name.chop(1);
    }
    static const QRegularExpression reservedName(u"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\\.|$)"_s, QRegularExpression::CaseInsensitiveOption);
    if (reservedName.match(name).hasMatch()) {
        name.prepend(u'_');
    }
    if (name.isEmpty()) {
        name = u"file"_s;
    }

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
    return name + extension;
}

// Moves a file to a name not used yet in the directory. Returns the path.
static std::optional<QString> moveToUniqueName(const QString &filePath, const QDir &directory, const QString &fileName)
{
    const auto suffix = QFileInfo(fileName).suffix();
    const auto extension = suffix.isEmpty() ? QString() : u'.' + suffix;
    const auto baseName = fileName.chopped(extension.size());

    constexpr int MaxAttempts = 10000;
    for (int i = 0; i < MaxAttempts; i++) {
        const auto target = directory.absoluteFilePath(i == 0 ? fileName : baseName + u" ("_s + QString::number(i) + u')' + extension);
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
    \variable QXmpp::FileSharing::FileToSend::file

    The path of the file to upload or the result of an earlier upload, see
    QXmpp::FileSharing::SendingFile::uploaded().
*/

/*!
    \variable QXmpp::FileSharing::FileToSend::description

    The description of the file (e.g. a caption), only used for uploading it.
*/

/*!
    \variable QXmpp::FileSharing::FileToSend::id

    The ID of the file referenced by the message attaching its sources. If empty, the ID of an
    earlier upload is used or one is generated.

    QXmppFileSharingManager::attachFiles() needs the ID of the file in the message sent before.
*/

/*!
    \class QXmpp::FileSharing::Sending
    \inmodule QXmpp

    \brief Uploads files and sends them in a message, see QXmppFileSharingManager::sendFiles().

    Cheap to copy, all copies share the same state. The files are uploaded and sent also if no
    copy is left.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::Sending::State

    \value Uploading The files are being uploaded. With SendMode::AttachSources, the message may
    have been sent already, see messageResult().
    \value Sending The messages are being sent.
    \value Sent The message has been sent, see result().
    \value Cancelled Sending has been cancelled.
    \value Failed Uploading or sending failed, see result().
*/

/*!
    \class QXmpp::FileSharing::SendingFile
    \inmodule QXmpp

    \brief Progress of a file uploaded by QXmpp::FileSharing::Sending.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::SendingFile::State

    \value Uploading The file is being uploaded.
    \value Uploaded The file has been uploaded, its sources have not been sent yet.
    \value Sent The sources of the file have been sent.
    \value Cancelled Sending has been cancelled before the sources have been sent.
    \value Failed Uploading the file or sending its sources failed, see error().

    A file that has been uploaded but not sent has a value in uploaded(), also if sending it has
    been cancelled or failed. It can be sent again without uploading it.
*/

/*!
    \struct QXmpp::FileSharing::Sent
    \inmodule QXmpp

    \brief Result of the messages sent by QXmpp::FileSharing::Sending.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::Sent::message

    The message containing the files, empty for QXmppFileSharingManager::attachFiles().
*/

/*!
    \variable QXmpp::FileSharing::Sent::attachments

    Results of the additional messages with the sources of the files, one per file in the order
    of the files. A file without such a message has no result.

    With SendMode::AttachSources and QXmppFileSharingManager::attachFiles(), it contains the
    error of a file that could not be uploaded after the message had been sent.
*/

/*!
    \typedef QXmpp::FileSharing::Sending::Result

    Contains QXmpp::FileSharing::Sent, QXmpp::Cancelled or QXmppError.
*/

FileSharing::SendingFile::SendingFile()
    : d(std::make_shared<Data>())
{
}

/*! Returns the state of the file. */
QBindable<FileSharing::SendingFile::State> FileSharing::SendingFile::state() const
{
    return &d->state;
}

/*! Returns why the file could not be uploaded or sent, if its state is State::Failed. */
std::optional<QXmppError> FileSharing::SendingFile::error() const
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
QBindable<std::optional<QXmppFileUpload::FileResult>> FileSharing::SendingFile::uploaded() const
{
    return &d->uploaded;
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

    With SendMode::AttachSources, the message may have been sent already, only the sources of the
    files uploaded until then have been attached then. Has no effect once the messages are being
    sent.
*/
void FileSharing::Sending::cancel()
{
    if (d->result || d->state.value() != State::Uploading) {
        return;
    }
    d->cancelled = true;
    for (const auto &file : std::as_const(d->files)) {
        if (file.d->upload && !file.d->upload->isFinished()) {
            file.d->upload->cancel();
        }
    }
}

/*!
    Returns the result of sending the message containing the files.

    With SendMode::AttachSources, it is reported while the files are still being uploaded.
    QXmppFileSharingManager::attachFiles() sends no such message and reports an error.
*/
QXmppTask<QXmpp::Result<Messages::Sent>> FileSharing::Sending::messageResult() const
{
    if (d->messageResult) {
        return makeReadyTask(QXmpp::Result<Messages::Sent>(*d->messageResult));
    }
    QXmppPromise<QXmpp::Result<Messages::Sent>> promise;
    auto task = promise.task();
    d->messageWaiting.push_back(std::move(promise));
    return task;
}

/*!
    Returns the result after the files have been uploaded and the messages have been sent.

    The result is reported after the delivery of the message containing the files and of the
    additional messages has been confirmed, see QXmppClient::sendMessage().
*/
QXmppTask<FileSharing::Sending::Result> FileSharing::Sending::result() const
{
    if (d->result) {
        return makeReadyTask(Result(*d->result));
    }
    QXmppPromise<Result> promise;
    d->waiting.append(promise);
    return promise.task();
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
    attachment.setAttachId(message.id());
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
static std::optional<QXmppError> checkEncryption(const QXmppFileShare &fileShare, bool encrypted)
{
    if (!encrypted && !fileShare.encryptedSources().isEmpty()) {
        return QXmppError { u"The file has been uploaded encrypted, but the message is not encrypted"_s, SendError::EncryptionError };
    }
    if (encrypted && !fileShare.httpSources().isEmpty()) {
        return QXmppError { u"The file has been uploaded unencrypted, but the message is encrypted"_s, SendError::EncryptionError };
    }
    return {};
}

// Adds Out of Band Data (XEP-0066) with HTTP URLs as shared files (XEP-0447).
static HookResult parseOutOfBandFiles(Messages::Context &context)
{
    auto &message = context.message();
    if (!message.sharedFiles().isEmpty() || !message.fileSourcesAttachments().isEmpty()) {
        return HookResult::Continue;
    }
    // the files are contained in another message of the sender
    const auto markers = message.fallbackMarkers();
    if (std::ranges::any_of(markers, [](const QXmppFallback &marker) { return marker.forNamespace() == ns_sfs; })) {
        return HookResult::Continue;
    }

    const auto outOfBandUrls = message.outOfBandUrls();
    const auto body = message.body().trimmed();
    const auto e2eeMetadata = context.e2eeMetadata();
    // Elements in the clear next to a body-only encryption are not authenticated, only an URL in
    // the body is.
    const bool bodyOnly = e2eeMetadata && e2eeMetadata->contentEncryption() == E2ee::ContentEncryption::BodyOnly;

    QList<QXmppFileShare> files;
    for (const auto &outOfBandUrl : outOfBandUrls) {
        const QUrl url(outOfBandUrl.url());
        if (!url.isValid() || (url.scheme() != u"https" && url.scheme() != u"http")) {
            continue;
        }
        if (bodyOnly && body != outOfBandUrl.url()) {
            continue;
        }

        QXmppFileMetadata metadata;
        if (const auto fileName = url.fileName(); !fileName.isEmpty()) {
            metadata.setFilename(fileName);
            if (const auto mimeTypes = QMimeDatabase().mimeTypesForFileName(fileName); !mimeTypes.isEmpty()) {
                metadata.setMediaType(mimeTypes.constFirst());
            }
        }
        if (outOfBandUrl.description() && !outOfBandUrl.description()->isEmpty()) {
            metadata.setDescription(outOfBandUrl.description());
        }

        QXmppFileShare file;
        file.setMetadata(metadata);
        file.setHttpSources({ QXmppHttpFileSource(url) });
        files.append(std::move(file));
    }
    if (files.isEmpty()) {
        return HookResult::Continue;
    }

    message.setSharedFiles(files);
    if (outOfBandUrls.size() == 1 && body == outOfBandUrls.constFirst().url()) {
        message.setFallbackMarkers(markers + QList { QXmppFallback(ns_sfs.toString(), { QXmppFallback::Reference { QXmppFallback::Body, {} } }) });
    }
    return HookResult::Continue;
}

namespace {

// Wakes up the coroutine sending files once something has changed.
struct SendingEvents {
    std::optional<Result<Messages::Sent>> messageResult;
    QXmppPromise<void> promise;
    bool waiting = false;
    // ShortUploadDuration is over
    bool shortUploadTimeout = false;

    void notify()
    {
        if (waiting) {
            waiting = false;
            std::exchange(promise, {}).finish();
        }
    }
};

}  // namespace

class QXmppFileSharingManagerPrivate
{
public:
    bool fallbacksEnabled = true;
    // files being sent
    std::vector<std::weak_ptr<SendingEvents>> sendings;

    // How a message is sent to recipients of an encryption protecting only the body.
    struct BodyOnlyInfo {
        // the files are sent in additional messages or not at all, so the text can be kept
        bool keepText = false;
        // thumbnail of the attached file
        std::optional<QString> thumbnail;
    };
    // by the ID of the message being sent
    std::unordered_map<QString, BodyOnlyInfo> bodyOnlyInfos;

    void prepareBodyOnly(Messages::BodyOnlyMessage &bodyOnly);
    // deprecated, replaced by the GenerateMetadata hook
    MetadataGenerator metadataGenerator;
    std::unordered_map<std::type_index, std::shared_ptr<QXmppFileSharingProvider>> providers;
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
    been uploaded, so it keeps its place among the other messages of the chat. The sources of the
    files are attached afterwards.

    \code
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s),
                                      { { u"/home/me/beach.jpg"_s }, { u"/home/me/sunset.jpg"_s } });
    m_progressNotifier = sending.files().constFirst().bytesTransferred().addNotifier([] { ... });
    sending.result().then(this, [](QXmpp::FileSharing::Sending::Result &&result) { ... });
    \endcode

    Handlers of the hook QXmpp::FileSharing::GenerateMetadata add e.g. thumbnails to the files.
    Applications using KDE Frameworks can simply call QXmpp::FileSharing::addKioMetadataGenerator().

    \section1 Receiving files

    downloadFile() downloads a file into a directory.

    Received messages with \xep{0066}{Out of Band Data} containing HTTP URLs contain the files in
    QXmppMessage::sharedFiles(), unless the sender supports stateless file sharing. If the body is
    the URL of the file, it is marked as fallback for \c urn:xmpp:sfs:0 (QXmppFallback).

    \section1 Encryptions protecting only the body

    Recipients of an encryption protecting only the body of messages (e.g. OMEMO 0) do not receive
    the elements of shared files (\xep{0447}{Stateless file sharing}). For them, the manager
    replaces the body by the \c aesgcm:// URL of a file (\xep{0454}{OMEMO Media Sharing}) via
    QXmpp::Messages::PrepareBodyOnly and removes all encrypted file sources, which contain the keys.
    This requires an encrypted source with QXmpp::Aes256GcmNoPad and an HTTPS URL, see
    QXmppEncryptedFileSharingProvider::setCipher(). The URL does not contain the name of the file by
    default, see QXmppEncryptedFileSharingProvider::setUploadFileName(). If the fallbacks are
    disabled via setFallbacksEnabled(), the body is not replaced.

    Such a body can only contain one file and optionally its thumbnail (only JPEG up to 8 KiB), but
    no text. sendFiles() therefore sends additional messages with the files to those recipients and
    keeps a text. With QXmpp::FileSharing::SendMode::AttachSources, a message without a text is not
    sent to them. If it can not be sent to any recipient therefore, it is sent after the files have
    been uploaded.

    Messages with encrypted file sources are never sent unencrypted and messages with unencrypted
    file sources are never sent encrypted.

    For messages with files not sent via sendFiles(), a text is not sent to those recipients. If
    the message contains several files, the one whose URL is the body is used, otherwise the first
    one.

    Received messages encrypted that way with a body consisting only of an \c aesgcm:// URL
    (and optionally a thumbnail) contain the file in QXmppMessage::sharedFiles(), also without
    this manager. The body is marked as fallback for \c urn:xmpp:sfs:0 (QXmppFallback).

    \include hook-usage.qdocinc QXmppFileSharingManager

    \since QXmpp 1.5
*/

// Checks all files of a message, also if it is not sent via sendFiles().
static std::optional<QXmppError> checkEncryption(const QXmppMessage &message, bool encrypted)
{
    const auto files = message.sharedFiles();
    for (const auto &file : files) {
        if (auto error = checkEncryption(file, encrypted)) {
            return error;
        }
    }
    const auto attachments = message.fileSourcesAttachments();
    for (const auto &attachment : attachments) {
        QXmppFileShare file;
        file.setHttpSources(attachment.httpSources());
        file.setEncryptedSourecs(attachment.encryptedSources());
        if (auto error = checkEncryption(file, encrypted)) {
            return error;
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
        auto data = std::ranges::find_if(dataBlobs, [&](const auto &blob) { return blob.cid().toCidUrl() == thumbnail.uri(); });
        if (data != dataBlobs.end() && data->contentType().name() == u"image/jpeg" && data->data().size() <= MaxBodyThumbnailSize) {
            return u"data:image/jpeg;base64,"_s + QString::fromLatin1(data->data().toBase64());
        }
    }
    return {};
}

// XEP-0454: the aesgcm:// URL and the thumbnail replacing the body
static std::optional<QString> aesGcmBody(const QXmppMessage &message, const std::optional<QString> &attachmentThumbnail)
{
    struct Source {
        QXmppEncryptedFileSource source;
        std::optional<QString> thumbnail;
    };
    QList<Source> sources;
    const auto files = message.sharedFiles();
    const auto dataBlobs = message.bitsOfBinaryData();
    for (const auto &file : files) {
        const auto thumbnail = thumbnailDataUri(file, dataBlobs);
        for (const auto &source : file.encryptedSources()) {
            sources.append({ source, thumbnail });
        }
    }
    const auto attachments = message.fileSourcesAttachments();
    for (const auto &attachment : attachments) {
        for (const auto &source : attachment.encryptedSources()) {
            sources.append({ source, attachmentThumbnail });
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
    if (auto itr = bodyOnlyInfos.find(message.id()); itr != bodyOnlyInfos.end()) {
        info = itr->second;
    }

    if (auto body = info.keepText ? std::nullopt : aesGcmBody(message, info.thumbnail)) {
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
    // before handlers of applications, so they can use the files
    hooks().add<Messages::Received>(&parseOutOfBandFiles, HookSequence::Early);
    hooks().add<Mam::MessageReceived>(&parseOutOfBandFiles, HookSequence::Early);
    // after handlers of applications changing the message
    hooks().add<Messages::Prepare>([this](Messages::OutgoingMessage &message) {
        // the deprecated encryption extensions are not announced
        if (!client()->d->encryptionExtension || !message.encryption().isEmpty()) {
            if (auto error = checkEncryption(message.message(), !message.encryption().isEmpty())) {
                message.setError(std::move(*error));
                return HookResult::Stop;
            }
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

/*!
    \brief Upload a file in a way that it can be attached to a message.

    \a provider is the provider class that decides how the file is uploaded. \a filePath is the
    path to a file that should be uploaded. \a description is an optional description of the
    file.

    Returns an object that allows to track the progress of the upload.
    Once the upload is finished, the finished signal is emitted on it.
*/
std::shared_ptr<QXmppFileUpload> QXmppFileSharingManager::uploadFile(std::shared_ptr<QXmppFileSharingProvider> provider,
                                                                     const QString &filePath,
                                                                     const std::optional<QString> &description)
{
    QFileInfo fileInfo(filePath);
    auto metadata = QXmppFileMetadata::fromFileInfo(fileInfo);
    metadata.setDescription(description);

    std::shared_ptr<QXmppFileUpload> upload(new QXmppFileUpload());
    upload->d->metadata = std::move(metadata);

    auto openFile = [=]() -> std::unique_ptr<QIODevice> {
        auto device = std::make_unique<QFile>(fileInfo.absoluteFilePath());
        if (!device->open(QIODevice::ReadOnly)) {
            upload->d->error = QXmppError::fromIoDevice(*device);
            upload->reportFinished();
        }
        return device;
    };

    auto metadataIoDevice = d->metadataGenerator ? openFile() : nullptr;
    auto hashesIoDevice = openFile();
    auto uploadIoDevice = openFile();

    if (upload->d->finished) {
        // error occurred while opening file
        return upload;
    }

    upload->d->hashesFuture = calculateHashes(std::move(hashesIoDevice), hashAlgorithms());

    auto onProgress = [upload](quint64 sent, quint64 total) {
        upload->d->bytesSent = sent;
        upload->d->bytesTotal = total;
        Q_EMIT upload->progressChanged();
    };
    auto onFinished = [upload](QXmppFileSharingProvider::UploadResult uploadResult) {
        // free memory
        upload->d->providerUpload.reset();
        if (upload->d->finished) {
            return;
        }
        if (std::holds_alternative<std::any>(uploadResult)) {
            upload->d->source = std::get<std::any>(std::move(uploadResult));
            upload->d->uploaded = true;
            if (upload->d->metadataReady) {
                upload->d->success = true;
                upload->reportFinished();
            }
        } else if (std::holds_alternative<Cancelled>(uploadResult)) {
            upload->d->cancelled = true;
            upload->reportFinished();
        } else if (std::holds_alternative<QXmppError>(uploadResult)) {
            upload->d->error = std::get<QXmppError>(std::move(uploadResult));
            upload->reportFinished();
        }
    };

    // The metadata is generated independently of the upload, so it can be sent before the file
    // has been uploaded.
    auto onMetadata = [this, upload](const FileSharing::MetadataRequest &request) {
        if (upload->d->finished) {
            return;
        }
        upload->d->setGeneratedMetadata(request);

        awaitResult(upload->d->hashesFuture, this, [upload](HashingResultPtr hashResult) {
            if (upload->d->finished) {
                return;
            }
            auto &hashValue = hashResult->result;
            if (auto *hashes = std::get_if<std::vector<QXmppHash>>(&hashValue)) {
                upload->d->metadata.setHashes(transform<QList<QXmppHash>>(std::move(*hashes), [](auto &&hash) { return hash; }));
                upload->d->metadataReady = true;
                for (auto &handler : std::exchange(upload->d->metadataHandlers, {})) {
                    handler();
                }
                if (upload->d->uploaded) {
                    upload->d->success = true;
                    upload->reportFinished();
                }
                return;
            }
            if (std::holds_alternative<Cancelled>(hashValue)) {
                upload->d->cancelled = true;
            } else if (auto *error = std::get_if<QXmppError>(&hashValue)) {
                upload->d->error = std::move(*error);
            }
            if (auto providerUpload = upload->d->providerUpload) {
                providerUpload->cancel();
            }
            upload->reportFinished();
        });
    };

    FileSharing::MetadataRequest request(fileInfo.absoluteFilePath());
    auto runHook = [this, onMetadata, request]() {
        hooks().run<FileSharing::GenerateMetadata>(request).then(this, [onMetadata, request]() { onMetadata(request); });
    };
    if (!d->metadataGenerator) {
        runHook();
    } else {
        awaitResult(d->metadataGenerator(std::move(metadataIoDevice)), this, [request, runHook](std::shared_ptr<MetadataGeneratorResult> result) mutable {
            if (result) {
                request.setDimensions(result->dimensions);
                request.setLength(result->length);
                for (const auto &thumbnail : std::as_const(result->thumbnails)) {
                    request.addThumbnail(thumbnail.data, thumbnail.mimeType, QSize(int(thumbnail.width), int(thumbnail.height)));
                }
            }
            runHook();
        });
    }

    upload->d->providerUpload = provider->uploadFile(std::move(uploadIoDevice), upload->d->metadata, std::move(onProgress), std::move(onFinished));
    return upload;
}

/*!
    \brief Download a file from a QXmppFileShare

    \warning This function currently does not check the hash of the downloaded file.

    Make sure to register the provider
    that handles the sources used in this file share before calling this function.

    \a fileShare is the file share object which you want to download. \a output is an open
    QIODevice that the data should be written into, in most cases a QFile.

    Decrypted files larger than the size in the metadata of the file share are cut off
    (\xep{0448}{Encryption for stateless file sharing}). The download fails if the additional bytes
    are more than 10 % of the size and more than 1 MiB.

    Returns an object that allows to track the progress of the download.
*/
std::shared_ptr<QXmppFileDownload> QXmppFileSharingManager::downloadFile(
    const QXmppFileShare &fileShare,
    std::unique_ptr<QIODevice> output)
{
    std::shared_ptr<QXmppFileDownload> download(new QXmppFileDownload());
    download->d->hashes = fileShare.metadata().hashes();

    // currently hashing does only work with QFiles
    auto filePath = [&]() -> QString {
        if (auto *file = dynamic_cast<QFile *>(output.get())) {
            return file->fileName();
        }
        return {};
    }();

    auto onProgress = [download](quint64 received, quint64 total) {
        download->reportProgress(received, total);
    };
    auto onFinished = [this, download, filePath](QXmppFileSharingProvider::DownloadResult result) mutable {
        // reduce ref count
        download->d->providerDownload.reset();

        // pass errors directly
        if (std::holds_alternative<Cancelled>(result)) {
            download->reportFinished(Cancelled());
            return;
        }
        // Files encrypted with AES-GCM do not need to end with the authentication tag if a hash of the
        // file is known (XEP-0448).
        std::optional<QXmppError> unauthenticatedError;
        if (auto *error = std::get_if<QXmppError>(&result)) {
            if (filePath.isEmpty() || !error->holdsType<Encryption::UnauthenticatedDataError>()) {
                download->reportFinished(std::move(*error));
                return;
            }
            unauthenticatedError = std::move(*error);
        }

        // try to do hash verification
        if (filePath.isEmpty()) {
            warning(u"Can't verify hashes of other io devices than QFile!"_s);
            download->reportFinished(QXmppFileDownload::Downloaded { QXmppFileDownload::NoStrongHashes });
            return;
        }

        auto file = std::make_unique<QFile>(filePath);
        if (!file->open(QIODevice::ReadOnly)) {
            download->reportFinished(QXmppError::fromFileDevice(*file));
            return;
        }

        download->d->hashesFuture = verifyHashes(
            std::move(file),
            transform<std::vector<QXmppHash>>(download->d->hashes, [](auto hash) { return hash; }));

        auto *watcher = new QFutureWatcher<HashVerificationResultPtr>(this);
        connect(watcher, &QFutureWatcherBase::finished, this, [watcher, download, unauthenticatedError]() {
            watcher->deleteLater();
            if (watcher->isCanceled()) {
                download->reportFinished(Cancelled());
                return;
            }
            const auto hashResult = watcher->result();
            if (unauthenticatedError && !std::holds_alternative<HashVerificationResult::Verified>(hashResult->result)) {
                download->reportFinished(*unauthenticatedError);
                return;
            }
            auto convert = overloaded {
                [](HashVerificationResult::NoStrongHashes) {
                    return QXmppFileDownload::Downloaded {
                        QXmppFileDownload::NoStrongHashes
                    };
                },
                [](HashVerificationResult::NotMatching) {
                    return QXmppError {
                        u"Checksum does not match"_s,
                        {}
                    };
                },
                [](HashVerificationResult::Verified) {
                    return QXmppFileDownload::Downloaded {
                        QXmppFileDownload::HashVerified
                    };
                }
            };
            download->reportFinished(map<QXmppFileDownload::Result>(convert, hashResult->result));
        });
        watcher->setFuture(download->d->hashesFuture);
    };

    bool hasProvider = false;
    fileShare.visitSources([&](const std::any &source) {
        if (auto provider = providerForSource(source)) {
            // additional bytes of decrypted files must be cut off (XEP-0448), e.g. a padding
            if (const auto size = fileShare.metadata().size(); size && source.type() == typeid(QXmppEncryptedFileSource)) {
                output = std::make_unique<TruncatingDevice>(std::move(output), *size);
            }
            hasProvider = true;
            auto providerDownload = provider->downloadFile(source, std::move(output), std::move(onProgress), std::move(onFinished));
            if (!download->d->finished) {
                download->d->providerDownload = std::move(providerDownload);
            }
            return true;
        }
        return false;
    });
    if (!hasProvider) {
        download->reportFinished(QXmppError { u"The file has no source that can be downloaded"_s, {} });
    }

    return download;
}

/*!
    Downloads a file into \a directory, which is created if needed.

    The file is named as in the metadata of \a fileShare. A number is added if such a file already
    exists and characters that are not allowed are removed. The file does not appear before it has
    been downloaded, decrypted and verified completely.

    If the file has several sources, the next one is used if downloading fails.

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

    if (!data.directory.mkpath(u"."_s)) {
        data.finish(QXmppError { u"The directory for the file could not be created"_s, {} });
        return download;
    }
    data.partialFilePath = data.directory.absoluteFilePath(u'.' + QXmppUtils::generateStanzaHash(16) + u".part"_s);

    QList<std::any> sources;
    fileShare.visitSources([&](const std::any &source) {
        if (providerForSource(source)) {
            sources.append(source);
        }
        return false;
    });
    downloadNextSource(download.d, fileShare, std::move(sources), QXmppError { u"The file has no source that can be downloaded"_s, {} });
    return download;
}

// Downloads a file from the first source, or the next one if that fails.
void QXmppFileSharingManager::downloadNextSource(std::shared_ptr<FileSharing::Download::Data> data, QXmppFileShare fileShare, QList<std::any> sources, std::optional<QXmppError> error)
{
    if (sources.isEmpty()) {
        data->finish(std::move(*error));
        return;
    }

    auto output = std::make_unique<QFile>(data->partialFilePath);
    if (!output->open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        data->finish(QXmppError::fromFileDevice(*output));
        return;
    }

    QXmppFileShare source;
    source.setMetadata(fileShare.metadata());
    source.addSource(sources.takeFirst());
    auto transfer = downloadFile(source, std::move(output));

    std::weak_ptr<QXmppFileDownload> weakTransfer = transfer;
    auto onFinished = [this, data, weakTransfer, fileShare, sources]() {
        const auto transfer = weakTransfer.lock();
        data->cancelTransfer = {};
        if (data->result) {
            // cancelled
            data->removePartialFile();
            return;
        }
        const auto result = transfer->result();
        if (auto *downloaded = std::get_if<QXmppFileDownload::Downloaded>(&result)) {
            if (auto filePath = moveToUniqueName(data->partialFilePath, data->directory, data->fileName)) {
                data->finish(FileSharing::Downloaded { *filePath, downloaded->hashVerificationResult });
            } else {
                data->finish(QXmppError { u"The downloaded file could not be renamed"_s, {} });
            }
        } else if (auto *error = std::get_if<QXmppError>(&result)) {
            downloadNextSource(data, fileShare, sources, *error);
        } else {
            data->finish(Cancelled());
        }
    };
    if (transfer->isFinished()) {
        onFinished();
        return;
    }

    connect(transfer.get(), &QXmppFileDownload::progressChanged, this, [weakTransfer, data]() {
        if (const auto transfer = weakTransfer.lock()) {
            data->bytesTransferred = transfer->bytesTransferred();
            if (transfer->bytesTotal() > 0) {
                data->bytesTotal = transfer->bytesTotal();
            }
        }
    });
    connect(transfer.get(), &QXmppFileDownload::finished, this, onFinished);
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

    Files of an earlier upload must match the encryption: encrypted files are not sent
    unencrypted and unencrypted files are not sent encrypted.

    \since QXmpp 1.18
*/
FileSharing::Sending QXmppFileSharingManager::sendFiles(QXmppMessage &&message, QList<FileSharing::FileToSend> files, QXmppSendStanzaParams params, FileSharing::SendMode mode)
{
    return startSending(std::move(message), std::move(files), std::move(params), mode, false);
}

/*!
    Uploads \a files and attaches their sources to \a message, which has already been sent with
    the files, e.g. via sendFiles() with QXmpp::FileSharing::SendMode::AttachSources before the
    application was closed.

    The recipient, the type and the ID of \a message are used. The IDs of the files
    (QXmpp::FileSharing::FileToSend::id) must be the ones in \a message. \a params should force
    the encryption of \a message (QXmppSendStanzaParams::setForcedEncryption()), otherwise it is
    selected again via QXmpp::Messages::SelectEncryption.

    \since QXmpp 1.18
*/
FileSharing::Sending QXmppFileSharingManager::attachFiles(const QXmppMessage &message, QList<FileSharing::FileToSend> files, QXmppSendStanzaParams params)
{
    QXmppMessage reference;
    reference.setTo(message.to());
    reference.setType(message.type());
    reference.setId(message.id());
    return startSending(std::move(reference), std::move(files), std::move(params), FileSharing::SendMode::AttachSources, true);
}

FileSharing::Sending QXmppFileSharingManager::startSending(QXmppMessage &&message, QList<FileSharing::FileToSend> &&files, QXmppSendStanzaParams &&params, FileSharing::SendMode mode, bool messageSent)
{
    FileSharing::Sending sending;
    for (auto &file : files) {
        FileSharing::SendingFile sendingFile;
        auto &data = *sendingFile.d;
        data.id = std::move(file.id);
        if (auto *uploaded = std::get_if<QXmppFileUpload::FileResult>(&file.file)) {
            if (data.id.isEmpty()) {
                data.id = uploaded->fileShare.id();
            }
        } else {
            data.filePath = std::get<QString>(file.file);
            data.description = std::move(file.description);
            data.bytesTotal = quint64(std::max<qint64>(QFileInfo(data.filePath).size(), 0));
        }
        // the ID in a message sent before can not be generated
        if (data.id.isEmpty() && !messageSent) {
            data.id = QXmppUtils::generateStanzaUuid();
        }
        if (auto *uploaded = std::get_if<QXmppFileUpload::FileResult>(&file.file)) {
            uploaded->fileShare.setId(data.id);
            data.uploaded = std::move(*uploaded);
            data.state = FileSharing::SendingFile::State::Uploaded;
        }
        sending.d->files.append(std::move(sendingFile));
    }
    // runs until something is awaited, so the place in the queue is reserved before returning
    sendFilesTask(sending.d, std::move(message), std::move(params), mode, messageSent);
    return sending;
}

namespace {

// Files uploaded within this time are sent with their sources in the message.
constexpr auto ShortUploadDuration = 2s;
// The duration of the uploads is estimated after having measured their progress for this time.
constexpr auto MeasuringDuration = 250ms;

// The message reserving a place in the queue of outgoing messages. It is finished in any case, the
// queue would be blocked otherwise.
struct ReservedMessage {
    QXmppPromise<Result<OutgoingMessages::DeferredMessage>> promise;
    bool finished = false;

    void finish(Result<OutgoingMessages::DeferredMessage> &&result)
    {
        if (!finished) {
            finished = true;
            promise.finish(std::move(result));
        }
    }
    ~ReservedMessage()
    {
        finish(QXmppError { u"Sending has been aborted"_s, SendError::Cancelled });
    }
};

}  // namespace

QXmppTask<void> QXmppFileSharingManager::sendFilesTask(std::shared_ptr<FileSharing::Sending::Data> sending, QXmppMessage message, QXmppSendStanzaParams params, FileSharing::SendMode mode, bool messageSent)
{
    using State = FileSharing::Sending::State;
    const bool attachSources = mode == FileSharing::SendMode::AttachSources;
    const bool fallbacksEnabled = d->fallbacksEnabled;

    auto events = std::make_shared<SendingEvents>();
    std::erase_if(d->sendings, [](const auto &sending) { return sending.expired(); });
    d->sendings.push_back(events);

    auto onMessageResult = [events](Result<Messages::Sent> &&result) {
        events->messageResult = std::move(result);
        events->notify();
    };

    // The message gets its place in the queue now, before anything is awaited.
    std::shared_ptr<ReservedMessage> reserved;
    if (attachSources && !messageSent) {
        setReflectionIds(message);
        reserved = std::make_shared<ReservedMessage>();
        client()->d->outgoingMessages.sendDeferred(message.to(), reserved->promise.task()).then(this, onMessageResult);
    }
    auto fail = [&](FileSharing::Sending::Result &&result) {
        if (reserved) {
            reserved->finish(std::visit(
                overloaded {
                    [](const QXmppError &error) -> Result<OutgoingMessages::DeferredMessage> { return error; },
                    [](const auto &) -> Result<OutgoingMessages::DeferredMessage> { return QXmppError { u"Sending has been cancelled"_s, SendError::Cancelled }; },
                },
                result));
        }
        for (const auto &file : std::as_const(sending->files)) {
            if (file.d->upload && !file.d->upload->isFinished()) {
                file.d->upload->cancel();
            }
        }
        sending->finish(std::move(result));
    };

    if (sending->files.isEmpty()) {
        fail(QXmppError { u"No files to send"_s, {} });
        co_return;
    }
    if (messageSent && message.id().isEmpty()) {
        fail(QXmppError { u"The message to attach the files to has no ID"_s, {} });
        co_return;
    }
    if (messageSent && std::ranges::any_of(sending->files, [](const auto &file) { return file.d->id.isEmpty(); })) {
        fail(QXmppError { u"The files to attach have no IDs"_s, {} });
        co_return;
    }

    // The encryption is selected once, so the files are uploaded for it.
    QString encryption;
    if (auto forced = params.forcedEncryption()) {
        encryption = *forced;
    } else {
        auto to = Jid::fromString(message.to().isEmpty() ? client()->configuration().jidBare() : message.to());
        if (!to) {
            fail(QXmppError { u"Invalid recipient"_s, {} });
            co_return;
        }
        Messages::EncryptionSelection selection(message, *to, params.isEncryptionRequired());
        co_await hooks().run<Messages::SelectEncryption>(selection).withContext(this);
        encryption = selection.encryption();
    }
    if (encryption.isEmpty() && params.isEncryptionRequired()) {
        fail(QXmppError { u"No end-to-end encryption has been selected for a message that must be encrypted"_s, SendError::EncryptionError });
        co_return;
    }
    if (sending->cancelled) {
        fail(Cancelled());
        co_return;
    }
    params.setForcedEncryption(encryption);
    const bool encrypted = !encryption.isEmpty();

    // files of an earlier upload
    for (const auto &file : std::as_const(sending->files)) {
        if (const auto &uploaded = file.d->uploaded.value()) {
            if (auto error = checkEncryption(uploaded->fileShare, encrypted)) {
                fail(std::move(*error));
                co_return;
            }
        }
    }

    QElapsedTimer uploadTimer;
    uploadTimer.start();

    // upload all files at once
    std::shared_ptr<QXmppFileSharingProvider> provider;
    for (const auto &file : std::as_const(sending->files)) {
        if (file.d->uploaded.value()) {
            continue;
        }
        if (!provider) {
            const auto &sourceType = encrypted ? typeid(QXmppEncryptedFileSource) : typeid(QXmppHttpFileSource);
            if (auto itr = d->providers.find(std::type_index(sourceType)); itr != d->providers.end()) {
                provider = itr->second;
            } else {
                fail(QXmppError { encrypted ? u"No provider for uploading encrypted files has been registered"_s : u"No provider for uploading files has been registered"_s, {} });
                co_return;
            }
        }
        file.d->upload = uploadFile(provider, file.d->filePath, file.d->description);
    }

    for (const auto &file : std::as_const(sending->files)) {
        const auto &upload = file.d->upload;
        if (!upload) {
            continue;
        }
        // The upload is held by the file, so the handlers do not hold the file.
        std::weak_ptr<FileSharing::SendingFile::Data> weakFile = file.d;
        auto updateProgress = [weakFile, events] {
            if (auto file = weakFile.lock(); file && file->upload->bytesTotal() > 0) {
                file->bytesTransferred = file->upload->bytesTransferred();
                file->bytesTotal = file->upload->bytesTotal();
            }
            events->notify();
        };
        // progress may have been reported while starting the upload
        updateProgress();
        connect(upload.get(), &QXmppFileUpload::progressChanged, this, updateProgress);
        auto finishUpload = [weakFile, events] {
            if (auto file = weakFile.lock()) {
                auto result = file->upload->result();
                file->bytesTransferred = file->upload->bytesTransferred();
                file->bytesTotal = file->upload->bytesTotal();
                if (auto *fileResult = std::get_if<QXmppFileUpload::FileResult>(&result)) {
                    fileResult->fileShare.setId(file->id);
                    file->uploaded = std::move(*fileResult);
                    file->state = FileSharing::SendingFile::State::Uploaded;
                } else if (auto *error = std::get_if<QXmppError>(&result)) {
                    file->finish(FileSharing::SendingFile::State::Failed, std::move(*error));
                } else {
                    file->finish(FileSharing::SendingFile::State::Cancelled);
                }
            }
            events->notify();
        };
        if (upload->isFinished()) {
            finishUpload();
        } else {
            connect(upload.get(), &QXmppFileUpload::finished, this, finishUpload);
            if (!upload->d->metadataReady) {
                upload->d->metadataHandlers.push_back([events] { events->notify(); });
            }
        }
    }

    auto isFinished = [](const FileSharing::SendingFile &file) {
        return !file.d->upload || file.d->upload->isFinished();
    };
    auto isFailed = [](const FileSharing::SendingFile &file) {
        return file.d->upload && file.d->upload->isFinished() && !file.d->uploaded.value();
    };
    auto failure = [](const FileSharing::SendingFile &file) -> FileSharing::Sending::Result {
        return std::visit(
            overloaded {
                [](QXmppError &&error) -> FileSharing::Sending::Result { return std::move(error); },
                [](Cancelled &&cancelled) -> FileSharing::Sending::Result { return cancelled; },
                [](QXmppFileUpload::FileResult &&) -> FileSharing::Sending::Result { Q_UNREACHABLE(); },
            },
            file.d->upload->result());
    };
    auto wait = [events] {
        events->waiting = true;
        return events->promise.task();
    };

    auto isUploaded = [](const FileSharing::SendingFile &file) {
        return file.d->uploaded.value().has_value();
    };

    if (!messageSent) {
        auto isReady = [&](const FileSharing::SendingFile &file) {
            return isFinished(file) || (attachSources && file.d->upload->d->metadataReady);
        };
        while (!std::ranges::all_of(sending->files, isReady) && std::ranges::none_of(sending->files, isFailed)) {
            co_await wait().withContext(this);
        }

        // Waiting for short uploads saves the messages attaching the sources.
        if (attachSources && !std::ranges::all_of(sending->files, isFinished)) {
            const auto elapsed = std::chrono::milliseconds(uploadTimer.elapsed());
            QTimer::singleShot(std::max(ShortUploadDuration - elapsed, 0ms), this, [events] {
                events->shortUploadTimeout = true;
                events->notify();
            });
        }
        // The measurement starts after the first progress. The time for connecting and the data
        // only buffered by the socket at the beginning would falsify it.
        std::optional<std::pair<std::chrono::milliseconds, quint64>> firstProgress;
        auto isShort = [&] {
            if (events->shortUploadTimeout) {
                return false;
            }
            quint64 transferred = 0;
            quint64 total = 0;
            for (const auto &file : std::as_const(sending->files)) {
                if (file.d->upload) {
                    transferred += file.d->bytesTransferred.value();
                    total += file.d->bytesTotal.value();
                }
            }
            if (transferred == 0) {
                return true;
            }
            const auto now = std::chrono::milliseconds(uploadTimer.elapsed());
            if (!firstProgress) {
                firstProgress = { now, transferred };
            }
            const auto measuredTime = now - firstProgress->first;
            const auto measuredBytes = transferred - firstProgress->second;
            if (measuredTime < MeasuringDuration || measuredBytes == 0 || transferred >= total) {
                return true;
            }
            const auto remaining = measuredTime * (double(total - transferred) / double(measuredBytes));
            return now + remaining < ShortUploadDuration;
        };
        while (attachSources && !std::ranges::all_of(sending->files, isFinished) && std::ranges::none_of(sending->files, isFailed) && isShort()) {
            co_await wait().withContext(this);
        }

        // nothing has been sent yet, so no file is sent if one could not be uploaded
        if (auto failed = std::ranges::find_if(sending->files, isFailed); failed != sending->files.end()) {
            fail(failure(*failed));
            co_return;
        }
        if (sending->cancelled) {
            fail(Cancelled());
            co_return;
        }
    }

    const auto fileCount = size_t(sending->files.size());
    // files whose sources do not need to be attached anymore
    std::vector<bool> handled(fileCount, false);
    std::vector<std::optional<QXmppTask<Result<Messages::Sent>>>> attachmentTasks(fileCount);
    QList<std::optional<Result<Messages::Sent>>> attachments(fileCount);
    std::vector<QString> attachmentIds(fileCount);

    if (messageSent && std::ranges::all_of(sending->files, isUploaded)) {
        sending->state = State::Sending;
    }
    while (!messageSent) {
        const bool allUploaded = std::ranges::all_of(sending->files, isUploaded);
        if (allUploaded) {
            sending->state = State::Sending;
        }

        setReflectionIds(message);
        const auto fileShares = transform<QList<QXmppFileShare>>(sending->files, [](const FileSharing::SendingFile &file) {
            if (const auto &uploaded = file.d->uploaded.value()) {
                return uploaded->fileShare;
            }
            // the sources are attached later
            QXmppFileShare fileShare;
            fileShare.setId(file.d->id);
            fileShare.setMetadata(file.d->upload->d->metadata);
            return fileShare;
        });
        QXmppBitsOfBinaryDataList dataBlobs;
        for (const auto &file : std::as_const(sending->files)) {
            const auto &uploaded = file.d->uploaded.value();
            dataBlobs.append(uploaded ? uploaded->dataBlobs : file.d->upload->d->dataBlobs);
        }

        // A body can only contain the URL of one file without any text, the others are sent in
        // additional messages with the sources of the file (XEP-0447).
        auto fileMessage = message;
        const bool hasText = !message.body().isEmpty();
        const bool urlInBody = allUploaded && fileCount == 1 && !hasText;
        // files only to be attached for recipients of an encryption protecting only the body
        std::vector<bool> attachedForBodyOnly(fileCount, false);
        bool hasAesGcmBody = hasText;
        for (size_t i = 0; i < fileCount; i++) {
            handled[i] = false;
            if (!isUploaded(sending->files.at(i))) {
                continue;
            }
            const auto &fileShare = fileShares.at(i);
            const auto url = fallbacksEnabled ? fallbackUrl(fileShare) : std::nullopt;
            if (url && urlInBody) {
                setFallbackBody(fileMessage, *url, fileShare.metadata().description());
            }
            handled[i] = !url || urlInBody;
            if (fallbacksEnabled && encrypted && hasAesGcmUrl(fileShare)) {
                // without a text, the first file is the body
                attachedForBodyOnly[i] = hasAesGcmBody;
                hasAesGcmBody = true;
            }
        }
        addFiles(fileMessage, fileShares, dataBlobs);

        d->bodyOnlyInfos[message.id()] = { .keepText = hasText || !fallbacksEnabled };
        events->messageResult.reset();
        if (reserved) {
            std::exchange(reserved, {})->finish(OutgoingMessages::DeferredMessage { std::move(fileMessage), params });
        } else {
            client()->sendMessage(std::move(fileMessage), params).then(this, onMessageResult);
        }
        while (!events->messageResult) {
            co_await wait().withContext(this);
        }
        d->bodyOnlyInfos.erase(message.id());

        if (auto *error = std::get_if<QXmppError>(&*events->messageResult)) {
            // With an encryption protecting only the body, a message without a text can not be sent
            // until it contains the URL of a file.
            const auto sendError = error->value<SendError>();
            const bool needsUrl = fallbacksEnabled && encrypted && !hasText && !hasAesGcmBody && !allUploaded &&
                (sendError == SendError::EncryptionError || sendError == SendError::NoEncryptionRecipients);
            if (!needsUrl) {
                fail(QXmppError(*error));
                co_return;
            }
            while (!std::ranges::all_of(sending->files, isFinished) && std::ranges::none_of(sending->files, isFailed)) {
                co_await wait().withContext(this);
            }
            if (auto failed = std::ranges::find_if(sending->files, isFailed); failed != sending->files.end()) {
                fail(failure(*failed));
                co_return;
            }
            if (sending->cancelled) {
                fail(Cancelled());
                co_return;
            }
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
        for (size_t i = 0; i < fileCount; i++) {
            if (handled[i]) {
                sending->files.at(i).d->finish(FileSharing::SendingFile::State::Sent);
            }
        }
        sending->finishMessage(Result<Messages::Sent>(sent));
        break;
    }

    // sent after the message they are attached to, once the file has been uploaded
    while (true) {
        for (size_t i = 0; i < fileCount; i++) {
            const auto &file = sending->files.at(i);
            if (handled[i] || !isFinished(file)) {
                continue;
            }
            handled[i] = true;
            if (const auto &uploaded = file.d->uploaded.value()) {
                auto attachment = createAttachment(message, uploaded->fileShare, fallbacksEnabled);
                const auto attachmentId = attachment.id();
                if (encrypted) {
                    d->bodyOnlyInfos[attachmentId] = { .keepText = !fallbacksEnabled, .thumbnail = thumbnailDataUri(uploaded->fileShare, uploaded->dataBlobs) };
                }
                attachmentTasks[i] = client()->sendMessage(std::move(attachment), params);
                attachmentIds[i] = attachmentId;
            } else {
                attachments[i] = std::visit(
                    overloaded {
                        [](const QXmppError &error) -> Result<Messages::Sent> { return error; },
                        [](const auto &) -> Result<Messages::Sent> { return QXmppError { u"Uploading the file has been cancelled"_s, SendError::Cancelled }; },
                    },
                    failure(file));
            }
        }
        if (std::ranges::all_of(handled, std::identity())) {
            break;
        }
        co_await wait().withContext(this);
    }

    sending->state = State::Sending;
    for (size_t i = 0; i < fileCount; i++) {
        if (attachmentTasks[i]) {
            attachments[i] = co_await attachmentTasks[i]->withContext(this);
            d->bodyOnlyInfos.erase(attachmentIds[i]);
            if (auto *error = std::get_if<QXmppError>(&*attachments[i])) {
                sending->files.at(i).d->finish(FileSharing::SendingFile::State::Failed, QXmppError(*error));
            } else {
                sending->files.at(i).d->finish(FileSharing::SendingFile::State::Sent);
            }
        }
    }

    if (sending->cancelled) {
        sending->finish(Cancelled());
        co_return;
    }
    std::optional<Messages::Sent> sentMessage;
    if (!messageSent) {
        sentMessage = std::get<Messages::Sent>(*sending->messageResult);
    }
    sending->finish(FileSharing::Sent { std::move(sentMessage), std::move(attachments) });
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
