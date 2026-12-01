// SPDX-FileCopyrightText: 2022 Jonah Brüchert <jbb@kaidan.im>
// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppFileSharingManager.h"

#include "QXmppBitsOfBinaryContentId.h"
#include "QXmppBitsOfBinaryData.h"
#include "QXmppClient.h"
#include "QXmppConstants_p.h"
#include "QXmppE2eeMetadata.h"
#include "QXmppEncryptedFileSource.h"
#include "QXmppFallback.h"
#include "QXmppFileMetadata.h"
#include "QXmppFileShare.h"
#include "QXmppHashing_p.h"
#include "QXmppHttpFileSource.h"
#include "QXmppJid.h"
#include "QXmppMamManager.h"
#include "QXmppMessageContext.h"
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
#include <unordered_map>
#include <utility>

#include <QFile>
#include <QFileInfo>
#include <QFutureInterface>
#include <QMimeDatabase>
#include <QNetworkAccessManager>
#include <QNetworkReply>

using namespace QXmpp;
using namespace QXmpp::Private;

using MetadataGenerator = QXmppFileSharingManager::MetadataGenerator;
using MetadataGeneratorResult = QXmppFileSharingManager::MetadataGeneratorResult;

// The manager generates a hash with each hash algorithm
static std::vector<HashAlgorithm> hashAlgorithms()
{
    return { HashAlgorithm::Sha256, HashAlgorithm::Blake2b_256 };
}

class QXmppFileUploadPrivate
{
public:
    std::shared_ptr<QXmppFileSharingProvider::Upload> providerUpload;
    QFuture<std::shared_ptr<MetadataGeneratorResult>> metadataFuture;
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
};

/*!
    \class QXmppFileUpload
    \inmodule QXmpp

    \brief Provides progress of stateless file sharing uploads.

    \since QXmpp 1.5
*/

/*!
    \class QXmppFileUpload::FileResult
    \inmodule QXmpp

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
    d->metadataFuture.cancel();
    d->hashesFuture.cancel();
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

    \brief Provides progress of stateless file sharing uploads.

    \since QXmpp 1.5
*/

/*!
    \struct QXmppFileDownload::Downloaded
    \inmodule QXmpp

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
    // input
    QString filePath;
    std::optional<QString> description;
    // set while uploading and afterwards
    std::shared_ptr<QXmppFileUpload> upload;
};

struct FileSharing::Sending::Data {
    QProperty<State> state { State::Uploading };
    QList<SendingFile> files;
    std::optional<Result> result;
    QList<QXmppPromise<Result>> waiting;
    bool cancelled = false;

    void finish(Result &&value)
    {
        if (result) {
            return;
        }
        result = std::move(value);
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
    \class QXmpp::FileSharing::Sending
    \inmodule QXmpp

    \brief Uploads files and sends them in a message, see QXmppFileSharingManager::sendFiles().

    Cheap to copy, all copies share the same state. The files are uploaded and sent also if no
    copy is left.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::FileSharing::Sending::State

    \value Uploading The files are being uploaded.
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
    \struct QXmpp::FileSharing::Sent
    \inmodule QXmpp

    \brief Result of the messages sent by QXmpp::FileSharing::Sending.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::FileSharing::Sent::message

    The message containing the files.
*/

/*!
    \variable QXmpp::FileSharing::Sent::attachments

    Results of the additional messages with the sources of single files for clients without
    \xep{0447}{Stateless file sharing}, in the order of the files.
*/

/*!
    \typedef QXmpp::FileSharing::Sending::Result

    Contains QXmpp::FileSharing::Sent, QXmpp::Cancelled or QXmppError.
*/

FileSharing::SendingFile::SendingFile()
    : d(std::make_shared<Data>())
{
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

    Has no effect once the messages are being sent.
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

struct FileMessages {
    QXmppMessage message;
    // additional messages with the sources of single files
    QList<QXmppMessage> attachments;
};

// Creates the message containing the files and the additional messages for clients not supporting
// stateless file sharing.
static FileMessages createFileMessages(QXmppMessage &&message, const QList<QXmppFileUpload::FileResult> &files)
{
    setReflectionIds(message);

    QList<QXmppFileShare> fileShares;
    auto dataBlobs = message.bitsOfBinaryData();
    for (const auto &file : files) {
        fileShares.append(file.fileShare);
        dataBlobs.append(file.dataBlobs);
    }
    message.setSharedFiles(fileShares);
    message.setBitsOfBinaryData(dataBlobs);

    QList<QXmppMessage> attachments;
    if (fileShares.size() == 1 && message.body().isEmpty()) {
        const auto &fileShare = fileShares.constFirst();
        if (const auto url = fallbackUrl(fileShare)) {
            setFallbackBody(message, *url, fileShare.metadata().description());
        }
    } else {
        // A body can only contain one file without any text, so each file is sent in an
        // additional message with its sources (XEP-0447).
        for (const auto &fileShare : std::as_const(fileShares)) {
            const auto url = fallbackUrl(fileShare);
            if (!url) {
                continue;
            }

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
            setFallbackBody(attachment, *url, fileShare.metadata().description());
            attachments.append(std::move(attachment));
        }
    }

    // stored by the server (XEP-0334) without a body
    if (message.body().isEmpty()) {
        message.addHint(QXmppMessage::Store);
    }

    return { std::move(message), std::move(attachments) };
}

// Sets an ID referenced by the additional messages with the sources of the file, returns whether
// the file had none.
static bool setFileId(QXmppFileShare &fileShare)
{
    if (!fileShare.id().isEmpty()) {
        return false;
    }
    fileShare.setId(QXmppUtils::generateStanzaUuid());
    return true;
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
    const auto e2eeMetadata = message.e2eeMetadata();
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

class QXmppFileSharingManagerPrivate
{
public:
    MetadataGenerator metadataGenerator = [](std::unique_ptr<QIODevice>) -> QFuture<std::shared_ptr<MetadataGeneratorResult>> {
        return makeReadyFuture(std::make_shared<MetadataGeneratorResult>());
    };
    std::unordered_map<std::type_index, std::shared_ptr<QXmppFileSharingProvider>> providers;
};

/*!
    \class QXmppFileSharingProvider
    \inmodule QXmpp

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
    \ingroup qxmpp-managers

    The file sharing manager allows to easily send and retrieve files in a chat.

    \section1 Sending files

    sendFiles() uploads files and sends them in a message (\xep{0447}{Stateless file sharing}).
    For clients without stateless file sharing, the message contains the URL of a single file as
    body. If it contains several files or a text, each file is sent in an additional message with
    its sources attached to the message (QXmppMessage::setFileSourcesAttachments()) and the URL as
    body. Encrypted files have no URL that such clients could use.

    \code
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s),
                                      { { u"/home/me/beach.jpg"_s }, { u"/home/me/sunset.jpg"_s } });
    m_progressNotifier = sending.files().constFirst().bytesTransferred().addNotifier([] { ... });
    sending.result().then(this, [](QXmpp::FileSharing::Sending::Result &&result) { ... });
    \endcode

    \section1 Receiving files

    Received messages with \xep{0066}{Out of Band Data} containing HTTP URLs contain the files in
    QXmppMessage::sharedFiles(), unless the sender supports stateless file sharing. If the body is
    the URL of the file, it is marked as fallback for \c urn:xmpp:sfs:0 (QXmppFallback).

    \since QXmpp 1.5
*/

QXmppFileSharingManager::QXmppFileSharingManager()
    : d(std::make_unique<QXmppFileSharingManagerPrivate>())
{
    // before handlers of applications, so they can use the files
    hooks().add<Messages::Received>(&parseOutOfBandFiles, HookSequence::Early);
    hooks().add<Mam::MessageReceived>(&parseOutOfBandFiles, HookSequence::Early);
}

QXmppFileSharingManager::~QXmppFileSharingManager() = default;

/*!
    \typedef QXmppFileSharingManager::MetadataGenerator

    The function signature of a metadata \a generator function

    \a generator.
*/

/*!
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

    auto metadataIoDevice = openFile();
    auto hashesIoDevice = openFile();
    auto uploadIoDevice = openFile();

    if (upload->d->finished) {
        // error occurred while opening file
        return upload;
    }

    upload->d->metadataFuture = d->metadataGenerator(std::move(metadataIoDevice));
    upload->d->hashesFuture = calculateHashes(std::move(hashesIoDevice), hashAlgorithms());

    auto onProgress = [upload](quint64 sent, quint64 total) {
        upload->d->bytesSent = sent;
        upload->d->bytesTotal = total;
        Q_EMIT upload->progressChanged();
    };
    auto onFinished = [this, upload](QXmppFileSharingProvider::UploadResult uploadResult) {
        // free memory
        upload->d->providerUpload.reset();
        if (std::holds_alternative<std::any>(uploadResult)) {
            upload->d->source = std::get<std::any>(std::move(uploadResult));
            await(upload->d->metadataFuture, this, [this, upload](auto &&result) mutable {
                if (result->dimensions) {
                    upload->d->metadata.setWidth(result->dimensions->width());
                    upload->d->metadata.setHeight(result->dimensions->height());
                }
                if (result->length) {
                    upload->d->metadata.setLength(*result->length);
                }

                if (!result->thumbnails.empty()) {
                    QList<QXmppThumbnail> thumbnails;
                    thumbnails.reserve(result->thumbnails.size());
                    upload->d->dataBlobs.reserve(result->thumbnails.size());

                    for (const auto &metadataThumb : result->thumbnails) {
                        auto bobData = QXmppBitsOfBinaryData::fromByteArray(metadataThumb.data);
                        bobData.setContentType(metadataThumb.mimeType);

                        QXmppThumbnail thumbnail;
                        thumbnail.setHeight(metadataThumb.height);
                        thumbnail.setWidth(metadataThumb.width);
                        thumbnail.setMediaType(metadataThumb.mimeType);
                        thumbnail.setUri(bobData.cid().toCidUrl());

                        thumbnails.append(std::move(thumbnail));
                        upload->d->dataBlobs.append(std::move(bobData));
                    }
                    upload->d->metadata.setThumbnails(thumbnails);
                }

                await(upload->d->hashesFuture, this, [upload](auto hashResult) mutable {
                    auto &hashValue = hashResult->result;
                    if (std::holds_alternative<std::vector<QXmppHash>>(hashValue)) {
                        auto hashes = transform<QList<QXmppHash>>(std::get<std::vector<QXmppHash>>(std::move(hashValue)), [](auto &&hash) {
                            return hash;
                        });
                        upload->d->metadata.setHashes(hashes);
                        upload->d->success = true;
                    } else if (std::holds_alternative<Cancelled>(hashValue)) {
                        upload->d->cancelled = true;
                    } else if (std::holds_alternative<QXmppError>(hashValue)) {
                        upload->d->error = std::get<QXmppError>(std::move(hashValue));
                    }
                    upload->reportFinished();
                });
            });
        } else if (std::holds_alternative<Cancelled>(uploadResult)) {
            upload->d->cancelled = true;
            upload->reportFinished();
        } else if (std::holds_alternative<QXmppError>(uploadResult)) {
            upload->d->error = std::get<QXmppError>(std::move(uploadResult));
            upload->reportFinished();
        }
    };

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
        if (std::holds_alternative<QXmppError>(result)) {
            download->reportFinished(std::get<QXmppError>(std::move(result)));
            return;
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

        await(download->d->hashesFuture, this, [download](HashVerificationResultPtr hashResult) {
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
    };

    fileShare.visitSources([&](const std::any &source) {
        if (auto provider = providerForSource(source)) {
            download->d->providerDownload = provider->downloadFile(source, std::move(output), std::move(onProgress), std::move(onFinished));
            return true;
        }
        return false;
    });

    return download;
}

/*!
    Uploads \a files and sends them in \a message, see \l {Sending files}.

    The message is sent with QXmppClient::sendMessage(), its body is a text for the files, e.g.
    a caption. The end-to-end encryption is selected via QXmpp::Messages::SelectEncryption
    before uploading, unless \a params force one (QXmppSendStanzaParams::setForcedEncryption()).
    With an encryption, the files are uploaded via the provider registered for
    QXmppEncryptedFileSource, otherwise via the one for QXmppHttpFileSource. The messages are sent
    with the selected encryption, even if the selection has changed in the meantime.

    Files of an earlier upload must match the encryption: encrypted files are not sent
    unencrypted and unencrypted files are not sent encrypted.

    \since QXmpp 1.18
*/
FileSharing::Sending QXmppFileSharingManager::sendFiles(QXmppMessage &&message, QList<FileSharing::FileToSend> files, QXmppSendStanzaParams params)
{
    FileSharing::Sending sending;
    for (auto &file : files) {
        FileSharing::SendingFile sendingFile;
        if (auto *uploaded = std::get_if<QXmppFileUpload::FileResult>(&file.file)) {
            sendingFile.d->uploaded = std::move(*uploaded);
        } else {
            sendingFile.d->filePath = std::get<QString>(file.file);
            sendingFile.d->description = std::move(file.description);
            sendingFile.d->bytesTotal = quint64(std::max<qint64>(QFileInfo(sendingFile.d->filePath).size(), 0));
        }
        sending.d->files.append(std::move(sendingFile));
    }
    sendFilesTask(sending.d, std::move(message), std::move(params));
    return sending;
}

QXmppTask<void> QXmppFileSharingManager::sendFilesTask(std::shared_ptr<FileSharing::Sending::Data> sending, QXmppMessage message, QXmppSendStanzaParams params)
{
    using State = FileSharing::Sending::State;

    if (sending->files.isEmpty()) {
        sending->finish(QXmppError { u"No files to send"_s, {} });
        co_return;
    }

    // The encryption is selected once, so the files are uploaded for it.
    QString encryption;
    if (auto forced = params.forcedEncryption()) {
        encryption = *forced;
    } else {
        auto to = Jid::fromString(message.to().isEmpty() ? client()->configuration().jidBare() : message.to());
        if (!to) {
            sending->finish(QXmppError { u"Invalid recipient"_s, {} });
            co_return;
        }
        Messages::EncryptionSelection selection(message, *to, params.isEncryptionRequired());
        co_await hooks().run<Messages::SelectEncryption>(selection).withContext(this);
        encryption = selection.encryption();
    }
    if (encryption.isEmpty() && params.isEncryptionRequired()) {
        sending->finish(QXmppError { u"No end-to-end encryption has been selected for a message that must be encrypted"_s, SendError::EncryptionError });
        co_return;
    }
    if (sending->cancelled) {
        sending->finish(Cancelled());
        co_return;
    }
    params.setForcedEncryption(encryption);
    const bool encrypted = !encryption.isEmpty();

    // files of an earlier upload
    for (const auto &file : std::as_const(sending->files)) {
        if (const auto &uploaded = file.d->uploaded.value()) {
            if (auto error = checkEncryption(uploaded->fileShare, encrypted)) {
                sending->finish(std::move(*error));
                co_return;
            }
        }
    }

    // upload all files at once, the first failure cancels the others
    struct Uploads {
        QXmppPromise<void> finished;
        qsizetype running = 0;
        std::optional<std::variant<Cancelled, QXmppError>> failure;
    };
    auto uploads = std::make_shared<Uploads>();
    std::weak_ptr<FileSharing::Sending::Data> weakSending = sending;

    auto finishUpload = [uploads, weakSending](FileSharing::SendingFile::Data &file) {
        auto result = file.upload->result();
        file.bytesTransferred = file.upload->bytesTransferred();
        file.bytesTotal = file.upload->bytesTotal();
        if (auto *fileResult = std::get_if<QXmppFileUpload::FileResult>(&result)) {
            setFileId(fileResult->fileShare);
            file.uploaded = std::move(*fileResult);
        } else if (!uploads->failure) {
            if (auto *error = std::get_if<QXmppError>(&result)) {
                uploads->failure = std::move(*error);
            } else {
                uploads->failure = Cancelled();
            }
            if (auto sending = weakSending.lock()) {
                for (const auto &other : std::as_const(sending->files)) {
                    if (other.d->upload && !other.d->upload->isFinished()) {
                        other.d->upload->cancel();
                    }
                }
            }
        }
        if (--uploads->running == 0) {
            uploads->finished.finish();
        }
    };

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
                sending->finish(QXmppError { encrypted ? u"No provider for uploading encrypted files has been registered"_s : u"No provider for uploading files has been registered"_s, {} });
                co_return;
            }
        }
        uploads->running++;
        file.d->upload = uploadFile(provider, file.d->filePath, file.d->description);
    }

    for (const auto &file : std::as_const(sending->files)) {
        const auto &upload = file.d->upload;
        if (!upload) {
            continue;
        }
        // The upload is held by the file, so the handlers do not hold the file.
        std::weak_ptr<FileSharing::SendingFile::Data> weakFile = file.d;
        auto updateProgress = [weakFile] {
            if (auto file = weakFile.lock(); file && file->upload->bytesTotal() > 0) {
                file->bytesTransferred = file->upload->bytesTransferred();
                file->bytesTotal = file->upload->bytesTotal();
            }
        };
        // progress may have been reported while starting the upload
        updateProgress();
        connect(upload.get(), &QXmppFileUpload::progressChanged, this, updateProgress);
        if (upload->isFinished()) {
            finishUpload(*file.d);
        } else {
            connect(upload.get(), &QXmppFileUpload::finished, this, [finishUpload, weakFile] {
                if (auto file = weakFile.lock()) {
                    finishUpload(*file);
                }
            });
        }
    }

    if (uploads->running > 0) {
        co_await uploads->finished.task().withContext(this);
    }
    if (uploads->failure) {
        sending->finish(std::visit([](auto &&failure) -> FileSharing::Sending::Result { return std::move(failure); }, std::move(*uploads->failure)));
        co_return;
    }
    if (sending->cancelled) {
        sending->finish(Cancelled());
        co_return;
    }

    sending->state = State::Sending;

    QList<QXmppFileUpload::FileResult> files;
    for (const auto &file : std::as_const(sending->files)) {
        auto uploaded = *file.d->uploaded.value();
        if (setFileId(uploaded.fileShare)) {
            file.d->uploaded = uploaded;
        }
        files.append(std::move(uploaded));
    }
    auto fileMessages = createFileMessages(std::move(message), files);

    auto sent = co_await client()->sendMessage(std::move(fileMessages.message), params).withContext(this);
    if (auto *error = std::get_if<QXmppError>(&sent)) {
        sending->finish(std::move(*error));
        co_return;
    }

    // sent after the message they are attached to
    std::vector<QXmppTask<Result<Messages::Sent>>> attachmentTasks;
    for (auto &attachment : fileMessages.attachments) {
        attachmentTasks.push_back(client()->sendMessage(std::move(attachment), params));
    }
    QList<Result<Messages::Sent>> attachments;
    for (auto &task : attachmentTasks) {
        attachments.append(co_await task.withContext(this));
    }

    sending->finish(FileSharing::Sent { std::get<Messages::Sent>(std::move(sent)), std::move(attachments) });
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
