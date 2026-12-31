// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppFileEncryption.h"
#include "QXmppFileSharing_p.h"
#include "QXmppHttpTransfers_p.h"
#include "QXmppHttpUploadManager.h"
#include "QXmppJid_p.h"
#include "QXmppMessages.h"
#include "QXmppSendResult.h"

#include "StringLiterals.h"

#include <QNetworkReply>

using namespace QXmpp;
using namespace QXmpp::Private;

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
QXmppError QXmpp::Private::withTransferError(QXmppError &&error)
{
    if (!error.holdsType<FileSharing::TransferError>()) {
        const auto type = transferErrorType(error);
        error.error = FileSharing::TransferError { .type = type, .description = error.description, .details = std::move(error.error) };
    }
    return std::move(error);
}

// A QXmppError with a FileSharing::TransferError of type as its details.
QXmppError QXmpp::Private::makeTransferError(QString description, FileSharing::TransferError::Type type)
{
    return FileSharing::TransferError { .type = type, .description = std::move(description) }.toError();
}

// The FileSharing::TransferError of an error of uploading, downloading or sending a file.
FileSharing::TransferError QXmpp::Private::toTransferError(QXmppError &&error)
{
    auto converted = withTransferError(std::move(error));
    return std::any_cast<FileSharing::TransferError>(std::move(converted.error));
}

// The FileSharing::TransferError of an error of sending a message with files or their sources.
FileSharing::TransferError QXmpp::Private::toMessageTransferError(QXmppError &&error)
{
    auto converted = toTransferError(std::move(error));
    converted.stage = FileSharing::TransferError::Stage::Message;
    return converted;
}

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

QString QXmpp::Private::attachToId(const QXmppMessage &message)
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
