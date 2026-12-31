// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppBitsOfBinaryContentId.h"
#include "QXmppBitsOfBinaryData.h"
#include "QXmppConstants_p.h"
#include "QXmppE2eeMetadata.h"
#include "QXmppEncryptedFileSource.h"
#include "QXmppFallback.h"
#include "QXmppFileMetadata.h"
#include "QXmppFileShare.h"
#include "QXmppFileShare_p.h"
#include "QXmppFileSharingManager.h"
#include "QXmppFileSharingManager_p.h"
#include "QXmppHashing_p.h"
#include "QXmppHttpFileSource.h"
#include "QXmppHttpTransfers_p.h"
#include "QXmppMessage.h"
#include "QXmppMessageContext.h"
#include "QXmppOutOfBandUrl.h"
#include "QXmppThumbnail.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "StringLiterals.h"

#include <algorithm>
#include <any>
#include <ranges>

#include <QDomElement>
#include <QMimeDatabase>
#include <QUrl>
#include <QXmlStreamWriter>

using namespace QXmpp;
using namespace QXmpp::Private;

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
std::optional<std::any> QXmpp::Private::secureSource(const std::any &source, bool allowInsecure)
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
QUrl QXmpp::Private::firstSourceUrl(const std::any &source)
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
