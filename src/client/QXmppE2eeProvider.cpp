// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppE2eeProvider.h"

#include "QXmppIqStanza.h"

namespace QXmpp::E2ee {

namespace {

// Providers are stored as handlers of this hook, so they share the lifetime rules of hooks.
struct ProviderLookup {
    static constexpr QStringView Name = u"org.qxmpp.e2ee.provider";
    // namespace of the encryption
    using Key = QStringView;
    using Signature = Provider();
};

}  // namespace

/*!
    Writes the content to be encrypted to \a writer: the payload and the error. The error
    declares the namespace \c{jabber:client}, so the content can be written outside of the IQ,
    e.g. into an envelope of \xep{0420}{Stanza Content Encryption}.
*/
void EncryptIqRequest::writeContent(QXmlStreamWriter *writer) const
{
    Private::writeIqContent(writer, m_payload, m_error);
}

/*!
    \class QXmpp::E2ee::Providers
    \inmodule QXmpp
    \inheaderfile QXmppE2eeProvider.h

    Registry of the end-to-end encryption providers of a client, one per encryption.

    It is a view on the hooks of the client (see QXmpp::Hooks): extensions add their providers
    via \c {QXmpp::E2ee::Providers(hooks()).add()}, also in their constructor. A provider is
    removed when its owner is destroyed or, for extensions, removed from the client.

    \since QXmpp 1.18
*/

Providers::Providers(Hooks hooks)
    : m_hooks(std::move(hooks))
{
}

/*!
    Adds \a provider. If another provider for the same encryption exists, the one added first is
    used and a warning is logged.
*/
void Providers::add(Provider provider) const
{
    const auto encryption = provider.encryption;
    m_hooks.add<ProviderLookup>(encryption, [provider = std::move(provider)] { return provider; });
}

/*!
    Returns the provider for the encryption with the namespace \a encryption.
*/
std::optional<Provider> Providers::find(QStringView encryption) const
{
    return m_hooks.run<ProviderLookup>(encryption);
}

/*!
    \struct QXmpp::E2ee::Provider
    \inmodule QXmpp
    \inheaderfile QXmppE2eeProvider.h

    End-to-end encryption provider, registered per encryption via QXmpp::E2ee::Providers.

    The provider decrypts incoming and encrypts outgoing messages and optionally IQs for the
    message pipeline (see QXmpp::Messages). It consists of function members instead of virtual
    functions, so it can be extended without breaking the ABI.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::E2ee::Provider::encryption

    Namespace of the encryption, e.g. QXmpp::E2ee::Omemo2. It must reference static storage, like
    the namespace of the encrypted container (see
    QXmpp::Xml::Registry::registerEncryptedContainer()).
*/

/*!
    \variable QXmpp::E2ee::Provider::contentEncryption

    What the encryption encrypts. With QXmpp::E2ee::ContentEncryption::BodyOnly, the content of
    QXmpp::E2ee::Decrypted contains only the body and encryptMessage only encrypts the body of
    QXmpp::E2ee::EncryptRequest::bodyOnlyMessage(), the pipeline sends its allowed elements in
    the clear.
*/

/*!
    \variable QXmpp::E2ee::Provider::decryptMessage

    Decrypts a received message.
*/

/*!
    \variable QXmpp::E2ee::Provider::encryptMessage

    Encrypts a message to be sent.
*/

/*!
    \variable QXmpp::E2ee::Provider::encryptIq

    Optional. Encrypts an IQ to be sent.
*/

/*!
    \variable QXmpp::E2ee::Provider::decryptIq

    Optional. Decrypts a received IQ. The content of QXmpp::E2ee::Decrypted replaces the child
    elements of the IQ.
*/

/*!
    \variable QXmpp::E2ee::Provider::priority

    A received message with elements of several encryptions is decrypted by the provider with
    the highest priority, e.g. OMEMO 2 instead of OMEMO 0.
*/

/*!
    \variable QXmpp::E2ee::Provider::isEnabled

    Optional. Whether received messages are decrypted, e.g. false while the encryption is
    disabled. Messages of a disabled encryption are handled like ones of an unsupported
    encryption.
*/

/*!
    \class QXmpp::E2ee::DecryptRequest
    \inmodule QXmpp
    \inheaderfile QXmppE2eeProvider.h

    Message to be decrypted by QXmpp::E2ee::Provider::decryptMessage.

    The request types have getters and setters, so fields can be added in a source compatible
    way.

    \since QXmpp 1.18
*/

/*!
    \fn QXmpp::E2ee::DecryptRequest::DecryptRequest(QXmppMessage message, QXmpp::Jid senderJid)

    Constructs a request for decrypting \a message from the real sender \a senderJid.
*/

/*!
    \fn const QXmppMessage &QXmpp::E2ee::DecryptRequest::message() const

    Returns the received message.
*/

/*!
    \fn void QXmpp::E2ee::DecryptRequest::setMessage(QXmppMessage message)

    Sets the received \a message.
*/

/*!
    \fn const QXmpp::Jid &QXmpp::E2ee::DecryptRequest::senderJid() const

    Returns the real sender resolved by the pipeline, e.g. not the room JID in MUC rooms.
*/

/*!
    \fn void QXmpp::E2ee::DecryptRequest::setSenderJid(QXmpp::Jid jid)

    Sets the real sender to \a jid.
*/

/*!
    \class QXmpp::E2ee::Decrypted
    \inmodule QXmpp
    \inheaderfile QXmppE2eeProvider.h

    Result of a successful decryption.

    \since QXmpp 1.18
*/

/*!
    \fn const QDomElement &QXmpp::E2ee::Decrypted::content() const

    Returns the decrypted \c{<content/>} element of \xep{0420}{Stanza Content Encryption}, which
    the pipeline merges into the message. It is a null element for messages only used by the
    encryption (e.g. OMEMO key exchange), which are not delivered.
*/

/*!
    \fn void QXmpp::E2ee::Decrypted::setContent(QDomElement content)

    Sets the decrypted \a content.
*/

/*!
    \fn const QXmppE2eeMetadata &QXmpp::E2ee::Decrypted::metadata() const

    Returns the end-to-end encryption metadata of the message, e.g. the key of the sender.
*/

/*!
    \fn void QXmpp::E2ee::Decrypted::setMetadata(QXmppE2eeMetadata metadata)

    Sets the end-to-end encryption \a metadata of the message.
*/

/*!
    \fn const std::optional<QXmpp::Jid> &QXmpp::E2ee::Decrypted::sceFrom() const

    Returns the 'from' affix of \xep{0420}{Stanza Content Encryption}, checked by the pipeline
    against the sender. It is \c std::nullopt if the encryption uses no SCE (OMEMO 0). Providers must
    fail if the affix is invalid, otherwise it would not be checked.
*/

/*!
    \fn void QXmpp::E2ee::Decrypted::setSceFrom(std::optional<QXmpp::Jid> jid)

    Sets the 'from' affix to \a jid.
*/

/*!
    \fn const std::optional<QXmpp::Jid> &QXmpp::E2ee::Decrypted::sceTo() const

    Returns the 'to' affix of \xep{0420}{Stanza Content Encryption}, checked by the pipeline
    against the recipient. It is \c std::nullopt if the encryption uses no SCE (OMEMO 0). Providers
    must fail if the affix is invalid, otherwise it would not be checked.
*/

/*!
    \fn void QXmpp::E2ee::Decrypted::setSceTo(std::optional<QXmpp::Jid> jid)

    Sets the 'to' affix to \a jid.
*/

/*!
    \struct QXmpp::E2ee::NoEnvelope
    \inmodule QXmpp
    \inheaderfile QXmppE2eeProvider.h

    Result of a decryption: the message is encrypted, but not for this device.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::E2ee::NoEnvelope::sentByThisDevice

    Whether the message has been sent by this device, e.g. reflected by a MUC room or retrieved
    via \xep{0313}{Message Archive Management}: the sending device does not encrypt for itself.
*/

/*!
    \struct QXmpp::E2ee::AlreadyDecrypted
    \inmodule QXmpp
    \inheaderfile QXmppE2eeProvider.h

    Result of a decryption: the message has already been decrypted before, e.g. because it has
    been received twice. Applications ignore it without reporting an error.

    \since QXmpp 1.18
*/

/*!
    \typealias QXmpp::E2ee::DecryptResult

    Result of QXmpp::E2ee::Provider::decryptMessage and QXmpp::E2ee::Provider::decryptIq:
    QXmpp::E2ee::Decrypted, QXmpp::E2ee::NoEnvelope, QXmpp::E2ee::AlreadyDecrypted or an error.

    \since QXmpp 1.18
*/

/*!
    \class QXmpp::E2ee::EncryptRequest
    \inmodule QXmpp
    \inheaderfile QXmppE2eeProvider.h

    Message to be encrypted by QXmpp::E2ee::Provider::encryptMessage.

    \since QXmpp 1.18
*/

/*!
    \fn const QXmppMessage &QXmpp::E2ee::EncryptRequest::message() const

    Returns the message to be encrypted. The provider encrypts its sensitive elements
    (QXmpp::SceSensitive).
*/

/*!
    \fn void QXmpp::E2ee::EncryptRequest::setMessage(QXmppMessage message)

    Sets the \a message to be encrypted.
*/

/*!
    \fn const QList<QXmpp::Jid> &QXmpp::E2ee::EncryptRequest::recipientJids() const

    Returns the bare JIDs of the recipients, for MUC rooms the members supplied by the
    QXmpp::Messages::ResolveRecipients hook. The own devices are not included, the provider
    encrypts for them too.
*/

/*!
    \fn void QXmpp::E2ee::EncryptRequest::setRecipientJids(QList<QXmpp::Jid> jids)

    Sets the bare JIDs of the recipients to \a jids.
*/

/*!
    \fn const QXmppSendStanzaParams &QXmpp::E2ee::EncryptRequest::params() const

    Returns the parameters for sending the message.
*/

/*!
    \fn void QXmpp::E2ee::EncryptRequest::setParams(QXmppSendStanzaParams params)

    Sets the parameters for sending the message to \a params.
*/

/*!
    \fn std::optional<QXmppMessage> QXmpp::E2ee::EncryptRequest::bodyOnlyMessage() const

    Returns the message for the recipients of an encryption protecting only the body, created by
    the QXmpp::Messages::PrepareBodyOnly hook on the first call. It is \c std::nullopt if the
    message is not sent to them. Only called if there are such recipients.
*/

/*!
    \fn void QXmpp::E2ee::EncryptRequest::setBodyOnlyMessage(std::function<std::optional<QXmppMessage>()> create)

    Sets the function to \a create the message for the recipients of an encryption protecting
    only the body.
*/

/*!
    \class QXmpp::E2ee::Encrypted
    \inmodule QXmpp
    \inheaderfile QXmppE2eeProvider.h

    Result of a successful encryption.

    \since QXmpp 1.18
*/

/*!
    \fn const QXmpp::Xml::Extensions &QXmpp::E2ee::Encrypted::elements() const

    Returns the encrypted elements added to the public message, e.g. the OMEMO element. They must
    be registered as encrypted container (QXmpp::Xml::Registry::registerEncryptedContainer()), so
    they are serialized in the public part. The pipeline adds the \xep{0380}{Explicit Message
    Encryption} element and the fallback body.
*/

/*!
    \fn void QXmpp::E2ee::Encrypted::setElements(QXmpp::Xml::Extensions elements)

    Sets the encrypted \a elements.
*/

/*!
    \fn std::optional<QXmpp::E2ee::ContentEncryption> QXmpp::E2ee::Encrypted::contentEncryption() const

    Returns what has been encrypted if it differs from QXmpp::E2ee::Provider::contentEncryption
    for this message, e.g. QXmpp::E2ee::ContentEncryption::BodyOnly if a provider combining
    several encryptions used one protecting only the body. With BodyOnly, the elements in the
    clear are taken from QXmpp::E2ee::EncryptRequest::bodyOnlyMessage().
*/

/*!
    \fn void QXmpp::E2ee::Encrypted::setContentEncryption(std::optional<QXmpp::E2ee::ContentEncryption> contentEncryption)

    Sets what has been encrypted to \a contentEncryption.
*/

/*!
    \fn const QString &QXmpp::E2ee::Encrypted::encryption() const

    Returns the namespace announced in the \xep{0380}{Explicit Message Encryption} element and
    the fallback if it differs from QXmpp::E2ee::Provider::encryption, for providers registered
    with a namespace not used in stanzas. Providers combining several encryptions in one stanza
    announce one of them and document which one. It is reported via
    QXmpp::Messages::Sent::encryption().
*/

/*!
    \fn void QXmpp::E2ee::Encrypted::setEncryption(QString encryption)

    Sets the announced \a encryption.
*/

/*!
    \fn const std::any &QXmpp::E2ee::Encrypted::info() const

    Returns information about the encryption of this message for the application, e.g. the
    devices it has been encrypted for (QXmpp::Omemo::EncryptionInfo). It is available via
    QXmpp::Messages::Sent::encryptionInfo().
*/

/*!
    \fn void QXmpp::E2ee::Encrypted::setInfo(std::any info)

    Sets the \a info about the encryption of this message.
*/

/*!
    \typealias QXmpp::E2ee::EncryptResult

    Result of QXmpp::E2ee::Provider::encryptMessage and QXmpp::E2ee::Provider::encryptIq:
    QXmpp::E2ee::Encrypted or an error.

    \since QXmpp 1.18
*/

/*!
    \class QXmpp::E2ee::EncryptIqRequest
    \inmodule QXmpp
    \inheaderfile QXmppE2eeProvider.h

    IQ to be encrypted by QXmpp::E2ee::Provider::encryptIq.

    \since QXmpp 1.18
*/

/*!
    \fn QXmpp::E2ee::EncryptIqRequest::EncryptIqRequest(QXmpp::Jid to)

    Constructs a request for encrypting an IQ to \a to.
*/

/*!
    \fn const QXmpp::Jid &QXmpp::E2ee::EncryptIqRequest::to() const

    Returns the JID of the recipient of the IQ, the own bare JID for IQs to the own account.
*/

/*!
    \fn void QXmpp::E2ee::EncryptIqRequest::setTo(QXmpp::Jid to)

    Sets the recipient of the IQ to \a to.
*/

/*!
    \fn void QXmpp::E2ee::EncryptIqRequest::writePayload(QXmlStreamWriter *writer) const

    Writes the payload of the IQ to \a writer: at most one element, exactly one in requests. The
    payload is only serialized when it is written.
*/

/*!
    \fn void QXmpp::E2ee::EncryptIqRequest::setPayload(std::function<void(QXmlStreamWriter *)> payload)

    Sets the function writing the \a payload of the IQ.
*/

/*!
    \fn const std::optional<QXmppStanza::Error> &QXmpp::E2ee::EncryptIqRequest::error() const

    Returns the error of an error response.
*/

/*!
    \fn void QXmpp::E2ee::EncryptIqRequest::setError(std::optional<QXmppStanza::Error> error)

    Sets the \a error of an error response.
*/

/*!
    \fn const QList<QXmpp::Jid> &QXmpp::E2ee::EncryptIqRequest::recipientJids() const

    Returns the bare JIDs to encrypt for: the addressee or QXmppSendStanzaParams::encryptionJids().
*/

/*!
    \fn void QXmpp::E2ee::EncryptIqRequest::setRecipientJids(QList<QXmpp::Jid> jids)

    Sets the bare JIDs to encrypt for to \a jids.
*/

/*!
    \fn const QXmppSendStanzaParams &QXmpp::E2ee::EncryptIqRequest::params() const

    Returns the parameters for sending the IQ.
*/

/*!
    \fn void QXmpp::E2ee::EncryptIqRequest::setParams(QXmppSendStanzaParams params)

    Sets the parameters for sending the IQ to \a params.
*/

/*!
    \class QXmpp::E2ee::DecryptIqRequest
    \inmodule QXmpp
    \inheaderfile QXmppE2eeProvider.h

    IQ to be decrypted by QXmpp::E2ee::Provider::decryptIq.

    \since QXmpp 1.18
*/

/*!
    \fn QXmpp::E2ee::DecryptIqRequest::DecryptIqRequest(QDomElement iq, QXmpp::Jid senderJid)

    Constructs a request for decrypting \a iq from the bare JID \a senderJid.
*/

/*!
    \fn const QDomElement &QXmpp::E2ee::DecryptIqRequest::iq() const

    Returns the encrypted IQ.
*/

/*!
    \fn void QXmpp::E2ee::DecryptIqRequest::setIq(QDomElement iq)

    Sets the encrypted \a iq.
*/

/*!
    \fn const QXmpp::Jid &QXmpp::E2ee::DecryptIqRequest::senderJid() const

    Returns the bare JID of the sender.
*/

/*!
    \fn void QXmpp::E2ee::DecryptIqRequest::setSenderJid(QXmpp::Jid jid)

    Sets the bare JID of the sender to \a jid.
*/

/*!
    \fn bool QXmpp::E2ee::Providers::contains(QStringView encryption) const

    Returns whether a provider for the encryption with the namespace \a encryption exists.
*/

}  // namespace QXmpp::E2ee
