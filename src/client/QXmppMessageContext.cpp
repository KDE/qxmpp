// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppMessageContext.h"

#include "QXmppConstants_p.h"
#include "QXmppJid_p.h"
#include "QXmppMessageContext_p.h"
#include "QXmppMessages.h"
#include "QXmppUtils.h"

namespace QXmpp::Messages {

/*!
    \namespace QXmpp::Messages
    \inmodule QXmpp

    Processing of incoming and outgoing messages.

    Incoming messages run through these phases:
    \list 1
    \li Unwrap: the stream, carbons and MAM create a Context with their Origin.
    \li ResolveSender: asynchronous, e.g. MUC sets the real sender.
    \li Decrypt: asynchronous, via the provider of the encryption method
        (QXmpp::E2ee::Provider).
    \li Received: synchronous, handlers consume the message.
    \li Deliver: QXmppClient::messageReceived() if no handler consumed the message.
    \endlist

    Messages of archive queries skip the last two phases. QXmppMamManager::retrieve() returns
    their contexts to the caller of the query.

    Messages of the same conversation are processed in the order in which they were received,
    also across the asynchronous decryption.

    Messages sent via QXmppClient::sendMessage() and QXmppClient::send() (and the deprecated
    QXmppClient::sendSensitive() and QXmppClient::reply()) run through these phases:
    \list 1
    \li SelectEncryption: asynchronous, usually the application selects the encryption with its
        policy per contact.
    \li Prepare: synchronous, handlers add elements or cancel sending.
    \li ResolveRecipients: asynchronous, only for encrypted messages, e.g. MUC sets the
        members of the room.
    \li Encrypt: asynchronous, via the provider of the selected encryption
        (QXmpp::E2ee::Provider). The public part of Explicit Message Encryption
        (\xep{0380}{Explicit Message Encryption}) and a fallback body are added for messages
        with a body. PrepareBodyOnly: synchronous, only if the provider encrypts the message for
        recipients of an encryption protecting only the body (e.g. OMEMO 0).
    \li Send.
    \li ConfirmDelivery: asynchronous, e.g. MUC waits for the reflection of the room. The task
        returned by QXmppClient::sendMessage() or QXmppClient::send() finishes afterwards.
    \endlist

    Outgoing messages to the same JID are sent in the order in which they were passed, also
    across the asynchronous phases. Waiting for the confirmation of the delivery does not block
    the next message.

    The encryption of IQs is selected via QXmpp::Iq::SelectEncryption.

    \since QXmpp 1.18
*/

/*!
    \class QXmpp::Messages::EncryptionSelection
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h

    Input and result of the SelectEncryption hook.

    The encryption is identified by its namespace (see QXmpp::E2ee), it is empty for sending the
    message unencrypted. Replies of QXmpp's managers (e.g. delivery receipts) are preset with the
    encryption of the message replied to, so they stay encrypted without a handler.

    isRequired() is set for sensitive stanzas sent by QXmpp's managers (e.g. roster subscription
    requests) and for messages with QXmppSendStanzaParams::isEncryptionRequired().
*/

/*!
    \class QXmpp::Messages::OutgoingMessage
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h

    State of an outgoing message in the Prepare, ResolveRecipients and ConfirmDelivery hooks.

    The message is the one without end-to-end encryption. After encrypting, encryption() is the
    encryption actually used and contentEncryption() and encryptionInfo() are set.
*/

/*!
    \enum QXmpp::Messages::DeliveryState
    \inmodule QXmpp

    How far the delivery of a message sent via QXmppClient::sendMessage() has been confirmed.

    \value Written The message has been written to the stream. Without Stream Management, it is
    unknown whether the server has received it.
    \value ServerAcknowledged The own server has acknowledged the message via
    \xep{0198}{Stream Management}. It may not have reached the recipient yet.
    \value Confirmed A handler of ConfirmDelivery has confirmed that the recipient has accepted
    the message, e.g. a MUC room by reflecting it.

    \since QXmpp 1.18
*/

/*!
    \class QXmpp::Messages::Sent
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h

    Result of a message sent via QXmppClient::sendMessage(): the state of its delivery and how
    it has been processed by the pipeline.

    message() is the message as prepared by the pipeline without end-to-end encryption.
    archiveId() is the ID of the message in the archive of the recipient (\xep{0313}{Message
    Archive Management}) if a handler of ConfirmDelivery has reported it, e.g. the stanza ID
    (\xep{0359}{Unique and Stable Stanza IDs}) assigned by a MUC room to the reflected message.
    It can be used to refer to the message, e.g. for replies or reactions in groupchats.

    encryption() is the namespace of the encryption actually used, e.g. OMEMO 0 or OMEMO 2 for
    QXmpp::Omemo::Automatic, empty if the message has been sent unencrypted. It is the namespace
    announced via \xep{0380}{Explicit Message Encryption}. If a provider combines several
    encryptions in one stanza, e.g. OMEMO 2 and OMEMO 0 for devices of both versions, it is the
    one chosen by the provider (see its documentation), encryptionInfo() may contain the details.
    contentEncryption() tells whether all sensitive elements or only the body have been
    encrypted; it is QXmpp::E2ee::ContentEncryption::BodyOnly if some recipients only got the
    body. encryptionInfo() contains information of the encryption provider
    (QXmpp::E2ee::Encrypted::info()), its type depends on the encryption.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::Messages::Confirmation
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h

    Confirmation of the delivery of a message by a handler of QXmpp::Messages::ConfirmDelivery.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::Messages::Confirmation::archiveId

    ID of the message in the archive of the recipient, e.g. the stanza ID
    (\xep{0359}{Unique and Stable Stanza IDs}) assigned by a MUC room to the reflection.
*/

/*!
    \struct QXmpp::Messages::SelectEncryption
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h
    \ingroup qxmpp-hook-list

    Asynchronous hook selecting the end-to-end encryption of an outgoing message.

    It runs for every message, also for messages sent by managers on their own (e.g. receipts),
    except for messages that already contain encrypted elements, e.g. a key exchange created by
    a provider. They are sent as they are. Messages of managers that are only meaningful with a
    specific encryption, e.g. the trust messages of QXmppAtmManager, are encrypted with it and do
    not run through this hook either.
    Handlers run in order and may override the encryption set by earlier ones. Handlers that need
    to wait, e.g. for a database, return a QXmppTask, others can return \c void:

    \code
    client->hooks(this).add<QXmpp::Messages::SelectEncryption>([this](QXmpp::Messages::EncryptionSelection &selection) {
        if (isEncryptionEnabled(selection.to())) {
            selection.setEncryption(QXmpp::E2ee::Omemo2);
        }
    });
    \endcode

    If no encryption is selected, sensitive stanzas sent by QXmpp's managers (and via the
    deprecated QXmppClient::sendSensitive()) are encrypted with the deprecated encryption
    extension (QXmppClient::setEncryptionExtension()) as in earlier versions.

    \include hook-usage.qdocinc QXmpp::Messages::SelectEncryption
*/

/*!
    \struct QXmpp::Messages::Prepare
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h
    \ingroup qxmpp-hook-list

    Hook run synchronously for each outgoing message after the encryption has been selected.
    Handlers can modify the message. Handlers returning QXmpp::HookResult::Stop cancel sending,
    which then fails with the error set via QXmpp::Messages::OutgoingMessage::setError() or else
    with QXmpp::SendError::Cancelled.

    \include hook-usage.qdocinc QXmpp::Messages::Prepare
*/

/*!
    \struct QXmpp::Messages::ConfirmDelivery
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h
    \ingroup qxmpp-hook-list

    Asynchronous hook run for each outgoing message right after it has been written to the
    stream, also before the server has acknowledged it, as a confirmation may arrive earlier.

    Handlers wait for a confirmation of the delivery and set the confirmation: an error makes
    sending fail, a QXmpp::Messages::Confirmation confirms the delivery
    (QXmpp::Messages::DeliveryState::Confirmed) and may contain the ID of the message in the
    archive of the recipient (QXmpp::Messages::Sent::archiveId()).
    Without confirmation, the result is the one of the stream (see QXmppClient::send()). If the
    stream reports an error, sending fails without waiting for the handlers.

    QXmpp::MucManager waits for the reflection of messages sent to joined rooms.

    \include hook-usage.qdocinc QXmpp::Messages::ConfirmDelivery
*/

/*!
    \struct QXmpp::Messages::ResolveRecipients
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h
    \ingroup qxmpp-hook-list

    Asynchronous hook run for each outgoing message that is encrypted. The recipients are
    QXmppSendStanzaParams::encryptionJids() or else the bare JID of the addressee. Handlers can
    add recipients, e.g. the members of a MUC, and may wait for them to be retrieved. Handlers
    can make sending fail with QXmpp::Messages::OutgoingMessage::setError().

    QXmpp::MucManager encrypts messages to joined rooms for the real JIDs of the occupants. In
    members-only rooms, all members, admins and owners are added, also if they are offline
    (\xep{0384}{OMEMO Encryption}). The lists are retrieved before the first encrypted message
    after joining and are kept up to date afterwards. Messages to anonymous rooms can not be
    encrypted and fail.

    \include hook-usage.qdocinc QXmpp::Messages::ResolveRecipients
*/

/*!
    \class QXmpp::Messages::BodyOnlyMessage
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h

    Input and result of the PrepareBodyOnly hook.

    message() is the message for the recipients of an encryption protecting only the body. Its
    body is encrypted. Its other sensitive elements are sent in the clear if their namespace is in
    unprotectedNamespaces(), else they are dropped. The subject and the thread are in the
    namespace of the stanza (\c jabber:client), which can not be allowed, so they are always
    dropped for these recipients.

    The stanza is shared with the recipients of other encryptions, e.g. OMEMO 2 in the same
    stanza. Thus, its public elements (e.g. processing hints, the origin ID and the attributes) are
    taken from the original message, changes of them in message() have no effect.

    \since QXmpp 1.18
*/

/*!
    Allows the elements of low privacy impact in the clear: chat states
    (\xep{0085}{Chat State Notifications}), corrections (\xep{0308}{Last Message Correction}),
    delivery receipts (\xep{0184}{Message Delivery Receipts}), chat markers
    (\xep{0333}{Chat Markers}), retractions (\xep{0424}{Message Retraction}), fallback indications
    (\xep{0428}{Fallback Indication}) and replies (\xep{0461}{Message Replies}). The server can
    see when the user is typing and which messages are corrected, retracted, read or replied to,
    but not their content.
*/
void BodyOnlyMessage::allowLowRiskElements()
{
    using namespace QXmpp::Private;
    for (auto ns : { ns_chat_states, ns_message_correct, ns_message_receipts, ns_chat_markers, ns_message_retract, ns_fallback_indication, ns_reply }) {
        if (!m_unprotectedNamespaces.contains(ns)) {
            m_unprotectedNamespaces.append(ns.toString());
        }
    }
}

/*!
    \struct QXmpp::Messages::PrepareBodyOnly
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h
    \ingroup qxmpp-hook-list

    Hook run synchronously when an outgoing message is encrypted for recipients of an encryption
    protecting only the body (QXmpp::E2ee::ContentEncryption::BodyOnly, e.g. OMEMO 0), at most
    once per message. It is not run if no such recipient is left after the provider selected the
    devices.

    Handlers adapt the message for those recipients (BodyOnlyMessage::message()), e.g. replace
    elements by a fallback in the body, and decide which elements may be sent in the clear
    (BodyOnlyMessage::unprotectedNamespaces()). The elements in the clear are also visible for
    recipients of other encryptions of the same stanza, e.g. OMEMO 2. Sensitive elements in other
    namespaces are dropped. Handlers must not have side effects, the message may be not sent
    after all.

    \code
    client->hooks(this).add<QXmpp::Messages::PrepareBodyOnly>([](QXmpp::Messages::BodyOnlyMessage &message) {
        message.allowLowRiskElements();
    });
    \endcode

    The message is not sent to those recipients if a handler calls
    BodyOnlyMessage::setUnsupported(), if it is a correction whose marker is not sent in the clear
    (it would appear as a new message), or if it has neither a body nor elements in the clear.

    \include hook-usage.qdocinc QXmpp::Messages::PrepareBodyOnly
*/

/*!
    \enum QXmpp::Messages::Origin

    Where an incoming message came from.

    \value Stream Received directly from the server.
    \value CarbonReceived Copy of a message received by another own device.
    \value CarbonSent Copy of a message sent by another own device.
    \value Mam Result of an archive query, only returned by QXmppMamManager::retrieve(). The
    context has a QXmpp::Messages::ArchiveInfo attachment.
    \value Injected Injected by an extension via QXmppClientExtension::injectMessage().
*/

/*!
    \class QXmpp::Messages::ArchiveInfo
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h

    Attachment of messages retrieved from an archive (\xep{0313}{Message Archive Management}),
    see Context::attachment().

    occupantJid() is the real JID of the sender reported by a MUC archive. It is only set if the
    archive reports exactly one, as a sender could add one to its message. It must only be trusted
    for messages from the archive of a non-anonymous room.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::Messages::ResolveSender
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h
    \ingroup qxmpp-hook-list

    Asynchronous hook run for each incoming message before it is decrypted. MUC sets the real
    sender here. Handlers returning QXmpp::HookResult::Stop drop the message.

    It is started as soon as the message has been received, not after earlier messages of the
    conversation have been processed, so handlers returning without waiting see the state at
    the time the message was received if no earlier handler waits (e.g. the occupants of a MUC). Handlers that need to wait,
    e.g. for a database, return a QXmppTask. Later messages of the conversation wait for them.

    \include hook-usage.qdocinc QXmpp::Messages::ResolveSender
*/

/*!
    \struct QXmpp::Messages::Received
    \inmodule QXmpp
    \inheaderfile QXmppMessages.h
    \ingroup qxmpp-hook-list

    Hook run for each incoming message after the decryption. Handlers returning
    QXmpp::HookResult::Stop consume the message, it is then not delivered via
    QXmppClient::messageReceived(). It is not run for messages of archive queries, they are only
    returned by QXmppMamManager::retrieve().

    The handlers of QXmpp use QXmpp::HookSequence::Late, so handlers with the default sequence
    run before them. If such a handler returns QXmpp::HookResult::Stop, the managers of QXmpp do
    not see the message, e.g. QXmppMessageReceiptManager does not send a receipt.

    \include hook-usage.qdocinc QXmpp::Messages::Received
*/

/*!
    \enum QXmpp::Messages::DecryptionState

    \value NotEncrypted The message was not end-to-end encrypted.
    \value Decrypted The message was decrypted.
    \value NoEnvelope The message is encrypted, but not for this device.
    \value SentByThisDevice The message is encrypted and has been sent by this device, which does
        not encrypt for itself, e.g. an own message reflected by a MUC room or MIX channel or
        retrieved via MAM. The application can match it with the sent message, e.g. via its
        origin ID.
    \value Failed The decryption failed, see Context::decryptionError().
    \value Unsupported There is no provider for the encryption method.
    \value AlreadyDecrypted The message has already been decrypted before, e.g. it has been
        received twice or retrieved again via MAM. The application should ignore it without
        showing an error, as required by \xep{0384}{OMEMO Encryption}.
*/

/*!
    \class QXmpp::Messages::Context
    \inmodule QXmpp
    \inheaderfile QXmppMessageContext.h

    State of an incoming message while it is processed.

    \since QXmpp 1.18
*/

/*!
    Creates a context for \a message from \a origin.

    The sender is the bare JID of 'from'. The conversation is the bare JID of 'to' for
    Origin::CarbonSent and the one of 'from' otherwise.
*/
Context::Context(QXmppMessage &&message, Origin origin)
    : d(std::make_unique<ContextPrivate>())
{
    d->origin = origin;
    d->senderJid = Private::parseBareJid(message.from());
    d->conversationJid = Private::parseBareJid(origin == Origin::CarbonSent ? message.to() : message.from());
    d->message = std::move(message);
}

Context::Context(Context &&) noexcept = default;
Context &Context::operator=(Context &&) noexcept = default;
Context::~Context() = default;

/*!
    Returns the message.
*/
QXmppMessage &Context::message()
{
    return d->message;
}

/*!
    \overload
*/
const QXmppMessage &Context::message() const
{
    return d->message;
}

/*!
    Returns where the message came from.
*/
Origin Context::origin() const
{
    return d->origin;
}

/*!
    Returns the bare JID of the real sender, or \c std::nullopt if the message has no valid one,
    e.g. a forwarded message without 'from'. Such messages can not be decrypted.

    For messages from a MUC room, it is set by the QXmpp::Messages::ResolveSender handler of
    the MUC manager if the real JID is known. The decryption uses it to look up the keys.

    When checking the sender, compare it with a JID that is set: two missing JIDs are equal.
*/
const std::optional<Jid> &Context::senderJid() const
{
    return d->senderJid;
}

/*!
    Sets the bare JID of the real sender to \a jid.
*/
void Context::setSenderJid(std::optional<Jid> jid)
{
    d->senderJid = std::move(jid);
}

/*!
    Returns the JID of the conversation, i.e. the bare JID of the contact or the room, or
    \c std::nullopt if the message has no valid one.

    For private messages of MUC rooms, it is the occupant JID (room\@service/nick), see
    QXmpp::MucManager.
*/
const std::optional<Jid> &Context::conversationJid() const
{
    return d->conversationJid;
}

/*!
    Sets the JID of the conversation to \a jid.
*/
void Context::setConversationJid(std::optional<Jid> jid)
{
    d->conversationJid = std::move(jid);
}

/*!
    Returns the result of the decryption.
*/
DecryptionState Context::decryptionState() const
{
    return d->decryptionState;
}

/*!
    Returns the namespace of the end-to-end encryption of the message, also if it has not been
    decrypted (e.g. DecryptionState::Failed), or an empty string if it is not encrypted.
*/
const QString &Context::encryptionNamespace() const
{
    return d->encryptionNamespace;
}

/*!
    Returns the metadata of the end-to-end encryption if the message was decrypted
    (DecryptionState::Decrypted).
*/
const std::optional<QXmppE2eeMetadata> &Context::e2eeMetadata() const
{
    return d->e2eeMetadata;
}

/*!
    Returns whether the whole content of the message was encrypted and has been decrypted.

    If \c false, a server could have added or changed elements like shared files, corrections or
    retractions. It is also \c false for messages whose encryption protects only the body
    (QXmpp::E2ee::ContentEncryption::BodyOnly, e.g. OMEMO 0). Such elements must not be applied to
    messages whose whole content was encrypted.

    \since QXmpp 1.18
*/
bool Context::isFullyEncrypted() const
{
    return d->decryptionState == DecryptionState::Decrypted && d->e2eeMetadata &&
        d->e2eeMetadata->contentEncryption() == E2ee::ContentEncryption::Sce;
}

/*!
    Returns the error if the decryption failed.
*/
const std::optional<QXmppError> &Context::decryptionError() const
{
    return d->decryptionError;
}

/*!
    \fn template<typename T> T *QXmpp::Messages::Context::attachment()

    Returns the attached value of type \c T or \c nullptr.
*/

/*!
    \fn template<typename T> const T *QXmpp::Messages::Context::attachment() const

    \overload
*/

/*!
    \fn template<typename T> T &QXmpp::Messages::Context::attach(T value)

    Attaches \a value, replacing an attached value of the same type, and returns it.
*/

std::any *Context::attachmentInternal(std::type_index type)
{
    auto it = d->attachments.find(type);
    return it != d->attachments.end() ? &it->second : nullptr;
}

const std::any *Context::attachmentInternal(std::type_index type) const
{
    auto it = d->attachments.find(type);
    return it != d->attachments.end() ? &it->second : nullptr;
}

std::any *Context::attachInternal(std::type_index type, std::any &&value)
{
    return &(d->attachments.insert_or_assign(type, std::move(value)).first->second);
}

/*!
    \fn const QXmppMessage &QXmpp::Messages::EncryptionSelection::message() const

    Returns the message to be sent.
*/

/*!
    \fn const QXmpp::Jid &QXmpp::Messages::EncryptionSelection::to() const

    Returns the JID of the recipient of the message, the own bare JID for messages to the own
    account.
*/

/*!
    \fn bool QXmpp::Messages::EncryptionSelection::isRequired() const

    Returns whether the message must be encrypted, see
    QXmppSendStanzaParams::isEncryptionRequired(). It is also set for sensitive stanzas of
    QXmpp's managers.
*/

/*!
    \fn const QString &QXmpp::Messages::EncryptionSelection::encryption() const

    Returns the namespace of the selected encryption (see QXmpp::E2ee), empty for sending the
    message unencrypted (default).
*/

/*!
    \fn void QXmpp::Messages::EncryptionSelection::setEncryption(QStringView encryption)

    Selects the encryption with the namespace \a encryption, empty for sending the message
    unencrypted.
*/

/*!
    \fn const QXmppMessage &QXmpp::Messages::BodyOnlyMessage::original() const

    Returns the message as sent to the recipients of encryptions protecting more than the body.
*/

/*!
    \fn QXmppMessage &QXmpp::Messages::BodyOnlyMessage::message()

    Returns the message for the recipients of an encryption protecting only the body.
*/

/*!
    \fn const QXmppMessage &QXmpp::Messages::BodyOnlyMessage::message() const
    \overload
*/

/*!
    \fn QList<QString> &QXmpp::Messages::BodyOnlyMessage::unprotectedNamespaces()

    Returns the namespaces of the sensitive elements that are sent in the clear to the
    recipients of an encryption protecting only the body. Other sensitive elements are dropped.
*/

/*!
    \fn const QList<QString> &QXmpp::Messages::BodyOnlyMessage::unprotectedNamespaces() const
    \overload
*/

/*!
    \fn bool QXmpp::Messages::BodyOnlyMessage::isUnsupported() const

    Returns whether the message is not sent to the recipients of an encryption protecting only
    the body.
*/

/*!
    \fn void QXmpp::Messages::BodyOnlyMessage::setUnsupported()

    Marks the message as not to be sent to the recipients of an encryption protecting only the
    body.
*/

/*!
    \fn QXmppMessage &QXmpp::Messages::OutgoingMessage::message()

    Returns the message without end-to-end encryption.
*/

/*!
    \fn const QXmppMessage &QXmpp::Messages::OutgoingMessage::message() const
    \overload
*/

/*!
    \fn const QXmppSendStanzaParams &QXmpp::Messages::OutgoingMessage::params() const

    Returns the parameters for sending the message.
*/

/*!
    \fn const QString &QXmpp::Messages::OutgoingMessage::encryption() const

    Returns the namespace of the encryption, empty if the message is sent unencrypted. After
    encrypting, it is the encryption actually used, e.g. OMEMO 2 or OMEMO 0 for
    QXmpp::Omemo::Automatic.
*/

/*!
    \fn QList<QXmpp::Jid> &QXmpp::Messages::OutgoingMessage::recipientJids()

    Returns the bare JIDs the message is encrypted for, see QXmpp::Messages::ResolveRecipients.
*/

/*!
    \fn const QList<QXmpp::Jid> &QXmpp::Messages::OutgoingMessage::recipientJids() const
    \overload
*/

/*!
    \fn std::optional<QXmpp::E2ee::ContentEncryption> QXmpp::Messages::OutgoingMessage::contentEncryption() const

    Returns what has been encrypted of the message, set after encrypting.
*/

/*!
    \fn const std::any &QXmpp::Messages::OutgoingMessage::encryptionInfo() const

    Returns the information of the encryption provider, e.g. QXmpp::Omemo::EncryptionInfo, set
    after encrypting.
*/

/*!
    \fn const std::optional<QXmppError> &QXmpp::Messages::OutgoingMessage::error() const

    Returns the error making sending fail, set by handlers of QXmpp::Messages::Prepare and
    QXmpp::Messages::ResolveRecipients.
*/

/*!
    \fn void QXmpp::Messages::OutgoingMessage::setError(QXmppError error)

    Sets the \a error making sending fail.
*/

/*!
    \fn QXmpp::Messages::DeliveryState QXmpp::Messages::Sent::deliveryState() const

    Returns how far the delivery of the message has been confirmed.
*/

/*!
    \fn const std::optional<QXmppStanzaId> &QXmpp::Messages::Sent::archiveId() const

    Returns the ID of the message in the archive of the recipient if a handler of
    QXmpp::Messages::ConfirmDelivery has reported it, see QXmpp::Messages::Confirmation.
*/

/*!
    \fn const QXmppMessage &QXmpp::Messages::Sent::message() const

    Returns the message as prepared by the pipeline, without end-to-end encryption.
*/

/*!
    \fn const QXmppSendStanzaParams &QXmpp::Messages::Sent::params() const

    Returns the parameters used for sending the message.
*/

/*!
    \fn const QString &QXmpp::Messages::Sent::encryption() const

    Returns the namespace of the encryption actually used, empty if the message has been sent
    unencrypted.
*/

/*!
    \fn const QList<QXmpp::Jid> &QXmpp::Messages::Sent::recipientJids() const

    Returns the bare JIDs the message has been encrypted for.
*/

/*!
    \fn std::optional<QXmpp::E2ee::ContentEncryption> QXmpp::Messages::Sent::contentEncryption() const

    Returns what has been encrypted of the message.
*/

/*!
    \fn const std::any &QXmpp::Messages::Sent::encryptionInfo() const

    Returns the information of the encryption provider, e.g. QXmpp::Omemo::EncryptionInfo.
*/

/*!
    \fn QXmpp::Messages::ArchiveInfo::ArchiveInfo(QXmpp::Jid archiveJid)

    Constructs the information of a message from the archive with the bare JID \a archiveJid.
*/

/*!
    \fn const QXmpp::Jid &QXmpp::Messages::ArchiveInfo::archiveJid() const

    Returns the bare JID of the archive, e.g. of the own account or of a MUC room.
*/

/*!
    \fn void QXmpp::Messages::ArchiveInfo::setArchiveJid(QXmpp::Jid jid)

    Sets the bare JID of the archive to \a jid.
*/

/*!
    \fn const QString &QXmpp::Messages::ArchiveInfo::id() const

    Returns the ID of the message in the archive.
*/

/*!
    \fn void QXmpp::Messages::ArchiveInfo::setId(const QString &id)

    Sets the \a id of the message in the archive.
*/

/*!
    \fn const QString &QXmpp::Messages::ArchiveInfo::queryId() const

    Returns the ID of the archive query the message is a result of.
*/

/*!
    \fn void QXmpp::Messages::ArchiveInfo::setQueryId(const QString &id)

    Sets the \a id of the archive query the message is a result of.
*/

/*!
    \fn const std::optional<QXmpp::Jid> &QXmpp::Messages::ArchiveInfo::occupantJid() const

    Returns the real JID of the sender as reported by a MUC archive (\xep{0313}{Message Archive
    Management}). It is \c std::nullopt if there is none, more than one or it is invalid. It is
    not checked against the room, see QXmpp::MucManager.
*/

/*!
    \fn void QXmpp::Messages::ArchiveInfo::setOccupantJid(std::optional<QXmpp::Jid> jid)

    Sets the real JID of the sender to \a jid.
*/

}  // namespace QXmpp::Messages
