// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppIqHandling.h"

#include "QXmppClient.h"
#include "QXmppClient_p.h"
#include "QXmppHooks_p.h"
#include "QXmppJid_p.h"

#include "StringLiterals.h"

#include <QPointer>

namespace QXmpp::Iq {

/*!
    \class QXmpp::Iq::EncryptionSelection
    \inmodule QXmpp
    \inheaderfile QXmppIqHandling.h

    Input and result of the QXmpp::Iq::SelectEncryption hook.

    The payload of the IQ is not available, it is only serialized when the IQ is encrypted.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::Iq::SelectEncryption
    \inmodule QXmpp
    \inheaderfile QXmppIqHandling.h
    \ingroup qxmpp-hook-list

    Asynchronous hook selecting the end-to-end encryption of an outgoing IQ.

    It runs for IQs that are end-to-end encrypted if possible: requests sent via
    QXmppClient::sendSensitiveIq() or via QXmppClient::sendIq() with
    QXmpp::Iq::SendOptions::encrypted, and replies to end-to-end encrypted requests. Other IQs are
    always sent unencrypted. Messages are selected via QXmpp::Messages::SelectEncryption.

    Replies to encrypted requests are preset with the encryption of the request, so they stay
    encrypted without a handler. Handlers run in order and may override the encryption set by
    earlier ones:

    \code
    client->hooks(this).add<QXmpp::Iq::SelectEncryption>([this](QXmpp::Iq::EncryptionSelection &selection) {
        if (isEncryptionEnabled(selection.to())) {
            selection.setEncryption(QXmpp::E2ee::Omemo2);
        }
    });
    \endcode

    If no encryption is selected, the deprecated encryption extension
    (QXmppClient::setEncryptionExtension()) is used as in earlier versions. Without encryption
    extension, the IQ is sent unencrypted, unless QXmpp::Iq::EncryptionSelection::isRequired() is
    set: sending fails then with QXmpp::SendError::EncryptionError.

    If there is no handler, QXmppClient::sendSensitiveIq() uses the encryption extension directly.

    \include hook-usage.qdocinc QXmpp::Iq::SelectEncryption

    \since QXmpp 1.18
*/

/*!
    Returns an error reply for handlers not supporting end-to-end encrypted requests.
*/
Reply Reply::encryptionNotSupported()
{
    using Error = QXmppStanza::Error;
    return Reply(Error(Error::Cancel, Error::FeatureNotImplemented, u"Not supported with end-to-end encryption."_s));
}

}  // namespace QXmpp::Iq

namespace QXmpp::Private {

namespace {

QXmppTask<void> answerIqRequest(QPointer<QXmppClient> client, Hooks hooks, IqRequestKey key, QDomElement element, Iq::Context context)
{
    auto reply = co_await hooks.run<IqRequestReceived>(key, element, context);
    if (!client) {
        co_return;
    }

    // the owner of the handler has been destroyed or the handler has dropped its task
    using Error = QXmppStanza::Error;
    IqRequests::sendReply(client, element, reply ? std::move(*reply) : Iq::Reply(Error(Error::Cancel, Error::ServiceUnavailable)), context.e2eeMetadata());
}

}  // namespace

bool IqRequests::process(QXmppClient *client, const Hooks &hooks, const QDomElement &element, const std::optional<QXmppE2eeMetadata> &e2eeMetadata)
{
    if (element.tagName() != u"iq") {
        return false;
    }
    const auto typeString = element.attribute(u"type"_s);
    Iq::Type type;
    if (typeString == u"get") {
        type = Iq::Type::Get;
    } else if (typeString == u"set") {
        type = Iq::Type::Set;
    } else {
        return false;
    }

    // requests without an id can't be answered (RFC 6120, section 8.2.3)
    if (element.attribute(u"id"_s).isEmpty()) {
        return true;
    }

    // requests need exactly one payload (RFC 6120, section 8.2.3)
    const auto payload = element.firstChildElement();
    if (payload.isNull() || !payload.nextSiblingElement().isNull()) {
        using Error = QXmppStanza::Error;
        sendReply(client, element, Error(Error::Modify, Error::BadRequest, u"IQ requests must contain exactly one child element."_s), e2eeMetadata);
        return true;
    }

    IqRequestKey key { type, payload.tagName(), payload.namespaceURI() };
    if (!hooks.hasHandlers<IqRequestReceived>(key)) {
        return false;
    }

    // without 'from', the request is from the own account (RFC 6120, section 8.1.2.1)
    auto fromAttribute = element.attribute(u"from"_s);
    auto from = fromAttribute.isEmpty() ? jidOrNull(client->configuration().jidBare()).bare() : Jid::fromString(fromAttribute);
    if (!from) {
        return true;
    }

    answerIqRequest(client, hooks, std::move(key), element, Iq::Context(std::move(*from), e2eeMetadata));
    return true;
}

void IqRequests::sendReply(QXmppClient *client, const QDomElement &request, Iq::Reply &&reply, const std::optional<QXmppE2eeMetadata> &e2eeMetadata)
{
    auto error = reply.error();
    IqPayloadWriterFunction payload;
    if (!error) {
        payload = std::move(reply.m_payload);
    }

    OutgoingIq iq {
        error ? Iq::Type::Error : Iq::Type::Result,
        request.attribute(u"id"_s),
        {},
        request.attribute(u"from"_s),
        {},
        std::move(payload),
        std::move(error),
    };
    client->d->encryptedIqs.sendResponse(std::move(iq), e2eeMetadata);
}

// helpers of handleIqRequests()
void sendIqReply(QXmppClient *client,
                 const QString &requestId,
                 const QString &requestFrom,
                 const std::optional<QXmppE2eeMetadata> &e2eeMetadata,
                 QXmppIq &&iq)
{
    // default type is 'result'
    switch (iq.type()) {
    case QXmppIq::Get:
    case QXmppIq::Set:
        iq.setType(QXmppIq::Result);
        break;
    case QXmppIq::Error:
    case QXmppIq::Result:
        break;
    }

    iq.setTo(requestFrom);
    iq.setId(requestId);
    LegacyE2ee::reply(client, std::move(iq), e2eeMetadata);
}

std::tuple<bool, QString, QString> checkIsIqRequest(const QDomElement &el)
{
    if (el.tagName() != u"iq") {
        return { false, {}, {} };
    }
    auto queryElement = el.firstChildElement();
    auto iqType = el.attribute(u"type"_s);
    if (iqType != u"get" && iqType != u"set") {
        return { false, {}, {} };
    }
    return { true, queryElement.tagName(), queryElement.namespaceURI() };
}

}  // namespace QXmpp::Private
