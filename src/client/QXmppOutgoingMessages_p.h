// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPOUTGOINGMESSAGES_P_H
#define QXMPPOUTGOINGMESSAGES_P_H

#include "QXmppHooks.h"
#include "QXmppMessage.h"
#include "QXmppMessages.h"
#include "QXmppPromise.h"
#include "QXmppSendResult.h"
#include "QXmppSendStanzaParams.h"
#include "QXmppTask.h"

#include <list>
#include <memory>
#include <optional>
#include <unordered_map>

class QXmppClient;

class QXmppClientPrivate;
class QXmppStanza;

namespace QXmpp::Private {

// Sets the origin ID (XEP-0359), which identifies the reflection of a groupchat message, and the
// 'id' attribute, which identifies errors bounced without the original payload (RFC 6120). The
// missing one is set to the other one.
void setReflectionIds(QXmppMessage &message);

// Pipeline of outgoing messages, see QXmpp::Messages.
class OutgoingMessages
{
public:
    enum class Mode {
        // QXmppClient::send()
        Default,
        // QXmppClient::sendSensitive() and reply(): falls back to the encryption extension
        Sensitive,
    };

    OutgoingMessages(QXmppClient *client, QXmppClientPrivate *clientPrivate, Hooks hooks);

    // Whether the stanza is sent via the pipeline. Subclasses of QXmppMessage are not, as they
    // can not be copied without losing their content.
    static bool isPipelineStanza(const QXmppStanza &stanza);

    QXmppTask<Result<Messages::Sent>> send(QXmppMessage &&message, QXmppSendStanzaParams params, Mode mode, QString encryption = {});

    struct DeferredMessage {
        QXmppMessage message;
        QXmppSendStanzaParams params;
    };
    // Reserves the next place in the queue of the conversation with "to" for a message that is
    // created later, e.g. after its files have been prepared. Later messages wait for it, except
    // for those whose order does not matter (e.g. chat states). The task must be finished, an
    // error is reported as the result of sending.
    QXmppTask<Result<Messages::Sent>> sendDeferred(const QString &to, QXmppTask<Result<DeferredMessage>> message);
    // for QXmppClient::send()
    QXmppTask<SendResult> sendCompat(QXmppMessage &&message, QXmppSendStanzaParams params, Mode mode, QString encryption = {});

private:
    struct Pending {
        QXmppMessage message;
        QXmppSendStanzaParams params;
        Mode mode;
        // preset encryption, e.g. of the message replied to
        QString encryption;
        QXmppPromise<Result<Messages::Sent>> result;
        // the order relative to messages created later does not matter
        bool mayOvertake = false;
        // message created later that does not exist yet, see sendDeferred()
        bool isWaiting = false;
        std::optional<QXmppError> error = {};
    };

    // Messages of a conversation. The references to them stay valid.
    struct Queue {
        std::list<Pending> messages;
        // the first message is being processed
        bool isProcessing = false;
    };

    struct Delivery;

    void processNext(const QString &conversationJid);
    QXmppTask<void> processFront(QString conversationJid);
    void finishFront(const QString &conversationJid, QXmppTask<SendResult> &&sendTask, std::shared_ptr<Messages::OutgoingMessage> message = {});
    void finishFront(const QString &conversationJid, QXmppError &&error);
    void confirmDelivery(std::shared_ptr<Delivery> delivery, QXmppTask<SendResult> sendTask);

    QXmppClient *m_client;
    QXmppClientPrivate *m_clientPrivate;
    Hooks m_hooks;
    // messages of a conversation waiting for an earlier message
    std::unordered_map<QString, Queue> m_queues;
};

}  // namespace QXmpp::Private

#endif  // QXMPPOUTGOINGMESSAGES_P_H
