// SPDX-FileCopyrightText: 2012 Georg Rudoy <0xd34df00d@gmail.com>
// SPDX-FileCopyrightText: 2012 Jeremy Lainé <jeremy.laine@m4x.org>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppMessageReceiptManager.h"

#include "QXmppClient.h"
#include "QXmppClient_p.h"
#include "QXmppConstants_p.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppE2eeMetadata.h"
#include "QXmppJid_p.h"
#include "QXmppMessage.h"
#include "QXmppMessageContext.h"
#include "QXmppTask.h"
#include "QXmppUtils.h"

#include <QDomElement>

using namespace QXmpp;
using namespace QXmpp::Private;

/*!
    Constructs a QXmppMessageReceiptManager to handle incoming and outgoing
    message delivery receipts.
*/
QXmppMessageReceiptManager::QXmppMessageReceiptManager()
    : QXmppClientExtension()
{
    // after the handlers of applications, like the deprecated QXmppMessageHandler
    hooks().add<Messages::Received>([this](Messages::Context &context) {
        return handleMessage(context) ? HookResult::Stop : HookResult::Continue;
    },
                                    HookSequence::Late);
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << ns_message_receipts.toString();
    });
}

/*!
    Handles a received message with its \a context: emits messageDelivered() for a receipt and
    confirms a message requesting one with a receipt, encrypted like the message. Returns whether
    the message is a receipt, which needs no further processing.

    Messages received from the stream are handled automatically. Messages retrieved via MAM, e.g.
    while catching up, can be passed with their context from QXmppMamManager::retrieve().

    \since QXmpp 1.18
*/
bool QXmppMessageReceiptManager::handleMessage(const Messages::Context &context)
{
    return processMessage(context.message(), context.e2eeMetadata());
}

/*!
    Handles a received \a message like handleMessage(const QXmpp::Messages::Context &), the
    receipt is encrypted if the message has QXmppStanza::e2eeMetadata().

    \deprecated since QXmpp 1.18, use handleMessage(const QXmpp::Messages::Context &).
*/
bool QXmppMessageReceiptManager::handleMessage(const QXmppMessage &message)
{
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    return processMessage(message, message.e2eeMetadata());
    QT_WARNING_POP
}

bool QXmppMessageReceiptManager::processMessage(const QXmppMessage &message, const std::optional<QXmppE2eeMetadata> &e2eeMetadata)
{
    if (message.type() == QXmppMessage::Error) {
        return false;
    }
    // Handle receipts and cancel any further processing.
    if (!message.receiptId().isEmpty()) {
        // Buggy clients also mark carbon messages as received; to avoid this
        // we check whether sender and receiver have the same bare JID.
        // Receipts of other own clients (carbon copies) refer to messages of others.
        if (!bareJidsEqual(message.from(), message.to()) &&
            !bareJidsEqual(message.from(), client()->configuration().accountJid().toString())) {
            Q_EMIT messageDelivered(message.from(), message.receiptId());
        }
        return true;
    }

    // If requested, send a receipt. Not for group chat messages, which would be confirmed by each
    // occupant (XEP-0184), and not for carbon copies, the receiving client confirms them.
    if (message.isReceiptRequested() && !message.from().isEmpty() && !message.id().isEmpty() &&
        message.type() != QXmppMessage::GroupChat && !message.isCarbonForwarded()) {
        QXmppMessage receipt;
        receipt.setTo(message.from());
        receipt.setReceiptId(message.id());

        // Advise the server to store the receipt even if the message has no body.
        receipt.addHint(QXmppMessage::Store);

        LegacyE2ee::reply(client(), std::move(receipt), e2eeMetadata);
    }

    // Continue processing.
    return false;
}
