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
#include "QXmppStanzaHandling_p.h"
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
    hooks().add<Messages::Received>(Private::messageHandler(this, &QXmppMessageReceiptManager::handleMessage), HookSequence::Late);
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << ns_message_receipts.toString();
    });
}

bool QXmppMessageReceiptManager::handleMessage(const QXmppMessage &message)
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
            !bareJidsEqual(message.from(), client()->configuration().jidBare())) {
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

        LegacyE2ee::reply(client(), std::move(receipt), message.e2eeMetadata());
    }

    // Continue processing.
    return false;
}
