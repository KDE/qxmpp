// SPDX-FileCopyrightText: 2019 Georg Rudoy <0xd34df00d@gmail.com>
// SPDX-FileCopyrightText: 2012 Jeremy Lainé <jeremy.laine@m4x.org>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPMESSAGERECEIPTMANAGER_H
#define QXMPPMESSAGERECEIPTMANAGER_H

#include "QXmppClientExtension.h"
#include "QXmppMessage.h"

/*!
    \inmodule QXmpp
    \inheaderfile QXmppMessageReceiptManager.h

    \brief The QXmppMessageReceiptManager class makes it possible to
    send and receive message delivery receipts as defined in
    \xep{0184}{Message Delivery Receipts}.

    \include hook-usage.qdocinc QXmppMessageReceiptManager

    \ingroup qxmpp-managers
*/
class QXMPP_EXPORT QXmppMessageReceiptManager : public QXmppClientExtension
{
    Q_OBJECT
public:
    QXmppMessageReceiptManager();

    bool handleMessage(const QXmppMessage &);

    /*!
        This signal is emitted when receipt for the message with the
        given id is received. The id could be previously obtained by
        calling QXmppMessage::id().

        \a jid and \a id.
    */
    Q_SIGNAL void messageDelivered(const QString &jid, const QString &id);
};

#endif  // QXMPPMESSAGERECEIPTMANAGER_H
