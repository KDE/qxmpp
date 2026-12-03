// SPDX-FileCopyrightText: 2009 Manjeet Dahiya <manjeetdahiya@gmail.com>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPVCARDMANAGER_H
#define QXMPPVCARDMANAGER_H

#include "QXmppClientExtension.h"
#include "QXmppDiscoveryManager.h"

#include <variant>

template<typename T>
class QXmppTask;
class QXmppVCardIq;
class QXmppVCardManagerPrivate;
struct QXmppError;

/*!
    \inmodule QXmpp
    \inheaderfile QXmppVCardManager.h

    \brief The QXmppVCardManager class gets/sets XMPP vCards. It is an
    implementation of \xep{0054}{vcard-temp}.

    \note Its object should not be created using its constructor. Instead
    \c QXmppClient::findExtension<QXmppVCardManager>() should be used to get
    the instantiated object of this class.

    <B>Getting vCards of entries in Roster:</B><BR>
    It doesn't store vCards of the JIDs in the roster of connected user. Instead
    client has to request for a particular vCard using requestVCard(). And connect to
    the signal vCardReceived() to get the requested vCard.

    <B>Getting vCard of the connected client:</B><BR>
    For getting the vCard of the connected user itself. Client can call requestClientVCard()
    and on the signal clientVCardReceived() it can get its vCard using clientVCard().

    <B>Setting vCard of the client:</B><BR>
    Using setClientVCard() client can set its vCard.

    \note Client can't set/change vCards of roster entries.

    Checking whether the server supports vCards using watchServerSupport() requires the
    QXmppDiscoveryManager to be registered with the client.

    \include hook-usage.qdocinc QXmppVCardManager

    \ingroup qxmpp-managers
*/
class QXMPP_EXPORT QXmppVCardManager : public QXmppClientExtension
{
    Q_OBJECT

public:
    /*!
        \typealias QXmppVCardManager::Result

        Success or QXmppError.
    */
    using Result = std::variant<QXmpp::Success, QXmppError>;
    /*!
        \typealias QXmppVCardManager::VCardIqResult

        QXmppVCardIq or QXmppError.
    */
    using VCardIqResult = std::variant<QXmppVCardIq, QXmppError>;

    QXmppVCardManager();
    ~QXmppVCardManager() override;

    QXmppTask<VCardIqResult> fetchVCard(const QString &bareJid);
    QXmppTask<Result> setVCard(const QXmppVCardIq &);

    QString requestVCard(const QString &bareJid = QString());

    const QXmppVCardIq &clientVCard() const;
    void setClientVCard(const QXmppVCardIq &);

    QString requestClientVCard();
    bool isClientVCardReceived() const;

    QXmppDiscoFeatureWatch watchServerSupport() const;

    /*!
        This signal is emitted when the requested vCard is received
        after calling the requestVCard() function.
    */
    Q_SIGNAL void vCardReceived(const QXmppVCardIq &);

    /*!
        This signal is emitted when the client's vCard is received
        after calling the requestClientVCard() function.
    */
    Q_SIGNAL void clientVCardReceived();

protected:
    void onRegistered(QXmppClient *client) override;
    void onUnregistered(QXmppClient *client) override;

private:
    bool handleIncomingStanza(const QDomElement &stanza);
    const std::unique_ptr<QXmppVCardManagerPrivate> d;
};

#endif  // QXMPPVCARDMANAGER_H
