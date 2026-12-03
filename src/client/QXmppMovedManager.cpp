// SPDX-FileCopyrightText: 2024 Filipe Azevedo <pasnox@gmail.com>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppMovedManager.h"

#include "QXmppClient_p.h"
#include "QXmppConstants_p.h"
#include "QXmppDiscoveryIq.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppDiscoveryManager_p.h"
#include "QXmppJid_p.h"
#include "QXmppMovedItem_p.h"
#include "QXmppPubSubManager.h"
#include "QXmppRosterManager.h"
#include "QXmppTask.h"
#include "QXmppUri.h"
#include "QXmppUtils.h"
#include "QXmppUtils_p.h"

#include "Async.h"
#include "StringLiterals.h"
#include "XmlWriter.h"

#include <QUrl>

using namespace QXmpp;
using namespace QXmpp::Private;

QXmppMovedItem::QXmppMovedItem(const QString &newJid)
    : m_newJid(newJid)
{
    setId(QXmppPubSubManager::standardItemIdToString(QXmppPubSubManager::Current));
}

// Returns true if the given DOM element is a valid \xep{0283}{Moved} item.
bool QXmppMovedItem::isItem(const QDomElement &itemElement)
{
    return QXmppPubSubBaseItem::isItem(itemElement, [](const QDomElement &payload) {
        if (payload.tagName() != u"moved" || payload.namespaceURI() != ns_moved) {
            return false;
        }
        return payload.firstChildElement().tagName() == u"new-jid";
    });
}

void QXmppMovedItem::parsePayload(const QDomElement &payloadElement)
{
    m_newJid = payloadElement.firstChildElement(u"new-jid"_s).text();
}

void QXmppMovedItem::serializePayload(QXmlStreamWriter *writer) const
{
    if (m_newJid.isEmpty()) {
        return;
    }

    XmlWriter(writer).write(Element {
        { u"moved", ns_moved },
        TextElement { u"new-jid", m_newJid },
    });
}

// Ensures that both JIDs match.
//
// \a newBareJid is the JID of the contact that sent the subscription request.
// \a pepBareJid is the JID of the new account as fetched from the old account statement.
static QXmppMovedManager::Result movedJidsMatch(const QString &newBareJid, const QString &pepBareJid)
{
    if (newBareJid == pepBareJid) {
        return Success();
    }

    return QXmppError { u"The JID does not match the user's statement."_s, {} };
}

class QXmppMovedManagerPrivate
{
public:
    // Created on the first connection, since the QXmppDiscoveryManager may be registered after
    // this manager. Kept afterwards, so the support stays known on reconnection.
    std::optional<QXmppDiscoFeatureWatch> serverSupport;
    QPropertyNotifier serverSupportNotifier;
};

/*!
    \class QXmppMovedManager
    \inmodule QXmpp
    \inheaderfile QXmppMovedManager.h

    This class manages user account moving as specified in \xep{0283}{Moved}

    In order to use this manager, make sure to add all managers needed by this manager:
    \code
    client->addNewExtension<QXmppDiscoveryManager>();
    client->addNewExtension<QXmppPubSubManager>();
    \endcode

    Afterwards, you need to add this manager to the client:
    \code
    auto *manager = client->addNewExtension<QXmppMovedManager>();
    \endcode

    If you want to publish a moved statement use the publishStatement call with the old account:
    \code
    manager->publishStatement("new@example.org");
    \endcode

    Once you published your statement, you then need to subscribe to your old contacts with the new account:
    \code
    manager->notifyContact("contact@xmpp.example", "old@example.org", "Hey, I moved my account, please accept me.");
    \endcode

    When a contact receive a subscription request from a moved user he needs to verify the authenticity of the request.
    The QXmppRosterManager handle it on its own if the client has the QXmppMovedManager extension available.
    The request will be ignored entirely if the old jid incoming subscription is not part of the roster with a 'from' or 'both' type.
    In case of the authenticity can't be established the moved element is ignored entirely. Alternatively, if the client
    does not has QXmppMovedManager support the request message will be changed to introduce a warning message before emitting
    the subscription{Request}Received signal.

    \include hook-usage.qdocinc QXmppMovedManager

    \ingroup qxmpp-managers

    \since QXmpp 1.9
*/

/*!
    \typedef QXmppMovedManager::Result

    Contains QXmpp::Success or an error.
*/

/*! Constructs a \xep{0283}{Moved} manager. */
QXmppMovedManager::QXmppMovedManager()
    : d(new QXmppMovedManagerPrivate())
{
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << staticString(ns_moved);
    });
}

QXmppMovedManager::~QXmppMovedManager() = default;

/*!
    Returns a watch on whether the own server supports \xep{0283}{Moved}.

    The information is requested as long as a copy of the watch exists and shared with all other
    watches on the server information.

    This requires the QXmppDiscoveryManager to be registered with the client. If the manager is
    not registered with a client, a watch that never loads is returned.

    \since QXmpp 1.17
*/
QXmppDiscoFeatureWatch QXmppMovedManager::watchServerSupport() const
{
    return watchServerFeature(client(), QXmpp::Namespace::Moved1);
}

/*!
    \property QXmppMovedManager::supportedByServer

    \sa QXmppMovedManager::supportedByServer()
*/

/*!
    Returns whether the own server supports the \xep{0283}{Moved} feature.

    This requires the QXmppDiscoveryManager to be registered with the client. The information is
    requested once the client is connected and kept while it is updated on reconnection.

    \deprecated since QXmpp 1.17, use watchServerSupport() instead.
*/
bool QXmppMovedManager::supportedByServer() const
{
    return d->serverSupport && d->serverSupport->supported().value();
}

/*!
    \fn QXmppMovedManager::supportedByServerChanged()

    Emitted when the server enabled or disabled support for \xep{0283}{Moved}.

    \deprecated since QXmpp 1.17, use watchServerSupport() instead.
*/

/*!
    Publish a moved statement. \a newBareJid is the JID of the new account.

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMovedManager::publishStatement(QString newBareJid)
{
    co_return mapToSuccess(co_await client()
                               ->findExtension<QXmppPubSubManager>()
                               ->publishOwnPepItem(staticString(ns_moved), QXmppMovedItem { newBareJid })
                               .withContext(this));
}

/*!
    Verify a user moved statement.

    \a oldBareJid is the JID of the old account to check statement. \a newBareJid is the JID of
    the new account that sent the subscription request.

    Returns the result of the action.
*/
QXmppTask<QXmppMovedManager::Result> QXmppMovedManager::verifyStatement(QString oldBareJid, QString newBareJid)
{
    co_return std::visit(
        overloaded {
            [newBareJid](const QXmppMovedItem &item) -> Result {
                return movedJidsMatch(newBareJid, item.newJid());
            },
            [newBareJid](const QXmppError &err) -> Result {
                // As a special case, if the attempt to retrieve the moved statement results in an error with the <gone/> condition
                // as defined in RFC 6120, and that <gone/> element contains a valid XMPP URI (e.g. xmpp:user@example.com), then the
                // error response MUST be handled equivalent to a <moved/> statement containing a <new-jid/> element with the JID
                // provided in the URI (e.g. user@example.com).
                if (auto e = err.value<QXmppStanza::Error>()) {
                    const auto newJid = [&e]() -> QString {
                        if (e->condition() != QXmppStanza::Error::Gone) {
                            return {};
                        }

                        const auto result = QXmppUri::fromString(e->redirectionUri());

                        if (std::holds_alternative<QXmppUri>(result)) {
                            return std::get<QXmppUri>(result).jid();
                        }

                        return {};
                    }();

                    if (!newJid.isEmpty()) {
                        return movedJidsMatch(newBareJid, newJid);
                    }
                }

                return err;
            },
        },
        co_await client()
            ->findExtension<QXmppPubSubManager>()
            ->requestItem<QXmppMovedItem>(oldBareJid, staticString(ns_moved), u"current"_s)
            .withContext(this));
}

/*!
    Notifies a contact that the user has moved to another account.

    \a contactBareJid is the JID of the contact to send the subscription request. \a oldBareJid
    is the JID of the old account we moved from. If \a sensitive is true the notification is
    sent sensitively. \a reason is the reason of the move.

    Returns the result of the action.
*/
QXmppTask<QXmpp::SendResult> QXmppMovedManager::notifyContact(const QString &contactBareJid, const QString &oldBareJid, bool sensitive, const QString &reason)
{
    QXmppPresence packet;
    packet.setTo(jidBare(contactBareJid));
    packet.setType(QXmppPresence::Subscribe);
    packet.setStatusText(reason);
    packet.setOldJid(oldBareJid);
    return sensitive ? LegacyE2ee::sendSensitive(client(), std::move(packet)) : client()->send(std::move(packet));
}

void QXmppMovedManager::onRegistered(QXmppClient *client)
{
    connect(client, &QXmppClient::connected, this, [this] {
        if (d->serverSupport) {
            return;
        }
        if (!this->client()->findExtension<QXmppDiscoveryManager>()) {
            warning(u"MovedManager: Missing recommended QXmppDiscoveryManager"_s);
            return;
        }
        d->serverSupport = watchServerSupport();
        d->serverSupportNotifier = d->serverSupport->supported().addNotifier([this] {
            QT_WARNING_PUSH
            QT_WARNING_DISABLE_DEPRECATED
            Q_EMIT supportedByServerChanged();
            QT_WARNING_POP
        });
    });

    Q_ASSERT_X(client->findExtension<QXmppPubSubManager>(), "QXmppMovedManager", "QXmppPubSubManager is missing");
}

void QXmppMovedManager::onUnregistered(QXmppClient *client)
{
    disconnect(client, &QXmppClient::connected, this, nullptr);

    const auto wasSupported = d->serverSupport && d->serverSupport->supported().value();
    d->serverSupportNotifier = {};
    d->serverSupport = {};
    if (wasSupported) {
        QT_WARNING_PUSH
        QT_WARNING_DISABLE_DEPRECATED
        Q_EMIT supportedByServerChanged();
        QT_WARNING_POP
    }
}

/*!
    Verifies an old JID in a received presence subscription request and removes it if it is invalid.

    This requires the QXmppRosterManager to be registered with the client.

    \a presence is the presence subscription request to be processed containing a non-empty old
    JID.

    Returns the processed presence subscription request.
*/
QXmppTask<QXmppPresence> QXmppMovedManager::processSubscriptionRequest(QXmppPresence presence)
{
    Q_ASSERT(!presence.oldJid().isEmpty());

    auto *rosterManager = client()->findExtension<QXmppRosterManager>();
    Q_ASSERT(rosterManager);

    const auto entry = rosterManager->getRosterEntry(presence.oldJid());

    switch (entry.subscriptionType()) {
    case QXmppRosterIq::Item::From:
    case QXmppRosterIq::Item::Both: {
        auto result = co_await verifyStatement(presence.oldJid(), jidBare(presence.from()));

        if (hasError(result)) {
            warning(presence.from() + u" sent a presence subscription request with the invalid old JID "_s + presence.oldJid());
            presence.setOldJid({});
        }

        co_return presence;
    }
    default:
        presence.setOldJid({});
        co_return presence;
    }
}
