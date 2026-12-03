// SPDX-FileCopyrightText: 2022 Cochise César <cochisecesar@zoho.com>
// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppUserLocationManager.h"

#include "QXmppConstants_p.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppGeolocItem.h"
#include "QXmppPep_p.h"
#include "QXmppPubSubManager.h"

using namespace QXmpp;
using namespace QXmpp::Private;

static QXmppPubSubManager *pubSub(QXmppClient *client)
{
    return client->findExtension<QXmppPubSubManager>();
}

/*!
    \class QXmppUserLocationManager
    \inmodule QXmpp
    \inheaderfile QXmppUserLocationManager.h

    The QXmppUserLocationManager implements \xep{0080}{User Location}. You'll receive
    location updates from all presence subscriptions. You can publish location
    information on the user's account (publish()) and request location information
    from specific accounts (request()).

    The manager needs to be added to the client first and also requires the
    QXmppPubSubManager.
    \code
    QXmppClient client;
    auto *pubSubManager = client.addNewExtension<QXmppPubSubManager>();
    auto *locationManager = client.addNewExtension<QXmppUserLocationManager>();
    \endcode

    \include hook-usage.qdocinc QXmppUserLocationManager

    \since QXmpp 1.5

    \ingroup qxmpp-managers
*/

/*!
    \typedef QXmppUserLocationManager::Item

    Used pubsub item type.
*/

/*!
    \typedef QXmppUserLocationManager::GetResult

    Contains the User Location information or an error.
*/

/*!
    \typedef QXmppUserLocationManager::PublishResult

    Contains the ID of the published item on success or a stanza error.
*/

/*!
    \fn void QXmppUserLocationManager::itemReceived(const QString &jid, const QXmppGeolocItem &item)

    Emitted whenever a \xep{0080}{User Location} items event arrives.

    \a jid is the JID of the contact. \a item contains the received location data.
*/

QXmppUserLocationManager::QXmppUserLocationManager()
{
    hooks().add<PubSub::EventReceived>(ns_geoloc, this, &QXmppUserLocationManager::handlePubSubEvent);
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << ns_geoloc.toString();
        features << ns_geoloc_notify.toString();
    });
}

/*!
    Request User Location information from the account with JID \a jid.
*/
auto QXmppUserLocationManager::request(const QString &jid)
    -> QXmppTask<GetResult>
{
    return Pep::request<Item>(pubSub(client()), jid, ns_geoloc.toString(), this);
}

auto QXmppUserLocationManager::publish(const QXmppGeolocItem &item)
    -> QXmppTask<PublishResult>
{
    return pubSub(client())->publishOwnPepItem(ns_geoloc.toString(), item);
}

HookResult QXmppUserLocationManager::handlePubSubEvent(const QDomElement &element, const QXmpp::Jid &pubSubService, const QString &nodeName)
{
    return Pep::handlePubSubEvent<Item>(element, pubSubService, nodeName, ns_geoloc.toString(), this, &QXmppUserLocationManager::itemReceived);
}
