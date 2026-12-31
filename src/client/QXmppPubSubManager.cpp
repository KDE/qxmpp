// SPDX-FileCopyrightText: 2020 Linus Jahn <lnj@kaidan.im>
// SPDX-FileCopyrightText: 2020 Germán Márquez Mejía <mancho@olomono.de>
// SPDX-FileCopyrightText: 2022 Melvin Keskin <melvo@olomono.de>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppPubSubManager.h"

#include "QXmppAccountMigrationManager.h"
#include "QXmppClient.h"
#include "QXmppClient_p.h"
#include "QXmppConstants_p.h"
#include "QXmppDataForm.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppJid_p.h"
#include "QXmppPep_p.h"
#include "QXmppPromise.h"
#include "QXmppPubSubAffiliation.h"
#include "QXmppPubSubBaseItem.h"
#include "QXmppPubSubEventHandler.h"
#include "QXmppPubSubNodeConfig.h"
#include "QXmppPubSubSubscribeOptions.h"
#include "QXmppPubSubSubscription.h"
#include "QXmppStanza.h"
#include "QXmppStanzaHandling_p.h"
#include "QXmppUtils.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "Async.h"
#include "StringLiterals.h"
#include "XmlWriter.h"

#include <QDomElement>

using namespace QXmpp;
using namespace QXmpp::Private;

/*!
    \namespace QXmpp::PubSub
    \inmodule QXmpp

    Hooks of QXmppPubSubManager.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::PubSub::EventReceived
    \inmodule QXmpp
    \inheaderfile QXmppPubSubManager.h
    \ingroup qxmpp-hook-list

    Hook for handling incoming \xep{0060}{Publish-Subscribe} event notifications.

    Handlers are added per node, the key is the name of the node:
    \code
    hooks().add<QXmpp::PubSub::EventReceived>(u"urn:xmpp:mix:nodes:info", this, &MyManager::handleEvent);
    \endcode

    The handler gets the \c{<message/>} element, the JID of the PubSub service (the own bare JID
    if the 'from' attribute is empty) and the name of the node. It returns
    QXmpp::HookResult::Stop if it handled the event.

    Events from full JIDs are ignored, PubSub services and PEP nodes have bare JIDs. Handlers still
    need to check whether the service is the expected one, anyone can send events from their own
    JID.

    \include hook-usage.qdocinc QXmpp::PubSub::EventReceived

    \since QXmpp 1.18
*/

/*!
    \class QXmppPubSubEventHandler
    \inmodule QXmpp
    \inheaderfile QXmppPubSubEventHandler.h

    Interface for handling \xep{0060}{Publish-Subscribe} (PubSub) events.

    Extensions implementing it are called after the handlers of the QXmpp::PubSub::EventReceived
    hook, in the order in which they were added to the client.

    \since QXmpp 1.5
    \deprecated since QXmpp 1.18, use the QXmpp::PubSub::EventReceived hook instead.
*/

/*!
    \fn bool QXmppPubSubEventHandler::handlePubSubEvent(const QDomElement &element, const QString &pubSubService, const QString &nodeName)

    Handles the PubSub event.

    \a element is the QDomElement of the \c{<message/>} stanza.
    \a pubSubService is the JID of the PubSub service (if the message's 'from'
    attribute is empty then the user's bare JID is used here since
    QXmpp 1.13). \a nodeName is the name of the PubSub node on the service.

    Returns whether the event has been handled and should not be handled by
    other event handlers.
*/

/*!
    \class QXmppPubSubManager
    \inmodule QXmpp
    \inheaderfile QXmppPubSubManager.h

    \brief The QXmppPubSubManager aims to provide publish-subscribe
    functionality as specified in \xep{0060}{Publish-Subscribe} (PubSub).

    However, it currently only supports a few PubSub use cases but all of the
    \xep{0060}{Personal Eventing Protocol} (PEP) ones. PEP allows
    a standard XMPP user account to function as a virtual PubSub service.

    To make use of this manager, you need to instantiate it and load it into
    the QXmppClient instance as follows:

    \code
    QXmppPubSubManager *manager = new QXmppPubSubManager;
    client->addExtension(manager);
    \endcode

    \note To subscribe to PEP event notifications add the notify feature according to section
    9.2 of \xep{0060}{Publish-Subscribe} using the QXmpp::Disco::CollectInfo hook.
    For example in the constructor of your client extension:
    \code
    hooks().add<QXmpp::Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << u"http://jabber.org/protocol/tune+notify"_s;
    });
    \endcode

    \list
        \li Item pagination: requesting a continuation
        \li Requesting most recent items (max_items=x):
            https://xmpp.org/extensions/xep-0060.html#subscriber-retrieve-requestrecent
        \li subscribeToNode()/unsubscribeFromNode():
        \li return subscription on success
        \li correctly handle configuration required (and other) cases
    \endlist

    \section1 Account migration

    With QXmppAccountMigrationManager, all PEP nodes of the account are exported with their
    configuration, affiliations, subscriptions and items as defined in \xep{0227}{Portable
    Import/Export Format for XMPP-IM Servers}, e.g. also the \xep{0402}{PEP Native Bookmarks}.
    The node of \xep{0283}{Moved} is not exported, it applies to the old account only. The device
    lists and bundles of \xep{0384}{OMEMO Encryption} are not exported either, each device
    publishes its own ones on login. Nodes that cannot be exported are reported via
    QXmppAccountMigrationManager::errorOccurred().

    On import, the nodes are created with their configuration, existing nodes are configured. If
    the service rejects the configuration, only the access model and the maximum number of items
    are set. The affiliations and subscriptions of the old and the new account are not imported.
    Nodes without a valid configuration and nodes that can neither be created nor configured are
    skipped: publishing their items would create them with the default configuration. The OMEMO
    and moved nodes are skipped as well, e.g. in data from other implementations. Nodes with
    private data, e.g. the \xep{0402}{PEP Native Bookmarks}, always get the access model
    \c whitelist. The legacy bookmarks node \c storage:bookmarks is not imported if the data
    contains PEP Native Bookmarks and the server synchronizes both, it could replace them. The
    avatar metadata of \xep{0084}{User Avatar} is published after the avatar data. Errors are
    reported via QXmppAccountMigrationManager::errorOccurred() and do not abort the import.

    \include hook-usage.qdocinc QXmppPubSubManager

    \ingroup qxmpp-managers

    \since QXmpp 1.5
*/

/*!
    \struct QXmppPubSubManager::Items
    \inmodule QXmpp
    \inheaderfile QXmppPubSubManager.h

    Struct containing a list of items and a continuation if the results were
    incomplete.
*/

/*!
    \typedef QXmppPubSubManager::Result

    Result of a generic request without a return value. Contains Success in case
    everything went well. If the returned IQ contained an error a
    QXmppStanza::Error is reported.
*/

/*!
    \typedef QXmppPubSubManager::FeaturesResult

    Type containing service discovery features, InvalidServiceType if the service is not of the
    desired type or the returned IQ error (QXmppStanza::Error).
*/

/*!
    \typedef QXmppPubSubManager::NodesResult

    Type containing a list of node names or the returned IQ error
    (QXmppStanza::Error).
*/

/*!
    \typedef QXmppPubSubManager::InstantNodeResult

    Contains the name of the new node (QString) or the returned IQ error
    (QXmppStanza::Error).
*/

/*!
    \typedef QXmppPubSubManager::ItemResult

    Contains the item if it has been found (std::optional<T>) or the returned IQ
    error (QXmppStanza::Error).
*/

/*!
    \typedef QXmppPubSubManager::ItemsResult

    Contains all items that have been found (QList<T>) or the returned IQ
    error (QXmppStanza::Error).
*/

/*!
    \typedef QXmppPubSubManager::ItemIdsResult

    Contains all item IDs that have been found (QList<QString>) or the
    returned IQ error (QXmppStanza::Error).
*/

/*!
    \typedef QXmppPubSubManager::PublishItemResult

    Contains the ID of the item, if no ID was set in the request (QString) or
    the returned IQ error (QXmppStanza::Error).
*/

/*!
    \typedef QXmppPubSubManager::PublishItemsResult

    Contains the IDs of the items, if no IDs were set in the request
    (QList<QString>) or the returned IQ error (QXmppStanza::Error).
*/

/*!
    \typedef QXmppPubSubManager::SubscriptionsResult

    Contains a list of active subscriptions (QList<QXmppPubSubSubscription>)
    or the returned IQ error (QXmppStanza::Error).
*/

/*!
    \typedef QXmppPubSubManager::AffiliationsResult

    Contains the list of affiliations with the node(s)
    (QList<QXmppPubSubAffiliation>) or the returned IQ error
    (QXmppStanza::Error).
*/

/*!
    \typedef QXmppPubSubManager::OptionsResult

    Contains the current subscribe options (QXmppPubSubSubscribeOptions) or the
    returned IQ error (QXmppStanza::Error).
*/

/*!
    \typedef QXmppPubSubManager::NodeConfigResult

    Contains a node configuration (QXmppPubSubNodeConfig) or the returned IQ
    error (QXmppStanza::Error).
*/

namespace QXmpp::Private {

// Item with an arbitrary payload, used to export and import the items of all PEP nodes.
struct PepExportItem : QXmppPubSubBaseItem {
    // Kept as DOM element to preserve namespaced attributes and mixed content.
    QDomElement payload;

    void parsePayload(const QDomElement &el) override
    {
        payload = copyDomElement(el);
    }
    void serializePayload(QXmlStreamWriter *writer) const override
    {
        if (!payload.isNull()) {
            writeDomElement(writer, payload);
        }
    }
};

// Configuration, affiliations and subscriptions of the own PEP nodes, stored as
// <pubsub xmlns='http://jabber.org/protocol/pubsub#owner'/> (XEP-0227, section 4.10.1).
struct PepNodesData {
    struct Node {
        QString name;
        std::optional<QXmppPubSubNodeConfig> config;
        QList<QXmppPubSubAffiliation> affiliations;
        QList<QXmppPubSubSubscription> subscriptions;
    };

    std::vector<Node> nodes;

    Node &node(const QString &name)
    {
        auto it = std::ranges::find(nodes, name, &Node::name);
        if (it == nodes.end()) {
            return nodes.emplace_back(Node { name });
        }
        return *it;
    }

    static std::variant<PepNodesData, QXmppError> fromDom(const QDomElement &el)
    {
        if (el.tagName() != u"pubsub" || el.namespaceURI() != ns_pubsub_owner) {
            return QXmppError { u"Invalid element."_s, {} };
        }

        PepNodesData data;
        for (const auto &child : iterChildElements(el, {}, ns_pubsub_owner)) {
            const auto nodeName = child.attribute(u"node"_s);
            if (nodeName.isEmpty()) {
                continue;
            }

            if (child.tagName() == u"configure") {
                QXmppDataForm form;
                form.parse(firstChildElement(child, u"x", ns_data));
                // A node with an invalid configuration is not imported, the other nodes are.
                auto &node = data.node(nodeName);
                node.config = QXmppPubSubNodeConfig::fromDataForm(form);
            } else if (child.tagName() == u"affiliations") {
                auto &node = data.node(nodeName);
                for (const auto &affiliationEl : iterChildElements(child, u"affiliation", ns_pubsub_owner)) {
                    QXmppPubSubAffiliation affiliation;
                    affiliation.parse(affiliationEl);
                    node.affiliations.push_back(std::move(affiliation));
                }
            } else if (child.tagName() == u"subscriptions") {
                auto &node = data.node(nodeName);
                for (const auto &subscriptionEl : iterChildElements(child, u"subscription", ns_pubsub_owner)) {
                    QXmppPubSubSubscription subscription;
                    subscription.parse(subscriptionEl);
                    node.subscriptions.push_back(std::move(subscription));
                }
            }
        }
        return data;
    }

    void toXml(XmlWriter &w) const
    {
        w.write(Element {
            { u"pubsub", ns_pubsub_owner },
            [&] {
                for (const auto &node : nodes) {
                    if (node.config) {
                        w.write(Element { u"configure", Attribute { u"node", node.name }, node.config->toDataForm() });
                    }
                    if (!node.affiliations.isEmpty()) {
                        w.write(Element { u"affiliations", Attribute { u"node", node.name }, node.affiliations });
                    }
                    if (!node.subscriptions.isEmpty()) {
                        w.write(Element { u"subscriptions", Attribute { u"node", node.name }, node.subscriptions });
                    }
                }
            },
        });
    }
};

// Items of the own PEP nodes, stored as <pubsub xmlns='http://jabber.org/protocol/pubsub'/>
// (XEP-0227, section 4.10.2).
struct PepItemsData {
    struct Node {
        QString name;
        QList<PepExportItem> items;
    };

    std::vector<Node> nodes;

    static std::variant<PepItemsData, QXmppError> fromDom(const QDomElement &el)
    {
        if (el.tagName() != u"pubsub" || el.namespaceURI() != ns_pubsub) {
            return QXmppError { u"Invalid element."_s, {} };
        }

        PepItemsData data;
        for (const auto &itemsEl : iterChildElements(el, u"items", ns_pubsub)) {
            Node node { itemsEl.attribute(u"node"_s) };
            if (node.name.isEmpty()) {
                continue;
            }
            for (const auto &itemEl : iterChildElements(itemsEl, u"item", ns_pubsub)) {
                PepExportItem item;
                item.parse(itemEl);
                node.items.push_back(std::move(item));
            }
            data.nodes.push_back(std::move(node));
        }
        return data;
    }

    void toXml(XmlWriter &w) const
    {
        w.write(Element {
            { u"pubsub", ns_pubsub },
            [&] {
                for (const auto &node : nodes) {
                    w.write(Element {
                        u"items",
                        Attribute { u"node", node.name },
                        [&] {
                            for (const auto &item : node.items) {
                                item.toXml(w.writer());
                            }
                        },
                    });
                }
            },
        });
    }
};

// Accounts without PEP nodes have no elements.
static void serializePepNodesData(const PepNodesData &data, QXmlStreamWriter &writer)
{
    if (!data.nodes.empty()) {
        XmlWriter(&writer).write(data);
    }
}

static void serializePepItemsData(const PepItemsData &data, QXmlStreamWriter &writer)
{
    if (!data.nodes.empty()) {
        XmlWriter(&writer).write(data);
    }
}

// Whether the service does not support a request, e.g. requesting the subscriptions of a node.
static bool isUnsupported(const QXmppError &error)
{
    using Condition = QXmppStanza::Error::Condition;
    if (auto stanzaError = error.value<QXmppStanza::Error>()) {
        return stanzaError->condition() == Condition::FeatureNotImplemented ||
            stanzaError->condition() == Condition::ServiceUnavailable;
    }
    return false;
}

static QXmppError pepNodeError(QStringView action, const QString &node, QXmppError error)
{
    error.description = u"Could not %1 PEP node '%2': %3"_s.arg(action, node, error.description);
    return error;
}

// Whether a PEP node belongs to the account and not to a device or the old account only.
static bool isMigratedPepNode(QStringView node)
{
    // The notice that the old account moved (XEP-0283) does not apply to the new account.
    if (node == ns_moved) {
        return false;
    }
    // The OMEMO device lists and bundles (XEP-0384) are published by each device on login. The
    // devices of the old account may not be used with the new account.
    return !node.startsWith(ns_omemo) && !node.startsWith(u"urn:xmpp:omemo:");
}

// Nodes with private data that must only be accessible by the account (XEP-0223), e.g. the
// bookmarks with the passwords of rooms.
static bool isPrivatePepNode(QStringView node)
{
    return node == ns_bookmarks2 || node == ns_bookmarks || node == u"urn:xmpp:mds:displayed:0";
}

static QXmppTask<QXmppPubSubManager::SubscriptionsResult> requestOwnerSubscriptions(QXmppClient *client, QString service, QString node)
{
    PubSubIq request;
    request.setType(QXmppIq::Get);
    request.setTo(service);
    request.setQueryType(PubSubIqBase::OwnerSubscriptions);
    request.setQueryNode(node);

    co_return parseIq<PubSubIq<>>(
        co_await client->sendIq(std::move(request)),
        [](auto &&iq) -> QXmppPubSubManager::SubscriptionsResult { return iq.subscriptions(); });
}

// XEP-0060, section 8.9.2: Modify Affiliation
static QXmppTask<QXmppClient::EmptyResult> setOwnerAffiliations(QXmppClient *client, const QString &service, const QString &node, const QList<QXmppPubSubAffiliation> &affiliations)
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setTo(service);
    request.setQueryType(PubSubIqBase::OwnerAffiliations);
    request.setQueryNode(node);
    request.setAffiliations(affiliations);
    return client->sendGenericIq(std::move(request));
}

// XEP-0060, section 8.8.2: Modify Subscriptions
static QXmppTask<QXmppClient::EmptyResult> setOwnerSubscriptions(QXmppClient *client, const QString &service, const QString &node, const QList<QXmppPubSubSubscription> &subscriptions)
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setTo(service);
    request.setQueryType(PubSubIqBase::OwnerSubscriptions);
    request.setQueryNode(node);
    // The subscription IDs and options are not transferable.
    request.setSubscriptions(transform<QList<QXmppPubSubSubscription>>(subscriptions, [](const auto &subscription) {
        return QXmppPubSubSubscription(subscription.jid(), {}, {}, subscription.state());
    }));
    return client->sendGenericIq(std::move(request));
}

static QXmppTask<Result<QList<PepExportItem>>> requestPepNodeItems(QXmppPubSubManager *manager, QString ownJid, QString node)
{
    auto result = co_await manager->requestOwnPepItems<PepExportItem>(node);
    if (hasError(result)) {
        co_return getError(std::move(result));
    }
    auto value = getValue(std::move(result));
    auto &items = value.items;

    // The service returned only a part of the items, request the remaining ones by their IDs.
    if (const auto &continuation = value.continuation;
        continuation && (continuation->count() < 0 || continuation->count() > items.size())) {
        auto idsResult = co_await manager->requestOwnPepItemIds(node);
        if (hasError(idsResult)) {
            co_return getError(std::move(idsResult));
        }
        auto missingIds = getValue(std::move(idsResult));
        missingIds.removeIf([&](const QString &id) {
            return std::ranges::any_of(items, [&](const PepExportItem &item) { return item.id() == id; });
        });

        if (!missingIds.isEmpty()) {
            auto missingResult = co_await manager->requestItems<PepExportItem>(ownJid, node, missingIds);
            if (hasError(missingResult)) {
                co_return getError(std::move(missingResult));
            }
            items.append(getValue(std::move(missingResult)).items);
        }
    }
    co_return std::move(items);
}

struct PepData {
    PepNodesData nodes;
    PepItemsData items;
};

static QXmppTask<Result<PepData>> exportPep(QXmppPubSubManager *manager, QXmppClient *client, AccountMigration::ExportContext context)
{
    auto nodesResult = co_await manager->requestOwnPepNodes();
    if (hasError(nodesResult)) {
        auto error = getError(std::move(nodesResult));
        if (isUnsupported(error)) {
            co_return PepData();
        }
        co_return error;
    }
    auto nodeNames = getValue(std::move(nodesResult));
    nodeNames.removeIf([](const QString &node) { return !isMigratedPepNode(node); });

    struct NodeRequests {
        QString name;
        QXmppTask<QXmppPubSubManager::NodeConfigResult> config;
        QXmppTask<Result<QList<PepExportItem>>> items;
        QXmppTask<QXmppPubSubManager::AffiliationsResult> affiliations;
        QXmppTask<QXmppPubSubManager::SubscriptionsResult> subscriptions;
    };

    // The requests for all nodes run in parallel.
    const auto ownJid = client->configuration().jidBare();
    auto requests = transform<std::vector<NodeRequests>>(nodeNames, [&](const QString &node) {
        return NodeRequests {
            node,
            manager->requestOwnPepNodeConfiguration(node),
            requestPepNodeItems(manager, ownJid, node),
            manager->requestNodeAffiliations(ownJid, node),
            requestOwnerSubscriptions(client, ownJid, node),
        };
    });

    PepNodesData nodesData;
    PepItemsData itemsData;
    for (auto &request : requests) {
        auto config = co_await request.config;
        auto items = co_await request.items;
        auto affiliations = co_await request.affiliations;
        auto subscriptions = co_await request.subscriptions;

        // A node can only be imported with its configuration and items.
        if (hasError(config)) {
            context.reportError(pepNodeError(u"export", request.name, getError(std::move(config))));
            continue;
        }
        if (hasError(items)) {
            context.reportError(pepNodeError(u"export", request.name, getError(std::move(items))));
            continue;
        }

        PepNodesData::Node node { request.name, getValue(std::move(config)) };
        if (hasValue(affiliations)) {
            node.affiliations = getValue(std::move(affiliations));
            for (auto &affiliation : node.affiliations) {
                affiliation.setNode({});
            }
        } else if (auto error = getError(std::move(affiliations)); !isUnsupported(error)) {
            context.reportError(pepNodeError(u"export the affiliations of", request.name, std::move(error)));
        }
        if (hasValue(subscriptions)) {
            node.subscriptions = getValue(std::move(subscriptions));
            for (auto &subscription : node.subscriptions) {
                subscription.setNode({});
            }
        } else if (auto error = getError(std::move(subscriptions)); !isUnsupported(error)) {
            context.reportError(pepNodeError(u"export the subscriptions of", request.name, std::move(error)));
        }
        nodesData.nodes.push_back(std::move(node));

        auto nodeItems = getValue(std::move(items));
        for (auto &item : nodeItems) {
            // set by the new service
            item.setPublisher({});
        }
        itemsData.nodes.push_back({ request.name, std::move(nodeItems) });
    }

    co_return PepData { std::move(nodesData), std::move(itemsData) };
}

// The items are stored in a separate element, they are passed via the promise.
static QXmppTask<Result<PepNodesData>> exportPepData(QXmppPubSubManager *manager, QXmppClient *client, AccountMigration::ExportContext context, QXmppPromise<Result<PepItemsData>> items)
{
    auto result = co_await exportPep(manager, client, std::move(context));
    if (hasError(result)) {
        items.finish(Result<PepItemsData>(PepItemsData()));
        co_return getError(std::move(result));
    }
    auto data = getValue(std::move(result));
    items.finish(Result<PepItemsData>(std::move(data.items)));
    co_return std::move(data.nodes);
}

// The options that must not get lost if the service rejects the full configuration, e.g. because of
// an unsupported option.
static QXmppPubSubNodeConfig minimalNodeConfig(const QXmppPubSubNodeConfig &config)
{
    QXmppPubSubNodeConfig minimal;
    minimal.setAccessModel(config.accessModel());
    minimal.setMaxItems(config.maxItems());
    return minimal;
}

static bool isConflict(const QXmppError &error)
{
    auto stanzaError = error.value<QXmppStanza::Error>();
    return stanzaError && stanzaError->condition() == QXmppStanza::Error::Conflict;
}

// Creates or configures the node. Returns false if the node can't be used without the risk of a
// more open access model.
static QXmppTask<bool> setUpPepNode(QXmppPubSubManager *manager, AccountMigration::ImportContext context, PepNodesData::Node node)
{
    if (!node.config) {
        // Publishing would create the node with the default configuration.
        context.reportError(QXmppError { u"Could not import PEP node '%1': Missing or invalid configuration."_s.arg(node.name), {} });
        co_return false;
    }

    // The configuration in the data may be outdated or come from another implementation
    // (XEP-0227, section 4.10.1 allows enforcing options critical for the security).
    if (isPrivatePepNode(node.name) && node.config->accessModel() != QXmppPubSubNodeConfig::Allowlist) {
        node.config->setAccessModel(QXmppPubSubNodeConfig::Allowlist);
        context.reportError(QXmppError { u"PEP node '%1' with private data is imported with the access model 'whitelist' instead of the one of the data."_s.arg(node.name), {} });
    }

    auto created = co_await manager->createOwnPepNode(node.name, *node.config);
    if (hasValue(created)) {
        co_return true;
    }
    auto error = getError(std::move(created));

    if (!isConflict(error)) {
        auto minimalCreated = co_await manager->createOwnPepNode(node.name, minimalNodeConfig(*node.config));
        if (hasError(minimalCreated)) {
            context.reportError(pepNodeError(u"import", node.name, std::move(error)));
            co_return false;
        }
        context.reportError(pepNodeError(u"import the configuration of", node.name, std::move(error)));
        co_return true;
    }

    // The node exists already, e.g. created by another extension after connecting.
    auto configured = co_await manager->configureOwnPepNode(node.name, *node.config);
    if (hasValue(configured)) {
        co_return true;
    }
    error = getError(std::move(configured));

    auto minimalConfigured = co_await manager->configureOwnPepNode(node.name, minimalNodeConfig(*node.config));
    if (hasError(minimalConfigured)) {
        context.reportError(pepNodeError(u"import", node.name, std::move(error)));
        co_return false;
    }
    context.reportError(pepNodeError(u"import the configuration of", node.name, std::move(error)));
    co_return true;
}

static QXmppTask<Result<>> importPepNode(QXmppPubSubManager *manager, QXmppClient *client, AccountMigration::ImportContext context, PepNodesData::Node node, QList<PepExportItem> items)
{
    if (!co_await setUpPepNode(manager, context, node)) {
        co_return Success();
    }

    // The affiliations and subscriptions of the old account are replaced by the ones of the new
    // account.
    const auto oldJid = context.data().accountJid();
    const auto ownJid = client->configuration().jidBare();
    const auto isOwnJid = [&](const QString &jid) {
        return bareJidsEqual(jid, oldJid) || bareJidsEqual(jid, ownJid);
    };

    node.affiliations.removeIf([&](const auto &affiliation) { return isOwnJid(affiliation.jid()); });
    if (!node.affiliations.isEmpty()) {
        auto result = co_await setOwnerAffiliations(client, ownJid, node.name, node.affiliations);
        if (hasError(result)) {
            context.reportError(pepNodeError(u"import the affiliations of", node.name, getError(std::move(result))));
        }
    }

    node.subscriptions.removeIf([&](const auto &subscription) { return isOwnJid(subscription.jid()); });
    if (!node.subscriptions.isEmpty()) {
        auto result = co_await setOwnerSubscriptions(client, ownJid, node.name, node.subscriptions);
        if (hasError(result)) {
            context.reportError(pepNodeError(u"import the subscriptions of", node.name, getError(std::move(result))));
        }
    }

    // One by one, publishing multiple items at once is not supported by all services.
    for (const auto &item : std::as_const(items)) {
        auto result = co_await manager->publishOwnPepItem(node.name, item);
        if (hasError(result)) {
            context.reportError(pepNodeError(u"import the items of", node.name, getError(std::move(result))));
            break;
        }
    }
    co_return Success();
}

static QXmppTask<Result<>> importPepNodesInOrder(QXmppPubSubManager *manager, QXmppClient *client, AccountMigration::ImportContext context,
                                                 PepNodesData::Node first, QList<PepExportItem> firstItems,
                                                 PepNodesData::Node second, QList<PepExportItem> secondItems)
{
    co_await importPepNode(manager, client, context, std::move(first), std::move(firstItems));
    co_return co_await importPepNode(manager, client, context, std::move(second), std::move(secondItems));
}

// Servers announcing this unify the legacy bookmarks with the PEP Native Bookmarks and create the
// legacy node themselves. They may also replace the PEP Native Bookmarks by the legacy ones when
// they are published (XEP-0402, section 5.3).
static QXmppTask<Result<>> importLegacyPepBookmarks(QXmppPubSubManager *manager, QXmppClient *client, AccountMigration::ImportContext context, PepNodesData::Node node, QList<PepExportItem> items)
{
    if (auto *discovery = client->findExtension<QXmppDiscoveryManager>()) {
        auto info = co_await discovery->info(client->configuration().jidBare());
        if (hasValue(info) && getValue(info).features().contains(ns_bookmarks2 + u"#compat-pep")) {
            co_return Success();
        }
    }
    co_return co_await importPepNode(manager, client, context, std::move(node), std::move(items));
}

static void importPepData(QXmppPubSubManager *manager, QXmppClient *client, AccountMigration::ImportContext &context)
{
    auto nodesData = context.data().extension<PepNodesData>().value_or(PepNodesData());
    auto itemsData = context.data().extension<PepItemsData>().value_or(PepItemsData());

    // nodes with items, but without configuration
    for (const auto &itemsNode : itemsData.nodes) {
        nodesData.node(itemsNode.name);
    }

    // The data may come from another implementation.
    std::erase_if(nodesData.nodes, [](const auto &node) { return !isMigratedPepNode(node.name); });

    struct NodeImport {
        PepNodesData::Node node;
        QList<PepExportItem> items;
    };
    std::vector<NodeImport> imports;
    std::optional<NodeImport> avatarData, avatarMetadata;
    const auto hasPepBookmarks = Pep::hasExportedItems(context.data(), ns_bookmarks2);
    for (auto &node : nodesData.nodes) {
        auto itemsNode = std::ranges::find(itemsData.nodes, node.name, &PepItemsData::Node::name);
        auto items = itemsNode != itemsData.nodes.end() ? std::move(itemsNode->items) : QList<PepExportItem>();
        if (node.name == ns_user_avatar_data) {
            avatarData = NodeImport { std::move(node), std::move(items) };
        } else if (node.name == ns_user_avatar_metadata) {
            avatarMetadata = NodeImport { std::move(node), std::move(items) };
        } else if (node.name == ns_bookmarks && hasPepBookmarks) {
            context.addTask(importLegacyPepBookmarks(manager, client, context, std::move(node), std::move(items)));
        } else {
            imports.push_back({ std::move(node), std::move(items) });
        }
    }

    // The avatar metadata must not be published before the data (XEP-0084, section 3).
    if (avatarData && avatarMetadata) {
        context.addTask(importPepNodesInOrder(manager, client, context,
                                              std::move(avatarData->node), std::move(avatarData->items),
                                              std::move(avatarMetadata->node), std::move(avatarMetadata->items)));
    } else if (avatarData) {
        imports.push_back(std::move(*avatarData));
    } else if (avatarMetadata) {
        imports.push_back(std::move(*avatarMetadata));
    }

    // The other nodes are imported in parallel.
    for (auto &import : imports) {
        context.addTask(importPepNode(manager, client, context, std::move(import.node), std::move(import.items)));
    }
}

}  // namespace QXmpp::Private

bool QXmpp::Private::Pep::hasExportedItems(const QXmppExportData &data, QStringView node)
{
    if (auto items = data.extension<PepItemsData>()) {
        return std::ranges::any_of(items->nodes, [&](const auto &itemsNode) {
            return itemsNode.name == node && !itemsNode.items.isEmpty();
        });
    }
    return false;
}

/*! Default constructor. */
QXmppPubSubManager::QXmppPubSubManager()
{
    hooks().add<Connection::StanzaReceived>(Private::unencryptedStanzaHandler(this, &QXmppPubSubManager::handleIncomingStanza));
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << staticString(ns_pubsub_rsm);
    });

    // data import/export
    hooks().add<AccountMigration::Import>([this](AccountMigration::ImportContext &context) {
        importPepData(this, client(), context);
    });
    hooks().add<AccountMigration::Export>([this](AccountMigration::ExportContext &context) {
        QXmppPromise<QXmpp::Result<PepItemsData>> items;
        context.addTask(items.task());
        context.addTask(exportPepData(this, client(), context, std::move(items)));
    });

    using Format = QXmppExportData::Format;
    QXmppExportData::registerExtension<PepNodesData, PepNodesData::fromDom, serializePepNodesData>(u"pubsub", ns_pubsub_owner);
    QXmppExportData::registerExtension<PepNodesData, PepNodesData::fromDom, serializePepNodesData>(Format::Xep0227, u"pubsub", ns_pubsub_owner);
    QXmppExportData::registerExtension<PepItemsData, PepItemsData::fromDom, serializePepItemsData>(u"pubsub", ns_pubsub);
    QXmppExportData::registerExtension<PepItemsData, PepItemsData::fromDom, serializePepItemsData>(Format::Xep0227, u"pubsub", ns_pubsub);
}

/*! Default destructor. */
QXmppPubSubManager::~QXmppPubSubManager()
{
}

/*!
    Requests all features of a pubsub service and checks the identities via service discovery.

    This uses a \xep{0030}{Service Discovery} info request to get the service
    identities and features.

    The features are only returned if the service is of type \a serviceType,
    otherwise InvalidServiceType is returned.

    \a serviceJid is the JID of the entity hosting the pubsub service.
    \a serviceType is the type of service to retrieve features for.
*/
QXmppTask<QXmppPubSubManager::FeaturesResult> QXmppPubSubManager::requestFeatures(const QString &serviceJid, ServiceType serviceType)
{
    auto *discoManager = client()->findExtension<QXmppDiscoveryManager>();
    Q_ASSERT(discoManager);

    auto infoResult = co_await discoManager->info(serviceJid);
    if (hasError(infoResult)) {
        co_return getError(std::move(infoResult));
    }

    auto &info = getValue(infoResult);
    const auto &identities = info.identities();
    const auto isPubSubServiceFound = std::any_of(identities.cbegin(), identities.cend(), [=](const QXmppDiscoIdentity &identity) {
        if (identity.category() == u"pubsub") {
            const auto identityType = identity.type();

            switch (serviceType) {
            case PubSubOrPep:
                return identityType == u"service" || identityType == u"pep";
            case PubSub:
                return identityType == u"service";
            case Pep:
                return identityType == u"pep";
            }
        }
        return false;
    });

    if (isPubSubServiceFound) {
        co_return info.features();
    }

    co_return InvalidServiceType();
}

/*!
    Requests all listed nodes of the pubsub service with JID \a jid via
    service discovery. \a jid is the Jabber ID of the entity hosting the
    pubsub service.

    This uses a \xep{0030}{Service Discovery} items request to get a list of
    nodes.
*/
QXmppTask<QXmppPubSubManager::NodesResult> QXmppPubSubManager::requestNodes(const QString &jid)
{
    auto *discoManager = client()->findExtension<QXmppDiscoveryManager>();
    Q_ASSERT(discoManager);

    auto itemsResult = co_await discoManager->items(jid);
    if (hasError(itemsResult)) {
        co_return getError(std::move(itemsResult));
    }

    QList<QString> nodes;
    for (const auto &item : std::as_const(getValue(itemsResult))) {
        // only accept non-empty nodes
        if (const auto node = item.node(); !node.isEmpty()) {
            nodes << node;
        }
    }

    // make unique
    std::sort(nodes.begin(), nodes.end());
    nodes.erase(std::unique(nodes.begin(), nodes.end()), nodes.end());
    co_return nodes;
}

/*!
    Creates an empty pubsub node \a nodeName on the pubsub service with JID
    \a jid using the default configuration. \a jid is the Jabber ID of the
    entity hosting the pubsub service.

    Calling this before QXmppPubSubManager::publishItems is usually not
    necessary when publishing to a node for the first time if the service
    suppports the auto-create feature (Section 7.1.4 of \xep{0060}{Publish-Subscribe}).
*/
auto QXmppPubSubManager::createNode(const QString &jid, const QString &nodeName) -> QXmppTask<Result>
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setQueryType(PubSubIq<>::Create);
    request.setQueryNode(nodeName);
    request.setTo(jid);

    return client()->sendGenericIq(std::move(request));
}

/*!
    Creates an empty pubsub node \a nodeName on the pubsub service with JID
    \a jid using the custom configuration \a config. \a jid is the Jabber ID
    of the entity hosting the pubsub service.

    Calling this before QXmppPubSubManager::publishItems is usually not
    necessary when publishing to a node for the first time if the service
    suppports the auto-create feature (Section 7.1.4 of \xep{0060}{Publish-Subscribe}).
*/
auto QXmppPubSubManager::createNode(const QString &jid, const QString &nodeName, const QXmppPubSubNodeConfig &config) -> QXmppTask<Result>
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setQueryType(PubSubIq<>::Create);
    request.setQueryNode(nodeName);
    request.setTo(jid);
    request.setDataForm(config);

    return client()->sendGenericIq(std::move(request));
}

/*!
    Creates an instant pubsub node on the pubsub service with JID \a jid using
    the default configuration. \a jid is the Jabber ID of the entity hosting
    the pubsub service.

    The pubsub service automatically generates a random node name. On success
    it is returned via the QFuture.
*/
auto QXmppPubSubManager::createInstantNode(const QString &jid) -> QXmppTask<InstantNodeResult>
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setQueryType(PubSubIq<>::Create);
    request.setTo(jid);

    co_return mapSuccess(
        parseIq<PubSubIq<>>(co_await client()->sendIq(std::move(request))),
        [](const PubSubIq<> &iq) { return iq.queryNode(); });
}

/*!
    Creates an instant pubsub node on the pubsub service with JID \a jid using
    the custom configuration \a config. \a jid is the Jabber ID of the entity
    hosting the pubsub service.

    The pubsub service automatically generates a random node name. On success
    it is returned via the QFuture.
*/
auto QXmppPubSubManager::createInstantNode(const QString &jid, const QXmppPubSubNodeConfig &config) -> QXmppTask<InstantNodeResult>
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setQueryType(PubSubIq<>::Create);
    request.setTo(jid);
    request.setDataForm(config);

    co_return mapSuccess(
        parseIq<PubSubIq<>>(co_await client()->sendIq(std::move(request))),
        [](const PubSubIq<> &iq) {
            return iq.queryNode();
        });
}

/*!
    Deletes the pubsub node \a nodeName, along with all of its items, on the
    pubsub service with JID \a jid. \a jid is the Jabber ID of the entity
    hosting the pubsub service.
*/
auto QXmppPubSubManager::deleteNode(const QString &jid, const QString &nodeName) -> QXmppTask<Result>
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setQueryType(PubSubIq<>::Delete);
    request.setQueryNode(nodeName);
    request.setTo(jid);

    return client()->sendGenericIq(std::move(request));
}

/*!
    Requests the IDs of all items of the pubsub node \a nodeName on the
    service with JID \a serviceJid via service discovery. \a serviceJid is
    the JID of the entity hosting the pubsub service.

    This uses a \xep{0030}{Service Discovery} items request to get a list of
    items.
*/
QXmppTask<QXmppPubSubManager::ItemIdsResult> QXmppPubSubManager::requestItemIds(const QString &serviceJid, const QString &nodeName)
{
    auto *discoManager = client()->findExtension<QXmppDiscoveryManager>();
    Q_ASSERT(discoManager);

    auto items = co_await discoManager->items(serviceJid, nodeName);
    if (hasError(items)) {
        co_return getError(std::move(items));
    }

    co_return transform<QList<QString>>(getValue(std::move(items)), [](const auto &item) {
        return item.name();
    });
}

/*!
    Deletes the item with ID \a itemId from the pubsub node \a nodeName on
    the service with JID \a jid. \a jid is the Jabber ID of the entity
    hosting the pubsub service. \a notify specifies whether to generate
    retraction notifications for subscribers (since QXmpp 1.11, default:
    false).
*/
auto QXmppPubSubManager::retractItem(const QString &jid, const QString &nodeName, const QString &itemId, bool notify)
    -> QXmppTask<Result>
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setQueryType(PubSubIq<>::Retract);
    request.setQueryNode(nodeName);
    request.setItems({ QXmppPubSubBaseItem(itemId) });
    request.setRetractNotify(notify);
    request.setTo(jid);

    return client()->sendGenericIq(std::move(request));
}

/*!
    Deletes the item with standard ID \a itemId from the pubsub node
    \a nodeName on the service with JID \a jid. \a jid is the Jabber ID of
    the entity hosting the pubsub service. \a notify specifies whether to
    generate retraction notifications for subscribers (since QXmpp 1.11,
    default: false).
*/
auto QXmppPubSubManager::retractItem(const QString &jid, const QString &nodeName, StandardItemId itemId, bool notify)
    -> QXmppTask<Result>
{
    return retractItem(jid, nodeName, standardItemIdToString(itemId), notify);
}

/*!
    Purges all items from the node \a nodeName on the pubsub service with JID
    \a jid. \a jid is the Jabber ID of the entity hosting the pubsub service.
*/
auto QXmppPubSubManager::purgeItems(const QString &jid, const QString &nodeName) -> QXmppTask<Result>
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setQueryType(PubSubIq<>::Purge);
    request.setQueryNode(nodeName);
    request.setTo(jid);

    return client()->sendGenericIq(std::move(request));
}

/*!
    Requests all subscriptions with the PubSub service with JID \a jid.
*/
QXmppTask<QXmppPubSubManager::SubscriptionsResult> QXmppPubSubManager::requestSubscriptions(const QString &jid)
{
    return requestSubscriptions(jid, {});
}

/*!
    Requests the subscription(s) with the PubSub node \a nodeName on the
    service with JID \a jid.
*/
QXmppTask<QXmppPubSubManager::SubscriptionsResult> QXmppPubSubManager::requestSubscriptions(const QString &jid, const QString &nodeName)
{
    PubSubIq request;
    request.setType(QXmppIq::Get);
    request.setTo(jid);
    request.setQueryType(PubSubIq<>::Subscriptions);
    request.setQueryNode(nodeName);

    co_return parseIq<PubSubIq<>>(
        co_await client()->sendIq(std::move(request)),
        [](auto &&iq) -> SubscriptionsResult { return iq.subscriptions(); });
}

/*!
    Requests the affiliations of all users on the PubSub node \a nodeName of
    the service with JID \a jid.

    This can be used to view and manage affiliations of other users with a node.
    Owner privileges are required.
*/
QXmppTask<QXmppPubSubManager::AffiliationsResult> QXmppPubSubManager::requestNodeAffiliations(const QString &jid, const QString &nodeName)
{
    PubSubIq request;
    request.setType(QXmppIq::Get);
    request.setTo(jid);
    request.setQueryType(PubSubIq<>::OwnerAffiliations);
    request.setQueryNode(nodeName);

    co_return parseIq<PubSubIq<>>(
        co_await client()->sendIq(std::move(request)),
        [](auto &&iq) -> AffiliationsResult { return iq.affiliations(); });
}

/*!
    Requests the user's affiliations with all PubSub nodes on the PubSub
    service with JID \a jid.
*/
QXmppTask<QXmppPubSubManager::AffiliationsResult> QXmppPubSubManager::requestAffiliations(const QString &jid)
{
    return requestAffiliations(jid, {});
}

/*!
    Requests the user's affiliations with the PubSub node \a nodeName on the
    service with JID \a jid.
*/
QXmppTask<QXmppPubSubManager::AffiliationsResult> QXmppPubSubManager::requestAffiliations(const QString &jid, const QString &nodeName)
{
    PubSubIq request;
    request.setType(QXmppIq::Get);
    request.setTo(jid);
    request.setQueryType(PubSubIq<>::Affiliations);
    request.setQueryNode(nodeName);

    co_return parseIq<PubSubIq<>>(
        co_await client()->sendIq(std::move(request)),
        [](auto &&iq) -> AffiliationsResult { return iq.affiliations(); });
}

/*!
    Requests the subscribe options form of the own subscription to the node
    \a nodeName on the pubsub service with JID \a service.
*/
QXmppTask<QXmppPubSubManager::OptionsResult> QXmppPubSubManager::requestSubscribeOptions(const QString &service, const QString &nodeName)
{
    return requestSubscribeOptions(service, nodeName, client()->configuration().jidBare());
}

/*!
    Requests the subscribe options form of the subscription of the user with
    JID \a subscriberJid to the node \a nodeName on the pubsub service with
    JID \a service.
*/
QXmppTask<QXmppPubSubManager::OptionsResult> QXmppPubSubManager::requestSubscribeOptions(const QString &service, const QString &nodeName, const QString &subscriberJid)
{
    PubSubIq request;
    request.setType(QXmppIq::Get);
    request.setTo(service);
    request.setQueryType(PubSubIq<>::Options);
    request.setQueryNode(nodeName);
    request.setQueryJid(subscriberJid);

    co_return parseIq<PubSubIq<>>(co_await client()->sendIq(std::move(request)), [](PubSubIq<> &&iq) -> OptionsResult {
        if (const auto form = iq.dataForm()) {
            if (const auto options = QXmppPubSubSubscribeOptions::fromDataForm(*form)) {
                return *options;
            }
        }
        return QXmppError { u"Server returned invalid data form."_s, {} };
    });
}

/*!
    Sets the subscription options \a options for our own account on the node
    \a nodeName of the pubsub service with JID \a service.
*/
QXmppTask<QXmppPubSubManager::Result> QXmppPubSubManager::setSubscribeOptions(const QString &service, const QString &nodeName, const QXmppPubSubSubscribeOptions &options)
{
    return setSubscribeOptions(service, nodeName, options, client()->configuration().jidBare());
}

/*!
    Sets the subscription options \a options for another user's account
    identified by \a subscriberJid on the node \a nodeName of the pubsub
    service with JID \a service.
*/
QXmppTask<QXmppPubSubManager::Result> QXmppPubSubManager::setSubscribeOptions(const QString &service, const QString &nodeName, const QXmppPubSubSubscribeOptions &options, const QString &subscriberJid)
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setTo(service);
    request.setQueryType(PubSubIq<>::Options);
    request.setDataForm(options);
    request.setQueryNode(nodeName);
    request.setQueryJid(subscriberJid);
    return client()->sendGenericIq(std::move(request));
}

/*!
    Requests the node configuration and starts the configuration process.

    Requires owner privileges. If the result is successful (a node config form
    has been returned) this starts the configuration process. The next step is
    to call configureNode() or cancelNodeConfiguration().

    \a service is the JID of the pubsub service. \a nodeName is the name of
    the pubsub node on the service.

    \sa configureNode()
    \sa cancelNodeConfiguration()
*/
QXmppTask<QXmppPubSubManager::NodeConfigResult> QXmppPubSubManager::requestNodeConfiguration(const QString &service, const QString &nodeName)
{
    PubSubIq request;
    request.setType(QXmppIq::Get);
    request.setTo(service);
    request.setQueryNode(nodeName);
    request.setQueryType(PubSubIq<>::Configure);

    co_return parseIq<PubSubIq<>>(
        co_await client()->sendIq(std::move(request)),
        [](PubSubIq<> &&iq) -> NodeConfigResult {
            if (const auto dataForm = iq.dataForm()) {
                if (const auto config = QXmppPubSubNodeConfig::fromDataForm(*dataForm)) {
                    return *config;
                }
                return QXmppError { u"Server returned invalid data form."_s, {} };
            }
            return QXmppError { u"Server returned no data form."_s, {} };
        });
}

/*!
    Sets the node configuration \a config for the pubsub node \a nodeName on
    the service with JID \a service.

    Requires owner privileges. You can use requestNodeConfiguration() to receive
    a data form with all valid options and default values.

    \sa requestNodeConfiguration()
*/
QXmppTask<QXmppPubSubManager::Result> QXmppPubSubManager::configureNode(const QString &service, const QString &nodeName, const QXmppPubSubNodeConfig &config)
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setTo(service);
    request.setQueryNode(nodeName);
    request.setQueryType(PubSubIq<>::Configure);
    request.setDataForm(config);
    return client()->sendGenericIq(std::move(request));
}

/*!
    Cancels the configuration process for the pubsub node \a nodeName on the
    service with JID \a service and uses the default or existing
    configuration.

    \sa requestNodeConfiguration()
*/
QXmppTask<QXmppPubSubManager::Result> QXmppPubSubManager::cancelNodeConfiguration(const QString &service, const QString &nodeName)
{
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setTo(service);
    request.setQueryNode(nodeName);
    request.setQueryType(PubSubIq<>::Configure);
    request.setDataForm(QXmppDataForm(QXmppDataForm::Cancel));
    return client()->sendGenericIq(std::move(request));
}

/*!
    Subscribes the user with JID \a subscriberJid to the pubsub node
    \a nodeName on the service with JID \a serviceJid. \a subscriberJid is
    the bare or full JID of the subscriber.
*/
QXmppTask<QXmppPubSubManager::Result> QXmppPubSubManager::subscribeToNode(const QString &serviceJid, const QString &nodeName, const QString &subscriberJid)
{
    // TODO: Return subscription
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setTo(serviceJid);
    request.setQueryNode(nodeName);
    request.setQueryType(PubSubIq<>::Subscribe);
    request.setQueryJid(subscriberJid);
    return client()->sendGenericIq(std::move(request));
}

/*!
    Unsubscribes the user with JID \a subscriberJid from the pubsub node
    \a nodeName on the service with JID \a serviceJid. \a subscriberJid is
    the bare or full JID of the subscriber.
*/
QXmppTask<QXmppPubSubManager::Result> QXmppPubSubManager::unsubscribeFromNode(const QString &serviceJid, const QString &nodeName, const QString &subscriberJid)
{
    // TODO: Return subscription
    PubSubIq request;
    request.setType(QXmppIq::Set);
    request.setTo(serviceJid);
    request.setQueryNode(nodeName);
    request.setQueryType(PubSubIq<>::Unsubscribe);
    request.setQueryJid(subscriberJid);
    return client()->sendGenericIq(std::move(request));
}

/*!
    \fn QXmppPubSubManager::requestOwnPepFeatures()

    Requests all features of the own PEP service via service discovery.

    This is a convenience method equivalent to calling
    QXmppPubSubManager::requestFeatures() on the current account's bare JID.
*/

/*!
    \fn QXmppPubSubManager::requestOwnPepNodes()

    Requests all listed nodes of the own PEP service via service discovery.

    This is a convenience method equivalent to calling
    QXmppPubSubManager::requestNodes() on the current account's bare JID.
*/

/*!
    \fn QXmppTask<Result> QXmppPubSubManager::createOwnPepNode(const QString &nodeName)

    Creates an empty PEP node \a nodeName with the default configuration.

    This is a convenience method equivalent to calling
    QXmppPubSubManager::createNode on the current account's bare JID.

    Calling this before QXmppPubSubManager::publishOwnPepItems is usually not
    necessary when publishing to a node for the first time if the service
    suppports the auto-create feature (Section 7.1.4 of \xep{0060}{Publish-Subscribe}).
*/

/*!
    \fn QXmppTask<Result> QXmppPubSubManager::createOwnPepNode(const QString &nodeName, const QXmppPubSubNodeConfig &config)

    Creates an empty PEP node \a nodeName with the custom configuration
    \a config.

    This is a convenience method equivalent to calling
    QXmppPubSubManager::createNode on the current account's bare JID.

    Calling this before QXmppPubSubManager::publishOwnPepItems is usually not
    necessary when publishing to a node for the first time if the service
    suppports the auto-create feature (Section 7.1.4 of \xep{0060}{Publish-Subscribe}).
*/

/*!
    \fn QXmppPubSubManager::deleteOwnPepNode(const QString &nodeName)

    Deletes the PEP node \a nodeName, along with all of its items.

    This is a convenience method equivalent to calling
    QXmppPubSubManager::deleteNode on the current account's bare JID.
*/

/*!
    \fn template <typename T> QXmppTask<ItemResult<T>> QXmppPubSubManager::requestOwnPepItem(const QString &nodeName, const QString &itemId)

    Requests the item with ID \a itemId from the PEP node \a nodeName.

    This is a convenience method equivalent to calling
    QXmppPubSubManager::requestItem on the current account's bare JID.
*/

/*!
    \fn template <typename T> QXmppTask<ItemResult<T>> QXmppPubSubManager::requestOwnPepItem(const QString &nodeName, StandardItemId itemId)

    Requests the item with standard ID \a itemId from the PEP node
    \a nodeName.

    This is a convenience method equivalent to calling
    QXmppPubSubManager::requestItem on the current account's bare JID.
*/

/*!
    \fn template <typename T> QXmppTask<ItemsResult<T>> QXmppPubSubManager::requestOwnPepItems(const QString &nodeName)

    Requests all items of the PEP node \a nodeName.

    This is a convenience method equivalent to calling
    QXmppPubSubManager::requestItems on the current account's bare JID.
*/

/*!
    \fn QXmppPubSubManager::requestOwnPepItemIds(const QString &nodeName)

    Requests the IDs of all items of the PEP node \a nodeName via service
    discovery.

    This is a convenience method equivalent to calling
    QXmppPubSubManager::requestItemIds on the current account's bare JID.
*/

/*!
    \fn QXmppPubSubManager::retractOwnPepItem(const QString &nodeName, const QString &itemId, bool notify)

    Deletes the item with ID \a itemId from the PEP node \a nodeName.
    \a notify specifies whether to generate retraction notifications for
    subscribers (since QXmpp 1.13, default: false).

    This is a convenience method equivalent to calling
    QXmppPubSubManager::retractItem on the current account's bare JID.
*/

/*!
    \fn QXmppPubSubManager::retractOwnPepItem(const QString &nodeName, StandardItemId itemId, bool notify)

    Deletes the item with standard ID \a itemId from the PEP node
    \a nodeName. \a notify specifies whether to generate retraction
    notifications for subscribers (since QXmpp 1.13, default: false).

    This is a convenience method equivalent to calling
    QXmppPubSubManager::retractItem on the current account's bare JID.
*/

/*!
    \fn QXmppPubSubManager::purgeOwnPepItems(const QString &nodeName)

    Purges all items from the PEP node \a nodeName.

    This is a convenience method equivalent to calling
    QXmppPubSubManager::purgeItems on the current account's bare JID.
*/

/*!
    \fn QXmppPubSubManager::requestOwnPepNodeConfiguration(const QString &nodeName)

    Requests the node configuration of the PEP node \a nodeName and starts
    the configuration process.

    This is a convenience method equivalent to calling
    requestNodeConfiguration() the current account's bare JID.

    \sa configureOwnPepNode()
    \sa cancelOwnPepNodeConfiguration()
*/

/*!
    \fn QXmppPubSubManager::configureOwnPepNode(const QString &nodeName, const QXmppPubSubNodeConfig &config)

    Sets the node configuration \a config for the PEP node \a nodeName.

    This is a convenience method equivalent to calling configureNode() the
    current account's bare JID.

    \sa requestOwnPepNodeConfiguration()
*/

/*!
    \fn QXmppPubSubManager::cancelOwnPepNodeConfiguration(const QString &nodeName)

    Cancels the configuration process for the PEP node \a nodeName.

    This is a convenience method equivalent to calling cancelNodeConfiguration()
    the current account's bare JID.

    \sa requestOwnPepNodeConfiguration()
*/

/*!
    Returns the item ID string for the standard item ID \a itemId, or a
    default-constructed string if there is no corresponding one.
*/
QString QXmppPubSubManager::standardItemIdToString(StandardItemId itemId)
{
    switch (itemId) {
    case Current:
        return u"current"_s;
    }
    return {};
}

bool QXmppPubSubManager::handleIncomingStanza(const QDomElement &element)
{
    if (element.tagName() != u"message") {
        return false;
    }

    auto event = firstChildElement(element, u"event", ns_pubsub_event);
    if (!event.isNull()) {
        // without 'from', the event is from the own account (RFC 6120, section 8.1.2.1)
        const auto from = element.attribute(u"from"_s);
        const auto service = from.isEmpty() ? ownBareJid(client()) : Jid::fromString(from);
        // PubSub services and PEP nodes have bare JIDs. Others could send events from their full
        // JIDs, e.g. occupants of MUC rooms in the name of the room.
        if (!service || !service->isBare()) {
            return false;
        }
        const auto node = event.firstChildElement().attribute(u"node"_s);

        if (hooks().run<PubSub::EventReceived>(node, element, *service, node) == HookResult::Stop) {
            return true;
        }

        QT_WARNING_PUSH
        QT_WARNING_DISABLE_DEPRECATED
        const auto extensions = client()->extensions();
        for (auto *extension : extensions) {
            if (auto *eventHandler = dynamic_cast<QXmppPubSubEventHandler *>(extension)) {
                if (eventHandler->handlePubSubEvent(element, *service, node)) {
                    return true;
                }
            }
        }
        QT_WARNING_POP
    }
    return false;
}

PubSubIq<> QXmppPubSubManager::requestItemsIq(const QString &jid, const QString &nodeName, const QStringList &itemIds)
{
    PubSubIq request;
    request.setTo(jid);
    request.setType(QXmppIq::Get);
    request.setQueryType(PubSubIqBase::Items);
    request.setQueryNode(nodeName);

    if (!itemIds.isEmpty()) {
        QList<QXmppPubSubBaseItem> items;
        items.reserve(itemIds.size());
        for (const auto &id : itemIds) {
            items << QXmppPubSubBaseItem(id);
        }
        request.setItems(items);
    }
    return request;
}

auto QXmppPubSubManager::publishItem(PubSubIqBase &&request) -> QXmppTask<PublishItemResult>
{
    request.setType(QXmppIq::Set);
    request.setQueryType(PubSubIqBase::Publish);

    co_return parseIq<PubSubIq<>>(
        co_await client()->sendIq(std::move(request)),
        [](const PubSubIq<> &iq) -> PublishItemResult {
            if (!iq.items().isEmpty()) {
                return iq.items().constFirst().id();
            } else {
                return QString();
            }
        });
}

auto QXmppPubSubManager::publishItems(PubSubIqBase &&request) -> QXmppTask<PublishItemsResult>
{
    request.setType(QXmppIq::Set);
    request.setQueryType(PubSubIqBase::Publish);

    co_return parseIq<PubSubIq<>>(
        co_await client()->sendIq(std::move(request)),
        [](auto &&iq) -> PublishItemsResult {
            return transform<QList<QString>>(iq.items(), &QXmppPubSubBaseItem::id);
        });
}
