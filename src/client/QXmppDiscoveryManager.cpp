// SPDX-FileCopyrightText: 2010 Manjeet Dahiya <manjeetdahiya@gmail.com>
// SPDX-FileCopyrightText: 2021 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppClient.h"
#include "QXmppClient_p.h"
#include "QXmppConstants_p.h"
#include "QXmppDataForm.h"
#include "QXmppDiscoveryIq.h"
#include "QXmppDiscoveryIq_p.h"
#include "QXmppDiscoveryManager_p.h"
#include "QXmppIqHandling.h"
#include "QXmppIqStanza.h"
#include "QXmppJid_p.h"
#include "QXmppPresence.h"
#include "QXmppStanzaHandling_p.h"
#include "QXmppUtils.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "Async.h"
#include "StringLiterals.h"

#include <algorithm>

#include <QCoreApplication>
#include <QDomDocument>
#include <QTextStream>

using namespace QXmpp;

template<typename... Ts>
inline uint qHash(const std::tuple<Ts...> &t, uint seed = 0) noexcept
{
    return std::apply([&](auto const &...args) {
        ((seed = qHash(args, seed ^ 0x9e3779b9u + (seed << 6) + (seed >> 2))), ...);
        return seed;
    },
                      t);
}

QXmppEntityCapsStorage::~QXmppEntityCapsStorage() = default;

QXmppDiscoveryManager::QXmppDiscoveryManager()
    : d(new QXmppDiscoveryManagerPrivate(this))
{
    hooks().add<Connection::StanzaReceived>(Private::unencryptedStanzaHandler(this, &QXmppDiscoveryManager::handleIncomingStanza));
    hooks().add<Iq::Received<Iq::Get<QXmppDiscoInfo>>>(d.get(), &QXmppDiscoveryManagerPrivate::handleInfoRequest);
    hooks().add<Iq::Received<Iq::Get<QXmppDiscoItems>>>(d.get(), &QXmppDiscoveryManagerPrivate::handleItemsRequest);
    hooks().add<Connection::SessionEnded>([this] {
        d->itemsCache.clear();
        // only watched info is kept, as stale info
        d->recentInfoEntries.clear();
        // no changes are received until the next session
        d->clearTracked();
    });
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << ns_disco_info.toString();
    });

    d->recentInfoEntries.setMaxCost(50);
    d->itemsCache.setMaxCost(50);
    d->capsCache.setMaxCost(200);
    d->presenceTimer.setSingleShot(true);
    d->presenceTimer.setInterval(std::chrono::seconds(5));
    connect(&d->presenceTimer, &QTimer::timeout, this, [this] { d->fetchAwaitedInfo(); });
    d->clientCapabilitiesNode = u"org.qxmpp.caps"_s;
    d->identities = { d->defaultIdentity() };
}

QXmppDiscoveryManager::~QXmppDiscoveryManager()
{
    for (const auto &entry : d->lockInfoEntries()) {
        entry->manager = nullptr;
    }
    const auto infoWatches = d->lockInfoWatches();
    for (const auto &data : infoWatches) {
        data->manager = nullptr;
    }
    const auto servicesWatches = d->lockServicesWatches();
    for (const auto &data : servicesWatches) {
        data->manager = nullptr;
    }
    // the information will never be known, cancel the tasks waiting for it
    for (const auto &data : infoWatches) {
        data->knownWaiters.cancel();
    }
    for (const auto &data : servicesWatches) {
        data->knownWaiters.cancel();
    }
}

/*!
    Fetches discovery info from the specified XMPP entity.

    \since QXmpp 1.12

    \a cachePolicy, \a node, and \a jid.

    For available entities that announce \xep{0115}{Entity Capabilities} in their presence, the
    info is requested using the caps and cached for all entities with the same caps. Such cached
    info is always up to date and is also used with CachePolicy::Strict.
*/
QXmppTask<Result<QXmppDiscoInfo>> QXmppDiscoveryManager::info(const QString &jid, const QString &node, CachePolicy cachePolicy)
{
    if (auto parsed = Private::parseJidArgument(jid); std::holds_alternative<QXmppError>(parsed)) {
        return makeReadyTask<Result<QXmppDiscoInfo>>(std::get<QXmppError>(std::move(parsed)));
    }

    // XEP-0115: Entity Capabilities, the info is up to date with both policies
    if (node.isEmpty()) {
        if (auto itr = d->availableJids.constFind(jid); itr != d->availableJids.cend() && itr->has_value()) {
            // also covers info that has not been verified or is no longer in the caps cache
            if (auto entry = d->findEntry(jid, {}); entry && entry->state.value() == QXmppDiscoInfoWatch::State::Loaded) {
                return makeReadyTask<Result<QXmppDiscoInfo>>(*entry->info.value());
            }
            return d->capsInfo(jid, **itr);
        }
    }

    if (cachePolicy == CachePolicy::Relaxed) {
        if (auto entry = d->findEntry(jid, node); entry && entry->state.value() == QXmppDiscoInfoWatch::State::Loaded) {
            return makeReadyTask<Result<QXmppDiscoInfo>>(*entry->info.value());
        }
    }

    // keeps the entry alive while the request is running, so that changes can be detected
    auto entry = d->entry(jid, node);
    return d->infoRequests.produce(
        { jid, node, entry->generation },
        [this, entry](const auto &key) {
            auto &[jid, node, generation] = key;
            return chain<Result<QXmppDiscoInfo>>(
                client()->sendIq(Iq::Get<QXmppDiscoInfo> { .to = Private::jidOrNull(jid), .payload = QXmppDiscoInfo { node } }),
                this,
                [this, entry, generation](auto &&result) -> Result<QXmppDiscoInfo> {
                    // Only cache successful responses for now (permanent errors could also be
                    // cached). Responses to requests sent before the info changed are outdated.
                    if (hasValue(result) && entry->generation == generation) {
                        d->storeInfo(entry->jid, entry->node, getValue(result));
                    }
                    return result;
                });
        },
        this);
}

/*!
    Fetches discovery items from the specified XMPP entity.

    \since QXmpp 1.12

    \a cachePolicy, \a node, and \a jid.
*/
QXmppTask<Result<QList<QXmppDiscoItem>>> QXmppDiscoveryManager::items(const QString &jid, const QString &node, CachePolicy cachePolicy)
{
    if (auto parsed = Private::parseJidArgument(jid); std::holds_alternative<QXmppError>(parsed)) {
        return makeReadyTask<Result<QList<QXmppDiscoItem>>>(std::get<QXmppError>(std::move(parsed)));
    }

    if (cachePolicy == CachePolicy::Relaxed) {
        if (auto *cachedItems = d->itemsCache[{ jid, node }]) {
            return makeReadyTask<Result<QList<QXmppDiscoItem>>>(*cachedItems);
        }
    }

    return d->itemsRequests.produce(
        { jid, node },
        [this](const auto &key) {
            auto &[jid, node] = key;
            return chain<Result<QList<QXmppDiscoItem>>>(
                client()->sendIq(Iq::Get<QXmppDiscoItems> { .to = Private::jidOrNull(jid), .payload = QXmppDiscoItems { node } }),
                this,
                [this, jid, node](auto &&result) -> Result<QList<QXmppDiscoItem>> {
                    if (auto *itemsPayload = std::get_if<QXmppDiscoItems>(&result)) {
                        d->itemsCache.insert({ jid, node }, new QList<QXmppDiscoItem> { itemsPayload->items() });
                        return itemsPayload->items();
                    } else {
                        return getError(std::move(result));
                    }
                });
        },
        this);
}

/*!
    Returns the base identities of this client.

    The identities are added to the service discovery information other entities can request.

    \note Additionally also all identities added via the QXmpp::Disco::CollectInfo hook and the
    deprecated QXmppClientExtension::discoveryIdentities() are added.

    \note The default identity is type=client, category=pc/phone (OS dependent) and name="{application name} {application version}".

    \since QXmpp 1.12
*/
const QList<QXmppDiscoIdentity> &QXmppDiscoveryManager::identities() const
{
    return d->identities;
}

/*!
    Sets the base identities of this client.

    The identities are added to the service discovery information other entities can request.

    \note Additionally also all identities added via the QXmpp::Disco::CollectInfo hook and the
    deprecated QXmppClientExtension::discoveryIdentities() are added.

    \note The default identity is type=client, category=pc/phone (OS dependent) and name="{application name} {application version}".

    \since QXmpp 1.12

    \a identities.
*/
void QXmppDiscoveryManager::setIdentities(const QList<QXmppDiscoIdentity> &identities)
{
    d->identities = identities;
}

/*!
    Returns the data forms for this client as defined in \xep{0128}{Service Discovery Extensions}.

    The data forms are added to the service discovery information other entities can request.

    \since QXmpp 1.12
*/
const QList<QXmppDataForm> &QXmppDiscoveryManager::infoForms() const
{
    return d->dataForms;
}

/*!
    Sets the data forms for this client as defined in \xep{0128}{Service Discovery Extensions}.

    The data forms are added to the service discovery information other entities can request.

    \since QXmpp 1.12

    \a dataForms.
*/
void QXmppDiscoveryManager::setInfoForms(const QList<QXmppDataForm> &dataForms)
{
    d->dataForms = dataForms;
}

/*!
    \struct QXmpp::Disco::CollectInfo
    \inmodule QXmpp
    \inheaderfile QXmppDiscoveryManager.h
    \ingroup qxmpp-hook-list

    Hook for adding features and identities to the service discovery information of the client,
    see QXmppDiscoveryManager::buildClientInfo().

    \include hook-usage.qdocinc QXmpp::Disco::CollectInfo

    \since QXmpp 1.18
*/

/*!
    Builds a full disco info element for this client.

    Contains the features and identities added via the QXmpp::Disco::CollectInfo hook and the
    deprecated QXmppClientExtension::discoveryFeatures() and discoveryIdentities(), and the
    identities and data forms configured in this manager.

    \since QXmpp 1.12
*/
QXmppDiscoInfo QXmppDiscoveryManager::buildClientInfo() const
{
    // collect features and identities
    auto allFeatures = QXmppClientPrivate::discoveryFeatures();
    auto allIdentities = d->identities;
    hooks().run<Disco::CollectInfo>(allFeatures, allIdentities);

    // extensions still implementing the deprecated virtual functions
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    const auto extensions = client()->extensions();
    for (auto *extension : extensions) {
        allFeatures << extension->discoveryFeatures();
        allIdentities << extension->discoveryIdentities();
    }
    QT_WARNING_POP

    std::sort(allFeatures.begin(), allFeatures.end());
    allFeatures.erase(std::unique(allFeatures.begin(), allFeatures.end()), allFeatures.end());

    return QXmppDiscoInfo { {}, allIdentities, allFeatures, d->dataForms };
}

// QXmppDiscoInfoWatch

static bool isKnown(QXmppDiscoInfoWatch::State state)
{
    using enum QXmppDiscoInfoWatch::State;
    return state == Loaded || state == Stale || state == Error;
}

/*!
    \class QXmppDiscoInfoWatch
    \inmodule QXmpp
    \inheaderfile QXmppDiscoveryManager.h

    \brief Lightweight handle to a watch on the service discovery information of an entity.

    Returned by QXmppDiscoveryManager::watchInfo(), QXmppDiscoveryManager::watchServerInfo()
    and QXmppDiscoveryManager::watchAccountInfo(). Cheap to copy — all copies and all other
    watches on the same entity share the same underlying state. When the last copy goes out
    of scope, the watch is automatically unregistered from the discovery manager.

    The QBindable objects returned by its functions are only valid while a copy of the watch exists.

    \since QXmpp 1.17
*/

/*!
    \enum QXmppDiscoInfoWatch::State

    \value Unknown No information is available and no request is running, e.g. because the
    client is not connected or the entity is unavailable.
    \value Loading The information is being requested for the first time.
    \value Loaded The information is up to date.
    \value Stale The information is from an earlier point in time and may be outdated, e.g.
    after a new stream has been started. A new request is running or will be started once the
    client is connected or the presence of the entity has been received.
    \value Error The entity responded with an error, e.g. because it does not exist.

    The information is available exactly in the states Loaded and Stale. A watch that has
    information never goes back to Loading, so user interfaces can keep showing it while it is
    refreshed.
*/

/*!
    Constructs a watch that is not connected to any entity.

    Its state stays Unknown and it never contains information.
*/
QXmppDiscoInfoWatch::QXmppDiscoInfoWatch()
    : d(std::make_shared<Data>())
{
}

QXmppDiscoInfoWatch::QXmppDiscoInfoWatch(std::shared_ptr<Data> d)
    : d(std::move(d))
{
}

QXmppTask<void> DiscoKnownWaiters::wait(QProperty<QXmppDiscoInfoWatch::State> &state)
{
    if (!notifier) {
        notifier = state.addNotifier([this, &state] {
            if (!isKnown(state.value())) {
                return;
            }
            // finishing resumes user code, which may destroy this
            auto finished = std::move(promises);
            promises.clear();
            for (auto &promise : finished) {
                promise.finish();
            }
        });
    }

    QXmppPromise<void> promise;
    auto task = promise.task();
    promises.push_back(std::move(promise));
    return task;
}

void DiscoKnownWaiters::cancel()
{
    // destroying the promises cancels their tasks
    auto cancelled = std::move(promises);
    promises.clear();
}

void QXmppDiscoInfoWatch::Data::setEntry(std::shared_ptr<DiscoInfoEntry> newEntry)
{
    if (newEntry == entry) {
        return;
    }
    if (newEntry) {
        newEntry->watchCount++;
        state.setBinding([entry = newEntry.get()] { return entry->state.value(); });
        info.setBinding([entry = newEntry.get()] { return entry->info.value(); });
        changesTracked.setBinding([entry = newEntry.get()] { return entry->changesTracked.value(); });
    } else {
        state = State::Unknown;
        info = std::nullopt;
        changesTracked = false;
    }
    if (entry) {
        entry->watchCount--;
    }
    entry = std::move(newEntry);
}

QXmppDiscoInfoWatch::Data::~Data()
{
    if (entry) {
        entry->watchCount--;
    }
    if (manager) {
        // the key may already belong to a new watch
        auto &watches = manager->d->infoWatches;
        if (auto itr = watches.find(key); itr != watches.end() && itr->second.expired()) {
            watches.erase(itr);
        }
    }
}

DiscoInfoEntry::~DiscoInfoEntry()
{
    if (manager) {
        manager->infoEntries.remove({ jid, node });
    }
}

/*! Returns the state of the watched information. */
QBindable<QXmppDiscoInfoWatch::State> QXmppDiscoInfoWatch::state() const
{
    return &d->state;
}

/*!
    Returns the watched information.

    Contains a value exactly if the state is Loaded or Stale.
*/
QBindable<std::optional<QXmppDiscoInfo>> QXmppDiscoInfoWatch::info() const
{
    return &d->info;
}

/*!
    Returns whether changes of the information are tracked.

    If changes are tracked, the information is requested again whenever it changes, so
    information in the state Loaded stays up to date. This is the case for MUC rooms that have
    been joined using QXmppMucManagerV2 and for available entities that announce
    \xep{0115}{Entity Capabilities} in their presence.

    The information of full JIDs is dropped when the entity becomes unavailable or available
    again, as the JID may refer to another entity then, e.g. a MUC occupant. Unavailable entities
    are in the state Unknown until they become available again.

    Otherwise the information is a snapshot from the time it has been requested. Use refresh()
    to request it again.
*/
QBindable<bool> QXmppDiscoInfoWatch::changesTracked() const
{
    return &d->changesTracked;
}

/*!
    Requests the information again, even if it is up to date.

    Existing information stays available with the state Stale until the response arrives.
*/
void QXmppDiscoInfoWatch::refresh()
{
    if (d->manager) {
        d->manager->d->updateEntry(*d);
        if (d->entry) {
            d->manager->d->fetchInfo(d->entry, QXmppDiscoveryManager::CachePolicy::Strict);
        }
    }
}

/*!
    Returns a watch on whether the entity supports \a feature.

    \since QXmpp 1.17
*/
QXmppDiscoFeatureWatch QXmppDiscoInfoWatch::watchFeature(const QString &feature) const
{
    return watchFeatures({ feature });
}

/*!
    Returns a watch on whether the entity supports all of \a features.

    The feature watch shares the information of this watch and does not cause any requests
    on its own.

    \since QXmpp 1.17
*/
QXmppDiscoFeatureWatch QXmppDiscoInfoWatch::watchFeatures(const QStringList &features) const
{
    auto data = std::make_shared<QXmppDiscoFeatureWatch::Data>(*this, features);
    data->supported.setBinding([data = data.get()] {
        const auto info = data->infoWatch.info().value();
        return info && std::ranges::all_of(data->features, [&](const auto &feature) {
                   return info->features().contains(feature);
               });
    });
    data->knownSupport.setBinding([data = data.get()]() -> std::optional<bool> {
        if (isKnown(data->infoWatch.state().value())) {
            return data->supported.value();
        }
        return std::nullopt;
    });
    return QXmppDiscoFeatureWatch(std::move(data));
}

/*!
    \overload

    Returns a watch on whether the entity supports \a feature.

    \since QXmpp 1.17
*/
QXmppDiscoFeatureWatch QXmppDiscoInfoWatch::watchFeature(QXmpp::Namespace feature) const
{
    return watchFeatures({ namespaceUri(feature) });
}

/*!
    \overload

    Returns a watch on whether the entity supports all of \a features.

    \since QXmpp 1.17
*/
QXmppDiscoFeatureWatch QXmppDiscoInfoWatch::watchFeatures(const QList<QXmpp::Namespace> &features) const
{
    return watchFeatures(transform<QStringList>(features, namespaceUri));
}

// QXmppDiscoFeatureWatch

/*!
    \class QXmppDiscoFeatureWatch
    \inmodule QXmpp
    \inheaderfile QXmppDiscoveryManager.h

    \brief Lightweight handle to a watch on whether an entity supports features.

    Returned by QXmppDiscoInfoWatch::watchFeature() and QXmppDiscoInfoWatch::watchFeatures().
    Cheap to copy — all copies share the same underlying state. The feature watch keeps the
    info watch it has been created from alive.

    The QBindable objects returned by its functions are only valid while a copy of the watch exists.

    \since QXmpp 1.17
*/

/*!
    Constructs a watch that is not connected to any entity.

    Its state stays Unknown, the features are never supported and knownSupport() has no value.
*/
QXmppDiscoFeatureWatch::QXmppDiscoFeatureWatch()
    : d(std::make_shared<Data>())
{
}

QXmppDiscoFeatureWatch::QXmppDiscoFeatureWatch(std::shared_ptr<Data> d)
    : d(std::move(d))
{
}

/*!
    Returns whether the entity supports all watched features.

    As long as the information has not been received, this is \c false. Use knownSupport() to
    distinguish missing support from missing information, e.g. before telling the user that a
    feature is unsupported.

    The information may be outdated in the state QXmppDiscoInfoWatch::State::Stale. If the
    entity responded with an error, no feature is supported.
*/
QBindable<bool> QXmppDiscoFeatureWatch::supported() const
{
    return &d->supported;
}

/*!
    Returns whether the entity supports all watched features, or \c std::nullopt as long as that
    is not known.

    There is a value in the states QXmppDiscoInfoWatch::State::Loaded,
    QXmppDiscoInfoWatch::State::Stale and QXmppDiscoInfoWatch::State::Error, it is the same as
    the one of supported().

    Note that the optional being set does not mean that the features are supported.

    \since QXmpp 1.18
*/
QBindable<std::optional<bool>> QXmppDiscoFeatureWatch::knownSupport() const
{
    return &d->knownSupport;
}

/*! Returns the state of the information the support is based on. */
QBindable<QXmppDiscoInfoWatch::State> QXmppDiscoFeatureWatch::state() const
{
    return d->infoWatch.state();
}

/*!
    Returns whether the entity supports all watched features, as soon as that is known.

    If the information is Loaded or Stale, the task finishes immediately with the current value.
    Otherwise it finishes once the information has been received, with \c false if the entity
    responded with an error. Until then the information is requested, also after reconnections,
    even if no other copy of the watch exists anymore.

    If the watch is not connected to a QXmppDiscoveryManager, the task finishes immediately with
    \c false. If the manager is destroyed before the information is known, the task is cancelled.

    \code
    if (co_await manager->watchServerSupport().resolve()) {
        // use the feature
    }
    \endcode

    \since QXmpp 1.17
*/
QXmppTask<bool> QXmppDiscoFeatureWatch::resolve() const
{
    // keeps the information requested until the task has finished
    auto watch = *this;
    auto &info = *watch.d->infoWatch.d;
    if (info.manager && !isKnown(info.state.value())) {
        co_await info.knownWaiters.wait(info.state);
    }
    co_return watch.d->supported.value();
}

QXmppDiscoFeatureWatch QXmpp::Private::watchServerFeature(QXmppClient *client, QXmpp::Namespace feature)
{
    if (auto *disco = client ? client->findExtension<QXmppDiscoveryManager>() : nullptr) {
        return disco->watchServerInfo().watchFeature(feature);
    }
    return {};
}

QXmppDiscoFeatureWatch QXmpp::Private::watchAccountFeature(QXmppClient *client, QXmpp::Namespace feature)
{
    if (auto *disco = client ? client->findExtension<QXmppDiscoveryManager>() : nullptr) {
        return disco->watchAccountInfo().watchFeature(feature);
    }
    return {};
}

void QXmpp::Private::DiscoInfoTracking::setTracked(QXmppClient *client, const QString &jid, bool tracked)
{
    if (auto *disco = client ? client->findExtension<QXmppDiscoveryManager>() : nullptr) {
        disco->d->setTracked(jid, tracked);
    }
}

void QXmpp::Private::DiscoInfoTracking::invalidate(QXmppClient *client, const QString &jid)
{
    if (auto *disco = client ? client->findExtension<QXmppDiscoveryManager>() : nullptr) {
        disco->d->invalidate(jid);
    }
}

void QXmpp::Private::DiscoInfoTracking::reset(QXmppClient *client, const QString &jid)
{
    if (auto *disco = client ? client->findExtension<QXmppDiscoveryManager>() : nullptr) {
        disco->d->reset(jid);
    }
}

// QXmppDiscoServicesWatch

QXmppDiscoServicesWatch::Data::Data()
{
    loaded.setBinding([this] {
        using enum QXmppDiscoInfoWatch::State;
        return state.value() == Loaded || state.value() == Error;
    });
}

/*!
    \class QXmppDiscoServicesWatch
    \inmodule QXmpp
    \inheaderfile QXmppDiscoveryManager.h

    \brief Lightweight handle to a service discovery watch on the services of the own server.

    Returned by QXmppDiscoveryManager::watchServices(). Provides reactive access to the
    services of the own server matching a filter. Cheap to copy, all copies share the same
    underlying state. When the last copy goes out of scope, the watch is automatically
    unregistered from the discovery manager.

    The QBindable objects returned by its functions are only valid while a copy of the watch exists.

    The services are discovered once per stream while any services watch exists. Managers
    return QXmpp::Disco::ServicesWatch, which converts the services to their own type.

    \since QXmpp 1.16
*/

/*!
    Constructs a watch that is not connected to any discovery manager.

    Its state stays Unknown and it never contains services.

    \since QXmpp 1.18
*/
QXmppDiscoServicesWatch::QXmppDiscoServicesWatch()
    : d(std::make_shared<Data>())
{
}

QXmppDiscoServicesWatch::QXmppDiscoServicesWatch(std::shared_ptr<Data> d)
    : d(std::move(d))
{
}

/*!
    Returns the state of the discovery.

    \list
    \li Unknown: No discovery has been done, e.g. because the client is not connected.
    \li Loading: The services are discovered for the first time. Matching services are added as
        soon as they have been discovered, even if the discovery of other services is still
        running.
    \li Loaded: All services have been discovered.
    \li Stale: The services are from an earlier stream and may be outdated. A new discovery is
        running or will be started once the client is connected. The services are replaced at
        once when the new discovery has finished.
    \li Error: The server responded with an error to the items query. No services are
        available.
    \endlist

    The state is the same as of all other services watches of the manager.

    \since QXmpp 1.18
*/
QBindable<QXmppDiscoInfoWatch::State> QXmppDiscoServicesWatch::state() const
{
    return &d->state;
}

/*!
    Returns the discovered services matching the filter.

    Check state() to distinguish a server without matching services from a discovery that has
    not finished yet.
*/
QBindable<QList<QXmppDiscoService>> QXmppDiscoServicesWatch::services() const
{
    return &d->services;
}

/*!
    Returns the matching services, as soon as they are known.

    If the state is Loaded or Stale, the task finishes immediately with the current services.
    Otherwise it finishes once the discovery has finished, with no services if the server
    responded with an error. Until then the services are discovered, also after reconnections,
    even if no other copy of the watch exists anymore.

    If the watch is not connected to a QXmppDiscoveryManager, the task finishes immediately
    without services. If the manager is destroyed before the services are known, the task is
    cancelled.

    \since QXmpp 1.18
*/
QXmppTask<QList<QXmppDiscoService>> QXmppDiscoServicesWatch::resolve() const
{
    // keeps the services discovered until the task has finished
    auto watch = *this;
    auto &data = *watch.d;
    if (data.manager && !isKnown(data.state.value())) {
        co_await data.knownWaiters.wait(data.state);
    }
    co_return watch.d->services.value();
}

/*!
    Discovers the services of the own server again, bypassing the caches.

    Services that have been discovered before are kept in the state Stale until the new
    discovery has finished. After an error the discovery is retried. If a discovery is already
    running, its results are used. If the client is not connected, the discovery is started
    once it is connected.

    The discovery is shared by all services watches of the manager, so all of them are
    refreshed.

    \since QXmpp 1.18
*/
void QXmppDiscoServicesWatch::refresh()
{
    if (d->manager) {
        QXmppDiscoveryManagerPrivate::get(d->manager)->refreshServices();
    }
}

/*!
    Returns whether all discovery queries have completed.

    \deprecated since QXmpp 1.18, use state() instead. This is \c true in the states Loaded
    and Error.
*/
QBindable<bool> QXmppDiscoServicesWatch::loaded() const
{
    return &d->loaded;
}

/*!
    \class QXmpp::Disco::ServicesWatch
    \inmodule QXmpp
    \inheaderfile QXmppDiscoveryManager.h

    \brief Services watch that converts the discovered services to the type \c T.

    Managers return this from their \c watchServices() functions, e.g.
    QXmppHttpUploadManager::watchServices(). It has the same state as the underlying
    QXmppDiscoServicesWatch and keeps it alive.

    The QBindable objects returned by its functions are only valid while a copy of the watch exists.

    \code
    auto watch = manager->watchServices();
    auto notifier = watch.state().addNotifier([watch] {
        if (watch.state().value() == QXmppDiscoInfoWatch::State::Loaded) {
            qDebug() << "Upload services:" << watch.services().value().size();
        }
    });
    \endcode

    \since QXmpp 1.18
*/

/*!
    \typealias QXmpp::Disco::ServicesWatch::Converter

    Function converting a discovered service to \c T.
*/

/*!
    \fn template<typename T> QXmpp::Disco::ServicesWatch<T>::ServicesWatch()

    Constructs a watch that is not connected to any discovery manager.

    Its state stays Unknown and it never contains services.
*/

/*!
    \fn template<typename T> QXmpp::Disco::ServicesWatch<T>::ServicesWatch(QXmppDiscoServicesWatch watch, Converter convert)

    Constructs a watch on the services of \a watch, converted using \a convert.
*/

/*!
    \fn template<typename T> QBindable<QXmppDiscoInfoWatch::State> QXmpp::Disco::ServicesWatch<T>::state() const

    Returns the state of the discovery, see QXmppDiscoServicesWatch::state().
*/

/*!
    \fn template<typename T> QBindable<QList<T>> QXmpp::Disco::ServicesWatch<T>::services() const

    Returns the discovered services.

    Check state() to distinguish a server without such services from a discovery that has not
    finished yet.
*/

/*!
    \fn template<typename T> QXmppTask<QList<T>> QXmpp::Disco::ServicesWatch<T>::resolve() const

    Returns the services, as soon as they are known, see QXmppDiscoServicesWatch::resolve().
*/

/*!
    \fn template<typename T> void QXmpp::Disco::ServicesWatch<T>::refresh()

    Discovers the services again, see QXmppDiscoServicesWatch::refresh().
*/

/*!
    \fn template<typename T> QXmppDiscoServicesWatch QXmpp::Disco::ServicesWatch<T>::discoServicesWatch() const

    Returns the underlying watch with the full service discovery information of the services.
*/

/*!
    \brief Watches for server services matching the given identity \a category and optional \a type.

    \a category is the identity category to filter by. \a type is the optional identity type
    to filter by. If not set, matches any \a type. \a requiredFeatures specifies features that
    discovered services must support.

    The services of the own server are discovered once per stream as long as a services watch
    exists. The discovery is shared by all services watches.

    \since QXmpp 1.18
*/
QXmppDiscoServicesWatch QXmppDiscoveryManager::watchServices(Disco::Category category, std::optional<Disco::Type> type, const QList<QXmpp::Namespace> &requiredFeatures)
{
    std::optional<QString> typeStr;
    if (type) {
        typeStr = Enums::toString(*type);
    }
    return watchServices(Enums::toString(category), std::move(typeStr), transform<QStringList>(requiredFeatures, namespaceUri));
}

/*!
    \overload

    Watches for server services matching the given identity \a category and optional \a type
    strings that support all of \a requiredFeatures.

    This overload accepts raw strings for non-standard or unregistered categories, types and
    features.

    \since QXmpp 1.18
*/
QXmppDiscoServicesWatch QXmppDiscoveryManager::watchServices(QString category, std::optional<QString> type, QStringList requiredFeatures)
{
    auto data = std::make_shared<QXmppDiscoServicesWatch::Data>();
    data->manager = this;
    data->category = std::move(category);
    data->type = std::move(type);
    data->requiredFeatures = std::move(requiredFeatures);
    data->state = d->servicesState;
    d->updateServices(*data);

    d->servicesWatches.push_back(data);
    d->discoverServices();

    return QXmppDiscoServicesWatch(std::move(data));
}

#if QXMPP_DEPRECATED_SINCE(1, 18)
/*!
    \brief Watches for server services matching the given identity \a category and optional \a type.

    \a requiredFeatures specifies features that discovered services must support.

    \since QXmpp 1.16
    \deprecated since QXmpp 1.18, use watchServices() instead.
*/
QXmppDiscoServicesWatch QXmppDiscoveryManager::discoverServices(Disco::Category category, std::optional<Disco::Type> type, QStringList requiredFeatures)
{
    std::optional<QString> typeStr;
    if (type) {
        typeStr = Enums::toString(*type);
    }
    return watchServices(Enums::toString(category), std::move(typeStr), std::move(requiredFeatures));
}

/*!
    \brief Watches for server services matching the given identity \a category and optional
    \a type strings.

    \a requiredFeatures specifies features that discovered services must support.

    \since QXmpp 1.16
    \deprecated since QXmpp 1.18, use watchServices() instead.
*/
QXmppDiscoServicesWatch QXmppDiscoveryManager::discoverServices(QString category, std::optional<QString> type, QStringList requiredFeatures)
{
    return watchServices(std::move(category), std::move(type), std::move(requiredFeatures));
}
#endif

QXmppDiscoServicesWatch QXmpp::Private::watchServices(QXmppClient *client, Disco::Category category, std::optional<Disco::Type> type, const QList<QXmpp::Namespace> &requiredFeatures)
{
    if (auto *disco = client ? client->findExtension<QXmppDiscoveryManager>() : nullptr) {
        return disco->watchServices(category, type, requiredFeatures);
    }
    return {};
}

/*!
    \brief Watches the service discovery information of \a jid and \a node.

    Returns a lightweight handle that provides reactive access to the information via
    QBindable properties. All watches on the same entity share their state and the
    information is only requested once.

    The information is requested when the first watch is created and again on every new
    stream. Until the new response arrives, the previous information stays available with
    the state QXmppDiscoInfoWatch::State::Stale. If no other watch on the entity exists, but
    the information has been requested before, e.g. using info(), it is used with the state
    Stale while it is requested again, unless changes of the entity are tracked (see
    QXmppDiscoInfoWatch::changesTracked()).

    On new streams, the information of full JIDs is only requested after their presence has
    been received, because with \xep{0115}{Entity Capabilities} the information is often
    known without a request then. Full JIDs without presence, e.g. of MUC occupants in
    rooms that have not been joined again yet, are requested after a few seconds.

    Keep the handle alive as long as you need updates.

    \since QXmpp 1.17
*/
QXmppDiscoInfoWatch QXmppDiscoveryManager::watchInfo(const QString &jid, const QString &node)
{
    return d->watchInfo({ QXmppDiscoInfoWatch::Data::Target::Jid, jid, node });
}

/*!
    \brief Watches the service discovery information of the own server.

    Unlike watchInfo() with the server's domain, this watch follows the configured domain,
    so it stays valid after the account has been changed.

    \since QXmpp 1.17
*/
QXmppDiscoInfoWatch QXmppDiscoveryManager::watchServerInfo()
{
    return d->watchInfo({ QXmppDiscoInfoWatch::Data::Target::Server, {}, {} });
}

/*!
    \brief Watches the service discovery information of the own bare JID.

    The account's information contains the features the server provides for the account,
    e.g. \xep{0163}{Personal Eventing Protocol} or \xep{0313}{Message Archive Management}.

    This watch follows the configured JID, so it stays valid after the account has been
    changed.

    \since QXmpp 1.17
*/
QXmppDiscoInfoWatch QXmppDiscoveryManager::watchAccountInfo()
{
    return d->watchInfo({ QXmppDiscoInfoWatch::Data::Target::Account, {}, {} });
}

/*!
    Returns the capabilities node of the local XMPP client.

    By default this is "org.qxmpp.caps".
*/
QString QXmppDiscoveryManager::clientCapabilitiesNode() const
{
    return d->clientCapabilitiesNode;
}

/*!
    Sets the capabilities node of the local XMPP client.

    By default this is "org.qxmpp.caps".

    \a node.
*/
void QXmppDiscoveryManager::setClientCapabilitiesNode(const QString &node)
{
    d->clientCapabilitiesNode = node;
}

/*!
    Returns the storage for verified information of entity capabilities, if one has been set.

    \since QXmpp 1.17
*/
std::shared_ptr<QXmppEntityCapsStorage> QXmppDiscoveryManager::entityCapsStorage() const
{
    return d->capsStorage;
}

/*!
    Sets the \a storage for verified information of entity capabilities.

    The stored information is used for all entities that announce the same capabilities, so no
    request is needed for them. Since it does not depend on the account, the storage can be
    shared between multiple clients.

    \since QXmpp 1.17
*/
void QXmppDiscoveryManager::setEntityCapsStorage(std::shared_ptr<QXmppEntityCapsStorage> storage)
{
    d->capsStorage = std::move(storage);
}

bool QXmppDiscoveryManager::handleIncomingStanza(const QDomElement &element)
{
    if (isIqElement<QXmppDiscoveryIq>(element)) {
        QT_WARNING_PUSH
        QT_WARNING_DISABLE_DEPRECATED
        QXmppDiscoveryIq receivedIq;
        receivedIq.parse(element);

        switch (receivedIq.type()) {
        case QXmppIq::Get:
            break;
        case QXmppIq::Result:
        case QXmppIq::Error:
            // handle all replies
            if (receivedIq.queryType() == QXmppDiscoveryIq::InfoQuery) {
                Q_EMIT infoReceived(receivedIq);
            } else if (receivedIq.queryType() == QXmppDiscoveryIq::ItemsQuery) {
                Q_EMIT itemsReceived(receivedIq);
            }
            return true;

        case QXmppIq::Set:
            // let other manager handle "set" IQs
            return false;
        }
        QT_WARNING_POP
    }
    return false;
}

void QXmppDiscoveryManager::onRegistered(QXmppClient *client)
{
    connect(client, &QXmppClient::presenceReceived, this, [this](const QXmppPresence &presence) {
        d->handlePresence(presence);
    });
    connect(client, &QXmppClient::connected, this, [this, client]() {
        d->clientConnected = true;
        const auto newStream = client->streamManagementState() != QXmppClient::ResumedStream;
        if (newStream) {
            using enum QXmppDiscoInfoWatch::State;
            Qt::beginPropertyUpdateGroup();
            if (d->discoveredServicesDomain != client->configuration().domain()) {
                // services of the previous account are not shown as stale services
                d->discoveredServices.clear();
                d->setServicesState(Unknown);
            }
            if (d->servicesState == Loaded) {
                d->setServicesState(Stale);
            } else if (d->servicesState == Error) {
                d->setServicesState(Unknown);
            }
            for (const auto &data : d->lockServicesWatches()) {
                d->updateServices(*data);
            }
            Qt::endPropertyUpdateGroup();
        }
        d->discoverServices();
        d->refreshInfoWatches(newStream);
    });
    connect(client, &QXmppClient::disconnected, this, [this]() {
        d->clientConnected = false;
        // entries keep waiting for the presence on resumed streams
        d->presenceTimer.stop();
        for (const auto &entry : d->lockInfoEntries()) {
            if (entry->awaitingPresence && entry->state.value() == QXmppDiscoInfoWatch::State::Loading) {
                entry->state = QXmppDiscoInfoWatch::State::Unknown;
            }
        }
        // the discovery is restarted once connected again
        d->abortDiscovery();
    });
}

void QXmppDiscoveryManager::onUnregistered(QXmppClient *client)
{
    // Drop the results with the client they belong to; a later registration rediscovers.
    d->clientConnected = false;
    d->presenceTimer.stop();
    Qt::beginPropertyUpdateGroup();
    d->abortDiscovery();
    d->discoveredServices.clear();
    d->discoveredServicesDomain.clear();
    d->setServicesState(QXmppDiscoInfoWatch::State::Unknown);
    for (const auto &data : d->lockServicesWatches()) {
        d->updateServices(*data);
    }
    Qt::endPropertyUpdateGroup();
    d->clearTracked();
    disconnect(client, nullptr, this, nullptr);
}

QString QXmppDiscoveryManagerPrivate::defaultApplicationName()
{
    if (!qApp->applicationName().isEmpty()) {
        if (!qApp->applicationVersion().isEmpty()) {
            return qApp->applicationName() + u' ' + qApp->applicationVersion();
        } else {
            return qApp->applicationName();
        }
    } else {
        return u"QXmpp " + QXmppVersion();
    }
}

QXmppDiscoIdentity QXmppDiscoveryManagerPrivate::defaultIdentity()
{
    return QXmppDiscoIdentity {
        u"client"_s,
#if defined Q_OS_ANDROID || defined Q_OS_BLACKBERRY || defined Q_OS_IOS || defined Q_OS_WP
        u"phone"_s,
#else
        u"pc"_s,
#endif
        defaultApplicationName(),
    };
}

std::variant<QXmppDiscoInfo, QXmppStanza::Error> QXmppDiscoveryManagerPrivate::handleInfoRequest(Iq::Get<QXmppDiscoInfo> &&iq)
{
    if (iq.payload.node().isEmpty() || iq.payload.node().startsWith(clientCapabilitiesNode)) {
        return q->buildClientInfo();
    }
    return StanzaError(StanzaError::Cancel, StanzaError::ItemNotFound, u"Unknown node."_s);
}

std::variant<QXmppDiscoItems, QXmppStanza::Error> QXmppDiscoveryManagerPrivate::handleItemsRequest(Iq::Get<QXmppDiscoItems> &&iq)
{
    if (iq.payload.node().isEmpty() || iq.payload.node().startsWith(clientCapabilitiesNode)) {
        return QXmppDiscoItems();
    }
    return StanzaError(StanzaError::Cancel, StanzaError::ItemNotFound, u"Unknown node."_s);
}

QXmppDiscoInfoWatch QXmppDiscoveryManagerPrivate::watchInfo(QXmppDiscoInfoWatch::Data::Key &&key)
{
    if (auto itr = infoWatches.find(key); itr != infoWatches.end()) {
        // an expired watch may still be in the map while it is being destroyed
        if (auto data = itr->second.lock()) {
            return QXmppDiscoInfoWatch(std::move(data));
        }
    }

    auto data = std::make_shared<QXmppDiscoInfoWatch::Data>();
    data->manager = q;
    data->key = std::move(key);
    infoWatches.insert_or_assign(data->key, data);

    if (data->key.target == QXmppDiscoInfoWatch::Data::Target::Jid) {
        auto entry = this->entry(data->key.jid, data->key.node);
        const auto firstWatch = entry->watchCount == 0;
        data->setEntry(entry);

        // Cached info of untracked entities may be outdated. Server and account info are only
        // requested on new streams.
        if (firstWatch && !entry->changesTracked.value() && !entry->awaitingPresence) {
            fetchInfo(entry, QXmppDiscoveryManager::CachePolicy::Strict);
        } else {
            fetchInfo(entry, QXmppDiscoveryManager::CachePolicy::Relaxed);
        }
    } else {
        updateEntry(*data);
        if (data->entry) {
            fetchInfo(data->entry, QXmppDiscoveryManager::CachePolicy::Relaxed);
        }
    }
    return QXmppDiscoInfoWatch(std::move(data));
}

std::shared_ptr<DiscoInfoEntry> QXmppDiscoveryManagerPrivate::findEntry(const QString &jid, const QString &node) const
{
    return infoEntries.value({ jid, node }).lock();
}

std::shared_ptr<DiscoInfoEntry> QXmppDiscoveryManagerPrivate::entry(const QString &jid, const QString &node)
{
    if (auto entry = findEntry(jid, node)) {
        return entry;
    }

    auto entry = std::make_shared<DiscoInfoEntry>();
    entry->manager = this;
    entry->jid = jid;
    entry->node = node;
    entry->changesTracked = node.isEmpty() && isTracked(jid);
    infoEntries.insert({ jid, node }, entry);
    return entry;
}

void QXmppDiscoveryManagerPrivate::storeInfo(const QString &jid, const QString &node, const QXmppDiscoInfo &info)
{
    auto entry = this->entry(jid, node);
    recentInfoEntries.insert({ jid, node }, new std::shared_ptr { entry });

    Qt::beginPropertyUpdateGroup();
    entry->info = info;
    entry->state = QXmppDiscoInfoWatch::State::Loaded;
    Qt::endPropertyUpdateGroup();
}

bool QXmppDiscoveryManagerPrivate::isTracked(const QString &jid) const
{
    if (trackedJids.contains(jid)) {
        return true;
    }
    // changes of the caps are announced by presence
    auto itr = availableJids.constFind(jid);
    return itr != availableJids.cend() && itr->has_value();
}

void QXmppDiscoveryManagerPrivate::setTracked(const QString &jid, bool tracked)
{
    if (tracked) {
        trackedJids.insert(jid);
    } else {
        trackedJids.remove(jid);
    }
    if (auto entry = findEntry(jid, {})) {
        entry->changesTracked = isTracked(jid);
    }
}

void QXmppDiscoveryManagerPrivate::clearTracked()
{
    trackedJids.clear();
    availableJids.clear();

    Qt::beginPropertyUpdateGroup();
    for (const auto &entry : lockInfoEntries()) {
        entry->changesTracked = false;
    }
    Qt::endPropertyUpdateGroup();
}

void QXmppDiscoveryManagerPrivate::invalidate(const QString &jid)
{
    if (auto entry = findEntry(jid, {})) {
        entry->generation++;
        entry->changesTracked = isTracked(jid);
        if (entry->watchCount > 0) {
            fetchInfo(entry, QXmppDiscoveryManager::CachePolicy::Strict);
        } else {
            recentInfoEntries.remove({ jid, {} });
        }
    }
}

void QXmppDiscoveryManagerPrivate::reset(const QString &jid)
{
    trackedJids.remove(jid);
    availableJids.remove(jid);

    auto entry = findEntry(jid, {});
    if (!entry) {
        return;
    }
    entry->generation++;
    entry->awaitingPresence = false;
    if (entry->watchCount == 0) {
        recentInfoEntries.remove({ jid, {} });
        return;
    }

    // The entity is unavailable, so it would answer with an error. The info is requested again
    // once it becomes available.
    Qt::beginPropertyUpdateGroup();
    entry->changesTracked = false;
    entry->info = std::nullopt;
    entry->state = QXmppDiscoInfoWatch::State::Unknown;
    Qt::endPropertyUpdateGroup();
}

void QXmppDiscoveryManagerPrivate::dropInfo(const QString &jid)
{
    if (auto entry = findEntry(jid, {})) {
        entry->generation++;
        if (entry->watchCount == 0) {
            recentInfoEntries.remove({ jid, {} });
            return;
        }

        Qt::beginPropertyUpdateGroup();
        entry->changesTracked = isTracked(jid);
        entry->info = std::nullopt;
        entry->state = QXmppDiscoInfoWatch::State::Unknown;
        fetchInfo(entry, QXmppDiscoveryManager::CachePolicy::Strict);
        Qt::endPropertyUpdateGroup();
    }
}

void QXmppDiscoveryManagerPrivate::handlePresence(const QXmppPresence &presence)
{
    const auto jid = presence.from();
    if (Private::jidResource(jid).isEmpty()) {
        return;
    }

    if (presence.type() == QXmppPresence::Unavailable) {
        reset(jid);
        return;
    }
    if (presence.type() != QXmppPresence::Available) {
        return;
    }

    std::optional<Caps> caps;
    if (!presence.capabilityHash().isEmpty() && !presence.capabilityNode().isEmpty() && !presence.capabilityVer().isEmpty()) {
        caps = Caps { presence.capabilityHash(), presence.capabilityNode(), presence.capabilityVer() };
    }

    Qt::beginPropertyUpdateGroup();
    if (auto itr = availableJids.find(jid); itr == availableJids.end()) {
        // The JID may refer to another entity than before, e.g. a MUC occupant.
        availableJids.insert(jid, caps);
        dropInfo(jid);
    } else if (caps && caps != *itr) {
        // Presences without caps do not mean that the caps have been removed, servers may
        // strip unchanged caps (caps optimization).
        *itr = caps;
        invalidate(jid);
    }
    Qt::endPropertyUpdateGroup();
}

QXmppTask<Result<QXmppDiscoInfo>> QXmppDiscoveryManagerPrivate::capsInfo(const QString &jid, const Caps &caps)
{
    if (const auto key = capsKey(caps)) {
        if (auto *cachedInfo = capsCache[*key]) {
            applyCapsInfo(jid, caps, *cachedInfo);
            return makeReadyTask<Result<QXmppDiscoInfo>>(QXmppDiscoInfo { *cachedInfo });
        }
    }

    const auto node = caps.node + u'#' + QString::fromLatin1(caps.ver.toBase64());
    // the caps identify the info, so requests of entities with the same JID can be shared
    return infoRequests.produce(
        { jid, node, 0 },
        [this, caps](const auto &key) { return startCapsRequest(std::get<0>(key), caps); },
        q);
}

QXmppTask<Result<QXmppDiscoInfo>> QXmppDiscoveryManagerPrivate::startCapsRequest(const QString &jid, const Caps &caps)
{
    // wait for another entity with the same caps
    if (const auto key = capsKey(caps)) {
        auto [itr, inserted] = capsRequests.try_emplace(*key);
        if (!inserted) {
            QXmppPromise<Result<QXmppDiscoInfo>> promise;
            auto task = promise.task();
            itr->second.push_back({ jid, caps, std::move(promise) });
            return task;
        }
        if (capsStorage) {
            return loadCapsInfo(jid, caps);
        }
    }
    return requestCapsInfo(jid, caps);
}

std::optional<QXmppDiscoveryManagerPrivate::CapsKey> QXmppDiscoveryManagerPrivate::capsKey(const Caps &caps)
{
    if (const auto algorithm = capsHashAlgorithm(caps.hash)) {
        return CapsKey { *algorithm, caps.ver };
    }
    return {};
}

static QXmppEntityCapsStorage::Key capsStorageKey(const QXmppDiscoveryManagerPrivate::CapsKey &key)
{
    return { QXmppEntityCapsStorage::Method::EntityCapabilities, std::get<0>(key), std::get<1>(key) };
}

static QString serializeCapsInfo(const QDomElement &query)
{
    auto element = query.cloneNode().toElement();
    // the node differs between entities with the same caps
    element.removeAttribute(u"node"_s);

    QString xml;
    QTextStream stream(&xml);
    element.save(stream, -1);
    stream.flush();
    return xml;
}

static std::optional<QXmppDiscoInfo> parseStoredCapsInfo(const QString &xml, const QXmppDiscoveryManagerPrivate::CapsKey &key)
{
    QDomDocument doc;
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    if (!doc.setContent(xml, QDomDocument::ParseOption::UseNamespaceProcessing)) {
#else
    if (!doc.setContent(xml, true)) {
#endif
        return {};
    }

    const auto query = doc.documentElement();
    const auto &[algorithm, ver] = key;
    if (query.tagName() != u"query" || query.namespaceURI() != ns_disco_info ||
        capsVerificationString(query, algorithm) != ver) {
        return {};
    }
    return QXmppDiscoInfo::fromDom(query);
}

QXmppTask<Result<QXmppDiscoInfo>> QXmppDiscoveryManagerPrivate::loadCapsInfo(const QString &jid, const Caps &caps)
{
    // only called for supported hash algorithms
    const auto key = *capsKey(caps);
    QXmppPromise<Result<QXmppDiscoInfo>> promise;
    auto task = promise.task();
    capsStorage->load(capsStorageKey(key)).then(q, [this, jid, caps, key, promise = std::move(promise)](std::optional<QString> &&xml) mutable {
        // the storage may contain info of other versions or be corrupted
        if (auto info = xml ? parseStoredCapsInfo(*xml, key) : std::nullopt) {
            capsCache.insert(key, new QXmppDiscoInfo { *info });
            applyCapsInfo(jid, caps, *info);
            finishCapsRequest(key, *info);
            promise.finish(std::move(*info));
            return;
        }
        requestCapsInfo(jid, caps).then(q, [promise = std::move(promise)](auto &&result) mutable {
            promise.finish(std::move(result));
        });
    });
    return task;
}

QXmppTask<Result<QXmppDiscoInfo>> QXmppDiscoveryManagerPrivate::requestCapsInfo(const QString &jid, const Caps &caps)
{
    const auto node = caps.node + u'#' + QString::fromLatin1(caps.ver.toBase64());
    return chain<Result<QXmppDiscoInfo>>(
        // the response element is needed for the verification of the caps
        q->client()->sendIqStanza(Iq::Get<QXmppDiscoInfo> { .to = Private::jidOrNull(jid), .payload = QXmppDiscoInfo { node } }, {}),
        q,
        [this, jid, caps](QXmppClient::IqResult &&response) -> Result<QXmppDiscoInfo> {
            const auto key = capsKey(caps);
            const auto iqElement = std::holds_alternative<QDomElement>(response) ? std::get<QDomElement>(response) : QDomElement();

            auto result = parseIqResult<QXmppDiscoInfo>(std::move(response));
            if (!hasValue(result)) {
                if (key) {
                    finishCapsRequest(*key, {});
                }
                return result;
            }

            const auto &info = getValue(result);
            if (key) {
                // Unverified info is only used for this entity. Other entities with the same
                // caps are requested themselves.
                const auto query = firstChildElement(iqElement, u"query", ns_disco_info);
                if (capsVerificationString(query, std::get<0>(*key)) == caps.ver) {
                    capsCache.insert(*key, new QXmppDiscoInfo { info });
                    if (capsStorage) {
                        capsStorage->store({ capsStorageKey(*key) }, serializeCapsInfo(query));
                    }
                    applyCapsInfo(jid, caps, info);
                    finishCapsRequest(*key, info);
                    return result;
                }
                q->warning(u"Received service discovery information of %1 does not match its entity capabilities."_s.arg(jid));
                finishCapsRequest(*key, {});
            }
            applyCapsInfo(jid, caps, info);
            return result;
        });
}

void QXmppDiscoveryManagerPrivate::finishCapsRequest(const CapsKey &key, const std::optional<QXmppDiscoInfo> &info)
{
    auto node = capsRequests.extract(key);
    if (node.empty()) {
        return;
    }

    for (auto &waiter : node.mapped()) {
        if (info) {
            applyCapsInfo(waiter.jid, waiter.caps, *info);
            waiter.promise.finish(*info);
        } else {
            startCapsRequest(waiter.jid, waiter.caps).then(q, [promise = std::move(waiter.promise)](auto &&result) mutable {
                promise.finish(std::move(result));
            });
        }
    }
}

void QXmppDiscoveryManagerPrivate::applyCapsInfo(const QString &jid, const Caps &caps, const QXmppDiscoInfo &info)
{
    // the caps may have changed in the meantime
    if (availableJids.value(jid) == caps) {
        storeInfo(jid, {}, info);
    }
}

// Watches can be destroyed or created by user code, which modifies the map.
std::vector<std::shared_ptr<QXmppDiscoInfoWatch::Data>> QXmppDiscoveryManagerPrivate::lockInfoWatches() const
{
    std::vector<std::shared_ptr<QXmppDiscoInfoWatch::Data>> watches;
    watches.reserve(infoWatches.size());
    for (const auto &[key, watch] : infoWatches) {
        if (auto data = watch.lock()) {
            watches.push_back(std::move(data));
        }
    }
    return watches;
}

std::vector<std::shared_ptr<DiscoInfoEntry>> QXmppDiscoveryManagerPrivate::lockInfoEntries() const
{
    std::vector<std::shared_ptr<DiscoInfoEntry>> entries;
    entries.reserve(infoEntries.size());
    for (const auto &entry : infoEntries) {
        if (auto locked = entry.lock()) {
            entries.push_back(std::move(locked));
        }
    }
    return entries;
}

QString QXmppDiscoveryManagerPrivate::resolveJid(const QXmppDiscoInfoWatch::Data &data) const
{
    using enum QXmppDiscoInfoWatch::Data::Target;
    if (data.key.target == Jid) {
        return data.key.jid;
    }
    if (auto *client = q->client()) {
        return data.key.target == Server ? client->configuration().domain() : client->configuration().jidBare();
    }
    return {};
}

// Watches on the server or account info follow the configured account.
void QXmppDiscoveryManagerPrivate::updateEntry(QXmppDiscoInfoWatch::Data &data)
{
    if (data.key.target == QXmppDiscoInfoWatch::Data::Target::Jid) {
        return;
    }
    const auto jid = resolveJid(data);
    if (!data.entry || data.entry->jid != jid) {
        data.setEntry(jid.isEmpty() ? nullptr : entry(jid, {}));
    }
}

void QXmppDiscoveryManagerPrivate::fetchInfo(const std::shared_ptr<DiscoInfoEntry> &entry, QXmppDiscoveryManager::CachePolicy cachePolicy)
{
    using State = QXmppDiscoInfoWatch::State;

    if (cachePolicy == QXmppDiscoveryManager::CachePolicy::Relaxed) {
        if (entry->state.value() == State::Loaded || entry->awaitingPresence) {
            return;
        }
    }
    entry->awaitingPresence = false;

    if (entry->state.value() == State::Loaded) {
        entry->state = State::Stale;
    }
    if (!clientConnected) {
        return;
    }
    if (entry->state.value() == State::Unknown || entry->state.value() == State::Error) {
        entry->state = State::Loading;
    }

    // successful responses are stored by info()
    q->info(entry->jid, entry->node, QXmppDiscoveryManager::CachePolicy::Strict).then(q, [weakEntry = std::weak_ptr(entry), generation = entry->generation](auto &&result) {
        auto entry = weakEntry.lock();
        // the info has changed in the meantime, e.g. the entity has become unavailable
        if (!entry || hasValue(result) || entry->generation != generation) {
            return;
        }

        if (getError(result).isStanzaError()) {
            Qt::beginPropertyUpdateGroup();
            entry->info = std::nullopt;
            entry->state = State::Error;
            Qt::endPropertyUpdateGroup();
        } else if (entry->state.value() == State::Loading) {
            // not an answer from the entity, e.g. the connection has been lost
            entry->state = State::Unknown;
        }
    });
}

void QXmppDiscoveryManagerPrivate::refreshInfoWatches(bool newStream)
{
    using State = QXmppDiscoInfoWatch::State;

    // Sending requests emits signals (e.g. for logging), which are not deferred by the update
    // group, so this iterates over a snapshot.
    Qt::beginPropertyUpdateGroup();

    if (newStream) {
        // info of the previous account is released and does not show up as stale info
        for (const auto &data : lockInfoWatches()) {
            updateEntry(*data);
        }
    }
    for (const auto &entry : lockInfoEntries()) {
        if (entry->watchCount == 0) {
            entry->awaitingPresence = false;
            continue;
        }
        // Presences are received after the connection has been established. With entity
        // capabilities, the info is often cached, so no request is needed.
        if (newStream && entry->node.isEmpty() && !Private::jidResource(entry->jid).isEmpty()) {
            entry->awaitingPresence = true;
        }
        if (entry->awaitingPresence) {
            if (entry->state.value() == State::Loaded) {
                entry->state = State::Stale;
            } else if (entry->state.value() == State::Unknown || entry->state.value() == State::Error) {
                entry->state = State::Loading;
            }
            presenceTimer.start();
        } else if (newStream) {
            fetchInfo(entry, QXmppDiscoveryManager::CachePolicy::Strict);
        } else if (entry->state.value() == State::Unknown || entry->state.value() == State::Stale) {
            // requests of the resumed stream may have failed while disconnected
            fetchInfo(entry, QXmppDiscoveryManager::CachePolicy::Strict);
        }
    }

    Qt::endPropertyUpdateGroup();
}

void QXmppDiscoveryManagerPrivate::fetchAwaitedInfo()
{
    Qt::beginPropertyUpdateGroup();
    for (const auto &entry : lockInfoEntries()) {
        if (!entry->awaitingPresence) {
            continue;
        }
        if (entry->watchCount > 0) {
            fetchInfo(entry, QXmppDiscoveryManager::CachePolicy::Strict);
        } else {
            entry->awaitingPresence = false;
        }
    }
    Qt::endPropertyUpdateGroup();
}

std::vector<std::shared_ptr<QXmppDiscoServicesWatch::Data>> QXmppDiscoveryManagerPrivate::lockServicesWatches()
{
    std::vector<std::shared_ptr<QXmppDiscoServicesWatch::Data>> locked;
    locked.reserve(servicesWatches.size());
    std::erase_if(servicesWatches, [&](const auto &weak) {
        if (auto data = weak.lock()) {
            locked.push_back(std::move(data));
            return false;
        }
        return true;
    });
    return locked;
}

// Starts the discovery if it is needed and not running.
void QXmppDiscoveryManagerPrivate::discoverServices()
{
    using enum QXmppDiscoInfoWatch::State;

    if (!clientConnected || discoveryRunning || servicesState == Loaded || servicesState == Error) {
        return;
    }
    const auto watches = lockServicesWatches();
    if (watches.empty()) {
        return;
    }

    discoveryRunning = true;
    const auto generation = ++discoveryGeneration;
    const auto cachePolicy = servicesRefreshRequested ? QXmppDiscoveryManager::CachePolicy::Strict : QXmppDiscoveryManager::CachePolicy::Relaxed;
    pendingServices.clear();
    if (servicesState == Unknown) {
        Qt::beginPropertyUpdateGroup();
        setServicesState(Loading);
        for (const auto &data : watches) {
            updateServices(*data);
        }
        Qt::endPropertyUpdateGroup();
    }

    q->items(q->client()->configuration().domain(), {}, cachePolicy).then(q, [this, generation, cachePolicy](auto &&result) {
        if (generation != discoveryGeneration) {
            return;
        }
        if (hasError(result)) {
            if (getError(result).isStanzaError()) {
                Qt::beginPropertyUpdateGroup();
                discoveryRunning = false;
                servicesRefreshRequested = false;
                discoveredServices.clear();
                discoveredServicesDomain = q->client()->configuration().domain();
                setServicesState(Error);
                for (const auto &data : lockServicesWatches()) {
                    updateServices(*data);
                }
                Qt::endPropertyUpdateGroup();
            } else {
                // not an answer from the server, e.g. the connection has been lost
                abortDiscovery();
            }
            return;
        }

        const auto &items = getValue(result);
        if (items.isEmpty()) {
            finishDiscovery(generation);
            return;
        }

        auto remaining = std::make_shared<qsizetype>(items.size());
        for (const auto &item : items) {
            q->info(item.jid(), {}, cachePolicy).then(q, [this, generation, jid = item.jid(), remaining](auto &&infoResult) {
                if (generation != discoveryGeneration) {
                    return;
                }
                // services responding with an error are skipped
                if (hasValue(infoResult)) {
                    processServiceInfo(generation, jid, getValue(infoResult));
                }
                if (--(*remaining) == 0) {
                    finishDiscovery(generation);
                }
            });
        }
    });
}

void QXmppDiscoveryManagerPrivate::refreshServices()
{
    using enum QXmppDiscoInfoWatch::State;

    if (discoveryRunning) {
        return;
    }
    servicesRefreshRequested = true;
    if (servicesState == Loaded || servicesState == Error) {
        Qt::beginPropertyUpdateGroup();
        setServicesState(servicesState == Loaded ? Stale : Unknown);
        for (const auto &data : lockServicesWatches()) {
            updateServices(*data);
        }
        Qt::endPropertyUpdateGroup();
    }
    discoverServices();
}

void QXmppDiscoveryManagerPrivate::processServiceInfo(uint64_t generation, const QString &jid, const QXmppDiscoInfo &info)
{
    if (generation != discoveryGeneration) {
        return;
    }
    QXmppDiscoService service { jid, info };
    pendingServices.append(service);

    // stale services are replaced at once when the discovery has finished
    if (servicesState != QXmppDiscoInfoWatch::State::Loading) {
        return;
    }
    Qt::beginPropertyUpdateGroup();
    for (const auto &data : lockServicesWatches()) {
        if (matchesFilter(*data, info)) {
            auto services = data->services.value();
            services.append(service);
            data->services = std::move(services);
        }
    }
    Qt::endPropertyUpdateGroup();
}

void QXmppDiscoveryManagerPrivate::finishDiscovery(uint64_t generation)
{
    if (generation != discoveryGeneration) {
        return;
    }
    discoveryRunning = false;
    servicesRefreshRequested = false;
    discoveredServices = std::exchange(pendingServices, {});
    discoveredServicesDomain = q->client()->configuration().domain();

    Qt::beginPropertyUpdateGroup();
    setServicesState(QXmppDiscoInfoWatch::State::Loaded);
    for (const auto &data : lockServicesWatches()) {
        updateServices(*data);
    }
    Qt::endPropertyUpdateGroup();
}

// Stops the running discovery, e.g. because the connection has been lost.
void QXmppDiscoveryManagerPrivate::abortDiscovery()
{
    if (!discoveryRunning) {
        return;
    }
    discoveryRunning = false;
    discoveryGeneration++;
    pendingServices.clear();

    if (servicesState == QXmppDiscoInfoWatch::State::Loading) {
        Qt::beginPropertyUpdateGroup();
        setServicesState(QXmppDiscoInfoWatch::State::Unknown);
        for (const auto &data : lockServicesWatches()) {
            updateServices(*data);
        }
        Qt::endPropertyUpdateGroup();
    }
}

void QXmppDiscoveryManagerPrivate::setServicesState(QXmppDiscoInfoWatch::State state)
{
    servicesState = state;
    for (const auto &data : lockServicesWatches()) {
        data->state = state;
    }
}

// Sets the services of the watch according to the state.
void QXmppDiscoveryManagerPrivate::updateServices(QXmppDiscoServicesWatch::Data &data) const
{
    using enum QXmppDiscoInfoWatch::State;

    const auto &services = servicesState == Loading ? pendingServices : discoveredServices;
    QList<QXmppDiscoService> matching;
    if (servicesState != Unknown && servicesState != Error) {
        for (const auto &service : services) {
            if (matchesFilter(data, service.info)) {
                matching.append(service);
            }
        }
    }
    data.services = std::move(matching);
}

bool QXmppDiscoveryManagerPrivate::matchesFilter(const QXmppDiscoServicesWatch::Data &data, const QXmppDiscoInfo &info)
{
    const auto &identities = info.identities();
    const auto identityMatches = std::ranges::any_of(identities, [&](const QXmppDiscoIdentity &identity) {
        return identity.category() == data.category && (!data.type || identity.type() == *data.type);
    });
    if (!identityMatches) {
        return false;
    }

    const auto &features = info.features();
    return std::ranges::all_of(data.requiredFeatures, [&](const QString &feature) {
        return features.contains(feature);
    });
}
