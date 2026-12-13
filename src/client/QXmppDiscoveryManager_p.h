// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPDISCOVERYMANAGER_P_H
#define QXMPPDISCOVERYMANAGER_P_H

#include "QXmppDiscoveryManager.h"
#include "QXmppEntityCapsStorage.h"
#include "QXmppIqStanza.h"
#include "QXmppPromise.h"

#include "Async.h"

#include <map>
#include <unordered_map>

#include <QCache>
#include <QTimer>

class QXmppPresence;

using namespace QXmpp::Private;

namespace QXmpp::Private {

// Service discovery information of one entity, shared by the watches on it. Unwatched entries
// are kept by the cache of the manager.
struct DiscoInfoEntry {
    using Key = std::tuple<QString, QString>;

    ~DiscoInfoEntry();

    // reset by the manager on destruction
    QXmppDiscoveryManagerPrivate *manager = nullptr;
    QString jid;
    QString node;
    int watchCount = 0;
    // on new streams the info of full JIDs is requested once their presence has been received
    bool awaitingPresence = false;
    // Incremented when the info changes or the JID may refer to another entity. Responses to
    // requests of earlier generations are not stored and new requests are not attached to them.
    uint64_t generation = 0;

    QProperty<QXmppDiscoInfoWatch::State> state { QXmppDiscoInfoWatch::State::Unknown };
    QProperty<std::optional<QXmppDiscoInfo>> info;
    QProperty<bool> changesTracked;
};

// Tasks waiting until the state of a watch is Loaded, Stale or Error.
struct DiscoKnownWaiters {
    QXmppTask<void> wait(QProperty<QXmppDiscoInfoWatch::State> &state);
    // the state will never be known, e.g. because the manager is destroyed
    void cancel();

    std::vector<QXmppPromise<void>> promises;
    std::optional<QPropertyNotifier> notifier;
};

}  // namespace QXmpp::Private

struct QXmppDiscoInfoWatch::Data {
    enum class Target {
        Jid,
        Server,
        Account,
    };

    struct Key {
        Target target;
        QString jid;
        QString node;

        bool operator==(const Key &) const = default;
    };

    struct KeyHash {
        size_t operator()(const Key &key) const noexcept
        {
            return qHashMulti(0, key.target, key.jid, key.node);
        }
    };

    ~Data();

    void setEntry(std::shared_ptr<DiscoInfoEntry> newEntry);

    // reset by the manager on destruction
    QXmppDiscoveryManager *manager = nullptr;
    Key key;
    // entry of the resolved JID, the properties are bound to it
    std::shared_ptr<DiscoInfoEntry> entry;

    QProperty<State> state { State::Unknown };
    QProperty<std::optional<QXmppDiscoInfo>> info;
    QProperty<bool> changesTracked;

    DiscoKnownWaiters knownWaiters;
};

struct QXmppDiscoServicesWatch::Data {
    Data();

    // reset by the manager on destruction
    QXmppDiscoveryManager *manager = nullptr;
    QString category;
    std::optional<QString> type;
    QStringList requiredFeatures;

    QProperty<QXmppDiscoInfoWatch::State> state { QXmppDiscoInfoWatch::State::Unknown };
    QProperty<QList<QXmppDiscoService>> services;
    // deprecated
    QProperty<bool> loaded;

    DiscoKnownWaiters knownWaiters;
};

struct QXmppDiscoFeatureWatch::Data {
    QXmppDiscoInfoWatch infoWatch;
    QStringList features;
    QProperty<bool> supported;
    QProperty<std::optional<bool>> knownSupport;
};

class QXmppDiscoveryManagerPrivate
{
public:
    using StanzaError = QXmppStanza::Error;

    // XEP-0115: Entity Capabilities
    struct Caps {
        QString hash;
        QString node;
        QByteArray ver;

        bool operator==(const Caps &) const = default;
    };
    // hash algorithm and verification string
    using CapsKey = std::tuple<QXmpp::HashAlgorithm, QByteArray>;
    struct CapsWaiter {
        QString jid;
        Caps caps;
        QXmppPromise<QXmpp::Result<QXmppDiscoInfo>> promise;
    };

    QXmppDiscoveryManager *q = nullptr;
    QString clientCapabilitiesNode;
    QList<QXmppDiscoIdentity> identities;
    QList<QXmppDataForm> dataForms;

    // info of all entities, kept alive by watches and by the cache of recently received info
    QHash<DiscoInfoEntry::Key, std::weak_ptr<DiscoInfoEntry>> infoEntries;
    QCache<DiscoInfoEntry::Key, std::shared_ptr<DiscoInfoEntry>> recentInfoEntries;
    QCache<std::tuple<QString, QString>, QList<QXmppDiscoItem>> itemsCache;

    // outgoing requests
    // jid, node and generation of the entry (0 for caps requests)
    AttachableRequests<std::tuple<QString, QString, uint64_t>, QXmpp::Result<QXmppDiscoInfo>> infoRequests;
    AttachableRequests<std::tuple<QString, QString>, QXmpp::Result<QList<QXmppDiscoItem>>> itemsRequests;

    // info watches, the watches on server and account info follow the configured account
    std::unordered_map<QXmppDiscoInfoWatch::Data::Key, std::weak_ptr<QXmppDiscoInfoWatch::Data>, QXmppDiscoInfoWatch::Data::KeyHash> infoWatches;
    // JIDs whose changes are reported by other managers, e.g. joined MUC rooms
    QSet<QString> trackedJids;
    // available full JIDs with their caps; the info of JIDs with caps is tracked
    QHash<QString, std::optional<Caps>> availableJids;
    // verified info by hash algorithm and verification string
    QCache<CapsKey, QXmppDiscoInfo> capsCache;
    // entities with the same caps waiting for a verification in progress
    std::map<CapsKey, std::vector<CapsWaiter>> capsRequests;
    // requests the info of full JIDs without presence, e.g. of MUC occupants or components
    QTimer presenceTimer;
    // verified info of previous sessions
    std::shared_ptr<QXmppEntityCapsStorage> capsStorage;

    // Services of the own server. Discovery runs per stream once a services watch exists. The
    // results of the last discovery are kept as stale results until a new discovery completes.
    std::vector<std::weak_ptr<QXmppDiscoServicesWatch::Data>> servicesWatches;
    QXmppDiscoInfoWatch::State servicesState = QXmppDiscoInfoWatch::State::Unknown;
    QList<QXmppDiscoService> discoveredServices;
    // server domain of the discovered services
    QString discoveredServicesDomain;
    // services of the running discovery
    QList<QXmppDiscoService> pendingServices;
    bool discoveryRunning = false;
    // the caches are bypassed until a discovery has finished
    bool servicesRefreshRequested = false;
    // incremented when a discovery is started or aborted, responses of older ones are ignored
    uint64_t discoveryGeneration = 0;
    bool clientConnected = false;

    explicit QXmppDiscoveryManagerPrivate(QXmppDiscoveryManager *q) : q(q) { }
    static QXmppDiscoveryManagerPrivate *get(QXmppDiscoveryManager *manager) { return manager->d.get(); }

    static QString defaultApplicationName();
    static QXmppDiscoIdentity defaultIdentity();

    std::variant<QXmppDiscoInfo, StanzaError> handleInfoRequest(QXmpp::Iq::Get<QXmppDiscoInfo> &&iq);
    std::variant<QXmppDiscoItems, StanzaError> handleItemsRequest(QXmpp::Iq::Get<QXmppDiscoItems> &&iq);

    QXmppDiscoInfoWatch watchInfo(QXmppDiscoInfoWatch::Data::Key &&key);
    std::shared_ptr<DiscoInfoEntry> findEntry(const QString &jid, const QString &node) const;
    std::shared_ptr<DiscoInfoEntry> entry(const QString &jid, const QString &node);
    void storeInfo(const QString &jid, const QString &node, const QXmppDiscoInfo &info);
    bool isTracked(const QString &jid) const;
    void setTracked(const QString &jid, bool tracked);
    void clearTracked();
    void invalidate(const QString &jid);
    void reset(const QString &jid);
    void dropInfo(const QString &jid);

    void handlePresence(const QXmppPresence &presence);
    QXmppTask<QXmpp::Result<QXmppDiscoInfo>> capsInfo(const QString &jid, const Caps &caps);
    QXmppTask<QXmpp::Result<QXmppDiscoInfo>> startCapsRequest(const QString &jid, const Caps &caps);
    QXmppTask<QXmpp::Result<QXmppDiscoInfo>> loadCapsInfo(const QString &jid, const Caps &caps);
    QXmppTask<QXmpp::Result<QXmppDiscoInfo>> requestCapsInfo(const QString &jid, const Caps &caps);
    void finishCapsRequest(const CapsKey &key, const std::optional<QXmppDiscoInfo> &info);
    void applyCapsInfo(const QString &jid, const Caps &caps, const QXmppDiscoInfo &info);
    static std::optional<CapsKey> capsKey(const Caps &caps);
    std::vector<std::shared_ptr<QXmppDiscoInfoWatch::Data>> lockInfoWatches() const;
    std::vector<std::shared_ptr<DiscoInfoEntry>> lockInfoEntries() const;
    QString resolveJid(const QXmppDiscoInfoWatch::Data &data) const;
    void updateEntry(QXmppDiscoInfoWatch::Data &data);
    void fetchInfo(const std::shared_ptr<DiscoInfoEntry> &entry, QXmppDiscoveryManager::CachePolicy cachePolicy);
    void refreshInfoWatches(bool newStream);
    void fetchAwaitedInfo();

    std::vector<std::shared_ptr<QXmppDiscoServicesWatch::Data>> lockServicesWatches();
    void discoverServices();
    void refreshServices();
    void processServiceInfo(uint64_t generation, const QString &jid, const QXmppDiscoInfo &info);
    void finishDiscovery(uint64_t generation);
    void abortDiscovery();
    void setServicesState(QXmppDiscoInfoWatch::State state);
    void updateServices(QXmppDiscoServicesWatch::Data &data) const;
    static bool matchesFilter(const QXmppDiscoServicesWatch::Data &data, const QXmppDiscoInfo &info);
};

namespace QXmpp::Private {

// Feature watches for managers. Return a watch that never loads if the client is null or has no
// QXmppDiscoveryManager.
QXmppDiscoFeatureWatch watchServerFeature(QXmppClient *client, QXmpp::Namespace feature);
QXmppDiscoFeatureWatch watchAccountFeature(QXmppClient *client, QXmpp::Namespace feature);
// Services watch for managers. Returns a watch that never loads if the client is null or has no
// QXmppDiscoveryManager.
QXmppDiscoServicesWatch watchServices(QXmppClient *client, QXmpp::Disco::Category category, std::optional<QXmpp::Disco::Type> type, const QList<QXmpp::Namespace> &requiredFeatures);

// Used by managers that know when the info of an entity changes.
struct DiscoInfoTracking {
    // Marks the info of \a jid as tracked, i.e. the caller reports all changes, e.g. using
    // invalidate(). This does not request the info, the caller is responsible for fetching it
    // when tracking starts. Tracking ends automatically on new streams.
    static void setTracked(QXmppClient *client, const QString &jid, bool tracked);
    // Drops the cached info of \a jid and requests it again if it is watched.
    static void invalidate(QXmppClient *client, const QString &jid);
    // Drops the info of \a jid, which is unavailable and may refer to another entity once it
    // becomes available again, e.g. a MUC occupant. Watches go to Unknown without a request and
    // changes are no longer tracked; the info is requested again on the next presence.
    static void reset(QXmppClient *client, const QString &jid);
};

}  // namespace QXmpp::Private

#endif  // QXMPPDISCOVERYMANAGER_P_H
