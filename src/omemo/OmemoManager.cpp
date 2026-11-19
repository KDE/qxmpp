// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppAtmManager.h"
#include "QXmppClient.h"
#include "QXmppClient_p.h"
#include "QXmppConstants_p.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppJid_p.h"
#include "QXmppPubSubEvent.h"
#include "QXmppPubSubManager.h"
#include "QXmppRosterManager.h"
#include "QXmppTrustManager.h"
#include "QXmppUri.h"
#include "QXmppUtils.h"
#include "QXmppUtils_p.h"

#include "Async.h"
#include "OmemoManager_p.h"
#include "StringLiterals.h"
#include "XmlWriter.h"

#include <QCoreApplication>
#include <QDomElement>
#include <QScopeGuard>
#include <QSysInfo>

using namespace QXmpp::Private;
using namespace QXmpp::Omemo::Private;
using namespace std::chrono_literals;

namespace QXmpp::Omemo::Private {

static constexpr std::array ALL_VERSIONS { Version::Omemo0, Version::Omemo2 };

static QStringView deviceListNodeName(Version version)
{
    return version == Version::Omemo0 ? ns_omemo_devicelist : ns_omemo_2_devices;
}

OmemoManagerPrivate::OmemoManagerPrivate(OmemoManager *q, std::shared_ptr<OmemoStorage> storage, QList<Version> enabledVersions)
    : q(q), storage(std::move(storage)), enabledVersions(std::move(enabledVersions))
{
    signedPreKeyTimer.setSingleShot(true);
    QObject::connect(&signedPreKeyTimer, &QTimer::timeout, q, [this] { rotateSignedPreKeyAndPublish(); });
}

QString OmemoManagerPrivate::ownJid() const
{
    return q->client()->configuration().accountJid().toString();
}

void OmemoManagerPrivate::setUpSessionLayers()
{
    for (auto version : ALL_VERSIONS) {
        auto &state = versions.at(version);
        SessionLayer::Callbacks callbacks {
            .sessionStored = [this, version](const Address &address, const QByteArray &session) {
                auto &devices = versions.at(version).devices[address.jid];
                const auto isNew = !devices.contains(address.deviceId);
                auto &stored = devices[address.deviceId];
                // Devices only known from a key exchange are not encrypted for until they are
                // listed.
                if (isNew) {
                    stored.removalFromDeviceListDate = now();
                }
                stored.version = version;
                stored.jid = address.jid;
                stored.id = address.deviceId;
                stored.session = session;
                if (auto &deferred = versions.at(version).deferredDeviceStores) {
                    deferred->insert(address);
                } else {
                    storage->addDevice(stored);
                } },
            .sessionDeleted = [this, version](const Address &address) {
                auto &devices = versions.at(version).devices;
                if (auto it = devices.find(address.jid); it != devices.end() && it->contains(address.deviceId)) {
                    auto &stored = (*it)[address.deviceId];
                    stored.session.clear();
                    storage->addDevice(stored);
                } },
            .preKeyRemoved = [this, version](uint32_t id) { storage->removePreKey(version, id); },
        };
        state.sessions = std::make_unique<SessionLayer>(context, version, device, state.keys, std::move(callbacks));
        if (trustManager) {
            setOwnTrustKey(version, state.sessions->ownIdentityKey());
        }
    }
}

// Without an own key, the trust data of the version is new and gets the security policy.
QXmppTask<void> OmemoManagerPrivate::setOwnTrustKey(Version version, QByteArray key)
{
    const auto encryption = trustNamespace(version);
    if ((co_await trustManager->ownKey(encryption).withContext(q)).isEmpty()) {
        co_await trustManager->setSecurityPolicy(encryption, securityPolicy).withContext(q);
    }
    co_await trustManager->setOwnKey(encryption, key).withContext(q);
}

OmemoStorage::OwnDevice OmemoManagerPrivate::storedOwnDevice() const
{
    OmemoStorage::OwnDevice stored {
        device.deviceId,
        device.identity.privateKey.toByteArray(),
        device.identity.publicKey,
        device.latestSignedPreKeyId,
        {},
    };
    for (auto version : ALL_VERSIONS) {
        const auto &state = versions.at(version);
        if (state.keys.latestPreKeyId) {
            stored.latestPreKeyIds.append({ version, state.keys.latestPreKeyId });
        }
    }
    return stored;
}

// XEP-0384 recommends labels below 53 Unicode code points.
constexpr qsizetype MAX_LABEL_CODE_POINTS = 52;

static QString shortenedLabel(QString label)
{
    qsizetype codePoints = 0;
    for (qsizetype i = 0; i < label.size(); i++) {
        if (codePoints == MAX_LABEL_CODE_POINTS) {
            label.truncate(i);
            break;
        }
        if (label.at(i).isHighSurrogate() && i + 1 < label.size() && label.at(i + 1).isLowSurrogate()) {
            i++;
        }
        codePoints++;
    }
    return label;
}

QString OmemoManagerPrivate::label() const
{
    if (std::holds_alternative<OmemoManager::DefaultDeviceLabel>(labelSetting)) {
        return shortenedLabel(OmemoManager::defaultDeviceLabel());
    }
    if (const auto *custom = std::get_if<QString>(&labelSetting)) {
        return shortenedLabel(*custom);
    }
    return {};
}

// The signature of the own label for the OMEMO 2 device list. The published signature is kept if
// it is valid, so the list is not republished only because each signature is different.
QByteArray OmemoManagerPrivate::ownLabelSignature(const QList<DeviceList::Entry> &list)
{
    const auto currentLabel = label();
    const auto *sessions = versions.at(Version::Omemo2).sessions.get();
    if (!sessions || currentLabel.isEmpty()) {
        return {};
    }

    const auto published = std::ranges::find(list, device.deviceId, &DeviceList::Entry::id);
    if (published != list.end() && published->label == currentLabel &&
        isLabelSignatureValid(sessions->ownIdentityKey(), currentLabel, published->labelSignature)) {
        signedLabel = { currentLabel, published->labelSignature };
    } else if (signedLabel.first != currentLabel || signedLabel.second.isEmpty()) {
        signedLabel = { currentLabel, sessions->signLabel(currentLabel) };
    }
    return signedLabel.second;
}

// The label of a device if it has been signed with the identity key of the device, so labels are
// only available after the key has been received, e.g. with the bundle.
QString OmemoManagerPrivate::verifiedLabel(Version version, const OmemoStorage::Device &device) const
{
    if (version != Version::Omemo2 || device.label.isEmpty() || device.key.isEmpty()) {
        return {};
    }
    auto [it, inserted] = labelSignatureCache.try_emplace({ device.key, device.labelSignature, device.label });
    if (inserted) {
        it->second = isLabelSignatureValid(device.key, device.label, device.labelSignature);
    }
    return it->second ? device.label : QString();
}

void OmemoManagerPrivate::reportError(const QString &context, const QXmppError &error)
{
    q->warning(context + u": "_s + error.description);
    Q_EMIT q->errorOccurred(error);
}

// Resolves when the data has been loaded from the storage.
QXmppTask<void> OmemoManagerPrivate::loaded()
{
    if (state.value() != OmemoManager::State::Loading) {
        return makeReadyTask();
    }
    return loadPromises.generateTask();
}

QXmppTask<void> OmemoManagerPrivate::load()
{
    auto data = co_await storage->allData().withContext(q);
    subscriptions = data.subscriptions;

    for (auto version : ALL_VERSIONS) {
        auto &state = versions.at(version);
        state.devices.clear();
    }
    for (const auto &device : std::as_const(data.devices)) {
        auto &state = versions.at(device.version);
        state.devices[device.jid].insert(device.id, device);
        if (!device.session.isEmpty()) {
            state.keys.sessions.insert({ device.jid, device.id }, device.session);
        }
    }

    if (data.ownDevice) {
        const auto &ownDevice = *data.ownDevice;
        DeviceKeys keys {
            ownDevice.id,
            { SecureByteArray(ownDevice.privateIdentityKey), ownDevice.publicIdentityKey },
            {},
            ownDevice.latestSignedPreKeyId,
        };
        for (const auto &key : std::as_const(data.signedPreKeys)) {
            keys.signedPreKeys.insert(key.id, { SecureByteArray(key.data), key.creationDate });
        }
        for (auto version : ALL_VERSIONS) {
            auto &state = versions.at(version);
            const auto latest = std::ranges::find(ownDevice.latestPreKeyIds, version, &OmemoStorage::LatestPreKeyId::version);
            state.keys.latestPreKeyId = latest == ownDevice.latestPreKeyIds.cend() ? 0 : latest->id;
        }
        for (const auto &key : std::as_const(data.preKeys)) {
            versions.at(key.version).keys.preKeys.insert(key.id, SecureByteArray(key.data));
        }
        setOwnDevice(std::move(keys));
        removeExpiredDevices();
    } else {
        state = OmemoManager::State::NotSetUp;
    }

    loadPromises.finish();
}

void OmemoManagerPrivate::setOwnDevice(DeviceKeys &&keys)
{
    device = std::move(keys);
    signedLabel = {};
    setUpSessionLayers();
    isSetUp = true;
    ownDeviceId = device.deviceId;
    ownKey = device.identity.publicKey;
    state = OmemoManager::State::Ready;
}

QXmppTask<Result<>> OmemoManagerPrivate::createOwnDevice()
{
    auto deviceId = co_await generateDeviceId().withContext(q);
    if (auto *error = std::get_if<QXmppError>(&deviceId)) {
        co_return std::move(*error);
    }
    auto identity = context.generateIdentityKeyPair();
    if (!identity) {
        co_return QXmppError { u"Could not generate the identity key"_s, {} };
    }
    setOwnDevice(DeviceKeys { std::get<uint32_t>(deviceId), std::move(*identity), {}, 0 });
    co_return Success();
}

// Creates the own device if needed, renews the keys and publishes the data. Called on each login.
QXmppTask<void> OmemoManagerPrivate::setUp()
{
    co_await loaded().withContext(q);
    if (isSettingUp) {
        co_return;
    }
    isSettingUp = true;
    const auto finish = qScopeGuard([this] { isSettingUp = false; });

    if (!isSetUp) {
        state = OmemoManager::State::SettingUp;
        auto result = co_await createOwnDevice().withContext(q);
        if (auto *error = std::get_if<QXmppError>(&result)) {
            state = OmemoManager::State::NotSetUp;
            reportError(u"Could not set up OMEMO"_s, *error);
            co_return;
        }
    }

    if (!rotateSignedPreKey()) {
        co_return;
    }
    storage->setOwnDevice(storedOwnDevice());

    for (auto version : ALL_VERSIONS) {
        auto &state = versions.at(version);
        state.refreshedDeviceLists.clear();
        state.receivedDeviceLists.clear();
        state.bundles.clear();
    }

    for (auto version : ALL_VERSIONS) {
        // A version may have been disabled while being logged out.
        auto result = isEnabled(version) ? co_await setUpVersion(version).withContext(q)
                                         : co_await unpublishOwnDevice(version).withContext(q);
        if (auto *error = std::get_if<QXmppError>(&result)) {
            reportError(u"Could not publish the OMEMO data"_s, *error);
        }
    }
}

// Creates a signed pre key and removes the previous ones if due, and schedules the next check.
// Returns whether the keys changed, or nothing on errors.
std::optional<bool> OmemoManagerPrivate::rotateSignedPreKey()
{
    auto result = KeyMaintenance::rotateSignedPreKey(context, device, now(), keyConfig);
    if (auto *error = std::get_if<QXmppError>(&result)) {
        reportError(u"Could not renew the signed pre key"_s, *error);
        return {};
    }
    const auto &changes = std::get<KeyMaintenance::SignedPreKeyChanges>(result);
    if (changes.addedId) {
        const auto &key = device.signedPreKeys.value(*changes.addedId);
        storage->addSignedPreKey({ *changes.addedId, key.record.toByteArray(), key.creationDate });
    }
    for (auto id : changes.removedIds) {
        storage->removeSignedPreKey(id);
    }
    if (!changes.isEmpty()) {
        storage->setOwnDevice(storedOwnDevice());
    }
    scheduleSignedPreKeyRotation();
    return !changes.isEmpty();
}

// XEP-0384 recommends renewing the signed pre key every one to four weeks. Clients may stay
// logged in for longer, so it is not only renewed on login.
void OmemoManagerPrivate::scheduleSignedPreKeyRotation()
{
    const auto next = KeyMaintenance::nextSignedPreKeyCheck(device, keyConfig);
    if (!isLoggedIn || !next.isValid()) {
        signedPreKeyTimer.stop();
        return;
    }
    // checked at least daily, QTimer does not support intervals of several weeks
    constexpr qint64 maxDelay = std::chrono::milliseconds(24h).count();
    signedPreKeyTimer.start(std::chrono::milliseconds(std::clamp(now().msecsTo(next), qint64(0), maxDelay)));
}

void OmemoManagerPrivate::rotateSignedPreKeyAndPublish()
{
    // setUp() renews it on login
    if (!isSetUp || !isLoggedIn || isSettingUp) {
        return;
    }
    if (rotateSignedPreKey().value_or(false)) {
        for (auto version : enabledVersions.value()) {
            refillPreKeysAndPublish(version);
        }
    }
}

// Replaces used pre keys and publishes the data of the version.
QXmppTask<Result<>> OmemoManagerPrivate::setUpVersion(Version version)
{
    auto &keys = versions.at(version).keys;
    auto added = KeyMaintenance::refillPreKeys(context, keys, keyConfig);
    if (auto *error = std::get_if<QXmppError>(&added)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    QList<OmemoStorage::PreKey> records;
    for (auto id : std::get<QList<uint32_t>>(added)) {
        records.append({ version, id, keys.preKeys.value(id).toByteArray() });
    }
    if (!records.isEmpty()) {
        storage->addPreKeys(records);
        storage->setOwnDevice(storedOwnDevice());
    }
    return publishOwnData(version);
}

// Removes this device from the own device list of the version and its bundle if it is listed.
QXmppTask<Result<>> OmemoManagerPrivate::unpublishOwnDevice(Version version)
{
    const auto client = pubSubClient(version);
    const auto ownId = device.deviceId;
    auto list = co_await client.requestDeviceList(ownJid()).withContext(q);
    if (auto *error = std::get_if<QXmppError>(&list)) {
        co_return std::move(*error);
    }
    auto &entries = std::get<QList<DeviceList::Entry>>(list);
    if (entries.removeIf([&](const DeviceList::Entry &entry) { return entry.id == ownId; }) == 0) {
        co_return Success();
    }
    auto result = co_await client.publishDeviceList(entries).withContext(q);
    if (std::holds_alternative<QXmppError>(result)) {
        co_return result;
    }
    co_return co_await client.deleteBundle(ownId).withContext(q);
}

// A device ID not listed in the own device lists.
QXmppTask<Result<uint32_t>> OmemoManagerPrivate::generateDeviceId()
{
    QSet<uint32_t> usedIds;
    for (auto version : enabledVersions.value()) {
        auto result = co_await pubSubClient(version).requestDeviceList(ownJid()).withContext(q);
        if (auto *error = std::get_if<QXmppError>(&result)) {
            co_return std::move(*error);
        }
        for (const auto &entry : std::get<QList<DeviceList::Entry>>(result)) {
            usedIds.insert(entry.id);
        }
    }

    for (int attempt = 0; attempt < 100; ++attempt) {
        if (auto id = context.generateDeviceId(); id && !usedIds.contains(*id)) {
            co_return *id;
        }
    }
    co_return QXmppError { u"Could not generate a device ID"_s, {} };
}

QXmppTask<Result<>> OmemoManagerPrivate::publishOwnData(Version version)
{
    auto result = co_await publishBundle(version).withContext(q);
    if (std::holds_alternative<QXmppError>(result)) {
        co_return result;
    }
    co_return co_await publishOwnDeviceList(version).withContext(q);
}

QXmppTask<Result<>> OmemoManagerPrivate::publishBundle(Version version)
{
    auto &state = versions.at(version);
    if (state.keys.preKeys.isEmpty()) {
        return makeReadyTask<Result<>>(QXmppError { u"There are no pre keys to publish"_s, {} });
    }

    auto bundle = state.sessions->ownBundle(device.latestSignedPreKeyId, state.keys.preKeys.constBegin().key());
    if (auto *error = std::get_if<QXmppError>(&bundle)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    auto preKeys = state.sessions->publicPreKeys();
    if (auto *error = std::get_if<QXmppError>(&preKeys)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }

    const auto &ownBundle = std::get<Bundle>(bundle);
    return pubSubClient(version).publishBundle(device.deviceId,
                                               {
                                                   ownBundle.identityKey,
                                                   ownBundle.signedPreKeyId,
                                                   ownBundle.signedPreKey,
                                                   ownBundle.signedPreKeySignature,
                                                   std::get<QHash<uint32_t, QByteArray>>(preKeys),
                                               });
}

// Fetches the own device list and republishes it if this device is missing or listed wrongly.
QXmppTask<Result<>> OmemoManagerPrivate::publishOwnDeviceList(Version version)
{
    auto result = co_await pubSubClient(version).requestDeviceList(ownJid()).withContext(q);
    if (auto *error = std::get_if<QXmppError>(&result)) {
        co_return std::move(*error);
    }

    co_return co_await applyDeviceList(version, ownJid(), std::get<QList<DeviceList::Entry>>(result)).withContext(q);
}

static QHash<uint32_t, DeviceList::DeviceInfo> deviceInfos(const QHash<uint32_t, OmemoStorage::Device> &devices)
{
    QHash<uint32_t, DeviceList::DeviceInfo> infos;
    for (auto it = devices.cbegin(); it != devices.cend(); ++it) {
        infos.insert(it.key(), { it->label, it->labelSignature, it->removalFromDeviceListDate });
    }
    return infos;
}

// Returns the publication of the own device list if it must be republished.
QXmppTask<Result<>> OmemoManagerPrivate::applyDeviceList(Version version, const QString &jid, const QList<DeviceList::Entry> &list)
{
    versions.at(version).receivedDeviceLists.insert(jid);
    const auto isOwnJid = jid == ownJid();
    auto infos = deviceInfos(versions.at(version).devices.value(jid));

    std::optional<DeviceList::OwnDevice> ownDevice;
    if (isOwnJid) {
        ownDevice = DeviceList::OwnDevice { device.deviceId };
        if (version == Version::Omemo2) {
            ownDevice->label = label();
            ownDevice->labelSignature = ownLabelSignature(list);
        }
    }

    const auto changes = DeviceList::apply(infos, list, now(), MAX_DEVICES_PER_JID, ownDevice);
    if (changes.ignoredCount) {
        q->warning(u"Ignored %1 devices of %2 above the maximum of %3"_s.arg(QString::number(changes.ignoredCount), jid, QString::number(MAX_DEVICES_PER_JID)));
    }
    storeDeviceListChanges(version, jid, infos, changes);

    if (changes.republishOwnList) {
        return pubSubClient(version).publishDeviceList(DeviceList::ownList(infos, *ownDevice));
    }
    return makeReadyTask<Result<>>(Success());
}

void OmemoManagerPrivate::applyReceivedDeviceList(Version version, const QString &jid, const QList<DeviceList::Entry> &list)
{
    applyDeviceList(version, jid, list).then(q, [this](Result<> &&result) {
        if (auto *error = std::get_if<QXmppError>(&result)) {
            q->warning(u"Could not publish the own device list: "_s + error->description);
        }
    });
}

void OmemoManagerPrivate::clearDeviceList(Version version, const QString &jid)
{
    if (jid == ownJid()) {
        // The own device list has been removed, e.g. by resetting all devices on another device:
        // publish the own data again.
        publishOwnData(version).then(q, [this](Result<> &&result) {
            if (auto *error = std::get_if<QXmppError>(&result)) {
                q->warning(u"Could not publish the OMEMO data: "_s + error->description);
            }
        });
        return;
    }

    auto infos = deviceInfos(versions.at(version).devices.value(jid));
    const auto changes = DeviceList::clear(infos, now());
    storeDeviceListChanges(version, jid, infos, changes);
}

void OmemoManagerPrivate::storeDeviceListChanges(Version version, const QString &jid, const QHash<uint32_t, DeviceList::DeviceInfo> &infos, const DeviceList::Changes &changes)
{
    if (changes.isEmpty()) {
        return;
    }

    auto &devices = versions.at(version).devices[jid];
    auto update = [&](uint32_t id) {
        auto &stored = devices[id];
        stored.version = version;
        stored.jid = jid;
        stored.id = id;
        const auto info = infos.value(id);
        stored.label = info.label;
        stored.labelSignature = info.labelSignature;
        stored.removalFromDeviceListDate = info.removalDate;
        storage->addDevice(stored);
    };
    for (const auto ids : { &changes.added, &changes.changed, &changes.removed }) {
        for (auto id : *ids) {
            update(id);
        }
    }
    if (version == Version::Omemo2) {
        for (auto id : changes.removed) {
            if (isSticky(devices.value(id))) {
                q->warning(u"%1 (device %2) has been removed from OMEMO 2 device list but not from OMEMO 0 one, still encrypting for it with OMEMO 2"_s.arg(jid, QString::number(id)));
            }
        }
    }
    updateWatch(jid);
    if (!changes.added.isEmpty()) {
        fetchBundles(jid);
    }
}

void OmemoManagerPrivate::removeExpiredDevices()
{
    const auto currentTime = now();
    for (auto version : ALL_VERSIONS) {
        auto &state = versions.at(version);
        for (auto jidIt = state.devices.begin(); jidIt != state.devices.end();) {
            auto expired = DeviceList::expired(deviceInfos(*jidIt), currentTime);
            expired.removeIf([&](uint32_t id) { return version == Version::Omemo2 && isSticky(jidIt->value(id)); });
            for (auto id : expired) {
                jidIt->remove(id);
                state.keys.sessions.remove({ jidIt.key(), id });
                state.bundles.remove({ jidIt.key(), id });
                storage->removeDevice(version, jidIt.key(), id);
            }
            if (!expired.isEmpty()) {
                updateWatch(jidIt.key());
            }
            jidIt = jidIt->isEmpty() ? state.devices.erase(jidIt) : std::next(jidIt);
        }
    }
}

QString OmemoManagerPrivate::ownFullJid() const
{
    return QXmpp::Private::ownFullJid(q->client()).toString();
}

// The IDs of the devices of the JID listed in its device list of the version, sorted. For the own
// JID, this device is not included.
QList<uint32_t> OmemoManagerPrivate::deviceIds(Version version, const QString &jid) const
{
    QList<uint32_t> ids;
    const auto devices = versions.at(version).devices.value(jid);
    for (auto it = devices.cbegin(); it != devices.cend(); ++it) {
        if (!it->removalFromDeviceListDate.isValid()) {
            ids.append(it.key());
        }
    }
    std::ranges::sort(ids);
    return ids;
}

// Handles changed trust levels, however they have been changed (e.g. by authenticate(),
// setTrustLevel() or a received trust message of QXmppAtmManager):
// 1. They are applied to the same identity keys in the other version, so a device has to be
//    authenticated only once.
// 2. With TOAKAFA, the automatically trusted keys of JIDs with authenticated keys are distrusted in
//    all versions, like new keys are distrusted after an authentication in any version.
QXmppTask<void> OmemoManagerPrivate::handleTrustLevelChanges(QHash<QString, QMultiHash<QString, QByteArray>> modifiedKeys)
{
    // JIDs mapped to their authenticated keys in all versions
    QHash<QString, QList<QByteArray>> authenticatedKeys;

    for (auto version : ALL_VERSIONS) {
        const auto keys = modifiedKeys.value(trustNamespace(version));
        const auto otherEncryption = trustNamespace(version == Version::Omemo0 ? Version::Omemo2 : Version::Omemo0);
        for (auto it = keys.cbegin(); it != keys.cend(); ++it) {
            const auto sameKeys = sameIdentityKeys(version, it.key(), it.value());
            const auto level = co_await trustManager->trustLevel(trustNamespace(version), it.key(), it.value()).withContext(q);
            if (level == TrustLevel::Authenticated) {
                authenticatedKeys[it.key()] << it.value() << sameKeys;
            }
            for (const auto &sameKey : sameKeys) {
                // The trust level is equal afterwards, so the resulting change is not mirrored back.
                if (co_await trustManager->trustLevel(otherEncryption, it.key(), sameKey).withContext(q) != level) {
                    co_await trustManager->setTrustLevel(otherEncryption, { { it.key(), sameKey } }, level).withContext(q);
                }
            }
        }
    }

    for (auto it = authenticatedKeys.cbegin(); it != authenticatedKeys.cend(); ++it) {
        co_await distrustAutomaticallyTrustedKeys(it.key(), it.value()).withContext(q);
    }
}

// The listed devices of the bare JID with their trust levels from the local data, sorted by version
// and ID
QXmppTask<QList<Device>> OmemoManagerPrivate::devices(QString jid)
{
    co_await loaded().withContext(q);
    if (!trustManager) {
        co_return {};
    }

    std::array<QHash<QByteArray, TrustLevel>, 2> trustLevels;
    for (auto version : ALL_VERSIONS) {
        trustLevels[std::size_t(version)] = (co_await trustManager->keys(trustNamespace(version), { jid }).withContext(q)).value(jid);
    }

    const auto deviceJid = jidOrNull(jid);
    QList<Device> devices;
    for (auto version : ALL_VERSIONS) {
        const auto stored = versions.at(version).devices.value(jid);
        const auto &keys = trustLevels[std::size_t(version)];
        for (auto id : deviceIds(version, jid)) {
            const auto &device = stored[id];
            const auto trustLevel = device.key.isEmpty() ? TrustLevel::Undecided : keys.value(device.key, TrustLevel::Undecided);
            devices.append({ version, deviceJid, id, verifiedLabel(version, device), device.key, trustLevel, {}, fingerprint(version, device.key) });
        }
    }
    co_return devices;
}

// Device list notifications require a presence subscription to the contact.
bool OmemoManagerPrivate::hasPresenceSubscription(const QString &jid) const
{
    if (!roster) {
        return false;
    }
    const auto type = roster->getRosterEntry(jid).subscriptionType();
    return type == QXmppRosterIq::Item::To || type == QXmppRosterIq::Item::Both;
}

// Whether stanzas may be sent to the JID and data be stored for it without the user's action: the
// own JID, contacts in the roster and JIDs whose devices are known from their device lists, e.g.
// because they are watched. Otherwise anyone could make this device send stanzas, which tell
// that it is online, and request bundles.
bool OmemoManagerPrivate::isKnownJid(const QString &jid) const
{
    if (jid == ownJid() || !watches.value(jid).expired() || (roster && !roster->getRosterEntry(jid).bareJid().isEmpty())) {
        return true;
    }
    return std::ranges::any_of(ALL_VERSIONS, [&](Version version) { return !deviceIds(version, jid).isEmpty(); });
}

// The number of stored devices of the JID that are not in its device list.
qsizetype OmemoManagerPrivate::unlistedDeviceCount(Version version, const QString &jid) const
{
    const auto devices = versions.at(version).devices.value(jid);
    return std::ranges::count_if(devices, [](const OmemoStorage::Device &device) { return device.removalFromDeviceListDate.isValid(); });
}

QXmppTask<void> OmemoManagerPrivate::login()
{
    co_await setUp().withContext(q);

    // Subscriptions of earlier sessions, e.g. if the application has been closed without logging
    // out, and of watches released in the last session.
    const auto subscriberJid = ownFullJid();
    const auto stored = subscriptions;
    for (const auto &subscription : stored) {
        if (subscription.subscriberJid != subscriberJid || watches.value(subscription.jid).expired()) {
            unsubscribe(subscription);
        }
    }

    requestResults.clear();
    const auto jids = watches.keys();
    for (const auto &jid : jids) {
        co_await refreshWatch(jid).withContext(q);
    }
}

// The stream has been resumed, so no device list notification has been missed.
void OmemoManagerPrivate::resume()
{
    const auto jids = watches.keys();
    for (const auto &jid : jids) {
        if (auto watch = watches.value(jid).lock()) {
            if (auto result = requestResults.constFind(jid); result != requestResults.cend()) {
                watch->state = *result;
            } else if (watch->state != DeviceWatch::State::Loading) {
                // not requested yet, e.g. created while being disconnected
                refreshWatch(jid);
            }
        }
    }
}

// Device list notifications may be missed until the next login.
void OmemoManagerPrivate::disconnected()
{
    for (auto it = watches.cbegin(); it != watches.cend(); ++it) {
        if (auto watch = it->lock(); watch && watch->state != DeviceWatch::State::Loading) {
            watch->state = DeviceWatch::State::Stale;
        }
    }
}

DeviceWatch OmemoManagerPrivate::watch(const QString &jid)
{
    // Requests without a JID would be sent to the own account, whose devices would be stored for
    // an empty JID.
    if (jid.isEmpty()) {
        q->warning(u"Could not watch the devices of a null JID"_s);
        auto data = std::make_shared<DeviceWatch::Data>();
        data->state = DeviceWatch::State::Error;
        return DeviceWatch(data);
    }

    if (auto data = watches.value(jid).lock()) {
        return DeviceWatch(data);
    }

    auto data = std::make_shared<DeviceWatch::Data>();
    data->jid = jid;
    data->release = [manager = QPointer(q), jid] {
        if (manager) {
            manager->d->releaseWatch(jid);
        }
    };
    watches.insert(jid, data);
    startWatch(jid);
    return DeviceWatch(data);
}

QXmppTask<void> OmemoManagerPrivate::startWatch(QString jid)
{
    co_await loaded().withContext(q);
    co_await updateWatch(jid).withContext(q);
    // The watch is not locked while awaiting, so that it can be released meanwhile.
    if (watches.value(jid).expired()) {
        co_return;
    }
    if (!isLoggedIn) {
        watches.value(jid).lock()->state = DeviceWatch::State::Stale;
    } else if (requestResults.value(jid, DeviceWatch::State::Error) == DeviceWatch::State::Loaded) {
        // The device lists have been notified about since they were requested by an earlier watch.
        watches.value(jid).lock()->state = DeviceWatch::State::Loaded;
        co_await fetchBundles(jid).withContext(q);
    } else {
        co_await refreshWatch(jid).withContext(q);
    }
}

// Requests the device lists of a watched JID and subscribes to them if needed.
QXmppTask<void> OmemoManagerPrivate::refreshWatch(QString jid)
{
    co_await loaded().withContext(q);
    if (auto watch = watches.value(jid).lock()) {
        watch->state = DeviceWatch::State::Loading;
        requestResults.remove(jid);
    } else {
        co_return;
    }

    const auto isOwnJid = jid == ownJid();
    const auto subscribe = !isOwnJid && !hasPresenceSubscription(jid);
    // both versions at once
    std::vector<QXmppTask<bool>> requests;
    for (auto version : ALL_VERSIONS) {
        // The own device lists of disabled versions would be republished with this device.
        if (isOwnJid && (!isSetUp || !isEnabled(version))) {
            continue;
        }
        requests.push_back(refreshWatchedDeviceList(version, jid, subscribe));
    }
    const auto received = co_await joinTasks(q, std::move(requests));
    if (watches.value(jid).expired()) {
        co_return;
    }
    const auto failed = contains(received, false);

    if (auto watch = watches.value(jid).lock()) {
        // Requests fail on disconnection, they are sent again after resuming the stream.
        if (isLoggedIn) {
            const auto result = failed ? DeviceWatch::State::Error : DeviceWatch::State::Loaded;
            requestResults.insert(jid, result);
            watch->state = result;
        } else {
            watch->state = DeviceWatch::State::Stale;
        }
    }
    co_await updateWatch(jid).withContext(q);
    co_await fetchBundles(jid).withContext(q);
}

// Subscribes to the device list of a watched JID if needed and requests it. Returns whether it has
// been received.
QXmppTask<bool> OmemoManagerPrivate::refreshWatchedDeviceList(Version version, QString jid, bool subscribe)
{
    const OmemoStorage::Subscription subscription { version, jid, ownFullJid() };
    if (subscribe && isEnabled(version) && !subscriptions.contains(subscription)) {
        auto result = co_await pubSubClient(version).subscribeToDeviceList(jid, subscription.subscriberJid).withContext(q);
        if (auto *error = std::get_if<QXmppError>(&result)) {
            q->warning(u"Could not subscribe to the device list of %1: %2"_s.arg(jid, error->description));
        } else {
            subscriptions.append(subscription);
            storage->addSubscription(subscription);
        }
    }

    auto list = co_await requestDeviceList(version, jid).withContext(q);
    if (watches.value(jid).expired()) {
        co_return false;
    }
    if (auto *entries = std::get_if<QList<DeviceList::Entry>>(&list)) {
        applyReceivedDeviceList(version, jid, *entries);
        co_return true;
    }
    co_return false;
}

// Lists a device using both versions once, with OMEMO 2 and its OMEMO 0 key. The device is the
// same by the identity key if the one of the OMEMO 0 device is known, otherwise by the ID.
QList<Device> OmemoManagerPrivate::mergeVersions(const QList<Device> &devices) const
{
    QList<Device> omemo0Devices;
    QList<Device> omemo2Devices;
    for (const auto &device : devices) {
        (device.version == Version::Omemo0 ? omemo0Devices : omemo2Devices).append(device);
    }
    omemo0Devices.removeIf([&](const Device &omemo0Device) {
        for (auto &device : omemo2Devices) {
            if (device.key.isEmpty() || device.jid != omemo0Device.jid) {
                continue;
            }
            if (omemo0Device.key.isEmpty() ? device.id == omemo0Device.id : omemo0Key(device.key) == omemo0Device.key) {
                device.omemo0Key = omemo0Device.key;
                return true;
            }
        }
        return false;
    });
    return omemo0Devices + omemo2Devices;
}

// Updates requested during an update are coalesced, each one loads the trust levels from the storage.
QXmppTask<void> OmemoManagerPrivate::updateWatch(QString jid)
{
    if (!watchUpdates.tryStart(jid)) {
        return requestedWatchUpdates[jid].generateTask();
    }
    return runWatchUpdates(std::move(jid));
}

QXmppTask<void> OmemoManagerPrivate::runWatchUpdates(QString jid)
{
    do {
        // the callers waiting for this run
        MultiPromise<void> requested;
        if (auto node = requestedWatchUpdates.extract(jid)) {
            requested = std::move(node.mapped());
        }
        co_await updateWatchOnce(jid).withContext(q);
        requested.finish();
    } while (watchUpdates.finish(jid) && watchUpdates.tryStart(jid));
}

// Updates the devices of a watch with the current trust levels.
QXmppTask<void> OmemoManagerPrivate::updateWatchOnce(QString jid)
{
    if (watches.value(jid).expired()) {
        co_return;
    }

    auto devices = co_await this->devices(jid).withContext(q);
    auto watch = watches.value(jid).lock();
    if (!watch) {
        co_return;
    }
    QList<Version> supported;
    QList<Version> usable;
    for (const auto &device : std::as_const(devices)) {
        if (!supported.contains(device.version)) {
            supported.append(device.version);
        }
        if (!usable.contains(device.version) && isUsable(device)) {
            usable.append(device.version);
        }
    }
    watch->devices = mergeVersions(devices);
    watch->supportedVersions = supported;
    watch->usableVersions = usable;
    watch->authenticationUri = authenticationUri(jid, devices);
}

// Curve25519 keys of OMEMO 0 have a type byte, which is omitted in fingerprints.
constexpr char OMEMO_0_KEY_TYPE = 0x05;
constexpr qsizetype FINGERPRINT_SIZE = 32;

// The trust message of a URI for OMEMO 2 keys (XEP-0434: Trust Messages)
static std::optional<Uri::TrustMessage> omemo2TrustMessage(const QXmppUri &uri)
{
    if (uri.query().type() != typeid(Uri::TrustMessage)) {
        return {};
    }
    auto trustMessage = std::any_cast<Uri::TrustMessage>(uri.query());
    if (trustMessage.encryption != ns_omemo_2 || (trustMessage.trustKeyIds.isEmpty() && trustMessage.distrustKeyIds.isEmpty())) {
        return {};
    }
    return trustMessage;
}

// The OMEMO 0 keys of the fingerprints of a URI in the format of Conversations
static QList<QByteArray> omemo0Keys(const QXmppUri &uri)
{
    QList<QByteArray> keys;
    for (const auto &[deviceId, fingerprint] : uri.omemoFingerprints()) {
        if (fingerprint.size() == FINGERPRINT_SIZE) {
            keys.append(OMEMO_0_KEY_TYPE + fingerprint);
        }
    }
    return keys;
}

static QList<QByteArray> keysFromHex(const QList<QString> &keys)
{
    QList<QByteArray> decoded;
    for (const auto &key : keys) {
        decoded.append(QByteArray::fromHex(key.toLatin1()));
    }
    return decoded;
}

// The keys of jid authenticated or distrusted by the user, for OMEMO 2 as a trust message and for
// OMEMO 0 as fingerprints in the format of Conversations, which supports only those. For the own
// JID, the keys of this device are included.
QString OmemoManagerPrivate::authenticationUri(const QString &jid, const QList<Device> &devices) const
{
    QList<QString> trustedKeys;
    QList<QString> distrustedKeys;
    QList<Uri::OmemoFingerprint> fingerprints;

    if (isSetUp && jid == ownJid()) {
        if (isEnabled(Version::Omemo2)) {
            trustedKeys.append(QString::fromLatin1(ownKey.value().toHex()));
        }
        if (const auto key = ownKeyOmemo0.value(); isEnabled(Version::Omemo0) && key.size() == FINGERPRINT_SIZE + 1) {
            fingerprints.append({ .deviceId = device.deviceId, .fingerprint = key.mid(1) });
        }
    }
    for (const auto &other : devices) {
        if (other.key.isEmpty()) {
            continue;
        }
        if (other.version == Version::Omemo2) {
            if (other.trustLevel == TrustLevel::Authenticated) {
                trustedKeys.append(QString::fromLatin1(other.key.toHex()));
            } else if (other.trustLevel == TrustLevel::ManuallyDistrusted) {
                distrustedKeys.append(QString::fromLatin1(other.key.toHex()));
            }
        } else if (other.trustLevel == TrustLevel::Authenticated && other.key.size() == FINGERPRINT_SIZE + 1) {
            fingerprints.append({ .deviceId = other.id, .fingerprint = other.fingerprint });
        }
    }

    QXmppUri uri;
    uri.setJid(jid);
    // Clients not supporting trust messages ignore the query and read the fingerprints.
    if (!trustedKeys.isEmpty() || !distrustedKeys.isEmpty()) {
        uri.setQuery(Uri::TrustMessage { .encryption = ns_omemo_2.toString(), .trustKeyIds = trustedKeys, .distrustKeyIds = distrustedKeys });
    }
    uri.setOmemoFingerprints(fingerprints);
    return uri.toString();
}

// Authenticates and distrusts keys of jid. Trust messages (XEP-0450: Automatic Trust Management)
// are only sent for OMEMO 2 keys, so the OMEMO 2 keys of the devices whose OMEMO 0 keys are
// authenticated are authenticated with them.
QXmppTask<void> OmemoManagerPrivate::authenticate(QString jid, QList<QByteArray> omemo2Keys, QList<QByteArray> omemo2DistrustedKeys, QList<QByteArray> omemo0Keys)
{
    co_await loaded().withContext(q);
    for (const auto &key : std::as_const(omemo0Keys)) {
        for (const auto &sameKey : sameIdentityKeys(Version::Omemo0, jid, key)) {
            if (!omemo2Keys.contains(sameKey)) {
                omemo2Keys.append(sameKey);
            }
        }
    }

    if (!omemo2Keys.isEmpty() || !omemo2DistrustedKeys.isEmpty()) {
        const auto encryption = trustNamespace(Version::Omemo2);
        if (auto *atm = qobject_cast<QXmppAtmManager *>(trustManager)) {
            co_await atm->makeTrustDecisions(encryption, jid, omemo2Keys, omemo2DistrustedKeys).withContext(q);
        } else {
            auto keysOf = [&](const QList<QByteArray> &keys) {
                QMultiHash<QString, QByteArray> keysOfJid;
                for (const auto &key : keys) {
                    keysOfJid.insert(jid, key);
                }
                return keysOfJid;
            };
            if (!omemo2Keys.isEmpty()) {
                co_await trustManager->setTrustLevel(encryption, keysOf(omemo2Keys), TrustLevel::Authenticated).withContext(q);
            }
            if (!omemo2DistrustedKeys.isEmpty()) {
                co_await trustManager->setTrustLevel(encryption, keysOf(omemo2DistrustedKeys), TrustLevel::ManuallyDistrusted).withContext(q);
            }
        }
    }

    if (!omemo0Keys.isEmpty()) {
        QMultiHash<QString, QByteArray> keys;
        for (const auto &key : std::as_const(omemo0Keys)) {
            keys.insert(jid, key);
        }
        co_await trustManager->setTrustLevel(trustNamespace(Version::Omemo0), keys, TrustLevel::Authenticated).withContext(q);
    }
}

// Distrusts the automatically trusted keys of jid in all versions with TOAKAFA, except the
// authenticated keys, whose same identity keys in the other version may not have the trust level
// mirrored yet.
QXmppTask<void> OmemoManagerPrivate::distrustAutomaticallyTrustedKeys(QString jid, QList<QByteArray> authenticatedKeys)
{
    for (auto version : ALL_VERSIONS) {
        const auto encryption = trustNamespace(version);
        if (co_await trustManager->securityPolicy(encryption).withContext(q) != Toakafa) {
            continue;
        }
        const auto keys = (co_await trustManager->keys(encryption, { jid }, TrustLevel::AutomaticallyTrusted).withContext(q)).value(jid);
        QMultiHash<QString, QByteArray> distrustedKeys;
        for (auto it = keys.cbegin(); it != keys.cend(); ++it) {
            if (!authenticatedKeys.contains(it.key())) {
                distrustedKeys.insert(jid, it.key());
            }
        }
        if (!distrustedKeys.isEmpty()) {
            co_await trustManager->setTrustLevel(encryption, distrustedKeys, TrustLevel::AutomaticallyDistrusted).withContext(q);
        }
    }
}

void OmemoManagerPrivate::updateWatches()
{
    const auto jids = watches.keys();
    for (const auto &jid : jids) {
        updateWatch(jid);
    }
}

// Whether a message would be encrypted for the device, like checked by prepareSession() with the
// default trust levels. Devices with unknown keys are not usable until their bundles have been
// fetched, e.g. by a watch.
bool OmemoManagerPrivate::isUsable(const Device &device)
{
    const auto *stored = storedDevice(device.version, device.jid, device.id);
    return isEnabled(device.version) && stored && !device.key.isEmpty() &&
        DEFAULT_ACCEPTED_TRUST_LEVELS.testFlag(device.trustLevel) &&
        stored->unrespondedSentStanzasCount < UNRESPONDED_STANZAS_UNTIL_ENCRYPTION_STOPS;
}

// Fetches the bundles of the devices of a watched JID without session, so their keys are known and
// the sessions can be built right before sending without network access. Devices using OMEMO 2 are
// only encrypted for with OMEMO 2 if both versions are enabled (see selectDevices()), so only the
// keys of their OMEMO 0 devices are fetched, e.g. for Device::omemo0Key.
QXmppTask<void> OmemoManagerPrivate::fetchBundles(QString jid)
{
    if (!isSetUp || !isLoggedIn || watches.value(jid).expired()) {
        co_return;
    }
    // Devices added meanwhile are handled by another run.
    if (!bundleFetches.tryStart(jid)) {
        co_return;
    }
    // all devices of a version at once, OMEMO 2 first, so the devices using it are known
    const auto enabled = enabledVersions.value();
    const auto perDevice = enabled.contains(Version::Omemo0) && enabled.contains(Version::Omemo2);
    for (auto version : { Version::Omemo2, Version::Omemo0 }) {
        if (!enabled.contains(version) || !isSetUp || watches.value(jid).expired()) {
            continue;
        }
        QList<DeviceAddress> devices;
        for (auto id : deviceIds(version, jid)) {
            devices.append({ version, jid, id });
        }
        co_await prepareSessions(devices, DEFAULT_ACCEPTED_TRUST_LEVELS, Preparation::Bundle, perDevice && version == Version::Omemo0).withContext(q);
    }
    if (bundleFetches.finish(jid)) {
        co_await fetchBundles(jid).withContext(q);
    }
}

// The subscriptions are kept until the next login, so the device lists are neither subscribed to
// nor requested again if the JID is watched again in this session, e.g. when a chat is reopened.
void OmemoManagerPrivate::releaseWatch(const QString &jid)
{
    watches.remove(jid);
}

void OmemoManagerPrivate::unsubscribe(const OmemoStorage::Subscription &subscription)
{
    // removed before the request, so it is not used anymore
    subscriptions.removeAll(subscription);
    storage->removeSubscription(subscription);
    pubSubClient(subscription.version).unsubscribeFromDeviceList(subscription.jid, subscription.subscriberJid).then(q, [this, jid = subscription.jid](Result<> &&result) {
        if (auto *error = std::get_if<QXmppError>(&result)) {
            q->warning(u"Could not unsubscribe from the device list of %1: %2"_s.arg(jid, error->description));
        }
    });
}

}  // namespace QXmpp::Omemo::Private

using namespace QXmpp::Omemo;

namespace QXmpp {

/*!
    \namespace QXmpp::Omemo
    \inmodule QXmpp

    Contains types for \xep{0384}{OMEMO Encryption} used by QXmpp::OmemoManager.

    \since QXmpp 1.18
*/

/*!
    \class QXmpp::OmemoManager
    \inmodule QXmpp
    \inheaderfile QXmppOmemoManager.h

    \brief The OmemoManager class implements \xep{0384}{OMEMO Encryption} as OMEMO 0
    (\c eu.siacs.conversations.axolotl, version 0.3) and OMEMO 2 (\c urn:xmpp:omemo:2, version 0.8
    and later).

    Both versions use the same device ID and identity key, so a device has one fingerprint. Pre
    keys, sessions and the known devices are separate per version.

    The manager loads its data from the storage when it is added to a client. On the first login,
    it creates the own device and publishes it. On each further login (not after resuming the
    stream), it renews the keys and publishes the data again.

    QXmppPubSubManager and a QXmppTrustManager must be added to the client before this manager.

    \section1 Trust

    The trust levels of the keys are stored by the trust manager, separately for each version.
    Since a device uses the same identity key in both versions, a trust decision for a key is
    applied to the key of the same device in the other version, so a device has to be
    authenticated only once. Keys are authenticated via authenticate() or setTrustLevel().

    The security policy (see QXmpp::TrustSecurityPolicy) decides the trust level of new keys. By
    default, TOAKAFA is used: New keys of a JID are trusted automatically until a key of the JID
    has been authenticated in either version. Then its automatically trusted keys are distrusted in
    both versions and its new keys are distrusted automatically. With QXmpp::NoSecurityPolicy, new
    keys are distrusted automatically and must be trusted manually. Messages are only encrypted
    for keys with trust levels accepted by QXmppSendStanzaParams::acceptedTrustLevels().
    Sending fails with QXmpp::SendError::NoEncryptionRecipients if no device of the recipients
    has such a key, and for a message to the own JID if there is no other own device with such
    a key.

    The security policy can be changed via setSecurityPolicy(). For authenticating keys via
    \xep{0450}{Automatic Trust Management (ATM)}, a QXmppAtmManager should be used as the trust
    manager. It is recommended to use TOAKAFA with it.

    A stanza is encrypted for at most 500 devices, the other own devices first, so that it stays
    below the stanza size limit of servers. Devices above the limit cannot decrypt it.

    \section1 Selecting the version

    Messages are encrypted with the version selected via the QXmpp::Messages::SelectEncryption
    hook: QXmpp::E2ee::Omemo0, QXmpp::E2ee::Omemo2 or QXmpp::Omemo::Automatic. The automatic
    mode encrypts for each device with the best version it supports, so a message contains
    elements of both versions only if a recipient's device does not support OMEMO 2. Contacts and
    groups can be migrated without losing devices supporting only OMEMO 0, e.g. Conversations and
    Dino. IQs are always encrypted with OMEMO 2.

    In the automatic mode, a device using OMEMO 2 is never encrypted for with OMEMO 0 later,
    even if it is removed from the OMEMO 2 device list while it is still in the OMEMO 0 one.
    That could be used by a server to make the clients fall back to OMEMO 0. A device that
    disables OMEMO 2 later (see setEnabledVersions()) can therefore not decrypt the messages of
    contacts using the automatic mode. Devices are only known to use OMEMO 2 after it has been
    encrypted for them once, before that a server can still hide their OMEMO 2 device list.

    OMEMO 0 only encrypts the body. The other sensitive elements, e.g. replies, reactions and
    chat states, are dropped for its devices unless they are allowed in the clear via the
    QXmpp::Messages::PrepareBodyOnly hook. Corrections and messages without body are not
    encrypted for them by default.

    The other elements of received OMEMO 0 messages have been sent in the clear, so they are not
    protected by the key of the sender: anyone on the path, e.g. a server, can add or change
    elements such as corrections, retractions, replies, reactions or file sharing next to an
    authentic body. Such messages have QXmpp::E2ee::ContentEncryption::BodyOnly in
    QXmppE2eeMetadata::contentEncryption(). Applications decide which of their elements to use,
    e.g. only low-risk ones like receipts and chat markers, or show them as not protected. Trust
    messages of such messages are not used.

    Stanzas of JIDs that are neither the own one nor in the roster, nor watched, nor known from
    their device lists, e.g. from strangers, are decrypted, but they cause no stanzas and no
    requests: key exchanges are not answered and sessions are not rebuilt automatically until the
    user interacts with the JID, e.g. by watching its devices (see watchDevices()) or by sending
    a message. Otherwise anyone could find out whether this device is online. At most 20 devices
    per JID and version that are not in its device list are stored.

    For a message sent via QXmppClient::sendMessage() in the automatic mode,
    QXmpp::Messages::Sent::encryption() is QXmpp::E2ee::Omemo2 if at least one device has been
    encrypted for with OMEMO 2, also if other devices got OMEMO 0, and QXmpp::E2ee::Omemo0
    otherwise. This is also the namespace announced via \xep{0380}{Explicit Message Encryption}.
    QXmpp::Messages::Sent::contentEncryption() is QXmpp::E2ee::ContentEncryption::BodyOnly if any
    device got OMEMO 0. The version of each device is reported in QXmpp::Omemo::EncryptionInfo.

    \include hook-usage.qdocinc QXmpp::OmemoManager

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::Omemo::Automatic

    Pseudo namespace for selecting the automatic OMEMO version for a message, see
    QXmpp::Messages::EncryptionSelection::setEncryption(). It is never used in stanzas.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::OmemoManager::State

    \value Loading The data is being loaded from the storage.
    \value NotSetUp There is no own device yet. It is created on the next login.
    \value SettingUp The own device is being created.
    \value Ready The own device exists and stanzas can be encrypted and decrypted.
*/

/*!
    Constructs a manager storing its data in \a storage and using \a versions.
*/
OmemoManager::OmemoManager(std::shared_ptr<OmemoStorage> storage, QList<Version> versions)
    : d(std::make_unique<OmemoManagerPrivate>(this, std::move(storage), std::move(versions)))
{
    for (auto version : ALL_VERSIONS) {
        hooks().add<QXmpp::PubSub::EventReceived>(deviceListNodeName(version), this, &OmemoManager::handlePubSubEvent);
    }
    hooks().add<Disco::CollectInfo>([this](QList<QString> &features, auto &) {
        for (auto version : d->enabledVersions.value()) {
            features << deviceListNodeName(version) + u"+notify";
        }
    });
    hooks().add<Connection::SessionStarted>([this] {
        d->isLoggedIn = true;
        d->login();
    });
    d->registerProviders();
    d->enabledVersionsNotifier = d->enabledVersions.addNotifier([this] {
        d->updateWatches();
    });
    // the own keys are part of the authentication URI
    d->ownKeyNotifier = d->ownKey.addNotifier([this] {
        if (client()) {
            d->updateWatch(d->ownJid());
        }
    });
}

OmemoManager::~OmemoManager()
{
    d->storePendingDevices();
}

/*!
    Returns the versions used for publishing and receiving. The bindable is read-only, the
    versions are changed via setEnabledVersions().
*/
QBindable<QList<Version>> OmemoManager::enabledVersions() const
{
    return readOnly(d->enabledVersions);
}

/*!
    Sets the \a versions used for publishing and receiving.

    While being logged in, the own device is published for added versions and removed from the
    device lists of removed versions immediately, otherwise on the next login. The service
    discovery features change with the next presence.

    To keep decrypting messages of a version without encrypting with it anymore, e.g. OMEMO 0,
    leave it enabled and select only the other version via QXmpp::Messages::SelectEncryption.
*/
void OmemoManager::setEnabledVersions(QList<Version> versions)
{
    const auto previous = d->enabledVersions.value();
    if (previous == versions) {
        return;
    }
    d->enabledVersions = versions;
    if (!d->isSetUp || !d->isLoggedIn) {
        return;
    }
    for (auto version : ALL_VERSIONS) {
        if (versions.contains(version) == previous.contains(version)) {
            continue;
        }
        auto task = versions.contains(version) ? d->setUpVersion(version) : d->unpublishOwnDevice(version);
        task.then(this, [this](Result<> &&result) {
            if (auto *error = std::get_if<QXmppError>(&result)) {
                d->reportError(u"Could not update the published OMEMO versions"_s, *error);
            }
        });
    }
}

/*!
    \struct QXmpp::OmemoManager::DefaultDeviceLabel
    \inmodule QXmpp
    \inheaderfile QXmppOmemoManager.h

    Publishes defaultDeviceLabel() as the label of this device.
*/

/*!
    \struct QXmpp::OmemoManager::NoDeviceLabel
    \inmodule QXmpp
    \inheaderfile QXmppOmemoManager.h

    Publishes no label for this device.
*/

/*!
    \typealias QXmpp::OmemoManager::DeviceLabel

    The label of this device: DefaultDeviceLabel, NoDeviceLabel or a custom label. An empty custom
    label is not published.
*/

/*!
    Returns the label of this device as set via setDeviceLabel().

    \sa effectiveDeviceLabel()
*/
OmemoManager::DeviceLabel OmemoManager::deviceLabel() const
{
    return d->labelSetting;
}

/*!
    Sets the \a label of this device that is published in the OMEMO 2 device list. Labels longer
    than 52 Unicode code points are shortened, as recommended by \xepn{0384}.

    The label is not stored, so a custom label must be set again after each start. It is published
    with a signature created with the identity key of this device on the next login or immediately
    while being logged in.
*/
void OmemoManager::setDeviceLabel(const DeviceLabel &label)
{
    const auto previousLabel = d->label();
    d->labelSetting = label;
    if (d->label() == previousLabel) {
        return;
    }
    if (d->isSetUp && d->isLoggedIn && d->isEnabled(Version::Omemo2)) {
        d->publishOwnDeviceList(Version::Omemo2).then(this, [this](Result<> &&result) {
            if (auto *error = std::get_if<QXmppError>(&result)) {
                d->reportError(u"Could not publish the device label"_s, *error);
            }
        });
    }
}

/*!
    Returns the label of this device that is published in the OMEMO 2 device list. It is empty if
    no label is published.
*/
QString OmemoManager::effectiveDeviceLabel() const
{
    return d->label();
}

/*!
    Returns the label used for this device with DefaultDeviceLabel: the application name and the
    name of the operating system without its version, e.g. "Kaidan (Debian GNU/Linux)". The
    application name is QGuiApplication::applicationDisplayName() if set, otherwise
    QCoreApplication::applicationName(). The host name is not used, because the device list can be
    read by everyone.
*/
QString OmemoManager::defaultDeviceLabel()
{
    QList<QString> osName;
    for (const auto &part : QSysInfo::prettyProductName().split(u' ', Qt::SkipEmptyParts)) {
        if (part.front().isDigit() || part.startsWith(u'(')) {
            break;
        }
        osName.append(part);
    }
    const auto os = osName.join(u' ');
    // QGuiApplication property, read without depending on Qt GUI
    auto application = qApp ? qApp->property("applicationDisplayName").toString() : QString();
    if (application.isEmpty()) {
        application = QCoreApplication::applicationName();
    }
    if (application.isEmpty() || os.isEmpty()) {
        return application.isEmpty() ? os : application;
    }
    return application + u" ("_s + os + u')';
}

/*!
    Returns the state of this device.
*/
QBindable<OmemoManager::State> OmemoManager::state() const
{
    return readOnly(d->state);
}

/*!
    Returns the ID of this device, 0 while there is none.
*/
QBindable<uint32_t> OmemoManager::ownDeviceId() const
{
    return readOnly(d->ownDeviceId);
}

/*!
    Returns the public identity key of this device in the format of \a version, empty while there
    is none.

    Both versions share the same identity key. For OMEMO 2, it is in its Ed25519 form. For OMEMO 0,
    it is in its Curve25519 form with the type prefix (0x05), as used in the bundles and shown as
    fingerprint by other OMEMO 0 clients.

    The format is the same as of QXmpp::Omemo::Device::key.
*/
QBindable<QByteArray> OmemoManager::ownKey(Version version) const
{
    return readOnly(version == Version::Omemo0 ? d->ownKeyOmemo0 : d->ownKey);
}

/*!
    Returns the fingerprint of this device, empty while there is none.

    It is in the format of QXmpp::Omemo::Device::fingerprint.
*/
QBindable<QByteArray> OmemoManager::ownFingerprint() const
{
    return readOnly(d->ownFingerprint);
}

/*!
    \struct QXmpp::Omemo::Device
    \inmodule QXmpp
    \inheaderfile QXmppOmemoManager.h

    \brief A device of a JID listed in its device list of a version.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::Omemo::Device::version

    OMEMO version of the device list.
*/

/*!
    \variable QXmpp::Omemo::Device::jid

    Bare JID of the device's owner.
*/

/*!
    \variable QXmpp::Omemo::Device::id

    Device ID.
*/

/*!
    \variable QXmpp::Omemo::Device::label

    Label of the device, only available with OMEMO 2 and if it has been signed with the identity key
    of the device, i.e., not before the key is known.
*/

/*!
    \variable QXmpp::Omemo::Device::key

    Public identity key in the format of the version (Curve25519 for OMEMO 0, Ed25519 for OMEMO 2),
    empty until the bundle of the device has been fetched, e.g. for building a session.
*/

/*!
    \variable QXmpp::Omemo::Device::trustLevel

    Trust level of the key, \c Undecided while the key is unknown.
*/

/*!
    \variable QXmpp::Omemo::Device::omemo0Key

    Public identity key of OMEMO 0 of a device listed by DeviceWatch::devices() with OMEMO 2 that
    also uses OMEMO 0, empty otherwise and while the key is unknown, it has the same trust level as
    \c key.
*/

/*!
    \variable QXmpp::Omemo::Device::fingerprint

    Identity key as shown to users for comparing it, e.g. as hex: the Curve25519 key without the
    type byte of OMEMO 0, the same for both versions as recommended by \xepn{0384}, empty while the
    key is unknown.
*/

/*!
    \fn bool QXmpp::Omemo::Device::hasKey(const QByteArray &otherKey) const

    Returns whether \a otherKey is the key of the device in one of the versions (\c key or
    \c omemo0Key), e.g. the key of the sender of a message.
*/

/*!
    \fn bool QXmpp::Omemo::Device::isDistrusted() const

    Returns whether the key is automatically or manually distrusted. Messages are not encrypted for
    the device by default then.
*/

/*!
    \fn bool QXmpp::Omemo::Device::isAuthenticatable() const

    Returns whether the key can be authenticated by the user, e.g. via a QR code: it is known, its
    trust level has been decided and it is not authenticated yet.

    \sa OmemoManager::authenticate()
*/

/*!
    \struct QXmpp::Omemo::OptOut
    \inmodule QXmpp
    \inheaderfile QXmppOmemoManager.h

    \brief Signals that the sender wants to stop using OMEMO and continue in plain text
    (\xepn{0384}).

    It is a message extension, available via QXmppMessage::extensions() and sent in the encrypted
    content of OMEMO 2 messages:

    \code
    QXmppMessage message;
    message.extensions().add(QXmpp::Omemo::OptOut { .reason = u"Archived in plain text"_s });

    if (auto optOut = received.extensions().get<QXmpp::Omemo::OptOut>()) {
        // ask the user before sending unencrypted messages
    }
    \endcode

    The application handles it: it should show that the contact wants to receive plain text
    messages and must not send any message until the user has confirmed the switch to plain text.
    The sessions stay intact, so encryption can be used again at any time.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::Omemo::OptOut::reason

    Optional reason given by the sender.
*/

std::optional<OptOut> OptOut::fromDom(const QDomElement &element)
{
    if (!QXmpp::isElement<OptOut>(element)) {
        return {};
    }
    return OptOut { .reason = firstChildElement(element, u"reason").text() };
}

void OptOut::toXml(QXmlStreamWriter *writer) const
{
    XmlWriter(writer).write(Element { XmlTag, OptionalTextElement { u"reason", reason } });
}

/*!
    \struct QXmpp::Omemo::EncryptionInfo
    \inmodule QXmpp
    \inheaderfile QXmppOmemoManager.h

    \brief The devices a message has been encrypted for, available via
    QXmpp::Messages::Sent::encryptionInfo() of messages encrypted with OMEMO.

    \code
    client->sendMessage(std::move(message)).then(this, [](QXmpp::Result<QXmpp::Messages::Sent> &&result) {
        if (auto *sent = std::get_if<QXmpp::Messages::Sent>(&result)) {
            if (const auto *info = std::any_cast<QXmpp::Omemo::EncryptionInfo>(&sent->encryptionInfo())) {
                for (const auto &skipped : info->skippedDevices) {
                    // e.g. show that the device can not decrypt the message
                }
            }
        }
    });
    \endcode

    With QXmpp::Omemo::Automatic, the version of each device is the one it has been encrypted
    with. A message for devices of both versions is reported as OMEMO 2 by
    QXmpp::Messages::Sent::encryption(), the devices tell which ones got OMEMO 0.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::Omemo::EncryptionInfo::devices

    Devices the message has been encrypted for, also the other own devices.
*/

/*!
    \variable QXmpp::Omemo::EncryptionInfo::skippedDevices

    Listed devices of the recipients and the own JID the message has not been encrypted for.
*/

/*!
    \enum QXmpp::Omemo::EncryptionInfo::SkipReason

    \value Untrusted The trust level of the device is not accepted
    (QXmppSendStanzaParams::acceptedTrustLevels()).
    \value NoSession No session could be built, e.g. because the bundle of the device is not
    available or its identity key has changed.
    \value Unresponsive The device has not responded to the messages encrypted for it for too long.
    \value DeviceLimit The maximum number of devices a message is encrypted for has been reached.
    \value BodyOnlyUnsupported The device only supports OMEMO 0, which only encrypts the body,
    but the message can not be sent without its other elements, see
    QXmpp::Messages::PrepareBodyOnly.
*/

/*!
    \struct QXmpp::Omemo::EncryptionInfo::SkippedDevice
    \inmodule QXmpp
    \inheaderfile QXmppOmemoManager.h

    \brief A device a message has not been encrypted for, see
    QXmpp::Omemo::EncryptionInfo::skippedDevices.

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::Omemo::EncryptionInfo::SkippedDevice::device

    The device, its trust level is \c Undecided if it has not been checked.
*/

/*!
    \variable QXmpp::Omemo::EncryptionInfo::SkippedDevice::reason

    Why the message has not been encrypted for it.
*/

/*!
    \class QXmpp::Omemo::DeviceWatch
    \inmodule QXmpp
    \inheaderfile QXmppOmemoManager.h

    \brief Handle to the devices of a JID, returned by OmemoManager::watchDevices().

    Cheap to copy: all copies share the same state. While a copy exists, the devices are kept up to
    date, see OmemoManager::watchDevices(). The QBindable objects returned by its functions are
    only valid while a copy of the watch exists.

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::Omemo::DeviceWatch::State

    \value Loading The devices are being loaded from the storage or the device lists are being
    requested.
    \value Stale The known devices are available, but the device lists have not been requested in
    the current session or notifications may have been missed while being disconnected. They are
    requested on the next login.
    \value Loaded The device lists have been requested and are kept up to date.
    \value Error A device list could not be requested. The known devices are still available.
*/

/*!
    Constructs a watch without a JID.
*/
DeviceWatch::DeviceWatch()
    : d(std::make_shared<Data>())
{
}

DeviceWatch::DeviceWatch(std::shared_ptr<Data> d)
    : d(std::move(d))
{
}

/*!
    Returns the bare JID whose devices are watched.
*/
Jid DeviceWatch::jid() const
{
    return jidOrNull(d->jid);
}

/*!
    Returns whether the device lists have been requested.
*/
QBindable<DeviceWatch::State> DeviceWatch::state() const
{
    return readOnly(d->state);
}

/*!
    Returns the devices listed in the device lists of all versions, the devices only using OMEMO 0
    first, each sorted by ID. A device using both versions is listed once with OMEMO 2 and its key
    of OMEMO 0 (QXmpp::Omemo::Device::omemo0Key) as soon as its key of OMEMO 2 is known. For the
    own JID, this device is not included.
*/
QBindable<QList<Device>> DeviceWatch::devices() const
{
    return readOnly(d->devices);
}

/*!
    Returns the versions with listed devices, also versions that are not enabled. It can be used to
    choose the version for a chat.
*/
QBindable<QList<Version>> DeviceWatch::supportedVersions() const
{
    return readOnly(d->supportedVersions);
}

/*!
    Returns the enabled versions with at least one device that messages would be encrypted for,
    i.e. with an accepted trust level (the default ones of QXmppSendStanzaParams) and still
    responding. A device whose key is not known yet is usable after the watch has fetched it.

    It tells whether a message to the JID can be encrypted. For a group chat, a message can be
    encrypted if a version is usable for any of its participants. Otherwise, sending fails with
    QXmpp::SendError::NoEncryptionRecipients. The message should not be sent unencrypted without
    asking the user: the server could hide the devices.

    It is computed from the stored data, so it is also available while being disconnected.
*/
QBindable<QList<Version>> DeviceWatch::usableVersions() const
{
    return readOnly(d->usableVersions);
}

/*!
    Returns an \c xmpp: URI with the keys of the JID that the user has authenticated or distrusted,
    e.g. to be shown as a QR code for authenticating them by scanning it with another device (see
    OmemoManager::authenticate()). For the own JID, the keys of this device are included.

    The keys of OMEMO 2 are contained in a trust message (\xep{0434}{Trust Messages}), the
    authenticated keys of OMEMO 0 as fingerprints in the format of Conversations
    (\c omemo-sid-<device ID>=<fingerprint>), which clients only supporting OMEMO 0 read. Without
    such keys, it contains only the JID.
*/
QBindable<QString> QXmpp::Omemo::DeviceWatch::authenticationUri() const
{
    return readOnly(d->authenticationUri);
}

/*!
    Returns a watch on the devices of \a jid listed in the device lists of all versions with their
    keys and trust levels, sorted by version and ID. This device is not included.

    The known devices are available without network access, also while being disconnected. While a
    copy of the watch exists, the device lists of all versions are requested once per login.
    Without presence subscription, i.e. without notifications about changed device lists, the
    device lists of the enabled versions are subscribed to explicitly. The subscriptions are kept
    until the next login, so the device lists are not requested again if \a jid is watched again
    in the same session. The bundles of the devices are fetched in advance, so the keys of the
    devices become known and the first message is encrypted without waiting for them. As
    recommended by \xepn{0384}, the sessions are only built right before sending, so the contact
    learns soon which of its pre keys has been used. With both versions enabled, only the key of
    OMEMO 0 is fetched for a device using OMEMO 2, since it gets messages only with OMEMO 2.

    The explicit subscriptions use the full JID of this client. The service of \a jid, and
    possibly \a jid itself, can therefore see the resource and that its devices have been watched,
    e.g. that its chat has been opened.

    A chat should keep a watch while it is open. A watch can also be used to show the keys of a
    contact, e.g. to authenticate them.

    If \a jid is null, the returned watch has no devices and its state is
    \l {QXmpp::Omemo::DeviceWatch::State}{DeviceWatch::State::Error}.
*/
DeviceWatch OmemoManager::watchDevices(const Jid &jid)
{
    return d->watch(jid.bare().toString());
}

/*!
    Returns the security policy deciding the trust level of new keys, the one of OMEMO 2 if it has
    been set differently per version via the trust manager.

    \sa setSecurityPolicy()
*/
QXmppTask<TrustSecurityPolicy> OmemoManager::securityPolicy()
{
    const auto encryption = OmemoManagerPrivate::trustNamespace(Version::Omemo2);
    // before the first setup, there is no trust data yet
    if ((co_await d->trustManager->ownKey(encryption).withContext(this)).isEmpty()) {
        co_return d->securityPolicy;
    }
    co_return co_await d->trustManager->securityPolicy(encryption).withContext(this);
}

/*!
    Sets the security policy deciding the trust level of new keys in both versions to
    \a securityPolicy. The default is QXmpp::Toakafa.

    The security policy is stored by the trust manager and kept after a restart and after resetting
    the own device. It can also be set before the first setup.

    The trust levels of known keys are not changed.

    The manager must have been added to the client.

    \sa QXmpp::TrustSecurityPolicy
*/
QXmppTask<void> OmemoManager::setSecurityPolicy(TrustSecurityPolicy securityPolicy)
{
    d->securityPolicy = securityPolicy;
    for (auto version : ALL_VERSIONS) {
        co_await d->trustManager->setSecurityPolicy(OmemoManagerPrivate::trustNamespace(version), securityPolicy).withContext(this);
    }
}

/*!
    Sets the trust level of the keys of \a devices to \a trustLevel, e.g. after the user has
    authenticated them. Devices with unknown keys are skipped.

    With the security policy TOAKAFA, authenticating keys distrusts the automatically trusted keys
    of their JIDs, see QXmpp::TrustSecurityPolicy.
*/
QXmppTask<void> OmemoManager::setTrustLevel(QList<Device> devices, QXmpp::TrustLevel trustLevel)
{
    for (auto version : ALL_VERSIONS) {
        QMultiHash<QString, QByteArray> keys;
        for (const auto &device : std::as_const(devices)) {
            if (device.version == version && !device.key.isEmpty()) {
                keys.insert(device.jid, device.key);
            }
        }
        if (!keys.isEmpty()) {
            co_await d->trustManager->setTrustLevel(OmemoManagerPrivate::trustNamespace(version), keys, trustLevel).withContext(this);
        }
    }
}

/*!
    Returns whether \a uri contains keys that can be authenticated via authenticate(), e.g.
    scanned from a QR code: keys of OMEMO 2 in a trust message (\xep{0434}{Trust Messages}) or of
    OMEMO 0 in the format of Conversations (\c omemo-sid-<device ID>=<fingerprint>).

    \sa QXmpp::Omemo::DeviceWatch::authenticationUri()
*/
bool OmemoManager::isAuthenticationUri(const QXmppUri &uri)
{
    return omemo2TrustMessage(uri) || !omemo0Keys(uri).isEmpty();
}

/*!
    Authenticates and distrusts the keys of the JID of \a uri as contained in it, e.g. after the
    user has scanned a QR code of another device (see
    QXmpp::Omemo::DeviceWatch::authenticationUri()). The JID should be checked before, e.g. whether
    it is the one of the chat whose keys are authenticated.

    The keys of OMEMO 2 are authenticated via \xep{0450}{Automatic Trust Management (ATM)} if the
    trust manager is a QXmppAtmManager, which sends trust messages to the devices with
    authenticated keys. Since trust messages exist only for OMEMO 2, the keys of OMEMO 0 are
    authenticated directly, together with the OMEMO 2 keys of the same devices.

    With the security policy TOAKAFA, the automatically trusted keys of the JID are distrusted in
    all versions, see QXmpp::TrustSecurityPolicy.

    \sa isAuthenticationUri()
*/
QXmppTask<void> OmemoManager::authenticate(const QXmppUri &uri)
{
    const auto jid = jidBare(uri.jid());
    const auto trustMessage = omemo2TrustMessage(uri);
    return d->authenticate(jid,
                           trustMessage ? keysFromHex(trustMessage->trustKeyIds) : QList<QByteArray>(),
                           trustMessage ? keysFromHex(trustMessage->distrustKeyIds) : QList<QByteArray>(),
                           omemo0Keys(uri));
}

/*!
    Authenticates the keys of \a jid with \a fingerprints, e.g. entered by the user after comparing
    them with the ones shown by the other device (see QXmpp::Omemo::Device::fingerprint).

    A fingerprint authenticates the keys of both versions of its device, also of a device that
    becomes known later. Keys of OMEMO 2 are accepted too, as shown by older clients. Keys are
    authenticated like by authenticate(const QXmppUri &).
*/
QXmppTask<void> OmemoManager::authenticate(Jid jid, QList<QByteArray> fingerprints)
{
    co_await d->loaded().withContext(this);
    const auto bareJid = jid.bare().toString();
    QList<QByteArray> omemo2Keys;
    QList<QByteArray> omemo0Keys;
    const auto omemo2Devices = d->versions.at(Version::Omemo2).devices.value(bareJid);
    // also keys of OMEMO 2
    for (const auto &fingerprintOrKey : std::as_const(fingerprints)) {
        bool isOmemo2Key = false;
        for (const auto &device : omemo2Devices) {
            if (device.key == fingerprintOrKey) {
                isOmemo2Key = true;
                omemo2Keys.append(device.key);
            } else if (!device.key.isEmpty() && d->fingerprint(Version::Omemo2, device.key) == fingerprintOrKey) {
                omemo2Keys.append(device.key);
            }
        }
        if (!isOmemo2Key) {
            omemo0Keys.append(OMEMO_0_KEY_TYPE + fingerprintOrKey);
        }
    }
    co_await d->authenticate(bareJid, omemo2Keys, {}, omemo0Keys).withContext(this);
}

/*!
    Replaces the sessions with the devices of \a jid by new ones, e.g. if messages from them can not
    be decrypted anymore after restoring a backup. \xepn{0384} requires offering this to the user,
    e.g. per chat.

    For each device with a session, a new session is built and an empty message is sent, so the
    device uses it too. Keys and trust levels are kept.

    Devices that have not answered an earlier replacement yet are skipped, since another session
    would not change anything. Returns the number of replaced sessions, 0 e.g. while waiting for
    answers or while not logged in.
*/
QXmppTask<int> OmemoManager::replaceSessions(Jid jid)
{
    co_await d->loaded().withContext(this);
    if (!d->isSetUp || !d->isLoggedIn) {
        co_return 0;
    }
    const auto bareJid = jid.bare().toString();
    QList<DeviceAddress> devices;
    for (auto version : d->enabledVersions.value()) {
        auto &state = d->versions.at(version);
        const auto addresses = state.keys.sessions.keys();
        for (const auto &address : addresses) {
            if (address.jid != bareJid || (state.replacedSessions.contains(address) && state.sessions->isKeyExchangeUnanswered(address))) {
                continue;
            }
            state.sessions->deleteSession(address);
            state.replacedSessions.insert(address);
            state.heartbeatRatchetKeys.remove(address);
            // possibly unresponsive because of the broken session
            if (auto *device = d->storedDevice(version, bareJid, address.deviceId)) {
                device->unrespondedSentStanzasCount = 0;
                device->unrespondedReceivedStanzasCount = 0;
                d->storage->addDevice(*device);
            }
            devices.append({ version, bareJid, address.deviceId });
        }
    }

    const auto prepared = co_await d->prepareSessions(devices, DEFAULT_ACCEPTED_TRUST_LEVELS | TrustLevel::AutomaticallyDistrusted | TrustLevel::ManuallyDistrusted).withContext(this);
    int replaced = 0;
    for (const auto &[address, session] : prepared) {
        if (session.skipReason) {
            warning(u"Could not replace the OMEMO session with %1 (device %2)"_s.arg(address.jid, QString::number(address.deviceId)));
        } else {
            d->sendEmptyMessage(address.version, address.jid, address.deviceId);
            replaced++;
        }
    }
    d->updateWatch(bareJid);
    co_return replaced;
}

/*!
    Removes the devices of \a contactJid, their sessions and the trust levels of their keys. This
    should be called after removing a contact. The own JID must not be passed, see resetAll().

    If the presence subscription of the contact persists, its devices are added again on the next
    device list notification.
*/
QXmppTask<void> OmemoManager::removeContactDevices(Jid contactJid)
{
    const auto jid = contactJid.bare().toString();
    if (jid == d->ownJid()) {
        warning(u"The own devices cannot be removed as a contact's devices"_s);
        co_return;
    }

    for (auto version : ALL_VERSIONS) {
        auto &state = d->versions.at(version);
        state.devices.remove(jid);
        state.keys.sessions.removeIf([&](decltype(state.keys.sessions)::iterator it) { return it.key().jid == jid; });
        state.pendingSessionBuilds.removeIf([&](const Address &address) { return address.jid == jid; });
        state.heartbeatRatchetKeys.removeIf([&](decltype(state.heartbeatRatchetKeys)::iterator it) { return it.key().jid == jid; });
        state.bundles.removeIf([&](decltype(state.bundles)::iterator it) { return it.key().jid == jid; });
        state.replacedSessions.removeIf([&](const Address &address) { return address.jid == jid; });
        state.refreshedDeviceLists.remove(jid);
        state.receivedDeviceLists.remove(jid);
    }
    // requested again if watched again
    d->requestResults.remove(jid);

    co_await d->storage->removeDevices(jid).withContext(this);
    for (auto version : ALL_VERSIONS) {
        co_await d->trustManager->removeKeys(OmemoManagerPrivate::trustNamespace(version), jid).withContext(this);
    }
    d->updateWatch(jid);
}

/*!
    Removes this device from the own device lists and its bundles from the server, and resets its
    local data like resetOwnDeviceLocally(). The data is only reset if the server data has been
    removed. The user must be logged in.

    Call this when the account is removed from this device. A new device is created on the next
    login.
*/
QXmppTask<Result<>> OmemoManager::resetOwnDevice()
{
    co_await d->loaded().withContext(this);
    if (!d->isSetUp) {
        co_return Success();
    }

    // The own device list notifications would add this device again.
    d->isSetUp = false;
    const auto ownId = d->device.deviceId;
    const auto versions = d->enabledVersions.value();
    for (auto version : versions) {
        auto result = co_await d->unpublishOwnDevice(version).withContext(this);
        if (!std::holds_alternative<QXmppError>(result)) {
            // also if this device was not listed
            result = co_await d->pubSubClient(version).deleteBundle(ownId).withContext(this);
        }
        if (auto *error = std::get_if<QXmppError>(&result)) {
            d->isSetUp = true;
            co_return std::move(*error);
        }
    }

    co_await resetOwnDeviceLocally();
    co_return Success();
}

/*!
    Resets the OMEMO data of this device and the trust data of OMEMO without changing the data on
    the server. Use this after the account has been removed from the server.
*/
QXmppTask<void> OmemoManager::resetOwnDeviceLocally()
{
    for (auto version : ALL_VERSIONS) {
        auto &state = d->versions.at(version);
        state.keys = {};
        state.devices.clear();
        state.refreshedDeviceLists.clear();
        state.receivedDeviceLists.clear();
        state.pendingSessionBuilds.clear();
        state.heartbeatRatchetKeys.clear();
        state.bundles.clear();
        state.replacedSessions.clear();
    }
    d->bundlePublications.clear();
    d->requestResults.clear();
    d->isSetUp = false;
    d->device = {};
    d->ownDeviceId = 0;
    d->ownKey = QByteArray();
    d->state = State::NotSetUp;

    co_await d->storage->resetAll().withContext(this);
    // may have been set in an earlier session
    d->securityPolicy = co_await securityPolicy().withContext(this);
    for (auto version : ALL_VERSIONS) {
        co_await d->trustManager->resetAll(OmemoManagerPrivate::trustNamespace(version)).withContext(this);
    }
    d->updateWatches();
}

/*!
    Deletes the device lists and bundles of all own devices of the enabled versions from the server
    and resets the data of this device like resetOwnDeviceLocally(). The other own devices publish
    their data again when they are notified about it or on their next login. The user must be
    logged in.

    Use this only if the OMEMO setup of the account cannot be recovered otherwise.
*/
QXmppTask<Result<>> OmemoManager::resetAll()
{
    co_await d->loaded().withContext(this);
    const auto wasSetUp = std::exchange(d->isSetUp, false);
    const auto versions = d->enabledVersions.value();
    for (auto version : versions) {
        const auto client = d->pubSubClient(version);
        auto list = co_await client.requestDeviceList(d->ownJid()).withContext(this);
        if (auto *error = std::get_if<QXmppError>(&list)) {
            d->isSetUp = wasSetUp;
            co_return std::move(*error);
        }

        QList<uint32_t> ids;
        if (d->device.deviceId) {
            ids.append(d->device.deviceId);
        }
        ids += d->versions.at(version).devices.value(d->ownJid()).keys();
        for (const auto &entry : std::get<QList<DeviceList::Entry>>(list)) {
            ids.append(entry.id);
        }
        std::ranges::sort(ids);
        ids.erase(std::ranges::unique(ids).begin(), ids.end());

        auto result = co_await client.deleteAll(ids).withContext(this);
        if (auto *error = std::get_if<QXmppError>(&result)) {
            d->isSetUp = wasSetUp;
            co_return std::move(*error);
        }
    }

    co_await resetOwnDeviceLocally();
    co_return Success();
}

void OmemoManager::onRegistered(QXmppClient *client)
{
    d->pubSub = client->findExtension<QXmppPubSubManager>();
    if (!d->pubSub) {
        qFatal("QXmppPubSubManager is not available, it must be added to the client before QXmpp::OmemoManager");
    }
    d->trustManager = client->findExtension<QXmppTrustManager>();
    if (!d->trustManager) {
        qFatal("QXmppTrustManager is not available, it must be added to the client before QXmpp::OmemoManager");
    }

    d->roster = client->findExtension<QXmppRosterManager>();

    connect(d->trustManager, &QXmppTrustManager::trustLevelsChanged, this, [this](const QHash<QString, QMultiHash<QString, QByteArray>> &modifiedKeys) {
        d->handleTrustLevelChanges(modifiedKeys);
        QSet<QString> jids;
        for (auto version : ALL_VERSIONS) {
            if (auto it = modifiedKeys.find(OmemoManagerPrivate::trustNamespace(version)); it != modifiedKeys.end()) {
                for (auto keyIt = it->keyBegin(); keyIt != it->keyEnd(); ++keyIt) {
                    jids.insert(*keyIt);
                }
            }
        }
        for (const auto &jid : std::as_const(jids)) {
            d->updateWatch(jid);
        }
    });

    // A resumed stream continues the session, SessionStarted is only run for new sessions.
    connect(client, &QXmppClient::connected, this, [this] {
        if (!std::exchange(d->isLoggedIn, true)) {
            d->resume();
            d->scheduleSignedPreKeyRotation();
        }
    });
    connect(client, &QXmppClient::disconnected, this, [this] {
        d->isLoggedIn = false;
        d->signedPreKeyTimer.stop();
        d->disconnected();
    });

    if (!std::exchange(d->isLoadStarted, true)) {
        d->load();
    }
}

void OmemoManager::onUnregistered(QXmppClient *client)
{
    disconnect(client, nullptr, this, nullptr);
    disconnect(d->trustManager, nullptr, this, nullptr);
}

HookResult OmemoManager::handlePubSubEvent(const QDomElement &element, const Jid &service, const QString &node)
{
    const auto version = node == ns_omemo_devicelist ? Version::Omemo0 : Version::Omemo2;
    const auto jid = service.bare().toString();
    // The own device list is only handled with an own device.
    if (!d->isEnabled(version) || (jid == d->ownJid() && !d->isSetUp)) {
        return HookResult::Stop;
    }

    QXmppPubSubEvent<Pep::DeviceListItem> event;
    event.parse(element);

    switch (event.eventType()) {
    case QXmppPubSubEventBase::Delete:
    case QXmppPubSubEventBase::Purge:
    case QXmppPubSubEventBase::Retract:
        d->clearDeviceList(version, jid);
        break;
    case QXmppPubSubEventBase::Items:
        if (const auto items = event.items(); !items.isEmpty()) {
            if (const auto &item = Pep::currentItem(items); item.version == version) {
                d->applyReceivedDeviceList(version, jid, item.devices);
            }
        }
        break;
    default:
        break;
    }
    return HookResult::Stop;
}

}  // namespace QXmpp
