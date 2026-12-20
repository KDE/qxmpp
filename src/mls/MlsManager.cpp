// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppClient.h"
#include "QXmppConstants_p.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppE2eeProvider.h"
#include "QXmppJid_p.h"
#include "QXmppMlsManager.h"
#include "QXmppPubSubManager.h"
#include "QXmppPubSubNodeConfig.h"
#include "QXmppPubSubPublishOptions.h"
#include "QXmppSceEnvelope_p.h"
#include "QXmppUtils.h"
#include "QXmppXmlRegistry.h"

#include "MlsElements.h"
#include "MlsGroup.h"
#include "StringLiterals.h"

#include <hpke/random.h>
#include <map>
#include <unordered_map>

#include <QDomDocument>
#include <QXmlStreamWriter>

using namespace QXmpp;
using namespace QXmpp::Private;
using namespace QXmpp::Mls::Private;

namespace QXmpp {

// The own leaf is updated with a commit after this number of sent messages without one.
constexpr int UPDATE_INTERVAL = 50;
constexpr size_t GROUP_ID_SIZE = 16;

struct Device {
    QString id;
    mls::KeyPackage keyPackage;
};

// The MLS groups of a 1:1 chat. Both sides may create a group at the same time, the one with the
// lowest ID is used for sending.
struct Conversation {
    std::map<QByteArray, Group> groups;
    int messagesSinceUpdate = 0;

    Group *activeGroup()
    {
        const auto it = std::ranges::find_if(groups, [](const auto &entry) { return entry.second.isMember(); });
        return it != groups.end() ? &it->second : nullptr;
    }
};

class MlsManagerPrivate
{
public:
    MlsManagerPrivate(MlsManager *q, mls::CipherSuite suite) : q(q), suite(suite) { }

    QString ownJid() const { return q->client()->configuration().jidBare(); }
    QXmppPubSubManager *pubSub() const { return q->client()->findExtension<QXmppPubSubManager>(); }

    QXmppTask<void> setUp();
    QXmppTask<Result<std::vector<Device>>> requestDevices(QString jid);
    QXmppTask<E2ee::EncryptResult> encryptMessage(E2ee::EncryptRequest request);
    QXmppTask<E2ee::DecryptResult> decryptMessage(E2ee::DecryptRequest request);
    Result<Success> joinGroup(Conversation &conversation, const Mls::Private::Element &element, const QString &peerJid);

    MlsManager *q;
    mls::CipherSuite suite;
    std::optional<Identity> identity;
    // validated devices by bare JID, removed on changes
    std::unordered_map<QString, std::vector<Device>> devices;
    // by bare JID of the chat partner
    std::unordered_map<QString, Conversation> conversations;
};

static mls::CipherSuite toMlsSuite(Mls::CipherSuite suite)
{
    switch (suite) {
    case Mls::CipherSuite::X25519:
        return mls::CipherSuite::ID::X25519_AES128GCM_SHA256_Ed25519;
    case Mls::CipherSuite::MlKem768X25519:
        return mls::CipherSuite::ID::MLKEM768X25519_AES256GCM_SHA384_Ed25519;
    }
    Q_UNREACHABLE();
}

static bool isStanzaError(const QXmppError &error, QXmppStanza::Error::Condition condition)
{
    const auto stanzaError = error.value<QXmppStanza::Error>();
    return stanzaError && stanzaError->condition() == condition;
}

static QByteArray createSceEnvelope(const QString &from, const QString &to, const QXmppMessage &message)
{
    // MLS pads the application message, so there is no <rpad/>.
    QByteArray xml;
    QXmlStreamWriter writer(&xml);
    QXmppSceEnvelopeWriter envelope(writer);
    envelope.start();
    envelope.writeTimestamp(QDateTime::currentDateTimeUtc());
    envelope.writeTo(to);
    envelope.writeFrom(from);
    envelope.writeContent([&] { message.serializeExtensions(&writer, SceSensitive, staticString(ns_client)); });
    envelope.end();
    return xml;
}

static QDomElement parseSceEnvelope(const QByteArray &xml)
{
    QDomDocument document;
    if (!document.setContent(xml, QDomDocument::ParseOption::UseNamespaceProcessing)) {
        return {};
    }
    auto envelope = document.documentElement();
    return envelope.tagName() == u"envelope" && envelope.namespaceURI() == ns_sce ? envelope : QDomElement();
}

// Generates the keys of this device on the first login and publishes its key package.
QXmppTask<void> MlsManagerPrivate::setUp()
{
    if (!identity) {
        identity = Identity::generate(suite, ownJid());
    }
    // Notifications may have been missed while being offline.
    devices.clear();

    DeviceItem item;
    item.setId(identity->deviceId());
    item.keyPackage = serializeKeyPackage(identity->keyPackage);

    QXmppPubSubPublishOptions options;
    options.setAccessModel(QXmppPubSubPublishOptions::Open);
    options.setMaxItems(QXmppPubSubNodeConfig::Max());

    auto *pubSub = this->pubSub();
    auto result = co_await pubSub->publishOwnPepItem(ns_mls_devices.toString(), item, options).withContext(q);
    if (auto *error = std::get_if<QXmppError>(&result); error && isStanzaError(*error, QXmppStanza::Error::Conflict)) {
        // The node exists with another configuration.
        QXmppPubSubNodeConfig config;
        config.setAccessModel(QXmppPubSubNodeConfig::Open);
        config.setMaxItems(QXmppPubSubNodeConfig::Max());
        co_await pubSub->configureOwnPepNode(ns_mls_devices.toString(), config).withContext(q);
        result = co_await pubSub->publishOwnPepItem(ns_mls_devices.toString(), item, options).withContext(q);
    }
    if (auto *error = std::get_if<QXmppError>(&result)) {
        Q_EMIT q->errorOccurred(*error);
    }
}

// The devices of the JID with valid key packages.
QXmppTask<Result<std::vector<Device>>> MlsManagerPrivate::requestDevices(QString jid)
{
    if (const auto it = devices.find(jid); it != devices.end()) {
        co_return it->second;
    }

    auto result = co_await pubSub()->requestItems<DeviceItem>(jid, ns_mls_devices.toString()).withContext(q);
    std::vector<Device> found;
    if (auto *error = std::get_if<QXmppError>(&result)) {
        if (!isStanzaError(*error, QXmppStanza::Error::ItemNotFound)) {
            co_return std::move(*error);
        }
    } else {
        for (const auto &item : std::get<QXmppPubSubManager::Items<DeviceItem>>(result).items) {
            auto keyPackage = parseKeyPackage(item.keyPackage);
            // The key package must belong to the JID publishing it and to the device ID of the
            // item, so a device can not be published twice.
            if (!keyPackage || !keyPackage->verify() || keyPackage->cipher_suite != suite ||
                credentialJid(keyPackage->leaf_node.credential) != jid || deviceId(keyPackage->leaf_node) != item.id()) {
                q->warning(u"Ignoring invalid MLS key package of %1 (%2)"_s.arg(jid, item.id()));
                continue;
            }
            found.push_back(Device { item.id(), std::move(*keyPackage) });
        }
    }
    devices[jid] = found;
    co_return found;
}

// Joins the group of the Welcome if it is for this device. The commit sent with the Welcome
// identifies its branch: a device added in several branches at once, e.g. by concurrent commits,
// joins all of them and continues in the winning one like the other devices.
Result<Success> MlsManagerPrivate::joinGroup(Conversation &conversation, const Mls::Private::Element &element, const QString &peerJid)
{
    QByteArray commitHash;
    if (!element.commits.isEmpty()) {
        if (const auto commit = parseMessage(element.commits.constLast())) {
            commitHash = Group::commitHash(*commit);
        }
    }
    const auto message = parseMessage(element.welcome);
    const auto *welcome = message ? var::get_if<mls::Welcome>(&message->message) : nullptr;
    if (!welcome) {
        return QXmppError { u"Invalid MLS Welcome"_s, {} };
    }
    auto joined = Group::join(*identity, *welcome, commitHash);
    if (auto *error = std::get_if<QXmppError>(&joined)) {
        return std::move(*error);
    }
    auto &group = std::get<std::optional<Group>>(joined);
    if (!group) {
        return Success();
    }

    // Only the devices of both chat partners may be members.
    const auto members = group->members();
    const auto ownJid = this->ownJid();
    if (!std::ranges::all_of(members, [&](const Member &member) {
            const auto jid = credentialJid(member.leaf.credential);
            return jid == ownJid || jid == peerJid;
        })) {
        return QXmppError { u"The MLS group contains devices of other JIDs"_s, {} };
    }

    const auto id = toByteArray(group->id());
    const auto existing = conversation.groups.find(id);
    if (existing == conversation.groups.end()) {
        conversation.groups.emplace(id, std::move(*group));
    } else if (!commitHash.isEmpty()) {
        existing->second.merge(std::move(*group));
    } else if (!existing->second.isMember()) {
        // added again after having been removed
        existing->second = std::move(*group);
    }
    return Success();
}

QXmppTask<E2ee::EncryptResult> MlsManagerPrivate::encryptMessage(E2ee::EncryptRequest request)
{
    if (!identity) {
        co_return QXmppError { u"MLS is not set up"_s, SendError::EncryptionError };
    }
    if (request.recipientJids().size() != 1) {
        co_return QXmppError { u"MLS is only supported in 1:1 chats"_s, SendError::EncryptionError };
    }
    const auto peerJid = request.recipientJids().constFirst().bare().toString();
    const auto ownJid = this->ownJid();

    auto ownDevices = co_await requestDevices(ownJid);
    if (auto *error = std::get_if<QXmppError>(&ownDevices)) {
        co_return QXmppError { error->description, SendError::EncryptionError };
    }
    auto peerDevices = co_await requestDevices(peerJid);
    if (auto *error = std::get_if<QXmppError>(&peerDevices)) {
        co_return QXmppError { error->description, SendError::EncryptionError };
    }
    if (std::get<std::vector<Device>>(peerDevices).empty()) {
        co_return QXmppError { u"%1 has no MLS devices"_s.arg(peerJid), SendError::EncryptionError };
    }

    // No suspension point from here on: the group is not changed meanwhile by other messages.
    auto &conversation = conversations[peerJid];
    auto *group = conversation.activeGroup();
    if (!group) {
        const auto id = mls::hpke::random_bytes(GROUP_ID_SIZE);
        group = &conversation.groups.emplace(toByteArray(id), Group::create(*identity, id)).first->second;
    }

    // the wanted members: all devices of both JIDs
    std::vector<Device> wanted;
    const auto ownId = identity->deviceId();
    for (auto &device : std::get<std::vector<Device>>(ownDevices)) {
        if (device.id != ownId) {
            wanted.push_back(std::move(device));
        }
    }
    std::ranges::move(std::get<std::vector<Device>>(peerDevices), std::back_inserter(wanted));

    const auto members = group->members();
    const auto isMember = [&](const Device &device) {
        return std::ranges::any_of(members, [&](const Member &member) {
            return deviceId(member.leaf) == device.id && credentialJid(member.leaf.credential) == credentialJid(device.keyPackage.leaf_node.credential);
        });
    };
    const auto isWanted = [&](const Member &member) {
        return std::ranges::any_of(wanted, [&](const Device &device) {
            return deviceId(member.leaf) == device.id && credentialJid(member.leaf.credential) == credentialJid(device.keyPackage.leaf_node.credential);
        });
    };

    std::vector<mls::KeyPackage> adds;
    for (const auto &device : wanted) {
        if (!isMember(device)) {
            adds.push_back(device.keyPackage);
        }
    }
    std::vector<mls::LeafIndex> removes;
    for (const auto &member : members) {
        if (member.index != group->state().index() && !isWanted(member)) {
            removes.push_back(member.index);
        }
    }

    Mls::Private::Element element;
    element.groupId = toByteArray(group->id());
    if (!adds.empty() || !removes.empty() || conversation.messagesSinceUpdate >= UPDATE_INTERVAL) {
        auto commit = group->commit(adds, removes);
        if (auto *error = std::get_if<QXmppError>(&commit)) {
            co_return QXmppError { error->description, SendError::EncryptionError };
        }
        auto &result = std::get<Group::Commit>(commit);
        if (result.hasRecipients) {
            element.commits.append(serialize(result.message));
        }
        if (result.welcome) {
            element.welcome = serialize(mls::MLSMessage(std::move(*result.welcome)));
        }
        conversation.messagesSinceUpdate = 0;
    }

    element.payload = serialize(group->protect(createSceEnvelope(ownJid, peerJid, request.message())));
    conversation.messagesSinceUpdate++;

    Xml::Extensions elements;
    elements.add(std::move(element));
    E2ee::Encrypted encrypted;
    encrypted.setElements(std::move(elements));
    co_return encrypted;
}

QXmppTask<E2ee::DecryptResult> MlsManagerPrivate::decryptMessage(E2ee::DecryptRequest request)
{
    const auto element = request.message().extensions().get<Mls::Private::Element>();
    if (!element) {
        return makeReadyTask<E2ee::DecryptResult>(QXmppError { u"The message contains no MLS element"_s, {} });
    }
    if (!identity) {
        return makeReadyTask<E2ee::DecryptResult>(QXmppError { u"MLS is not set up"_s, {} });
    }

    const auto senderJid = request.senderJid().bare().toString();
    const auto ownJid = this->ownJid();
    // a message sent by another own device to the chat partner, e.g. a carbon copy
    const auto peerJid = senderJid == ownJid ? jidBare(request.message().to()) : senderJid;
    auto &conversation = conversations[peerJid];

    if (!element->welcome.isEmpty()) {
        if (auto result = joinGroup(conversation, *element, peerJid); std::holds_alternative<QXmppError>(result)) {
            q->warning(u"Could not join MLS group of %1: %2"_s.arg(peerJid, std::get<QXmppError>(result).description));
        }
    }

    const auto groupIt = conversation.groups.find(element->groupId);
    if (groupIt == conversation.groups.end()) {
        return makeReadyTask<E2ee::DecryptResult>(QXmppError { u"This device is no member of the MLS group"_s, {} });
    }
    auto &group = groupIt->second;

    // Commits that can not be applied are skipped, the payload may be decryptable anyway.
    for (const auto &data : element->commits) {
        const auto commit = parseMessage(data);
        if (!commit) {
            q->warning(u"Invalid MLS commit from %1"_s.arg(senderJid));
            continue;
        }
        const auto result = group.handleCommit(*commit);
        if (const auto *error = std::get_if<QXmppError>(&result)) {
            q->warning(u"Could not apply MLS commit from %1: %2"_s.arg(senderJid, error->description));
        } else if (std::get<Group::CommitHandling>(result) == Group::CommitHandling::UnknownEpoch) {
            q->warning(u"MLS commit from %1 for an unknown epoch"_s.arg(senderJid));
        }
    }

    if (element->payload.isEmpty()) {
        // only for the encryption, e.g. a Welcome
        return makeReadyTask<E2ee::DecryptResult>(E2ee::Decrypted());
    }
    const auto payload = parseMessage(element->payload);
    if (!payload) {
        return makeReadyTask<E2ee::DecryptResult>(QXmppError { u"Invalid MLS payload"_s, {} });
    }
    auto decrypted = group.unprotect(*payload);
    if (auto *error = std::get_if<QXmppError>(&decrypted)) {
        return makeReadyTask<E2ee::DecryptResult>(std::move(*error));
    }
    const auto &message = std::get<Group::Decrypted>(decrypted);
    if (message.sentByThisDevice) {
        return makeReadyTask<E2ee::DecryptResult>(E2ee::NoEnvelope { .sentByThisDevice = true });
    }
    // The credential is the identity in the group, the stanza sender is not authenticated.
    if (credentialJid(message.sender.credential) != senderJid) {
        return makeReadyTask<E2ee::DecryptResult>(QXmppError { u"The MLS message has not been sent by %1"_s.arg(senderJid), {} });
    }

    auto envelope = parseSceEnvelope(message.plaintext);
    if (envelope.isNull()) {
        return makeReadyTask<E2ee::DecryptResult>(QXmppError { u"The decrypted payload is no SCE envelope"_s, {} });
    }
    QXmppSceEnvelopeReader reader(std::move(envelope));

    QXmppE2eeMetadata metadata;
    metadata.setEncryptionNamespace(Mls::Encryption.toString());
    metadata.setSenderKey(toByteArray(message.sender.signature_key.data));
    metadata.setSceTimestamp(reader.timestamp());

    E2ee::Decrypted result;
    result.setContent(reader.contentElement());
    result.setMetadata(metadata);
    auto sceFrom = jidOrNull(reader.from());
    auto sceTo = jidOrNull(reader.to());
    if ((!reader.from().isEmpty() && sceFrom.isNull()) || (!reader.to().isEmpty() && sceTo.isNull())) {
        return makeReadyTask<E2ee::DecryptResult>(QXmppError { u"The SCE envelope contains an invalid JID"_s, {} });
    }
    result.setSceFrom(std::move(sceFrom));
    result.setSceTo(std::move(sceTo));
    return makeReadyTask<E2ee::DecryptResult>(std::move(result));
}

/*!
    \class QXmpp::MlsManager
    \inmodule QXmpp
    \inheaderfile QXmppMlsManager.h

    \brief Experimental end-to-end encryption of 1:1 chats with Messaging Layer Security
    (\l{https://www.rfc-editor.org/rfc/rfc9420}{RFC 9420}).

    Each device publishes one key package via PEP. The groups of a chat contain all devices of
    both JIDs; commits and Welcomes are sent together with the messages. There is no server
    ordering the commits: concurrent commits are resolved by every device in the same way, the
    commit with the lowest hash wins.

    This is a draft. The protocol is not specified in a XEP, the state is only kept in memory and
    group chats are not supported.

    \since QXmpp 1.18
*/

/*!
    Constructs a manager using \a cipherSuite for new groups and the own key package.
*/
MlsManager::MlsManager(Mls::CipherSuite cipherSuite)
    : d(std::make_unique<MlsManagerPrivate>(this, toMlsSuite(cipherSuite)))
{
    [[maybe_unused]]
    static const bool registered = [] {
        Xml::Registry::registerEncryptedContainer<Mls::Private::Element>(Xml::Scope::Message);
        return true;
    }();

    hooks().add<PubSub::EventReceived>(ns_mls_devices, this, &MlsManager::handlePubSubEvent);
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << ns_mls_devices + u"+notify";
    });
    hooks().add<Connection::SessionStarted>([this] {
        d->setUp();
    });
    E2ee::Providers(hooks()).add(E2ee::Provider {
        .encryption = Mls::Encryption,
        .decryptMessage = [this](E2ee::DecryptRequest request) { return d->decryptMessage(std::move(request)); },
        .encryptMessage = [this](E2ee::EncryptRequest request) { return d->encryptMessage(std::move(request)); },
    });
}

MlsManager::~MlsManager() = default;

/*!
    Returns the ID of this device, empty before the first login.
*/
QString MlsManager::ownDeviceId() const
{
    return d->identity ? d->identity->deviceId() : QString();
}

/*!
    Returns the signature key of this device, empty before the first login. It is used as the
    sender key of received messages, see QXmppE2eeMetadata::senderKey().
*/
QByteArray MlsManager::ownSignatureKey() const
{
    return d->identity ? toByteArray(d->identity->keyPackage.leaf_node.signature_key.data) : QByteArray();
}

/*!
    \fn QXmpp::MlsManager::errorOccurred(const QXmppError &error)

    Emitted when publishing the own key package failed with \a error.
*/

HookResult MlsManager::handlePubSubEvent(const QDomElement &, const Jid &service, const QString &)
{
    // The device list is requested again when needed.
    d->devices.erase(service.bare().toString());
    return HookResult::Stop;
}

}  // namespace QXmpp
