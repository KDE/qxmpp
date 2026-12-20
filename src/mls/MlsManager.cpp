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

#include <array>
#include <hpke/random.h>
#include <map>
#include <unordered_map>

#include <QCryptographicHash>
#include <QDomDocument>
#include <QXmlStreamWriter>

using namespace QXmpp;
using namespace QXmpp::Private;
using namespace QXmpp::Mls::Private;

namespace QXmpp {

// The own leaf is updated with a commit after this number of sent messages without one.
constexpr int UPDATE_INTERVAL = 50;
constexpr size_t GROUP_ID_SIZE = 16;
// Encoded size of the MLS messages contained in one stanza. Servers only need to accept stanzas
// of 10000 bytes (RFC 6120, section 13.12), on every connection on the way: the own c2s, s2s and
// the c2s connections of the recipients. The rest is left for the other elements of the message.
constexpr qsizetype MAX_INLINE_SIZE = 7000;
// Size of a part of a larger MLS message, 6936 bytes in Base64.
constexpr qsizetype PART_SIZE = 5200;
// Algorithms of the hashes referencing parts (XEP-0300). Receivers use the strongest they support.
constexpr std::array PART_HASH_ALGORITHMS = { HashAlgorithm::Sha256 };
// Number of large MLS messages whose received parts are kept per conversation.
constexpr size_t MAX_STORED_PART_SETS = 32;

struct Device {
    QString id;
    mls::KeyPackage keyPackage;
};

// The MLS groups of a 1:1 chat or a MUC room. Several devices may create a group at the same
// time, the one with the lowest ID is used for sending.
struct Conversation {
    std::map<QByteArray, Group> groups;
    int messagesSinceUpdate = 0;
    // received parts of large MLS messages by the strongest hash and index, oldest set first
    std::vector<std::pair<QXmppHash, std::map<quint32, QByteArray>>> parts;

    auto findParts(const QXmppHash &hash)
    {
        return std::ranges::find_if(parts, [&](const auto &entry) {
            return entry.first.algorithm() == hash.algorithm() && entry.first.hash() == hash.hash();
        });
    }

    void addPart(const Part &part)
    {
        const auto hash = strongestHash(part.hashes);
        if (!hash) {
            return;
        }
        auto it = findParts(*hash);
        if (it == parts.end()) {
            if (parts.size() >= MAX_STORED_PART_SETS) {
                parts.erase(parts.begin());
            }
            it = parts.insert(parts.end(), { *hash, {} });
        }
        it->second[part.index] = part.content;
    }

    // The content of the data, assembled from the received parts if it has been sent in parts.
    std::optional<QByteArray> resolve(const Data &data)
    {
        if (!data.isReference()) {
            return data.content;
        }
        const auto hash = strongestHash(data.hashes);
        if (!hash) {
            return {};
        }
        const auto it = findParts(*hash);
        if (it == parts.end() || it->second.size() != data.parts || it->second.rbegin()->first != data.parts - 1) {
            return {};
        }
        QByteArray content;
        for (const auto &[_, part] : it->second) {
            content += part;
        }
        if (!matches(*hash, content)) {
            return {};
        }
        return content;
    }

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
    Result<Success> joinGroup(Conversation &conversation, const QByteArray &welcome, const std::optional<QByteArray> &lastCommit, const QList<QString> &allowedJids);
    void sendInParts(const QString &to, bool groupChat, const QByteArray &groupId, Data &data);

    MlsManager *q;
    mls::CipherSuite suite;
    std::optional<Identity> identity;
    // validated devices by bare JID, removed on changes
    std::unordered_map<QString, std::vector<Device>> devices;
    // by bare JID of the chat partner or the room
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

// A message with a part of a large MLS message. It is sent directly, not via the message
// pipeline, so it is written to the stream before the message referencing it, which is still
// being encrypted.
class PartMessage : public QXmppStanza
{
public:
    PartMessage(const QString &to, bool groupChat, Mls::Private::Element element)
        : QXmppStanza({}, to), m_groupChat(groupChat), m_element(std::move(element))
    {
        setId(QXmppUtils::generateStanzaUuid());
    }

    void parse(const QDomElement &) override { }
    void toXml(QXmlStreamWriter *writer) const override
    {
        writer->writeStartElement(u"message"_s);
        writer->writeAttribute(u"id"_s, id());
        writer->writeAttribute(u"to"_s, to());
        writer->writeAttribute(u"type"_s, m_groupChat ? u"groupchat"_s : u"chat"_s);
        m_element.toXml(writer);
        // also archived and copied without body
        writer->writeStartElement(u"store"_s);
        writer->writeDefaultNamespace(ns_message_processing_hints.toString());
        writer->writeEndElement();
        writer->writeEndElement();
    }

private:
    bool m_groupChat;
    Mls::Private::Element m_element;
};

// Sends the content of the data in parts and replaces it by a reference to them.
void MlsManagerPrivate::sendInParts(const QString &to, bool groupChat, const QByteArray &groupId, Data &data)
{
    QList<QXmppHash> hashes;
    for (const auto algorithm : PART_HASH_ALGORITHMS) {
        hashes.append(calculateHash(algorithm, data.content));
    }
    const auto count = quint32((data.content.size() + PART_SIZE - 1) / PART_SIZE);
    for (quint32 index = 0; index < count; index++) {
        Mls::Private::Element element;
        element.groupId = groupId;
        element.part = Part { hashes, index, data.content.mid(index * PART_SIZE, PART_SIZE) };
        q->client()->send(PartMessage(to, groupChat, std::move(element)));
    }
    data = Data::reference(std::move(hashes), count);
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
// joins all of them and continues in the winning one like the other devices. allowedJids are the
// JIDs whose devices may be members, empty if not checked.
Result<Success> MlsManagerPrivate::joinGroup(Conversation &conversation, const QByteArray &welcomeData, const std::optional<QByteArray> &lastCommit, const QList<QString> &allowedJids)
{
    const auto message = parseMessage(welcomeData);
    const auto *welcome = message ? var::get_if<mls::Welcome>(&message->message) : nullptr;
    if (!welcome) {
        return QXmppError { u"Invalid MLS Welcome"_s, {} };
    }
    QByteArray commitHash;
    if (lastCommit) {
        if (const auto commit = parseMessage(*lastCommit)) {
            commitHash = Group::commitHash(welcome->cipher_suite, *commit);
        }
    }
    auto joined = Group::join(*identity, *welcome, commitHash);
    if (auto *error = std::get_if<QXmppError>(&joined)) {
        return std::move(*error);
    }
    auto &group = std::get<std::optional<Group>>(joined);
    if (!group) {
        return Success();
    }

    if (!allowedJids.isEmpty()) {
        const auto members = group->members();
        if (!std::ranges::all_of(members, [&](const Member &member) { return allowedJids.contains(credentialJid(member.leaf.credential)); })) {
            return QXmppError { u"The MLS group contains devices of other JIDs"_s, {} };
        }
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
    // In a MUC room, the group contains the devices of all members (see the ResolveRecipients
    // hook), the room is the delivery service.
    const bool groupChat = request.message().type() == QXmppMessage::GroupChat;
    const auto conversationJid = groupChat ? jidBare(request.message().to()) : request.recipientJids().value(0).bare().toString();
    if (!groupChat && request.recipientJids().size() != 1) {
        co_return QXmppError { u"A message of a 1:1 chat needs exactly one recipient"_s, SendError::EncryptionError };
    }
    const auto ownJid = this->ownJid();

    auto ownDevices = co_await requestDevices(ownJid);
    if (auto *error = std::get_if<QXmppError>(&ownDevices)) {
        co_return QXmppError { error->description, SendError::EncryptionError };
    }
    std::vector<Device> recipientDevices;
    for (const auto &recipient : request.recipientJids()) {
        const auto jid = recipient.bare().toString();
        auto devices = co_await requestDevices(jid);
        if (auto *error = std::get_if<QXmppError>(&devices)) {
            co_return QXmppError { error->description, SendError::EncryptionError };
        }
        auto &found = std::get<std::vector<Device>>(devices);
        // Members without devices can not read the messages of the room (like with OMEMO).
        if (found.empty() && !groupChat) {
            co_return QXmppError { u"%1 has no MLS devices"_s.arg(jid), SendError::EncryptionError };
        }
        if (found.empty()) {
            q->warning(u"Member %1 of %2 has no MLS devices"_s.arg(jid, conversationJid));
        }
        std::ranges::move(found, std::back_inserter(recipientDevices));
    }

    // No suspension point from here on: the group is not changed meanwhile by other messages.
    auto &conversation = conversations[conversationJid];
    auto *group = conversation.activeGroup();
    if (!group) {
        const auto id = mls::hpke::random_bytes(GROUP_ID_SIZE);
        group = &conversation.groups.emplace(toByteArray(id), Group::create(*identity, id)).first->second;
    }

    // the wanted members: all devices of the own and the recipient JIDs
    std::vector<Device> wanted;
    const auto ownId = identity->deviceId();
    for (auto &device : std::get<std::vector<Device>>(ownDevices)) {
        if (device.id != ownId) {
            wanted.push_back(std::move(device));
        }
    }
    std::ranges::move(recipientDevices, std::back_inserter(wanted));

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

    // The recipient of the envelope is the room in group chats.
    element.payload = serialize(group->protect(createSceEnvelope(ownJid, conversationJid, request.message())));
    conversation.messagesSinceUpdate++;

    // Large handshake messages, mostly Welcomes and commits with post-quantum keys, are sent in
    // parts before this message, the largest first.
    const auto encodedSize = [&] {
        qsizetype size = (element.payload.size() + 2) / 3 * 4;
        for (const auto *data : { &element.welcome }) {
            size += (data->content.size() + 2) / 3 * 4;
        }
        for (const auto &commit : std::as_const(element.commits)) {
            size += (commit.content.size() + 2) / 3 * 4;
        }
        return size;
    };
    while (encodedSize() > MAX_INLINE_SIZE) {
        Data *largest = element.welcome.content.isEmpty() ? nullptr : &element.welcome;
        for (auto &commit : element.commits) {
            if (!largest || commit.content.size() > largest->content.size()) {
                largest = commit.content.isEmpty() ? largest : &commit;
            }
        }
        if (!largest) {
            break;
        }
        sendInParts(request.message().to(), groupChat, element.groupId, *largest);
    }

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
    const bool groupChat = request.message().type() == QXmppMessage::GroupChat;
    // the room, or the chat partner: for messages sent by another own device (e.g. carbon
    // copies) the recipient
    const auto conversationJid = groupChat ? jidBare(request.message().from()) : (senderJid == ownJid ? jidBare(request.message().to()) : senderJid);
    auto &conversation = conversations[conversationJid];

    if (element->part) {
        // only stored, used by the message referencing it
        conversation.addPart(*element->part);
        return makeReadyTask<E2ee::DecryptResult>(E2ee::Decrypted());
    }

    QList<std::optional<QByteArray>> commits;
    for (const auto &data : element->commits) {
        commits.append(conversation.resolve(data));
    }

    if (!element->welcome.isEmpty()) {
        const auto welcome = conversation.resolve(element->welcome);
        // In 1:1 chats only the devices of both JIDs may be members. The members of a room are
        // not checked yet.
        const auto allowedJids = groupChat ? QList<QString>() : QList { ownJid, conversationJid };
        const auto lastCommit = commits.isEmpty() ? std::nullopt : commits.constLast();
        if (!welcome) {
            q->warning(u"Missing parts of the MLS Welcome from %1"_s.arg(senderJid));
        } else if (auto result = joinGroup(conversation, *welcome, lastCommit, allowedJids); std::holds_alternative<QXmppError>(result)) {
            q->warning(u"Could not join MLS group of %1: %2"_s.arg(conversationJid, std::get<QXmppError>(result).description));
        }
    }

    const auto groupIt = conversation.groups.find(element->groupId);
    if (groupIt == conversation.groups.end()) {
        return makeReadyTask<E2ee::DecryptResult>(QXmppError { u"This device is no member of the MLS group"_s, {} });
    }
    auto &group = groupIt->second;

    // Commits that can not be applied are skipped, the payload may be decryptable anyway.
    for (const auto &data : std::as_const(commits)) {
        if (!data) {
            q->warning(u"Missing parts of an MLS commit from %1"_s.arg(senderJid));
            continue;
        }
        const auto commit = parseMessage(*data);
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

    \brief Experimental end-to-end encryption of 1:1 chats and MUC rooms with Messaging Layer
    Security (\l{https://www.rfc-editor.org/rfc/rfc9420}{RFC 9420}).

    Each device publishes one key package via PEP. The groups of a chat contain all devices of
    both JIDs, the groups of a room all devices of its members (see
    QXmpp::Messages::ResolveRecipients). Commits and Welcomes are sent together with the
    messages, large ones in parts in messages before. There is no server ordering the commits:
    concurrent commits are resolved by every device in the same way, the longest branch wins and
    of equally long ones the one with the lowest commit hash.

    This is a draft. The protocol is not specified in a XEP and the state is only kept in memory.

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
