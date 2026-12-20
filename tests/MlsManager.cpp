// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppClient.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppE2eeMetadata.h"
#include "QXmppMessage.h"
#include "QXmppMessageContext.h"
#include "QXmppMessages.h"
#include "QXmppMlsManager.h"
#include "QXmppPubSubManager.h"

#include "FakePubSubService.h"
#include "MlsElements.h"
#include "MlsGroup.h"
#include "StringLiterals.h"
#include "TestClient.h"
#include "util.h"

#include <QRegularExpression>
#include <QSignalSpy>
#include <QTest>

using namespace QXmpp;
using namespace QXmpp::Private;
using namespace QXmpp::Mls::Private;

static const auto SUITE = mls::CipherSuite { mls::CipherSuite::ID::MLKEM768X25519_AES256GCM_SHA384_Ed25519 };

//
// Group: resolution of forks without a server ordering the commits
//

struct GroupDevice {
    explicit GroupDevice(const QString &jid) : identity(Identity::generate(SUITE, jid)) { }

    void join(const mls::Welcome &welcome)
    {
        auto joined = expectVariant<std::optional<Group>>(Group::join(identity, welcome, {}));
        QVERIFY(joined.has_value());
        group.emplace(std::move(*joined));
    }

    Group::CommitHandling receive(const mls::MLSMessage &commit)
    {
        return expectVariant<Group::CommitHandling>(group->handleCommit(commit));
    }

    QByteArray decrypt(const mls::MLSMessage &message)
    {
        auto result = group->unprotect(message);
        if (auto *error = std::get_if<QXmppError>(&result)) {
            qWarning() << error->description;
            return {};
        }
        return std::get<Group::Decrypted>(result).plaintext;
    }

    // identifies the canonical state
    QByteArray authenticator() const { return toByteArray(group->state().epoch_authenticator()); }

    Identity identity;
    std::optional<Group> group;
};

// A group with the devices: the first one creates it and adds the others.
static void createGroup(std::vector<GroupDevice *> devices)
{
    auto &creator = *devices.front();
    creator.group.emplace(Group::create(creator.identity, mls::hpke::random_bytes(16)));
    std::vector<mls::KeyPackage> keyPackages;
    for (auto it = devices.begin() + 1; it != devices.end(); ++it) {
        keyPackages.push_back((*it)->identity.keyPackage);
    }
    auto commit = expectVariant<Group::Commit>(creator.group->commit(keyPackages, {}));
    QVERIFY(!commit.hasRecipients);
    QVERIFY(commit.welcome.has_value());
    for (auto it = devices.begin() + 1; it != devices.end(); ++it) {
        (*it)->join(*commit.welcome);
    }
}

class tst_MlsGroup : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void identity();
    Q_SLOT void elements();
    Q_SLOT void partElements();
    Q_SLOT void messages();
    Q_SLOT void concurrentCommits_data();
    Q_SLOT void concurrentCommits();
    Q_SLOT void messagesOfLosingBranch();
    Q_SLOT void longerBranchWins();
    Q_SLOT void duplicateCommit();
    Q_SLOT void removal();
    Q_SLOT void oldEpochsArePruned();
};

void tst_MlsGroup::identity()
{
    const auto identity = Identity::generate(SUITE, u"alice@wonderland.lit"_s);
    QVERIFY(identity.keyPackage.verify());
    QCOMPARE(credentialJid(identity.keyPackage.leaf_node.credential), u"alice@wonderland.lit"_s);
    QCOMPARE(identity.deviceId().size(), 16);

    // serialization of the key package for PEP
    const auto parsed = parseKeyPackage(serializeKeyPackage(identity.keyPackage));
    QVERIFY(parsed.has_value());
    QCOMPARE(deviceId(parsed->leaf_node), identity.deviceId());
    QVERIFY(!parseKeyPackage(QByteArray("invalid")).has_value());
}

void tst_MlsGroup::elements()
{
    const Mls::Private::Element element {
        .groupId = QByteArray("group"),
        .welcome = QByteArray("welcome"),
        .commits = { QByteArray("commit1"), QByteArray("commit2") },
        .payload = QByteArray("payload"),
    };
    const auto xml = u"<mls xmlns=\"urn:qxmpp:mls:0\" group=\"Z3JvdXA=\">"
                     "<welcome>d2VsY29tZQ==</welcome>"
                     "<commit>Y29tbWl0MQ==</commit>"
                     "<commit>Y29tbWl0Mg==</commit>"
                     "<payload>cGF5bG9hZA==</payload>"
                     "</mls>"_s;
    QCOMPARE(Mls::Private::Element::fromDom(xmlToDom(xml)), element);
    auto copy = element;
    serializePacket(copy, xml.toUtf8());

    // a message without commits and welcome
    const auto minimal = u"<mls xmlns=\"urn:qxmpp:mls:0\" group=\"Z3JvdXA=\"><payload>cGF5bG9hZA==</payload></mls>"_s;
    QCOMPARE(Mls::Private::Element::fromDom(xmlToDom(minimal)), (Mls::Private::Element { .groupId = "group", .welcome = {}, .commits = {}, .payload = "payload" }));
    QVERIFY(!Mls::Private::Element::fromDom(xmlToDom(u"<mls xmlns=\"urn:qxmpp:mls:0\"/>"_s)));
}

// handshake messages sent in parts
static QXmppHash hash(HashAlgorithm algorithm, const QByteArray &value)
{
    QXmppHash hash;
    hash.setAlgorithm(algorithm);
    hash.setHash(value);
    return hash;
}

// handshake messages sent in parts
void tst_MlsGroup::partElements()
{
    const Mls::Private::Element element {
        .groupId = QByteArray("group"),
        .welcome = Data::reference({ hash(HashAlgorithm::Sha256, "hash1") }, 2),
        .commits = { QByteArray("commit1"), Data::reference({ hash(HashAlgorithm::Sha256, "hash2"), hash(HashAlgorithm::Blake2b_256, "hash3") }, 3) },
        .payload = QByteArray("payload"),
    };
    const auto xml = u"<mls xmlns=\"urn:qxmpp:mls:0\" group=\"Z3JvdXA=\">"
                     "<welcome parts=\"2\"><hash xmlns=\"urn:xmpp:hashes:2\" algo=\"sha-256\">aGFzaDE=</hash></welcome>"
                     "<commit>Y29tbWl0MQ==</commit>"
                     "<commit parts=\"3\">"
                     "<hash xmlns=\"urn:xmpp:hashes:2\" algo=\"sha-256\">aGFzaDI=</hash>"
                     "<hash xmlns=\"urn:xmpp:hashes:2\" algo=\"blake2b-256\">aGFzaDM=</hash>"
                     "</commit>"
                     "<payload>cGF5bG9hZA==</payload>"
                     "</mls>"_s;
    QCOMPARE(Mls::Private::Element::fromDom(xmlToDom(xml)), element);
    auto copy = element;
    serializePacket(copy, xml.toUtf8());

    const Mls::Private::Element part {
        .groupId = QByteArray("group"),
        .part = Part { { hash(HashAlgorithm::Sha256, "hash1") }, 1, QByteArray("part") },
    };
    const auto partXml = u"<mls xmlns=\"urn:qxmpp:mls:0\" group=\"Z3JvdXA=\"><part index=\"1\">"
                         "<hash xmlns=\"urn:xmpp:hashes:2\" algo=\"sha-256\">aGFzaDE=</hash>"
                         "<data>cGFydA==</data>"
                         "</part></mls>"_s;
    QCOMPARE(Mls::Private::Element::fromDom(xmlToDom(partXml)), part);
    auto partCopy = part;
    serializePacket(partCopy, partXml.toUtf8());

    // a reference needs a hash and at least one part
    QVERIFY(!Mls::Private::Element::fromDom(xmlToDom(u"<mls xmlns=\"urn:qxmpp:mls:0\" group=\"Z3JvdXA=\"><commit parts=\"0\"><hash xmlns=\"urn:xmpp:hashes:2\" algo=\"sha-256\">aGFzaDI=</hash></commit></mls>"_s)));
    QVERIFY(!Mls::Private::Element::fromDom(xmlToDom(u"<mls xmlns=\"urn:qxmpp:mls:0\" group=\"Z3JvdXA=\"><commit parts=\"2\"/></mls>"_s)));

    // the strongest secure algorithm is used, unknown and insecure ones are ignored
    QCOMPARE(strongestHash({ hash(HashAlgorithm::Sha256, "a"), hash(HashAlgorithm::Sha512, "b"), hash(HashAlgorithm::Unknown, "c") })->algorithm(), HashAlgorithm::Sha512);
    QVERIFY(!strongestHash({ hash(HashAlgorithm::Sha1, "a"), hash(HashAlgorithm::Md5, "b") }));
    QVERIFY(matches(calculateHash(HashAlgorithm::Sha3_256, "data"), "data"));
    QVERIFY(!matches(calculateHash(HashAlgorithm::Sha3_256, "data"), "other"));
}

void tst_MlsGroup::messages()
{
    GroupDevice alice(u"alice@wonderland.lit"_s);
    GroupDevice bob(u"bob@builder.lit"_s);
    createGroup({ &alice, &bob });
    QCOMPARE(alice.authenticator(), bob.authenticator());
    QCOMPARE(alice.group->members().size(), 2);

    QCOMPARE(bob.decrypt(alice.group->protect("hello")), QByteArray("hello"));
    QCOMPARE(alice.decrypt(bob.group->protect("hi")), QByteArray("hi"));

    // The sender is known.
    auto decrypted = expectVariant<Group::Decrypted>(bob.group->unprotect(alice.group->protect("who?")));
    QCOMPARE(credentialJid(decrypted.sender.credential), u"alice@wonderland.lit"_s);
    QVERIFY(!decrypted.sentByThisDevice);

    // a commit updating the leaf of Bob
    auto commit = expectVariant<Group::Commit>(bob.group->commit({}, {}));
    QVERIFY(commit.hasRecipients);
    QVERIFY(!commit.welcome);
    QCOMPARE(alice.receive(commit.message), Group::CommitHandling::Applied);
    QCOMPARE(alice.authenticator(), bob.authenticator());
    QCOMPARE(alice.decrypt(bob.group->protect("updated")), QByteArray("updated"));
}

void tst_MlsGroup::concurrentCommits_data()
{
    QTest::addColumn<bool>("firstAliceCommit");
    QTest::newRow("alice-first") << true;
    QTest::newRow("bob-first") << false;
}

// Alice and Bob commit at the same time. Every device ends in the same state, regardless of the
// order in which the commits are received.
void tst_MlsGroup::concurrentCommits()
{
    QFETCH(bool, firstAliceCommit);

    GroupDevice alice(u"alice@wonderland.lit"_s);
    GroupDevice bob(u"bob@builder.lit"_s);
    GroupDevice bob2(u"bob@builder.lit"_s);
    createGroup({ &alice, &bob, &bob2 });
    const auto epoch = alice.group->epoch();

    auto aliceCommit = expectVariant<Group::Commit>(alice.group->commit({}, {}));
    auto bobCommit = expectVariant<Group::Commit>(bob.group->commit({}, {}));
    QCOMPARE(aliceCommit.message.epoch(), epoch);
    QCOMPARE(bobCommit.message.epoch(), epoch);

    // fork: both are in the next epoch, but in different states
    QCOMPARE(alice.group->epoch(), epoch + 1);
    QCOMPARE(bob.group->epoch(), epoch + 1);
    QVERIFY(alice.authenticator() != bob.authenticator());

    QCOMPARE(alice.receive(bobCommit.message), Group::CommitHandling::Applied);
    QCOMPARE(bob.receive(aliceCommit.message), Group::CommitHandling::Applied);
    if (firstAliceCommit) {
        QCOMPARE(bob2.receive(aliceCommit.message), Group::CommitHandling::Applied);
        QCOMPARE(bob2.receive(bobCommit.message), Group::CommitHandling::Applied);
    } else {
        QCOMPARE(bob2.receive(bobCommit.message), Group::CommitHandling::Applied);
        QCOMPARE(bob2.receive(aliceCommit.message), Group::CommitHandling::Applied);
    }

    QCOMPARE(alice.authenticator(), bob.authenticator());
    QCOMPARE(bob2.authenticator(), bob.authenticator());
    QCOMPARE(alice.group->epoch(), epoch + 1);

    // The winner continues: everybody can decrypt in the canonical state.
    QCOMPARE(bob2.decrypt(alice.group->protect("a")), QByteArray("a"));
    QCOMPARE(alice.decrypt(bob.group->protect("b")), QByteArray("b"));
    QCOMPARE(bob.decrypt(bob2.group->protect("c")), QByteArray("c"));

    // a commit on the canonical state is accepted by everybody
    auto next = expectVariant<Group::Commit>(bob2.group->commit({}, {}));
    QCOMPARE(alice.receive(next.message), Group::CommitHandling::Applied);
    QCOMPARE(bob.receive(next.message), Group::CommitHandling::Applied);
    QCOMPARE(alice.authenticator(), bob2.authenticator());
    QCOMPARE(bob.authenticator(), bob2.authenticator());
}

// Messages sent before the fork was noticed stay decryptable.
void tst_MlsGroup::messagesOfLosingBranch()
{
    GroupDevice alice(u"alice@wonderland.lit"_s);
    GroupDevice bob(u"bob@builder.lit"_s);
    createGroup({ &alice, &bob });

    auto aliceCommit = expectVariant<Group::Commit>(alice.group->commit({}, {}));
    auto bobCommit = expectVariant<Group::Commit>(bob.group->commit({}, {}));
    const auto fromAlice = alice.group->protect("from alice's branch");
    const auto fromBob = bob.group->protect("from bob's branch");

    QCOMPARE(alice.receive(bobCommit.message), Group::CommitHandling::Applied);
    QCOMPARE(bob.receive(aliceCommit.message), Group::CommitHandling::Applied);
    QCOMPARE(alice.authenticator(), bob.authenticator());

    QCOMPARE(bob.decrypt(fromAlice), QByteArray("from alice's branch"));
    QCOMPARE(alice.decrypt(fromBob), QByteArray("from bob's branch"));
}

// A commit for an old epoch received late does not roll back a longer branch, whatever its hash.
void tst_MlsGroup::longerBranchWins()
{
    GroupDevice alice(u"alice@wonderland.lit"_s);
    GroupDevice bob(u"bob@builder.lit"_s);
    GroupDevice bob2(u"bob@builder.lit"_s);
    createGroup({ &alice, &bob, &bob2 });

    auto late = expectVariant<Group::Commit>(bob2.group->commit({}, {}));
    auto first = expectVariant<Group::Commit>(alice.group->commit({}, {}));
    auto second = expectVariant<Group::Commit>(alice.group->commit({}, {}));
    QCOMPARE(bob.receive(first.message), Group::CommitHandling::Applied);
    QCOMPARE(bob.receive(second.message), Group::CommitHandling::Applied);
    QCOMPARE(bob.receive(late.message), Group::CommitHandling::Applied);
    QCOMPARE(alice.receive(late.message), Group::CommitHandling::Applied);
    QCOMPARE(bob2.receive(first.message), Group::CommitHandling::Applied);
    QCOMPARE(bob2.receive(second.message), Group::CommitHandling::Applied);

    QCOMPARE(bob.authenticator(), alice.authenticator());
    QCOMPARE(bob2.authenticator(), alice.authenticator());
    QCOMPARE(alice.group->epoch(), second.message.epoch() + 1);
    // the device of the losing branch decrypts in the winning one
    QCOMPARE(bob2.decrypt(alice.group->protect("winner")), QByteArray("winner"));
}

void tst_MlsGroup::duplicateCommit()
{
    GroupDevice alice(u"alice@wonderland.lit"_s);
    GroupDevice bob(u"bob@builder.lit"_s);
    createGroup({ &alice, &bob });

    auto commit = expectVariant<Group::Commit>(alice.group->commit({}, {}));
    // e.g. the own commit retrieved via MAM
    QCOMPARE(alice.receive(commit.message), Group::CommitHandling::Duplicate);
    QCOMPARE(bob.receive(commit.message), Group::CommitHandling::Applied);
    QCOMPARE(bob.receive(commit.message), Group::CommitHandling::Duplicate);
    QCOMPARE(alice.authenticator(), bob.authenticator());
}

void tst_MlsGroup::removal()
{
    GroupDevice alice(u"alice@wonderland.lit"_s);
    GroupDevice bob(u"bob@builder.lit"_s);
    GroupDevice bob2(u"bob@builder.lit"_s);
    createGroup({ &alice, &bob, &bob2 });

    const auto members = alice.group->members();
    const auto bob2Member = std::ranges::find_if(members, [&](const Member &member) { return deviceId(member.leaf) == bob2.identity.deviceId(); });
    QVERIFY(bob2Member != members.end());

    auto commit = expectVariant<Group::Commit>(alice.group->commit({}, { bob2Member->index }));
    QCOMPARE(bob.receive(commit.message), Group::CommitHandling::Applied);
    QCOMPARE(bob2.receive(commit.message), Group::CommitHandling::Applied);
    QVERIFY(bob.group->isMember());
    QVERIFY(!bob2.group->isMember());
    QCOMPARE(alice.group->members().size(), 2);

    // the removed device can not decrypt new messages
    const auto message = alice.group->protect("secret");
    QCOMPARE(bob.decrypt(message), QByteArray("secret"));
    QVERIFY(std::holds_alternative<QXmppError>(bob2.group->unprotect(message)));
}

void tst_MlsGroup::oldEpochsArePruned()
{
    GroupDevice alice(u"alice@wonderland.lit"_s);
    GroupDevice bob(u"bob@builder.lit"_s);
    createGroup({ &alice, &bob });

    const auto oldMessage = alice.group->protect("old");
    auto oldCommit = expectVariant<Group::Commit>(bob.group->commit({}, {}));
    for (int i = 0; i < 10; i++) {
        auto commit = expectVariant<Group::Commit>(alice.group->commit({}, {}));
        QCOMPARE(bob.receive(commit.message), Group::CommitHandling::Applied);
    }
    QVERIFY(alice.group->stateCount() <= 6);
    QVERIFY(bob.group->stateCount() <= 6);
    // too old to be resolved or decrypted
    QCOMPARE(alice.receive(oldCommit.message), Group::CommitHandling::UnknownEpoch);
    QVERIFY(std::holds_alternative<QXmppError>(bob.group->unprotect(oldMessage)));
}

//
// MlsManager: groups of 1:1 chats with messages
//

struct Account {
    Account(FakePubSubService &service, const QString &jid)
        : service(service)
    {
        client.configuration().setJid(jid);
        service.addClient(client);
        client.addNewExtension<QXmppDiscoveryManager>();
        client.addNewExtension<QXmppPubSubManager>();
        manager = client.addNewExtension<MlsManager>();

        client.hooks(&owner).add<QXmpp::Messages::SelectEncryption>([](QXmpp::Messages::EncryptionSelection &selection) {
            selection.setEncryption(Mls::Encryption);
            return makeReadyTask();
        });
        // the room of the tests: members are set by the test, the nickname is the local part of
        // the JID
        client.hooks(&owner).add<QXmpp::Messages::ResolveRecipients>([this](QXmpp::Messages::OutgoingMessage &outgoing) {
            if (outgoing.message().type() == QXmppMessage::GroupChat) {
                outgoing.recipientJids().clear();
                for (const auto &member : std::as_const(roomMembers)) {
                    if (member != client.configuration().jidBare()) {
                        outgoing.recipientJids().append(Jid::fromString(member).value());
                    }
                }
            }
            return makeReadyTask();
        });
        client.hooks(&owner).add<QXmpp::Messages::ResolveSender>([](QXmpp::Messages::Context &context) {
            const auto &message = context.message();
            if (message.type() == QXmppMessage::GroupChat) {
                const auto room = jidBare(message.from());
                const auto domain = jidResource(message.from()) == u"alice" ? u"wonderland.lit"_s : u"builder.lit"_s;
                context.setConversationJid(Jid::fromString(room).value());
                context.setSenderJid(Jid::fromString(QString(jidResource(message.from()) + u'@' + domain)).value());
            }
            return makeReadyTask(HookResult::Continue);
        });
        client.hooks(&owner).add<QXmpp::Messages::Received>([this](QXmpp::Messages::Context &context) {
            receivedMetadata = context.e2eeMetadata();
            decryptionError = context.decryptionError();
            return HookResult::Continue;
        });
    }

    ~Account() { service.removeClient(client); }

    void setUp()
    {
        QSignalSpy errors(manager, &MlsManager::errorOccurred);
        client.setStreamManagementState(QXmppClient::NewStream);
        client.simulateConnected();
        service.process();
        QVERIFY(errors.isEmpty());
        QVERIFY(!manager->ownDeviceId().isEmpty());
    }

    QString jid() { return client.configuration().jidBare(); }

    // Sends a message and returns the sent XML: the message and the messages with parts of large
    // handshake messages sent before it.
    QString send(const QString &to, const QString &body, QXmppMessage::Type type = QXmppMessage::Chat)
    {
        QXmppMessage message;
        message.setTo(to);
        message.setType(type);
        message.setBody(body);
        sendError.clear();
        auto task = client.sendMessage(std::move(message));
        service.process();
        if (auto *error = task.isFinished() ? std::get_if<QXmppError>(&task.result()) : nullptr) {
            sendError = error->description;
            return {};
        }
        return service.takeOtherPackets(client).join(QString());
    }

    // Injects the messages sent by the account, e.g. carbon copies for another own device, and
    // returns the bodies of the delivered messages. In rooms, from is the occupant JID.
    QList<QString> receive(Account &sender, const QString &xml, const QString &from = {})
    {
        QSignalSpy spy(&client, &QXmppClient::messageReceived);
        const auto sentFrom = from.isEmpty() ? sender.client.configuration().jid() : from;
        for (auto message : xml.split(u"</message>"_s, Qt::SkipEmptyParts)) {
            message.replace(u"<message "_s, u"<message from='"_s + sentFrom + u"' "_s);
            client.injectMessage(message + u"</message>"_s);
        }
        service.process();
        QList<QString> bodies;
        for (const auto &arguments : std::as_const(spy)) {
            bodies.append(arguments.at(0).value<QXmppMessage>().body());
        }
        return bodies;
    }

    FakePubSubService &service;
    TestClient client;
    QObject owner;
    MlsManager *manager;
    QString sendError;
    QList<QString> roomMembers;
    std::optional<QXmppE2eeMetadata> receivedMetadata;
    std::optional<QXmppError> decryptionError;
};

// Number of the elements, also of references to parts.
static int count(const QString &xml, QStringView element)
{
    return int(xml.count(QRegularExpression(u"<"_s + element + u"[ >/]"_s)));
}

static QList<QString> messageStanzas(const QString &xml)
{
    QList<QString> messages;
    for (const auto &message : xml.split(u"</message>"_s, Qt::SkipEmptyParts)) {
        messages.append(message + u"</message>"_s);
    }
    return messages;
}

class tst_MlsManager : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void publishesKeyPackage();
    Q_SLOT void messages();
    Q_SLOT void noDevices();
    Q_SLOT void newDevice();
    Q_SLOT void ownDevices();
    Q_SLOT void concurrentCommits();
    Q_SLOT void concurrentGroups();
    Q_SLOT void spoofedSender();
    Q_SLOT void largeHandshakeInParts();
    Q_SLOT void missingPart();
    Q_SLOT void roomMessages();
    Q_SLOT void roomMembership();
    Q_SLOT void roomConcurrentCommits();
};

void tst_MlsManager::publishesKeyPackage()
{
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    alice.setUp();

    const auto payload = service.itemPayload(alice.jid(), ns_mls_devices.toString(), alice.manager->ownDeviceId());
    QVERIFY(payload.contains(u"<key-package>"_s));
    QCOMPARE(service.node(alice.jid(), ns_mls_devices.toString())->accessModel, u"open"_s);
}

void tst_MlsManager::messages()
{
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    Account bob(service, u"bob@builder.lit/site"_s);
    alice.setUp();
    bob.setUp();

    // The first message creates the group: a Welcome, but no commit.
    const auto first = alice.send(bob.jid(), u"Hello Bob"_s);
    QVERIFY2(!first.isEmpty(), qPrintable(alice.sendError));
    QVERIFY(!first.contains(u"Hello Bob"_s));
    QCOMPARE(count(first, u"welcome"), 1);
    QCOMPARE(count(first, u"commit"), 0);
    QCOMPARE(bob.receive(alice, first), QList { u"Hello Bob"_s });
    QCOMPARE(bob.receivedMetadata->encryptionNamespace(), Mls::Encryption.toString());
    QCOMPARE(bob.receivedMetadata->senderKey(), alice.manager->ownSignatureKey());

    // the same group is used, without handshake messages
    const auto answer = bob.send(alice.jid(), u"Hi Alice"_s);
    QVERIFY2(!answer.isEmpty(), qPrintable(bob.sendError));
    QCOMPARE(count(answer, u"welcome"), 0);
    QCOMPARE(count(answer, u"commit"), 0);
    QCOMPARE(alice.receive(bob, answer), QList { u"Hi Alice"_s });

    const auto second = alice.send(bob.jid(), u"How are you?"_s);
    QCOMPARE(bob.receive(alice, second), QList { u"How are you?"_s });
}

void tst_MlsManager::noDevices()
{
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    alice.setUp();

    QVERIFY(alice.send(u"carol@example.org"_s, u"Hello"_s).isEmpty());
    QVERIFY(alice.sendError.contains(u"no MLS devices"_s));
}

// A new device of the chat partner is added with the next message.
void tst_MlsManager::newDevice()
{
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    Account bob(service, u"bob@builder.lit/site"_s);
    alice.setUp();
    bob.setUp();
    QCOMPARE(bob.receive(alice, alice.send(bob.jid(), u"one"_s)), QList { u"one"_s });

    Account bobPhone(service, u"bob@builder.lit/phone"_s);
    bobPhone.setUp();
    // the notification about the new device
    alice.manager->handlePubSubEvent({}, Jid::fromString(bob.jid()).value(), ns_mls_devices.toString());

    const auto two = alice.send(bob.jid(), u"two"_s);
    QCOMPARE(count(two, u"welcome"), 1);
    QCOMPARE(count(two, u"commit"), 1);
    QCOMPARE(bob.receive(alice, two), QList { u"two"_s });
    QCOMPARE(bobPhone.receive(alice, two), QList { u"two"_s });

    // the new device can answer in the same group
    const auto answer = bobPhone.send(alice.jid(), u"from the phone"_s);
    QVERIFY2(!answer.isEmpty(), qPrintable(bobPhone.sendError));
    QCOMPARE(count(answer, u"commit"), 0);
    QCOMPARE(alice.receive(bobPhone, answer), QList { u"from the phone"_s });
    // the carbon copy for the other device of Bob
    QCOMPARE(bob.receive(bobPhone, answer), QList { u"from the phone"_s });
}

// Messages sent to the chat partner are readable by the other own devices.
void tst_MlsManager::ownDevices()
{
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    Account aliceTablet(service, u"alice@wonderland.lit/tablet"_s);
    Account bob(service, u"bob@builder.lit/site"_s);
    alice.setUp();
    aliceTablet.setUp();
    bob.setUp();

    const auto message = alice.send(bob.jid(), u"Hello Bob"_s);
    QCOMPARE(bob.receive(alice, message), QList { u"Hello Bob"_s });
    QCOMPARE(aliceTablet.receive(alice, message), QList { u"Hello Bob"_s });

    // The sending device does not decrypt its own message, e.g. retrieved via MAM.
    QCOMPARE(alice.receive(alice, message), QList { QString() });
    QVERIFY(!alice.decryptionError);
}

// Alice and Bob add a new device of Bob at the same time. All devices end in the same state.
void tst_MlsManager::concurrentCommits()
{
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    Account bob(service, u"bob@builder.lit/site"_s);
    alice.setUp();
    bob.setUp();
    QCOMPARE(bob.receive(alice, alice.send(bob.jid(), u"one"_s)), QList { u"one"_s });

    Account bobPhone(service, u"bob@builder.lit/phone"_s);
    bobPhone.setUp();
    const auto bobJid = Jid::fromString(bob.jid()).value();
    alice.manager->handlePubSubEvent({}, bobJid, ns_mls_devices.toString());
    bob.manager->handlePubSubEvent({}, bobJid, ns_mls_devices.toString());

    // both commit before receiving the other commit
    const auto fromAlice = alice.send(bob.jid(), u"from alice"_s);
    const auto fromBob = bob.send(alice.jid(), u"from bob"_s);
    QCOMPARE(count(fromAlice, u"commit"), 1);
    QCOMPARE(count(fromBob, u"commit"), 1);

    QCOMPARE(bob.receive(alice, fromAlice), QList { u"from alice"_s });
    QCOMPARE(alice.receive(bob, fromBob), QList { u"from bob"_s });
    // The phone receives both Welcomes, one of them is for the winning branch.
    QCOMPARE(bobPhone.receive(alice, fromAlice), QList { u"from alice"_s });
    QCOMPARE(bobPhone.receive(bob, fromBob), QList { u"from bob"_s });

    // all devices continue in the winning branch without new commits
    const auto next = alice.send(bob.jid(), u"next"_s);
    QCOMPARE(count(next, u"commit"), 0);
    QCOMPARE(bob.receive(alice, next), QList { u"next"_s });
    QCOMPARE(bobPhone.receive(alice, next), QList { u"next"_s });
    const auto answer = bobPhone.send(alice.jid(), u"answer"_s);
    QCOMPARE(count(answer, u"commit"), 0);
    QCOMPARE(alice.receive(bobPhone, answer), QList { u"answer"_s });
    QCOMPARE(bob.receive(bobPhone, answer), QList { u"answer"_s });
}

// Alice and Bob create a group at the same time. Both continue in the one with the lower ID.
void tst_MlsManager::concurrentGroups()
{
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    Account bob(service, u"bob@builder.lit/site"_s);
    alice.setUp();
    bob.setUp();

    const auto fromAlice = alice.send(bob.jid(), u"from alice"_s);
    const auto fromBob = bob.send(alice.jid(), u"from bob"_s);
    QCOMPARE(bob.receive(alice, fromAlice), QList { u"from alice"_s });
    QCOMPARE(alice.receive(bob, fromBob), QList { u"from bob"_s });

    const auto groupId = [](const QString &xml) {
        return Mls::Private::Element::fromDom(xmlToDom(xml.mid(xml.indexOf(u"<mls"_s), xml.indexOf(u"</mls>"_s) + 6 - xml.indexOf(u"<mls"_s))))->groupId;
    };
    const auto next = alice.send(bob.jid(), u"next"_s);
    const auto answer = bob.send(alice.jid(), u"answer"_s);
    QCOMPARE(groupId(next), std::min(groupId(fromAlice), groupId(fromBob)));
    QCOMPARE(groupId(answer), groupId(next));
    QCOMPARE(bob.receive(alice, next), QList { u"next"_s });
    QCOMPARE(alice.receive(bob, answer), QList { u"answer"_s });
}

// A message encrypted by a device of another JID is not accepted.
void tst_MlsManager::spoofedSender()
{
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    Account bob(service, u"bob@builder.lit/site"_s);
    Account mallory(service, u"mallory@evil.lit/laptop"_s);
    alice.setUp();
    bob.setUp();
    mallory.setUp();

    // Alice's message forwarded by Mallory: the group of Alice is not used for Mallory.
    const auto message = alice.send(bob.jid(), u"Hello Bob"_s);
    QCOMPARE(bob.receive(mallory, message), QList { QString() });
    QVERIFY(bob.decryptionError.has_value());

    // a message of Mallory in the group with Alice, e.g. stanza forged by a server
    QCOMPARE(bob.receive(alice, message), QList { u"Hello Bob"_s });
    auto forged = mallory.send(bob.jid(), u"I am Alice"_s);
    QCOMPARE(bob.receive(mallory, forged), QList { u"I am Alice"_s });
    QVERIFY(bob.receive(alice, forged) != QList { u"I am Alice"_s });
}

// Welcomes and commits too large for a stanza servers must accept are sent in parts.
void tst_MlsManager::largeHandshakeInParts()
{
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    Account aliceTablet(service, u"alice@wonderland.lit/tablet"_s);
    Account bob(service, u"bob@builder.lit/site"_s);
    Account bobPhone(service, u"bob@builder.lit/phone"_s);
    alice.setUp();
    aliceTablet.setUp();
    bob.setUp();
    bobPhone.setUp();

    // a Welcome for three devices with post-quantum keys
    const auto first = alice.send(bob.jid(), u"Hello Bob"_s);
    QVERIFY2(!first.isEmpty(), qPrintable(alice.sendError));
    const auto stanzas = messageStanzas(first);
    QVERIFY(stanzas.size() > 1);
    for (const auto &stanza : stanzas) {
        QVERIFY2(stanza.toUtf8().size() < 10000, qPrintable(QString::number(stanza.toUtf8().size())));
    }
    // the parts first, the message referencing them last
    QVERIFY(stanzas.constLast().contains(u"parts="_s));
    QVERIFY(!stanzas.constLast().contains(u"<part "_s));
    QCOMPARE(count(stanzas.constFirst(), u"part"), 1);

    QCOMPARE(bob.receive(alice, first), QList { u"Hello Bob"_s });
    QCOMPARE(bobPhone.receive(alice, first), QList { u"Hello Bob"_s });
    QCOMPARE(aliceTablet.receive(alice, first), QList { u"Hello Bob"_s });

    const auto answer = bobPhone.send(alice.jid(), u"Hi"_s);
    QCOMPARE(alice.receive(bobPhone, answer), QList { u"Hi"_s });
    QCOMPARE(aliceTablet.receive(bobPhone, answer), QList { u"Hi"_s });
}

// A device missing a part of the Welcome can not join.
void tst_MlsManager::missingPart()
{
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    Account aliceTablet(service, u"alice@wonderland.lit/tablet"_s);
    Account bob(service, u"bob@builder.lit/site"_s);
    Account bobPhone(service, u"bob@builder.lit/phone"_s);
    alice.setUp();
    aliceTablet.setUp();
    bob.setUp();
    bobPhone.setUp();

    const auto stanzas = messageStanzas(alice.send(bob.jid(), u"Hello Bob"_s));
    QVERIFY(stanzas.size() > 1);

    auto missing = stanzas;
    missing.removeFirst();
    QCOMPARE(bob.receive(alice, missing.join(QString())), QList { QString() });
    QVERIFY(bob.decryptionError.has_value());

    // a modified part does not match the hash
    auto modified = stanzas;
    const auto start = modified[0].indexOf(u"<data>"_s) + 6;
    modified[0][start] = modified[0][start] == u'A' ? u'B' : u'A';
    QCOMPARE(bobPhone.receive(alice, modified.join(QString())), QList { QString() });
    QVERIFY(bobPhone.decryptionError.has_value());

    QCOMPARE(aliceTablet.receive(alice, stanzas.join(QString())), QList { u"Hello Bob"_s });
}

// Messages in a room are encrypted for the devices of all members.
void tst_MlsManager::roomMessages()
{
    const auto room = u"tea@party.lit"_s;
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    Account bob(service, u"bob@builder.lit/site"_s);
    Account carol(service, u"carol@builder.lit/phone"_s);
    for (auto *account : { &alice, &bob, &carol }) {
        account->setUp();
        account->roomMembers = { alice.jid(), bob.jid(), carol.jid() };
    }

    const auto first = alice.send(room, u"Hello everyone"_s, QXmppMessage::GroupChat);
    QVERIFY2(!first.isEmpty(), qPrintable(alice.sendError));
    QVERIFY(first.contains(u"type=\"groupchat\""_s));
    QCOMPARE(bob.receive(alice, first, room + u"/alice"), QList { u"Hello everyone"_s });
    QCOMPARE(carol.receive(alice, first, room + u"/alice"), QList { u"Hello everyone"_s });
    QCOMPARE(bob.receivedMetadata->senderKey(), alice.manager->ownSignatureKey());
    // the reflection by the room
    QCOMPARE(alice.receive(alice, first, room + u"/alice"), QList { QString() });
    QVERIFY(!alice.decryptionError);

    const auto answer = bob.send(room, u"Hi Alice"_s, QXmppMessage::GroupChat);
    QCOMPARE(count(answer, u"commit"), 0);
    QCOMPARE(alice.receive(bob, answer, room + u"/bob"), QList { u"Hi Alice"_s });
    QCOMPARE(carol.receive(bob, answer, room + u"/bob"), QList { u"Hi Alice"_s });

    // a message of Carol claimed to be sent by Bob
    const auto forged = carol.send(room, u"I am Bob"_s, QXmppMessage::GroupChat);
    QCOMPARE(alice.receive(carol, forged, room + u"/bob"), QList { QString() });
    QVERIFY(alice.decryptionError.has_value());
}

// Members joining and leaving the room are added and removed with the next message.
void tst_MlsManager::roomMembership()
{
    const auto room = u"tea@party.lit"_s;
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    Account bob(service, u"bob@builder.lit/site"_s);
    Account carol(service, u"carol@builder.lit/phone"_s);
    for (auto *account : { &alice, &bob, &carol }) {
        account->setUp();
        account->roomMembers = { alice.jid(), bob.jid() };
    }
    const auto first = alice.send(room, u"one"_s, QXmppMessage::GroupChat);
    QCOMPARE(bob.receive(alice, first, room + u"/alice"), QList { u"one"_s });

    // Carol joins: added by the next sender
    for (auto *account : { &alice, &bob, &carol }) {
        account->roomMembers.append(carol.jid());
    }
    const auto two = bob.send(room, u"two"_s, QXmppMessage::GroupChat);
    QCOMPARE(count(two, u"commit"), 1);
    QCOMPARE(count(two, u"welcome"), 1);
    QCOMPARE(alice.receive(bob, two, room + u"/bob"), QList { u"two"_s });
    QCOMPARE(carol.receive(bob, two, room + u"/bob"), QList { u"two"_s });

    // Bob leaves: removed by the next sender, he can not read the following messages
    for (auto *account : { &alice, &bob, &carol }) {
        account->roomMembers.removeAll(bob.jid());
    }
    const auto three = carol.send(room, u"three"_s, QXmppMessage::GroupChat);
    QCOMPARE(count(three, u"commit"), 1);
    QCOMPARE(alice.receive(carol, three, room + u"/carol"), QList { u"three"_s });
    QVERIFY(bob.receive(carol, three, room + u"/carol") != QList { u"three"_s });

    const auto four = alice.send(room, u"four"_s, QXmppMessage::GroupChat);
    QCOMPARE(count(four, u"commit"), 0);
    QCOMPARE(carol.receive(alice, four, room + u"/alice"), QList { u"four"_s });
    QVERIFY(bob.receive(alice, four, room + u"/alice") != QList { u"four"_s });
}

// Two members add a new member at the same time. The room reflects both messages to everyone in
// the same order, all devices end in the same branch.
void tst_MlsManager::roomConcurrentCommits()
{
    const auto room = u"tea@party.lit"_s;
    FakePubSubService service;
    Account alice(service, u"alice@wonderland.lit/rabbithole"_s);
    Account bob(service, u"bob@builder.lit/site"_s);
    Account carol(service, u"carol@builder.lit/phone"_s);
    for (auto *account : { &alice, &bob, &carol }) {
        account->setUp();
        account->roomMembers = { alice.jid(), bob.jid() };
    }
    QCOMPARE(bob.receive(alice, alice.send(room, u"one"_s, QXmppMessage::GroupChat), room + u"/alice"), QList { u"one"_s });

    for (auto *account : { &alice, &bob, &carol }) {
        account->roomMembers.append(carol.jid());
    }
    const auto fromAlice = alice.send(room, u"from alice"_s, QXmppMessage::GroupChat);
    const auto fromBob = bob.send(room, u"from bob"_s, QXmppMessage::GroupChat);
    QCOMPARE(count(fromAlice, u"commit"), 1);
    QCOMPARE(count(fromBob, u"commit"), 1);

    // in the order of the room
    QCOMPARE(alice.receive(alice, fromAlice, room + u"/alice"), QList { QString() });
    QCOMPARE(bob.receive(alice, fromAlice, room + u"/alice"), QList { u"from alice"_s });
    QCOMPARE(carol.receive(alice, fromAlice, room + u"/alice"), QList { u"from alice"_s });
    QCOMPARE(alice.receive(bob, fromBob, room + u"/bob"), QList { u"from bob"_s });
    QCOMPARE(bob.receive(bob, fromBob, room + u"/bob"), QList { QString() });
    QCOMPARE(carol.receive(bob, fromBob, room + u"/bob"), QList { u"from bob"_s });

    // all continue in the winning branch without new commits
    for (auto *sender : { &alice, &bob, &carol }) {
        const auto nick = sender->jid().section(u'@', 0, 0);
        const auto message = sender->send(room, u"next from "_s + nick, QXmppMessage::GroupChat);
        QCOMPARE(count(message, u"commit"), 0);
        for (auto *receiver : { &alice, &bob, &carol }) {
            if (receiver != sender) {
                QCOMPARE(receiver->receive(*sender, message, room + u'/' + nick), QList { QString(u"next from "_s + nick) });
            }
        }
    }
}

QXMPP_TEST_MAIN(tst_MlsGroup, tst_MlsManager)

#include "MlsManager.moc"
