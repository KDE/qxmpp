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

    // Sends a message and returns the sent XML.
    QString send(const QString &to, const QString &body)
    {
        QXmppMessage message;
        message.setTo(to);
        message.setBody(body);
        sendError.clear();
        auto task = client.sendMessage(std::move(message));
        service.process();
        if (auto *error = task.isFinished() ? std::get_if<QXmppError>(&task.result()) : nullptr) {
            sendError = error->description;
            return {};
        }
        const auto packets = service.takeOtherPackets(client);
        return packets.isEmpty() ? QString() : packets.constLast();
    }

    // Injects a message sent by the account, e.g. a carbon copy for another own device, and
    // returns the bodies of the delivered messages.
    QList<QString> receive(Account &sender, QString xml)
    {
        QSignalSpy spy(&client, &QXmppClient::messageReceived);
        xml.replace(u"<message "_s, u"<message from='"_s + sender.client.configuration().jid() + u"' "_s);
        client.injectMessage(xml);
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
    std::optional<QXmppE2eeMetadata> receivedMetadata;
    std::optional<QXmppError> decryptionError;
};

static int count(const QString &xml, QStringView element)
{
    return int(xml.count(u"<"_s + element + u">"_s));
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

QXMPP_TEST_MAIN(tst_MlsGroup, tst_MlsManager)

#include "MlsManager.moc"
