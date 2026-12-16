// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppOmemoPortableData.h"

#include "OmemoSession.h"
#include "StringLiterals.h"
#include "util.h"

#include <QTest>

using namespace QXmpp;
using namespace QXmpp::Omemo;
using namespace QXmpp::Omemo::Private;

constexpr uint32_t SIGNED_PRE_KEY_ID = 1;
constexpr uint32_t PRE_KEY_COUNT = 5;
constexpr qint64 CREATION_TIMESTAMP = 1767225600000;

// A device with its own state for one version, stored as in QXmpp::OmemoStorage.
struct TestDevice {
    TestDevice(const SignalContext &context, Version version, QString jid)
        : version(version), jid(std::move(jid))
    {
        device.deviceId = *context.generateDeviceId();
        device.identity = *context.generateIdentityKeyPair();
        device.signedPreKeys.insert(SIGNED_PRE_KEY_ID, { *context.generateSignedPreKey(device.identity, SIGNED_PRE_KEY_ID, CREATION_TIMESTAMP), QDateTime::fromMSecsSinceEpoch(CREATION_TIMESTAMP, QTimeZone::UTC) });
        device.latestSignedPreKeyId = SIGNED_PRE_KEY_ID;
        keys.preKeys = context.generatePreKeys(1, PRE_KEY_COUNT);
        keys.latestPreKeyId = PRE_KEY_COUNT;
        layer = std::make_unique<SessionLayer>(context, version, device, keys);
    }

    Address address() const { return { jid, device.deviceId }; }

    // The identity keys of other devices are only known to the manager.
    OmemoStorage::Data storageData(const QHash<Address, QByteArray> &identityKeys) const
    {
        OmemoStorage::Data data;
        data.ownDevice = OmemoStorage::OwnDevice {
            .id = device.deviceId,
            .privateIdentityKey = device.identity.privateKey.toByteArray(),
            .publicIdentityKey = device.identity.publicKey,
            .latestSignedPreKeyId = device.latestSignedPreKeyId,
            .latestPreKeyIds = { { version, keys.latestPreKeyId } },
        };
        for (const auto &[id, key] : device.signedPreKeys.asKeyValueRange()) {
            data.signedPreKeys.append({ .id = id, .data = key.record.toByteArray(), .creationDate = key.creationDate });
        }
        auto preKeyIds = keys.preKeys.keys();
        std::ranges::sort(preKeyIds);
        for (const auto id : std::as_const(preKeyIds)) {
            data.preKeys.append({ .version = version, .id = id, .data = keys.preKeys.value(id).toByteArray() });
        }
        for (const auto &[address, session] : keys.sessions.asKeyValueRange()) {
            data.devices.append({
                .version = version,
                .jid = address.jid,
                .id = address.deviceId,
                .key = identityKeys.value(address),
                .session = session,
            });
        }
        return data;
    }

    // Replaces the state by the stored data, as when loading the storage.
    void load(const SignalContext &context, const OmemoStorage::Data &data)
    {
        layer.reset();
        device = {};
        keys = {};
        device.deviceId = data.ownDevice->id;
        device.identity = { SecureByteArray(data.ownDevice->privateIdentityKey), data.ownDevice->publicIdentityKey };
        device.latestSignedPreKeyId = data.ownDevice->latestSignedPreKeyId;
        for (const auto &key : data.signedPreKeys) {
            device.signedPreKeys.insert(key.id, { SecureByteArray(key.data), key.creationDate });
        }
        for (const auto &key : data.preKeys) {
            keys.preKeys.insert(key.id, SecureByteArray(key.data));
        }
        for (const auto &storedDevice : data.devices) {
            if (!storedDevice.session.isEmpty()) {
                keys.sessions.insert({ storedDevice.jid, storedDevice.id }, storedDevice.session);
            }
        }
        layer = std::make_unique<SessionLayer>(context, version, device, keys);
    }

    Version version;
    QString jid;
    DeviceKeys device;
    VersionKeys keys;
    std::unique_ptr<SessionLayer> layer;
};

static SecureByteArray secure(QByteArrayView data)
{
    return SecureByteArray(data.toByteArray());
}

class tst_OmemoPortableData : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void initTestCase();
    Q_SLOT void sessions_data();
    Q_SLOT void sessions();
    Q_SLOT void pendingKeyExchange();
    Q_SLOT void previousStates();
    Q_SLOT void bothVersions();
    Q_SLOT void invalidOwnDevice();
    Q_SLOT void invalidKeys();
    Q_SLOT void invalidSessions();
    Q_SLOT void unreadableRecords();
    Q_SLOT void withoutOwnDevice();

    void establish(TestDevice &alice, TestDevice &bob);
    // Converts the data into the portable form and back, which must give the same data.
    PortableData roundtrip(const OmemoStorage::Data &data);

    std::unique_ptr<SignalContext> m_context;
};

void tst_OmemoPortableData::initTestCase()
{
    m_context = std::make_unique<SignalContext>();
    QVERIFY(m_context->isValid());
}

void tst_OmemoPortableData::establish(TestDevice &alice, TestDevice &bob)
{
    const auto bundle = expectVariant<Bundle>(bob.layer->ownBundle(SIGNED_PRE_KEY_ID, 2));
    expectVariant<Success>(alice.layer->buildSession(bob.address(), bundle));
    const auto keyExchange = expectVariant<EncryptedKey>(alice.layer->encrypt(bob.address(), secure("hello")));
    QCOMPARE(expectVariant<DecryptedKey>(bob.layer->decrypt(alice.address(), keyExchange.data, true)).data, secure("hello"));
    const auto answer = expectVariant<EncryptedKey>(bob.layer->encrypt(alice.address(), secure("hi")));
    QCOMPARE(expectVariant<DecryptedKey>(alice.layer->decrypt(bob.address(), answer.data, false)).data, secure("hi"));
}

PortableData tst_OmemoPortableData::roundtrip(const OmemoStorage::Data &data)
{
    auto portable = expectVariant<PortableData>(toPortableData(data));
    const auto converted = expectVariant<OmemoStorage::Data>(fromPortableData(portable));

    // The records of libomemo-c are written identically.
    [&] {
        QCOMPARE(converted.ownDevice, data.ownDevice);
        QCOMPARE(converted.signedPreKeys, data.signedPreKeys);
        QCOMPARE(converted.preKeys, data.preKeys);
        QCOMPARE(converted.devices, data.devices);
        QVERIFY(converted.subscriptions.isEmpty());
    }();
    return portable;
}

void tst_OmemoPortableData::sessions_data()
{
    QTest::addColumn<Version>("version");
    QTest::newRow("omemo0") << Version::Omemo0;
    QTest::newRow("omemo2") << Version::Omemo2;
}

void tst_OmemoPortableData::sessions()
{
    QFETCH(Version, version);

    TestDevice alice(*m_context, version, u"alice@example.org"_s);
    TestDevice bob(*m_context, version, u"bob@example.org"_s);
    establish(alice, bob);

    QList<EncryptedKey> messages;
    for (int i = 0; i < 4; ++i) {
        messages.append(expectVariant<EncryptedKey>(alice.layer->encrypt(bob.address(), secure(QByteArray::number(i)))));
    }
    // Messages 0 and 2 are skipped.
    for (const auto i : { 1, 3 }) {
        QCOMPARE(expectVariant<DecryptedKey>(bob.layer->decrypt(alice.address(), messages.at(i).data, false)).data, secure(QByteArray::number(i)));
    }

    const auto portable = roundtrip(bob.storageData({ { alice.address(), alice.layer->ownIdentityKey() } }));
    if (QTest::currentTestFailed()) {
        return;
    }

    QVERIFY(portable.ownDevice);
    QCOMPARE(portable.ownDevice->id, bob.device.deviceId);
    QCOMPARE(portable.ownDevice->privateIdentityKey.size(), 32);
    QCOMPARE(portable.ownDevice->publicIdentityKey, bob.device.identity.publicKey);
    QCOMPARE(portable.signedPreKeys.size(), 1);
    const auto &signedPreKey = portable.signedPreKeys.first();
    QCOMPARE(signedPreKey.keyPair.publicKey.size(), 32);
    QCOMPARE(signedPreKey.keyPair.privateKey.size(), 32);
    QCOMPARE(signedPreKey.signature.size(), 64);
    QCOMPARE(signedPreKey.omemo0Signature.size(), 64);
    QCOMPARE(signedPreKey.creationDate, QDateTime::fromMSecsSinceEpoch(CREATION_TIMESTAMP, QTimeZone::UTC));
    // Pre key 2 has been used for the session.
    QCOMPARE(portable.preKeys.size(), int(PRE_KEY_COUNT - 1));
    QVERIFY(std::ranges::all_of(portable.preKeys, [&](const auto &key) {
        return key.version == version && key.keyPair.publicKey.size() == 32 && key.keyPair.privateKey.size() == 32;
    }));

    QCOMPARE(portable.devices.size(), 1);
    const auto &device = portable.devices.first();
    QCOMPARE(device.version, version);
    QCOMPARE(device.jid, alice.jid);
    QCOMPARE(device.id, alice.device.deviceId);
    QVERIFY(device.session);
    QVERIFY(device.session->previousStates.isEmpty());
    const auto &state = device.session->state;
    QCOMPARE(state.rootKey.size(), 32);
    QCOMPARE(state.ownIdentityKey, bob.layer->ownIdentityKey());
    QCOMPARE(state.identityKey, alice.layer->ownIdentityKey());
    QCOMPARE(state.keyExchangeEphemeralKey.size(), 32);
    QVERIFY(!state.initiated);
    QVERIFY(!state.pendingKeyExchange);
    // Bob's answer was sent in the previous sending chain, Alice's messages made a ratchet step.
    QVERIFY(state.sendingChain);
    QCOMPARE(state.sendingChain->index, 0u);
    // the index of Bob's answer
    QCOMPARE(state.previousCounter, 0u);
    // the chain of Alice's first message and the one after the ratchet step
    QCOMPARE(state.receivingChains.size(), 2);
    QCOMPARE(state.receivingChains.first().index, 1u);
    QVERIFY(state.receivingChains.first().skippedMessageKeys.isEmpty());
    const auto &chain = state.receivingChains.last();
    QCOMPARE(chain.index, 4u);
    QCOMPARE(chain.skippedMessageKeys.size(), 2);
    QCOMPARE(chain.skippedMessageKeys.at(0).index, 0u);
    QCOMPARE(chain.skippedMessageKeys.at(1).index, 2u);
    QCOMPARE(chain.skippedMessageKeys.at(0).keyMaterial.size(), 80);

    // The restored device decrypts the skipped messages and continues the session.
    bob.load(*m_context, expectVariant<OmemoStorage::Data>(fromPortableData(portable)));
    for (const auto i : { 0, 2 }) {
        QCOMPARE(expectVariant<DecryptedKey>(bob.layer->decrypt(alice.address(), messages.at(i).data, false)).data, secure(QByteArray::number(i)));
    }
    const auto answer = expectVariant<EncryptedKey>(bob.layer->encrypt(alice.address(), secure("answer")));
    QVERIFY(!answer.isKeyExchange);
    QCOMPARE(expectVariant<DecryptedKey>(alice.layer->decrypt(bob.address(), answer.data, false)).data, secure("answer"));
    const auto next = expectVariant<EncryptedKey>(alice.layer->encrypt(bob.address(), secure("next")));
    QCOMPARE(expectVariant<DecryptedKey>(bob.layer->decrypt(alice.address(), next.data, false)).data, secure("next"));

    // The restored keys are usable for new sessions.
    TestDevice carol(*m_context, version, u"carol@example.org"_s);
    const auto bundle = expectVariant<Bundle>(bob.layer->ownBundle(SIGNED_PRE_KEY_ID, 4));
    expectVariant<Success>(carol.layer->buildSession(bob.address(), bundle));
    const auto keyExchange = expectVariant<EncryptedKey>(carol.layer->encrypt(bob.address(), secure("carol")));
    QCOMPARE(expectVariant<DecryptedKey>(bob.layer->decrypt(carol.address(), keyExchange.data, true)).data, secure("carol"));
}

void tst_OmemoPortableData::pendingKeyExchange()
{
    TestDevice alice(*m_context, Version::Omemo2, u"alice@example.org"_s);
    TestDevice bob(*m_context, Version::Omemo2, u"bob@example.org"_s);

    const auto bundle = expectVariant<Bundle>(bob.layer->ownBundle(SIGNED_PRE_KEY_ID, 3));
    expectVariant<Success>(alice.layer->buildSession(bob.address(), bundle));
    const auto first = expectVariant<EncryptedKey>(alice.layer->encrypt(bob.address(), secure("first")));
    QVERIFY(first.isKeyExchange);

    const auto portable = roundtrip(alice.storageData({ { bob.address(), bundle.identityKey } }));
    if (QTest::currentTestFailed()) {
        return;
    }
    const auto &state = portable.devices.first().session->state;
    QVERIFY(state.initiated);
    QVERIFY(state.pendingKeyExchange);
    QCOMPARE(state.pendingKeyExchange->preKeyId, std::optional<uint32_t>(3));
    QCOMPARE(state.pendingKeyExchange->signedPreKeyId, SIGNED_PRE_KEY_ID);
    QCOMPARE(state.pendingKeyExchange->ephemeralKey, state.keyExchangeEphemeralKey);
    // The receiving chain of Bob's signed pre key, which Bob uses as the first ratchet key
    QCOMPARE(state.receivingChains.size(), 1);
    QCOMPARE(state.receivingChains.first().ratchetKey, bundle.signedPreKey);
    QCOMPARE(state.receivingChains.first().index, 0u);

    // The restored device sends the key exchange until Bob answers.
    alice.load(*m_context, expectVariant<OmemoStorage::Data>(fromPortableData(portable)));
    QVERIFY(alice.layer->isKeyExchangeUnanswered(bob.address()));
    const auto second = expectVariant<EncryptedKey>(alice.layer->encrypt(bob.address(), secure("second")));
    QVERIFY(second.isKeyExchange);
    QCOMPARE(expectVariant<DecryptedKey>(bob.layer->decrypt(alice.address(), second.data, true)).data, secure("second"));
    QCOMPARE(expectVariant<DecryptedKey>(bob.layer->decrypt(alice.address(), first.data, true)).data, secure("first"));
}

void tst_OmemoPortableData::previousStates()
{
    TestDevice alice(*m_context, Version::Omemo2, u"alice@example.org"_s);
    TestDevice bob(*m_context, Version::Omemo2, u"bob@example.org"_s);
    establish(alice, bob);
    const auto delayed = expectVariant<EncryptedKey>(alice.layer->encrypt(bob.address(), secure("delayed")));

    // Bob receives a new key exchange from Alice and keeps the previous session state.
    const auto bundle = expectVariant<Bundle>(bob.layer->ownBundle(SIGNED_PRE_KEY_ID, 4));
    expectVariant<Success>(alice.layer->buildSession(bob.address(), bundle));
    const auto keyExchange = expectVariant<EncryptedKey>(alice.layer->encrypt(bob.address(), secure("new")));
    QCOMPARE(expectVariant<DecryptedKey>(bob.layer->decrypt(alice.address(), keyExchange.data, true)).data, secure("new"));

    const auto portable = roundtrip(bob.storageData({ { alice.address(), alice.layer->ownIdentityKey() } }));
    if (QTest::currentTestFailed()) {
        return;
    }
    const auto &session = *portable.devices.first().session;
    QCOMPARE(session.previousStates.size(), 1);
    QVERIFY(session.previousStates.first().rootKey != session.state.rootKey);

    bob.load(*m_context, expectVariant<OmemoStorage::Data>(fromPortableData(portable)));
    QCOMPARE(expectVariant<DecryptedKey>(bob.layer->decrypt(alice.address(), delayed.data, false)).data, secure("delayed"));
}

void tst_OmemoPortableData::bothVersions()
{
    TestDevice alice(*m_context, Version::Omemo0, u"alice@example.org"_s);
    TestDevice bob(*m_context, Version::Omemo0, u"bob@example.org"_s);
    establish(alice, bob);

    // Pre keys and devices of OMEMO 2 next to those of OMEMO 0
    auto data = alice.storageData({ { bob.address(), bob.layer->ownIdentityKey() } });
    const auto omemo2PreKeys = m_context->generatePreKeys(1, PRE_KEY_COUNT);
    for (uint32_t id = 1; id <= PRE_KEY_COUNT; ++id) {
        data.preKeys.append({ .version = Version::Omemo2, .id = id, .data = omemo2PreKeys.value(id).toByteArray() });
    }
    data.ownDevice->latestPreKeyIds.append({ Version::Omemo2, PRE_KEY_COUNT });
    data.devices.append({
        .version = Version::Omemo2,
        .jid = bob.jid,
        .id = bob.device.deviceId,
        .label = u"Phone"_s,
        .labelSignature = "signature",
        .key = bob.device.identity.publicKey,
        .unrespondedSentStanzasCount = 3,
        .removalFromDeviceListDate = QDateTime({ 2026, 12, 1 }, {}, QTimeZone::UTC),
    });

    const auto portable = roundtrip(data);
    if (QTest::currentTestFailed()) {
        return;
    }
    QCOMPARE(portable.ownDevice->latestPreKeyIds.size(), 2);
    QCOMPARE(std::ranges::count(portable.preKeys, Version::Omemo2, &PortableData::PreKey::version), qsizetype(PRE_KEY_COUNT));
    QCOMPARE(portable.devices.size(), 2);
    QVERIFY(portable.devices.at(0).session);
    QCOMPARE(portable.devices.at(0).session->state.identityKey.size(), 33);
    QVERIFY(!portable.devices.at(1).session);
    QCOMPARE(portable.devices.at(1).label, u"Phone"_s);
    QCOMPARE(portable.devices.at(1).unrespondedSentStanzasCount, 3);
}

void tst_OmemoPortableData::invalidOwnDevice()
{
    TestDevice alice(*m_context, Version::Omemo2, u"alice@example.org"_s);
    TestDevice bob(*m_context, Version::Omemo2, u"bob@example.org"_s);
    const auto portable = expectVariant<PortableData>(toPortableData(alice.storageData({})));

    auto otherKey = portable;
    otherKey.ownDevice->privateIdentityKey = bob.device.identity.privateKey.toByteArray();
    QVERIFY(std::holds_alternative<QXmppError>(fromPortableData(otherKey)));

    auto shortKey = portable;
    shortKey.ownDevice->publicIdentityKey.chop(1);
    QVERIFY(std::holds_alternative<QXmppError>(fromPortableData(shortKey)));

    auto noId = portable;
    noId.ownDevice->id = 0;
    QVERIFY(std::holds_alternative<QXmppError>(fromPortableData(noId)));

    auto data = alice.storageData({});
    data.ownDevice->privateIdentityKey = QByteArray(32, 'x');
    QVERIFY(std::holds_alternative<QXmppError>(toPortableData(data)));
}

void tst_OmemoPortableData::invalidKeys()
{
    TestDevice alice(*m_context, Version::Omemo2, u"alice@example.org"_s);
    TestDevice bob(*m_context, Version::Omemo2, u"bob@example.org"_s);
    const auto portable = expectVariant<PortableData>(toPortableData(alice.storageData({})));
    const auto bobPortable = expectVariant<PortableData>(toPortableData(bob.storageData({})));

    // signed with another identity key
    auto otherSignature = portable;
    otherSignature.signedPreKeys = bobPortable.signedPreKeys;
    QVERIFY(expectVariant<OmemoStorage::Data>(fromPortableData(otherSignature)).signedPreKeys.isEmpty());

    // One of both signatures is enough.
    auto omemo0Only = portable;
    omemo0Only.signedPreKeys.first().signature.clear();
    QCOMPARE(expectVariant<OmemoStorage::Data>(fromPortableData(omemo0Only)).signedPreKeys.size(), 1);

    auto noSignature = omemo0Only;
    noSignature.signedPreKeys.first().omemo0Signature.clear();
    QVERIFY(expectVariant<OmemoStorage::Data>(fromPortableData(noSignature)).signedPreKeys.isEmpty());

    auto otherPrivateKeys = portable;
    otherPrivateKeys.signedPreKeys.first().keyPair.privateKey = portable.preKeys.first().keyPair.privateKey;
    otherPrivateKeys.preKeys.first().keyPair.privateKey = portable.preKeys.last().keyPair.privateKey;
    const auto converted = expectVariant<OmemoStorage::Data>(fromPortableData(otherPrivateKeys));
    QVERIFY(converted.signedPreKeys.isEmpty());
    QCOMPARE(converted.preKeys.size(), int(PRE_KEY_COUNT - 1));
}

void tst_OmemoPortableData::invalidSessions()
{
    TestDevice alice(*m_context, Version::Omemo2, u"alice@example.org"_s);
    TestDevice bob(*m_context, Version::Omemo2, u"bob@example.org"_s);
    establish(alice, bob);
    const auto portable = expectVariant<PortableData>(toPortableData(bob.storageData({ { alice.address(), alice.layer->ownIdentityKey() } })));
    QVERIFY(portable.devices.first().session);

    // The session is left out, the device is kept.
    const auto check = [](const PortableData &data) {
        const auto converted = expectVariant<OmemoStorage::Data>(fromPortableData(data));
        QCOMPARE(converted.devices.size(), 1);
        QVERIFY(converted.devices.first().session.isEmpty());
    };

    auto shortRootKey = portable;
    shortRootKey.devices.first().session->state.rootKey.chop(1);
    check(shortRootKey);

    // identity key of OMEMO 0 in a session of OMEMO 2
    auto wrongVersion = portable;
    wrongVersion.devices.first().session->state.identityKey = omemo0IdentityKey(alice.device.identity.publicKey);
    check(wrongVersion);

    auto wrongSendingKey = portable;
    wrongSendingKey.devices.first().session->state.sendingChain->ratchetKey.privateKey = QByteArray(32, 'x');
    check(wrongSendingKey);

    auto tooManyChains = portable;
    auto &chains = tooManyChains.devices.first().session->state.receivingChains;
    while (chains.size() <= 5) {
        chains.append(chains.first());
    }
    check(tooManyChains);

    auto wrongKeyMaterial = portable;
    wrongKeyMaterial.devices.first().session->state.receivingChains.first().skippedMessageKeys.append({ .index = 7, .keyMaterial = QByteArray(79, 'k') });
    check(wrongKeyMaterial);

    auto tooManyKeys = portable;
    tooManyKeys.devices.first().session->state.receivingChains.first().skippedMessageKeys =
        QList<PortableData::SkippedMessageKey>(2001, { .index = 7, .keyMaterial = QByteArray(80, 'k') });
    check(tooManyKeys);

    auto tooManyStates = portable;
    tooManyStates.devices.first().session->previousStates = QList<PortableData::SessionState>(41, portable.devices.first().session->state);
    check(tooManyStates);

    auto invalidDevice = portable;
    invalidDevice.devices.first().id = 0;
    QVERIFY(expectVariant<OmemoStorage::Data>(fromPortableData(invalidDevice)).devices.isEmpty());
}

void tst_OmemoPortableData::unreadableRecords()
{
    TestDevice alice(*m_context, Version::Omemo2, u"alice@example.org"_s);
    TestDevice bob(*m_context, Version::Omemo2, u"bob@example.org"_s);
    establish(alice, bob);
    const auto data = bob.storageData({ { alice.address(), alice.layer->ownIdentityKey() } });

    // a session of the other version
    auto otherVersion = data;
    otherVersion.devices.first().version = Version::Omemo0;
    QVERIFY(!expectVariant<PortableData>(toPortableData(otherVersion)).devices.first().session);

    for (const auto size : { 1, 10, 100 }) {
        auto truncated = data;
        truncated.devices.first().session.chop(size);
        truncated.signedPreKeys.first().data.chop(size);
        truncated.preKeys.first().data.chop(size);
        const auto portable = expectVariant<PortableData>(toPortableData(truncated));
        QCOMPARE(portable.devices.size(), 1);
        QVERIFY(!portable.devices.first().session);
        QVERIFY(portable.signedPreKeys.isEmpty());
        QCOMPARE(portable.preKeys.size(), data.preKeys.size() - 1);
    }

    auto garbage = data;
    garbage.devices.first().session = QByteArray(64, '\xff');
    garbage.preKeys.first().data = "\x08";
    const auto portable = expectVariant<PortableData>(toPortableData(garbage));
    QVERIFY(!portable.devices.first().session);
    QCOMPARE(portable.preKeys.size(), data.preKeys.size() - 1);

    // Unknown fields are ignored (field 127, varint 1).
    auto unknownFields = data;
    unknownFields.devices.first().session.append("\xf8\x07\x01", 3);
    QVERIFY(expectVariant<PortableData>(toPortableData(unknownFields)).devices.first().session);
}

void tst_OmemoPortableData::withoutOwnDevice()
{
    TestDevice alice(*m_context, Version::Omemo2, u"alice@example.org"_s);
    TestDevice bob(*m_context, Version::Omemo2, u"bob@example.org"_s);
    establish(alice, bob);
    auto data = bob.storageData({ { alice.address(), alice.layer->ownIdentityKey() } });
    data.ownDevice.reset();

    // The keys and sessions of the own device are left out, the devices are kept.
    const auto portable = expectVariant<PortableData>(toPortableData(data));
    QVERIFY(!portable.ownDevice);
    QVERIFY(portable.signedPreKeys.isEmpty());
    QVERIFY(portable.preKeys.isEmpty());
    QCOMPARE(portable.devices.size(), 1);
    QVERIFY(!portable.devices.first().session);
    QCOMPARE(portable.devices.first().key, alice.layer->ownIdentityKey());

    const auto converted = expectVariant<OmemoStorage::Data>(fromPortableData(portable));
    QVERIFY(!converted.ownDevice);
    QCOMPARE(converted.devices.size(), 1);
}

QTEST_MAIN(tst_OmemoPortableData)
#include "OmemoPortableData.moc"
