// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppOmemoPortableData.h"

#include "OmemoSession.h"
#include "StringLiterals.h"

#include <QLoggingCategory>

using namespace QXmpp;
using namespace QXmpp::Omemo;
using namespace QXmpp::Omemo::Private;

Q_LOGGING_CATEGORY(QXMPP_OMEMO_PORTABLE_DATA, "org.qxmpp.omemo.portabledata")

namespace {

// libomemo-c stores its records in the protobuf format of libsignal (LocalStorageProtocol.proto).
// Its public API cannot list the receiving chains and skipped message keys of a session, so the
// records are read and written here. protobuf-c writes the fields in the order of their numbers,
// so records written here are identical to the ones of libomemo-c.
namespace Protobuf {

enum WireType : uint8_t {
    Varint = 0,
    Fixed64 = 1,
    LengthDelimited = 2,
    Fixed32 = 5,
};

struct Field {
    uint32_t number = 0;
    WireType type = Varint;
    uint64_t value = 0;
    QByteArray bytes;
};

class Reader
{
public:
    explicit Reader(const QByteArray &data) : m_data(data) { }

    bool hasError() const { return m_error; }

    // Reads the next field, false at the end or on errors.
    bool next(Field &field)
    {
        if (m_error || m_position >= m_data.size()) {
            return false;
        }
        const auto tag = readVarint();
        if (!tag || (*tag >> 3) == 0 || (*tag >> 3) > std::numeric_limits<uint32_t>::max()) {
            return fail();
        }
        field.number = uint32_t(*tag >> 3);
        field.type = WireType(*tag & 0x7);
        field.bytes.clear();

        switch (field.type) {
        case Varint:
            if (const auto value = readVarint()) {
                field.value = *value;
                return true;
            }
            return fail();
        case Fixed64:
        case Fixed32: {
            const qsizetype size = field.type == Fixed64 ? 8 : 4;
            if (m_data.size() - m_position < size) {
                return fail();
            }
            field.value = 0;
            for (qsizetype i = size - 1; i >= 0; --i) {
                field.value = (field.value << 8) | uint8_t(m_data.at(m_position + i));
            }
            m_position += size;
            return true;
        }
        case LengthDelimited: {
            const auto size = readVarint();
            if (!size || *size > uint64_t(m_data.size() - m_position)) {
                return fail();
            }
            field.bytes = m_data.mid(m_position, qsizetype(*size));
            m_position += qsizetype(*size);
            return true;
        }
        }
        return fail();
    }

private:
    std::optional<uint64_t> readVarint()
    {
        uint64_t value = 0;
        for (int shift = 0; shift < 64 && m_position < m_data.size(); shift += 7) {
            const auto byte = uint8_t(m_data.at(m_position++));
            value |= uint64_t(byte & 0x7f) << shift;
            if (!(byte & 0x80)) {
                return value;
            }
        }
        return {};
    }

    bool fail()
    {
        m_error = true;
        return false;
    }

    const QByteArray &m_data;
    qsizetype m_position = 0;
    bool m_error = false;
};

class Writer
{
public:
    void writeVarint(uint32_t number, uint64_t value)
    {
        writeTag(number, Varint);
        appendVarint(value);
    }

    // int32 fields are sign extended to 64 bits
    void writeInt32(uint32_t number, int32_t value) { writeVarint(number, uint64_t(int64_t(value))); }

    void writeFixed64(uint32_t number, uint64_t value)
    {
        writeTag(number, Fixed64);
        for (int i = 0; i < 8; ++i) {
            m_data.append(char(value >> (8 * i)));
        }
    }

    void writeBytes(uint32_t number, const QByteArray &bytes)
    {
        writeTag(number, LengthDelimited);
        appendVarint(uint64_t(bytes.size()));
        m_data.append(bytes);
    }

    const QByteArray &data() const { return m_data; }

private:
    void writeTag(uint32_t number, WireType type) { appendVarint((uint64_t(number) << 3) | type); }

    void appendVarint(uint64_t value)
    {
        while (value >= 0x80) {
            m_data.append(char((value & 0x7f) | 0x80));
            value >>= 7;
        }
        m_data.append(char(value));
    }

    QByteArray m_data;
};

}  // namespace Protobuf

using Protobuf::Field;
using Protobuf::Reader;
using Protobuf::Writer;

constexpr qsizetype KEY_SIZE = 32;
constexpr char CURVE25519_TYPE = 0x05;
constexpr qsizetype SIGNATURE_SIZE = 64;
constexpr qsizetype MESSAGE_KEY_SIZES[] = { 32, 32, 16 };
constexpr qsizetype KEY_MATERIAL_SIZE = MESSAGE_KEY_SIZES[0] + MESSAGE_KEY_SIZES[1] + MESSAGE_KEY_SIZES[2];

// session versions of libomemo-c
constexpr uint32_t SESSION_VERSION_OMEMO_0 = 3;
constexpr uint32_t SESSION_VERSION_OMEMO_2 = 4;

// limits of libomemo-c
constexpr qsizetype MAX_RECEIVING_CHAINS = 5;
constexpr qsizetype MAX_PREVIOUS_STATES = 40;
constexpr qsizetype MAX_SKIPPED_MESSAGE_KEYS = 2000;

uint32_t sessionVersion(Version version)
{
    return version == Version::Omemo2 ? SESSION_VERSION_OMEMO_2 : SESSION_VERSION_OMEMO_0;
}

// libomemo-c serializes Curve25519 public keys with a type prefix.
std::optional<QByteArray> decodePublicKey(const QByteArray &key)
{
    if (key.size() == KEY_SIZE + 1 && key.at(0) == CURVE25519_TYPE) {
        return key.mid(1);
    }
    return {};
}

QByteArray encodePublicKey(const QByteArray &key)
{
    return CURVE25519_TYPE + key;
}

bool isValidIdentityKey(const QByteArray &key, Version version)
{
    if (version == Version::Omemo2) {
        return key.size() == KEY_SIZE;
    }
    return key.size() == KEY_SIZE + 1 && key.at(0) == CURVE25519_TYPE;
}

// Each field of a message may occur only once, except for repeated ones.
template<typename Handler>
bool parseMessage(const QByteArray &data, Handler handler)
{
    Reader reader(data);
    Field field;
    while (reader.next(field)) {
        if (!handler(field)) {
            return false;
        }
    }
    return !reader.hasError();
}

bool isBytes(const Field &field) { return field.type == Protobuf::LengthDelimited; }
bool isVarint(const Field &field) { return field.type == Protobuf::Varint; }

// ============================================================
// Reading

std::optional<PortableData::PreKey> parsePreKey(const OmemoStorage::PreKey &key)
{
    PortableData::PreKey result { .version = key.version, .id = key.id };
    std::optional<uint32_t> id;
    std::optional<QByteArray> publicKey;

    const auto ok = parseMessage(key.data, [&](const Field &field) {
        switch (field.number) {
        case 1:
            id = uint32_t(field.value);
            return isVarint(field);
        case 2:
            publicKey = decodePublicKey(field.bytes);
            return isBytes(field);
        case 3:
            result.keyPair.privateKey = field.bytes;
            return isBytes(field);
        default:
            return true;
        }
    });

    if (!ok || id != key.id || !publicKey) {
        return {};
    }
    result.keyPair.publicKey = *publicKey;
    return result;
}

std::optional<PortableData::SignedPreKey> parseSignedPreKey(const OmemoStorage::SignedPreKey &key)
{
    PortableData::SignedPreKey result { .id = key.id, .creationDate = key.creationDate };
    std::optional<uint32_t> id;
    std::optional<QByteArray> publicKey;

    const auto ok = parseMessage(key.data, [&](const Field &field) {
        switch (field.number) {
        case 1:
            id = uint32_t(field.value);
            return isVarint(field);
        case 2:
            publicKey = decodePublicKey(field.bytes);
            return isBytes(field);
        case 3:
            result.keyPair.privateKey = field.bytes;
            return isBytes(field);
        case 4:
            result.omemo0Signature = field.bytes;
            return isBytes(field);
        case 5:
            // The timestamp is the creation date, which is stored separately too.
            return field.type == Protobuf::Fixed64;
        case 6:
            result.signature = field.bytes;
            return isBytes(field);
        default:
            return true;
        }
    });

    if (!ok || id != key.id || !publicKey) {
        return {};
    }
    result.keyPair.publicKey = *publicKey;
    return result;
}

std::optional<std::pair<uint32_t, QByteArray>> parseChainKey(const QByteArray &data)
{
    std::pair<uint32_t, QByteArray> chainKey;
    const auto ok = parseMessage(data, [&](const Field &field) {
        switch (field.number) {
        case 1:
            chainKey.first = uint32_t(field.value);
            return isVarint(field);
        case 2:
            chainKey.second = field.bytes;
            return isBytes(field);
        default:
            return true;
        }
    });
    return ok ? std::optional(chainKey) : std::nullopt;
}

std::optional<PortableData::SkippedMessageKey> parseMessageKey(const QByteArray &data)
{
    PortableData::SkippedMessageKey key;
    QByteArray parts[3];
    const auto ok = parseMessage(data, [&](const Field &field) {
        switch (field.number) {
        case 1:
            key.index = uint32_t(field.value);
            return isVarint(field);
        case 2:
        case 3:
        case 4:
            parts[field.number - 2] = field.bytes;
            return isBytes(field);
        default:
            return true;
        }
    });
    if (!ok) {
        return {};
    }
    key.keyMaterial = parts[0] + parts[1] + parts[2];
    return key;
}

// a sending chain if privateRatchetKey is set
struct Chain {
    QByteArray ratchetKey;
    QByteArray privateRatchetKey;
    std::optional<std::pair<uint32_t, QByteArray>> chainKey;
    QList<PortableData::SkippedMessageKey> messageKeys;
};

std::optional<Chain> parseChain(const QByteArray &data)
{
    Chain chain;
    const auto ok = parseMessage(data, [&](const Field &field) {
        switch (field.number) {
        case 1:
            if (const auto key = decodePublicKey(field.bytes)) {
                chain.ratchetKey = *key;
                return isBytes(field);
            }
            return false;
        case 2:
            chain.privateRatchetKey = field.bytes;
            return isBytes(field);
        case 3:
            chain.chainKey = parseChainKey(field.bytes);
            return isBytes(field) && chain.chainKey.has_value();
        case 4:
            if (const auto key = parseMessageKey(field.bytes); key && isBytes(field)) {
                chain.messageKeys.append(*key);
                return true;
            }
            return false;
        default:
            return true;
        }
    });
    if (!ok || !chain.chainKey) {
        return {};
    }
    return chain;
}

std::optional<PortableData::PendingKeyExchange> parsePendingPreKey(const QByteArray &data)
{
    PortableData::PendingKeyExchange keyExchange;
    const auto ok = parseMessage(data, [&](const Field &field) {
        switch (field.number) {
        case 1:
            keyExchange.preKeyId = uint32_t(field.value);
            return isVarint(field);
        case 2:
            if (const auto key = decodePublicKey(field.bytes)) {
                keyExchange.ephemeralKey = *key;
                return isBytes(field);
            }
            return false;
        case 3:
            keyExchange.signedPreKeyId = uint32_t(field.value);
            return isVarint(field);
        default:
            return true;
        }
    });
    return ok ? std::optional(keyExchange) : std::nullopt;
}

std::optional<PortableData::SessionState> parseSessionState(const QByteArray &data, Version version)
{
    PortableData::SessionState state;
    std::optional<uint32_t> stateVersion;

    const auto ok = parseMessage(data, [&](const Field &field) {
        switch (field.number) {
        case 1:
            stateVersion = uint32_t(field.value);
            return isVarint(field);
        case 2:
            state.ownIdentityKey = field.bytes;
            return isBytes(field);
        case 3:
            state.identityKey = field.bytes;
            return isBytes(field);
        case 4:
            state.rootKey = field.bytes;
            return isBytes(field);
        case 5:
            state.previousCounter = uint32_t(field.value);
            return isVarint(field);
        case 6:
            if (const auto chain = parseChain(field.bytes); chain && isBytes(field) && !chain->privateRatchetKey.isEmpty()) {
                state.sendingChain = PortableData::SendingChain {
                    .ratchetKey = { chain->privateRatchetKey, chain->ratchetKey },
                    .chainKey = chain->chainKey->second,
                    .index = chain->chainKey->first,
                };
                return true;
            }
            return false;
        case 7:
            if (const auto chain = parseChain(field.bytes); chain && isBytes(field)) {
                state.receivingChains.append({
                    .ratchetKey = chain->ratchetKey,
                    .chainKey = chain->chainKey->second,
                    .index = chain->chainKey->first,
                    .skippedMessageKeys = chain->messageKeys,
                });
                return true;
            }
            return false;
        case 9:
            state.pendingKeyExchange = parsePendingPreKey(field.bytes);
            return isBytes(field) && state.pendingKeyExchange.has_value();
        case 13:
            if (const auto key = decodePublicKey(field.bytes)) {
                state.keyExchangeEphemeralKey = *key;
                return isBytes(field);
            }
            return false;
        case 14:
            state.initiated = field.value != 0;
            return isVarint(field);
        default:
            // 8: key exchange of the Signal protocol version 2, not used by OMEMO
            // 10, 11: device IDs, known from the device
            // 12: not used by libomemo-c
            return true;
        }
    });

    if (!ok || stateVersion != sessionVersion(version)) {
        return {};
    }
    return state;
}

std::optional<PortableData::Session> parseSession(const QByteArray &data, Version version)
{
    std::optional<PortableData::SessionState> state;
    QList<PortableData::SessionState> previousStates;

    const auto ok = parseMessage(data, [&](const Field &field) {
        switch (field.number) {
        case 1:
            state = parseSessionState(field.bytes, version);
            return isBytes(field) && state.has_value();
        case 2:
            if (auto previousState = parseSessionState(field.bytes, version); previousState && isBytes(field)) {
                previousStates.append(std::move(*previousState));
                return true;
            }
            return false;
        default:
            return true;
        }
    });

    if (!ok || !state) {
        return {};
    }
    return PortableData::Session { std::move(*state), std::move(previousStates) };
}

// ============================================================
// Writing

QByteArray serializePreKey(const PortableData::PreKey &key)
{
    Writer writer;
    writer.writeVarint(1, key.id);
    writer.writeBytes(2, encodePublicKey(key.keyPair.publicKey));
    writer.writeBytes(3, key.keyPair.privateKey);
    return writer.data();
}

QByteArray serializeSignedPreKey(const PortableData::SignedPreKey &key)
{
    Writer writer;
    writer.writeVarint(1, key.id);
    writer.writeBytes(2, encodePublicKey(key.keyPair.publicKey));
    writer.writeBytes(3, key.keyPair.privateKey);
    writer.writeBytes(4, key.omemo0Signature);
    writer.writeFixed64(5, uint64_t(key.creationDate.isValid() ? key.creationDate.toMSecsSinceEpoch() : 0));
    if (!key.signature.isEmpty()) {
        writer.writeBytes(6, key.signature);
    }
    return writer.data();
}

QByteArray serializeChainKey(uint32_t index, const QByteArray &key)
{
    Writer writer;
    writer.writeVarint(1, index);
    writer.writeBytes(2, key);
    return writer.data();
}

QByteArray serializeMessageKey(const PortableData::SkippedMessageKey &key)
{
    Writer writer;
    writer.writeVarint(1, key.index);
    qsizetype position = 0;
    for (uint32_t i = 0; i < 3; ++i) {
        writer.writeBytes(2 + i, key.keyMaterial.mid(position, MESSAGE_KEY_SIZES[i]));
        position += MESSAGE_KEY_SIZES[i];
    }
    return writer.data();
}

QByteArray serializeSessionState(const PortableData::SessionState &state, Version version, uint32_t ownDeviceId, uint32_t deviceId)
{
    Writer writer;
    writer.writeVarint(1, sessionVersion(version));
    if (!state.ownIdentityKey.isEmpty()) {
        writer.writeBytes(2, state.ownIdentityKey);
    }
    if (!state.identityKey.isEmpty()) {
        writer.writeBytes(3, state.identityKey);
    }
    if (!state.rootKey.isEmpty()) {
        writer.writeBytes(4, state.rootKey);
    }
    writer.writeVarint(5, state.previousCounter);

    if (const auto &chain = state.sendingChain) {
        Writer chainWriter;
        chainWriter.writeBytes(1, encodePublicKey(chain->ratchetKey.publicKey));
        chainWriter.writeBytes(2, chain->ratchetKey.privateKey);
        chainWriter.writeBytes(3, serializeChainKey(chain->index, chain->chainKey));
        writer.writeBytes(6, chainWriter.data());
    }

    for (const auto &chain : state.receivingChains) {
        Writer chainWriter;
        chainWriter.writeBytes(1, encodePublicKey(chain.ratchetKey));
        chainWriter.writeBytes(3, serializeChainKey(chain.index, chain.chainKey));
        for (const auto &key : chain.skippedMessageKeys) {
            chainWriter.writeBytes(4, serializeMessageKey(key));
        }
        writer.writeBytes(7, chainWriter.data());
    }

    if (const auto &keyExchange = state.pendingKeyExchange) {
        Writer keyExchangeWriter;
        if (keyExchange->preKeyId) {
            keyExchangeWriter.writeVarint(1, *keyExchange->preKeyId);
        }
        keyExchangeWriter.writeBytes(2, encodePublicKey(keyExchange->ephemeralKey));
        keyExchangeWriter.writeInt32(3, int32_t(keyExchange->signedPreKeyId));
        writer.writeBytes(9, keyExchangeWriter.data());
    }

    writer.writeVarint(10, deviceId);
    writer.writeVarint(11, ownDeviceId);
    writer.writeVarint(12, 0);
    if (!state.keyExchangeEphemeralKey.isEmpty()) {
        writer.writeBytes(13, encodePublicKey(state.keyExchangeEphemeralKey));
    }
    writer.writeVarint(14, state.initiated ? 1 : 0);
    return writer.data();
}

QByteArray serializeSession(const PortableData::Session &session, Version version, uint32_t ownDeviceId, uint32_t deviceId)
{
    Writer writer;
    writer.writeBytes(1, serializeSessionState(session.state, version, ownDeviceId, deviceId));
    for (const auto &state : session.previousStates) {
        writer.writeBytes(2, serializeSessionState(state, version, ownDeviceId, deviceId));
    }
    return writer.data();
}

// ============================================================
// Validation

bool isValidKeyPair(const PortableData::KeyPair &keyPair)
{
    return isKeyPairValid(keyPair.privateKey, keyPair.publicKey);
}

bool isValidSessionState(const PortableData::SessionState &state, Version version)
{
    if (state.rootKey.size() != KEY_SIZE || !isValidIdentityKey(state.ownIdentityKey, version) || !isValidIdentityKey(state.identityKey, version) ||
        (!state.keyExchangeEphemeralKey.isEmpty() && state.keyExchangeEphemeralKey.size() != KEY_SIZE) ||
        state.receivingChains.size() > MAX_RECEIVING_CHAINS) {
        return false;
    }

    if (const auto &chain = state.sendingChain;
        chain && (chain->chainKey.size() != KEY_SIZE || !isValidKeyPair(chain->ratchetKey))) {
        return false;
    }

    if (const auto &keyExchange = state.pendingKeyExchange; keyExchange && keyExchange->ephemeralKey.size() != KEY_SIZE) {
        return false;
    }

    qsizetype skippedMessageKeyCount = 0;
    for (const auto &chain : state.receivingChains) {
        if (chain.ratchetKey.size() != KEY_SIZE || chain.chainKey.size() != KEY_SIZE) {
            return false;
        }
        for (const auto &key : chain.skippedMessageKeys) {
            if (key.keyMaterial.size() != KEY_MATERIAL_SIZE) {
                return false;
            }
        }
        skippedMessageKeyCount += chain.skippedMessageKeys.size();
    }
    return skippedMessageKeyCount <= MAX_SKIPPED_MESSAGE_KEYS;
}

bool isValidSession(const PortableData::Session &session, Version version)
{
    return session.previousStates.size() <= MAX_PREVIOUS_STATES && isValidSessionState(session.state, version) &&
        std::ranges::all_of(session.previousStates, [version](const auto &state) { return isValidSessionState(state, version); });
}

QString deviceName(const PortableData::Device &device)
{
    return u"%1 (%2, %3)"_s.arg(device.jid, QString::number(device.id), device.version == Version::Omemo2 ? u"OMEMO 2"_s : u"OMEMO 0"_s);
}

// Removes the parts that cannot be used. Pre keys belong to the own device and are removed without
// it. Fails if the own device is invalid.
Result<PortableData> validate(PortableData data)
{
    const auto &ownDevice = data.ownDevice;
    if (ownDevice &&
        (ownDevice->id == 0 || ownDevice->id > uint32_t(std::numeric_limits<int32_t>::max()) ||
         !isIdentityKeyPairValid(ownDevice->privateIdentityKey, ownDevice->publicIdentityKey))) {
        return QXmppError { u"The own OMEMO device is invalid."_s, {} };
    }

    const auto signedPreKeyCount = data.signedPreKeys.removeIf([&](const PortableData::SignedPreKey &key) {
        if (!ownDevice || !isValidKeyPair(key.keyPair) || (key.signature.isEmpty() && key.omemo0Signature.isEmpty())) {
            return true;
        }
        if (!key.signature.isEmpty() &&
            (key.signature.size() != SIGNATURE_SIZE || !isSignatureValid(ownDevice->publicIdentityKey, key.keyPair.publicKey, key.signature))) {
            return true;
        }
        return !key.omemo0Signature.isEmpty() &&
            (key.omemo0Signature.size() != SIGNATURE_SIZE ||
             !isSignatureValid(ownDevice->publicIdentityKey, encodePublicKey(key.keyPair.publicKey), key.omemo0Signature));
    });
    if (signedPreKeyCount && ownDevice) {
        qCWarning(QXMPP_OMEMO_PORTABLE_DATA) << "Ignoring" << signedPreKeyCount << "invalid signed pre keys";
    }

    const auto preKeyCount = data.preKeys.removeIf([&](const PortableData::PreKey &key) {
        return !ownDevice || !isValidKeyPair(key.keyPair);
    });
    if (preKeyCount && ownDevice) {
        qCWarning(QXMPP_OMEMO_PORTABLE_DATA) << "Ignoring" << preKeyCount << "invalid pre keys";
    }

    data.devices.removeIf([](const PortableData::Device &device) {
        if (device.jid.isEmpty() || device.id == 0) {
            qCWarning(QXMPP_OMEMO_PORTABLE_DATA) << "Ignoring the invalid device" << deviceName(device);
            return true;
        }
        return false;
    });

    for (auto &device : data.devices) {
        if (device.session && (!ownDevice || !isValidSession(*device.session, device.version))) {
            if (ownDevice) {
                qCWarning(QXMPP_OMEMO_PORTABLE_DATA) << "Ignoring the invalid session of" << deviceName(device);
            }
            device.session.reset();
        }
    }

    return data;
}

}  // namespace

/*!
    \struct QXmpp::Omemo::PortableData
    \inmodule QXmpp
    \inheaderfile QXmppOmemoPortableData.h

    \brief The PortableData struct contains the data of QXmpp::OmemoStorage independent of the
    library implementing \xep{0384}{OMEMO Encryption}.

    It can be used for backups or for moving a device to another client. All keys are raw keys:
    Curve25519 keys of 32 bytes, Ed25519 keys of 32 bytes and identity keys of OMEMO 0 with the
    type prefix \c 0x05. The sessions are described by the variables of the Double Ratchet
    specification.

    Device list subscriptions (QXmpp::OmemoStorage::Subscription) are not included since they
    belong to the full JID of the client.

    The data contains private keys and has to be protected accordingly.

    \sa QXmpp::Omemo::toPortableData(), QXmpp::Omemo::fromPortableData()

    \since QXmpp 1.18
*/

/*!
    \relates QXmpp::Omemo::PortableData

    Converts the \a data of QXmpp::OmemoStorage into the portable form.

    Pre keys and sessions that cannot be read are left out and logged; a session that is left out
    is built again by the next key exchange. Pre keys are only included together with the own
    device.

    Returns an error if the own device is invalid.

    \since QXmpp 1.18
*/
Result<PortableData> QXmpp::Omemo::toPortableData(const OmemoStorage::Data &data)
{
    PortableData result;

    if (const auto &ownDevice = data.ownDevice) {
        result.ownDevice = PortableData::OwnDevice {
            .id = ownDevice->id,
            .privateIdentityKey = ownDevice->privateIdentityKey,
            .publicIdentityKey = ownDevice->publicIdentityKey,
            .latestSignedPreKeyId = ownDevice->latestSignedPreKeyId,
            .latestPreKeyIds = ownDevice->latestPreKeyIds,
        };
    }

    for (const auto &key : data.signedPreKeys) {
        if (auto parsed = parseSignedPreKey(key)) {
            result.signedPreKeys.append(std::move(*parsed));
        } else {
            qCWarning(QXMPP_OMEMO_PORTABLE_DATA) << "Ignoring the unreadable signed pre key" << key.id;
        }
    }

    for (const auto &key : data.preKeys) {
        if (auto parsed = parsePreKey(key)) {
            result.preKeys.append(std::move(*parsed));
        } else {
            qCWarning(QXMPP_OMEMO_PORTABLE_DATA) << "Ignoring the unreadable pre key" << key.id;
        }
    }

    for (const auto &device : data.devices) {
        PortableData::Device portableDevice {
            .version = device.version,
            .jid = device.jid,
            .id = device.id,
            .label = device.label,
            .labelSignature = device.labelSignature,
            .key = device.key,
            .session = {},
            .unrespondedSentStanzasCount = device.unrespondedSentStanzasCount,
            .unrespondedReceivedStanzasCount = device.unrespondedReceivedStanzasCount,
            .removalFromDeviceListDate = device.removalFromDeviceListDate,
        };
        if (!device.session.isEmpty()) {
            portableDevice.session = parseSession(device.session, device.version);
            if (!portableDevice.session) {
                qCWarning(QXMPP_OMEMO_PORTABLE_DATA) << "Ignoring the unreadable session of" << deviceName(portableDevice);
            }
        }
        result.devices.append(std::move(portableDevice));
    }

    return validate(std::move(result));
}

/*!
    \relates QXmpp::Omemo::PortableData

    Converts the portable \a data into the form of QXmpp::OmemoStorage.

    The data is checked before: the identity key pair of the own device, the key pairs of the pre
    keys and the signatures of the signed pre keys. Invalid pre keys and sessions are left out and
    logged; a session that is left out is built again by the next key exchange. Pre keys and
    sessions are only included together with the own device.

    Returns an error if the own device is invalid.

    The result must not be stored while a QXmpp::OmemoManager uses the storage.

    \since QXmpp 1.18
*/
Result<OmemoStorage::Data> QXmpp::Omemo::fromPortableData(const PortableData &data)
{
    auto validated = validate(data);
    if (auto *error = std::get_if<QXmppError>(&validated)) {
        return std::move(*error);
    }
    const auto &portable = std::get<PortableData>(validated);

    OmemoStorage::Data result;
    const auto ownDeviceId = portable.ownDevice ? portable.ownDevice->id : 0;

    if (const auto &ownDevice = portable.ownDevice) {
        result.ownDevice = OmemoStorage::OwnDevice {
            .id = ownDevice->id,
            .privateIdentityKey = ownDevice->privateIdentityKey,
            .publicIdentityKey = ownDevice->publicIdentityKey,
            .latestSignedPreKeyId = ownDevice->latestSignedPreKeyId,
            .latestPreKeyIds = ownDevice->latestPreKeyIds,
        };
    }

    for (const auto &key : portable.signedPreKeys) {
        result.signedPreKeys.append({ .id = key.id, .data = serializeSignedPreKey(key), .creationDate = key.creationDate });
    }

    for (const auto &key : portable.preKeys) {
        result.preKeys.append({ .version = key.version, .id = key.id, .data = serializePreKey(key) });
    }

    for (const auto &device : portable.devices) {
        result.devices.append({
            .version = device.version,
            .jid = device.jid,
            .id = device.id,
            .label = device.label,
            .labelSignature = device.labelSignature,
            .key = device.key,
            .session = device.session ? serializeSession(*device.session, device.version, ownDeviceId, device.id) : QByteArray(),
            .unrespondedSentStanzasCount = device.unrespondedSentStanzasCount,
            .unrespondedReceivedStanzasCount = device.unrespondedReceivedStanzasCount,
            .removalFromDeviceListDate = device.removalFromDeviceListDate,
        });
    }

    return result;
}
