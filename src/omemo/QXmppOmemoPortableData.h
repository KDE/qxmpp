// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPOMEMOPORTABLEDATA_H
#define QXMPPOMEMOPORTABLEDATA_H

#include "QXmppGlobal.h"
#include "QXmppOmemoStorage.h"
#include "qxmppomemo_export.h"

#include <optional>

#include <QByteArray>
#include <QDateTime>
#include <QList>
#include <QString>

namespace QXmpp::Omemo {

struct PortableData {
    // raw Curve25519 keys of 32 bytes each
    struct KeyPair {
        QByteArray privateKey {};
        QByteArray publicKey {};

        bool operator==(const KeyPair &) const = default;
    };

    struct OwnDevice {
        uint32_t id = 0;
        // Curve25519 private key, the Ed25519 key is derived from it as in XEdDSA
        QByteArray privateIdentityKey {};
        // Ed25519 form, also determines the sign of the derived key
        QByteArray publicIdentityKey {};
        uint32_t latestSignedPreKeyId = 0;
        QList<OmemoStorage::LatestPreKeyId> latestPreKeyIds {};

        bool operator==(const OwnDevice &) const = default;
    };

    // shared by all versions
    struct SignedPreKey {
        uint32_t id = 0;
        KeyPair keyPair {};
        // OMEMO 2: signature of the public key
        QByteArray signature {};
        // OMEMO 0: signature of the public key with the type prefix 0x05
        QByteArray omemo0Signature {};
        QDateTime creationDate {};

        bool operator==(const SignedPreKey &) const = default;
    };

    struct PreKey {
        Version version = Version::Omemo2;
        uint32_t id = 0;
        KeyPair keyPair {};

        bool operator==(const PreKey &) const = default;
    };

    // A message key of a receiving chain whose message has not been received yet. Only the key
    // material derived from it is available: encryption key (32 bytes), authentication key (32
    // bytes) and IV (16 bytes), see the step ENCRYPT in XEP-0384.
    struct SkippedMessageKey {
        uint32_t index = 0;
        QByteArray keyMaterial {};

        bool operator==(const SkippedMessageKey &) const = default;
    };

    struct SendingChain {
        // DHs
        KeyPair ratchetKey {};
        // CKs
        QByteArray chainKey {};
        // Ns
        uint32_t index = 0;

        bool operator==(const SendingChain &) const = default;
    };

    struct ReceivingChain {
        // DHr
        QByteArray ratchetKey {};
        // CKr
        QByteArray chainKey {};
        // Nr
        uint32_t index = 0;
        QList<SkippedMessageKey> skippedMessageKeys {};

        bool operator==(const ReceivingChain &) const = default;
    };

    // The key exchange of a session built by this device, sent with each message until the other
    // device answers.
    struct PendingKeyExchange {
        std::optional<uint32_t> preKeyId {};
        uint32_t signedPreKeyId = 0;
        // ephemeral key of X3DH
        QByteArray ephemeralKey {};

        bool operator==(const PendingKeyExchange &) const = default;
    };

    // State of a Double Ratchet session, named as in its specification
    struct SessionState {
        // RK
        QByteArray rootKey {};
        std::optional<SendingChain> sendingChain {};
        // PN as sent in the message headers: libsignal and thereby libomemo-c send the index of the
        // last message of the previous sending chain instead of its length
        uint32_t previousCounter = 0;
        // the oldest first
        QList<ReceivingChain> receivingChains {};
        // identity keys in the format of the version, as in Device::key
        QByteArray ownIdentityKey {};
        QByteArray identityKey {};
        // ephemeral key of the X3DH key exchange that created the session
        QByteArray keyExchangeEphemeralKey {};
        // whether this device has built the session
        bool initiated = true;
        std::optional<PendingKeyExchange> pendingKeyExchange {};

        bool operator==(const SessionState &) const = default;
    };

    struct Session {
        SessionState state {};
        // the latest first, kept to decrypt delayed messages of replaced sessions
        QList<SessionState> previousStates {};

        bool operator==(const Session &) const = default;
    };

    struct Device {
        Version version = Version::Omemo2;
        QString jid {};
        uint32_t id = 0;
        QString label {};
        QByteArray labelSignature {};
        // public identity key in the format of the version: Curve25519 with the type prefix 0x05
        // for OMEMO 0, Ed25519 for OMEMO 2
        QByteArray key {};
        std::optional<Session> session {};
        int unrespondedSentStanzasCount = 0;
        int unrespondedReceivedStanzasCount = 0;
        QDateTime removalFromDeviceListDate {};

        bool operator==(const Device &) const = default;
    };

    std::optional<OwnDevice> ownDevice {};
    QList<SignedPreKey> signedPreKeys {};
    QList<PreKey> preKeys {};
    QList<Device> devices {};

    bool operator==(const PortableData &) const = default;
};

QXMPPOMEMO_EXPORT QXmpp::Result<PortableData> toPortableData(const OmemoStorage::Data &data);
QXMPPOMEMO_EXPORT QXmpp::Result<OmemoStorage::Data> fromPortableData(const PortableData &data);

}  // namespace QXmpp::Omemo

#endif  // QXMPPOMEMOPORTABLEDATA_H
