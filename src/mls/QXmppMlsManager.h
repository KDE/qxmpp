// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPMLSMANAGER_H
#define QXMPPMLSMANAGER_H

#include "QXmppClientExtension.h"
#include "QXmppError.h"
#include "QXmppJid.h"
#include "qxmppmls_export.h"

#include <memory>

class tst_MlsManager;

namespace QXmpp {

namespace Mls {

// Namespace of the experimental encryption, used for selecting it for a message, see
// QXmpp::Messages::EncryptionSelection::setEncryption().
inline constexpr QStringView Encryption = u"urn:qxmpp:mls:0";

enum class CipherSuite {
    // MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    X25519,
    // hybrid post-quantum KEM ML-KEM-768 + X25519 with AES-256-GCM, SHA-384 and Ed25519
    MlKem768X25519,
};

}  // namespace Mls

class MlsManagerPrivate;

class QXMPPMLS_EXPORT MlsManager : public QXmppClientExtension
{
    Q_OBJECT

public:
    explicit MlsManager(Mls::CipherSuite cipherSuite = Mls::CipherSuite::MlKem768X25519);
    ~MlsManager() override;

    QString ownDeviceId() const;
    QByteArray ownSignatureKey() const;

    Q_SIGNAL void errorOccurred(const QXmppError &error);

private:
    QXmpp::HookResult handlePubSubEvent(const QDomElement &element, const QXmpp::Jid &service, const QString &node);

    std::unique_ptr<MlsManagerPrivate> d;
    friend class MlsManagerPrivate;
    friend class ::tst_MlsManager;
};

}  // namespace QXmpp

#endif  // QXMPPMLSMANAGER_H
