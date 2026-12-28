// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef CRYPTO_H
#define CRYPTO_H

#include "QXmppGlobal.h"
#include "QXmppHash.h"

#include <optional>

#include <QByteArray>
#include <QByteArrayView>

struct evp_cipher_ctx_st;
struct evp_md_ctx_st;

namespace QXmpp::Private::Crypto {

enum Direction {
    Encrypt,
    Decrypt,
};

// Secure memory wrapper (OPENSSL_cleanse on destruction). Copies share the buffer, which is
// cleansed by the last one. Buffers shared with a QByteArray, e.g. via toByteArray(), are only
// cleansed if the QByteArray is released first.
class QXMPP_EXPORT SecureByteArray
{
public:
    SecureByteArray() = default;
    explicit SecureByteArray(int size);
    explicit SecureByteArray(const QByteArray &data);
    SecureByteArray(const char *data, int size);
    ~SecureByteArray();

    SecureByteArray(const SecureByteArray &other);
    SecureByteArray &operator=(const SecureByteArray &other);
    SecureByteArray(SecureByteArray &&other) noexcept;
    SecureByteArray &operator=(SecureByteArray &&other) noexcept;

    char *data() { return m_data.data(); }
    const char *data() const { return m_data.data(); }
    const char *constData() const { return m_data.constData(); }
    int size() const { return m_data.size(); }
    bool isEmpty() const { return m_data.isEmpty(); }

    // Only shrinking is safe. Growing may reallocate without cleansing the old buffer.
    void resize(int size);

    SecureByteArray &append(const SecureByteArray &other);
    QByteArray toByteArray() const { return m_data; }

    bool operator==(const SecureByteArray &other) const { return m_data == other.m_data; }
    bool operator!=(const SecureByteArray &other) const { return m_data != other.m_data; }

private:
    void cleanse();
    QByteArray m_data;
};

// one-shot symmetric encryption/decryption, AES-GCM with the authentication tag appended
QXMPP_EXPORT QByteArray aesGcmEncrypt(const QByteArray &data, const QByteArray &key, const QByteArray &iv);
QXMPP_EXPORT QByteArray aesGcmDecrypt(const QByteArray &data, const QByteArray &key, const QByteArray &iv);
QXMPP_EXPORT QByteArray aesCbcEncrypt(const QByteArray &data, const QByteArray &key, const QByteArray &iv);
QXMPP_EXPORT QByteArray aesCbcDecrypt(const QByteArray &data, const QByteArray &key, const QByteArray &iv);
QXMPP_EXPORT QByteArray aesCtrProcess(const QByteArray &data, const QByteArray &key, const QByteArray &iv);

// HKDF-SHA256 key derivation (returns SecureByteArray to protect derived key material)
QXMPP_EXPORT SecureByteArray hkdfSha256(const QByteArray &key, const QByteArray &salt, const QByteArray &info, int outputLen);

// HMAC-SHA256 (uses Qt's QMessageAuthenticationCode)
QXMPP_EXPORT QByteArray hmacSha256(const QByteArray &key, const QByteArray &data);

// secure random bytes
QXMPP_EXPORT QByteArray randomBytes(int count);

// constant-time comparison (prevents timing side-channel attacks)
QXMPP_EXPORT bool constTimeEqual(const QByteArray &a, const QByteArray &b);

// streaming cipher context for QIODevice wrappers
class QXMPP_EXPORT CipherContext
{
public:
    CipherContext(Cipher cipher, Direction direction, const QByteArray &key, const QByteArray &iv);
    ~CipherContext();

    CipherContext(const CipherContext &) = delete;
    CipherContext &operator=(const CipherContext &) = delete;

    QByteArray update(const QByteArray &data);
    // Returns the remaining output, for AES-GCM encryption the authentication tag. AES-GCM
    // decryption requires the expected tag. nullopt on errors, e.g. if the tag does not match
    // (update() can still be called then).
    std::optional<QByteArray> finalize(const QByteArray &tag = {});
    // false if the key or IV do not fit the cipher or OpenSSL failed
    bool isValid() const;

private:
    evp_cipher_ctx_st *m_ctx = nullptr;
    Cipher m_cipher;
    Direction m_direction;
};

// Streaming hash calculation using the SHA instructions of the CPU, which QCryptographicHash does
// not do. Only supports SHA-2, the other algorithms are not faster than with QCryptographicHash.
class QXMPP_EXPORT DigestContext
{
public:
    static bool isSupported(HashAlgorithm algorithm);

    explicit DigestContext(HashAlgorithm algorithm);
    ~DigestContext();

    DigestContext(const DigestContext &) = delete;
    DigestContext &operator=(const DigestContext &) = delete;

    void addData(QByteArrayView data);
    // empty on errors
    QByteArray result();

private:
    evp_md_ctx_st *m_ctx = nullptr;
};

}  // namespace QXmpp::Private::Crypto

#endif  // CRYPTO_H
