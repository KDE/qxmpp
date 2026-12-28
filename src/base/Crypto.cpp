// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "Crypto.h"

#include <cstring>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <QMessageAuthenticationCode>

namespace QXmpp::Private::Crypto {

constexpr int GCM_TAG_SIZE = 16;

// OpenSSL's error queue is per thread and shared with everything else using OpenSSL in that
// thread, including QSslSocket. QSslSocket expects the queue to be empty when it reads from the
// socket and aborts the connection with any error left over from here. All errors are reported
// via return values, so remove everything that has been added to the queue in the meantime.
class ErrorQueueGuard
{
public:
    ErrorQueueGuard() { ERR_set_mark(); }
    ~ErrorQueueGuard() { ERR_pop_to_mark(); }
    Q_DISABLE_COPY_MOVE(ErrorQueueGuard)
};

static const EVP_CIPHER *evpCipher(Cipher cipher)
{
    switch (cipher) {
    case Aes128GcmNoPad:
        return EVP_aes_128_gcm();
    case Aes256GcmNoPad:
        return EVP_aes_256_gcm();
    case Aes256CbcPkcs7:
        return EVP_aes_256_cbc();
    }
    Q_UNREACHABLE();
}

static bool isGcm(Cipher cipher)
{
    return cipher == Aes128GcmNoPad || cipher == Aes256GcmNoPad;
}

static bool isCbc(Cipher cipher)
{
    return cipher == Aes256CbcPkcs7;
}

// Whether key and IV fit the cipher, so OpenSSL does not read beyond them. Keys and IVs may be
// received from others. QXmpp up to 1.17 sent 32 bytes as the IV of AES-CBC, of which only the
// first 16 are used.
static bool validKeyAndIv(const EVP_CIPHER *cipher, const QByteArray &key, const QByteArray &iv)
{
    if (key.size() != EVP_CIPHER_key_length(cipher)) {
        return false;
    }
    if (EVP_CIPHER_mode(cipher) == EVP_CIPH_GCM_MODE) {
        // the size of the IV is variable
        return !iv.isEmpty();
    }
    return iv.size() >= EVP_CIPHER_iv_length(cipher);
}

static QByteArray aesProcess(const QByteArray &data, const QByteArray &key, const QByteArray &iv,
                             const EVP_CIPHER *cipher, bool encrypt, bool padding)
{
    if (!validKeyAndIv(cipher, key, iv)) {
        return {};
    }

    ErrorQueueGuard errorQueueGuard;

    auto *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return {};
    }

    if (EVP_CipherInit_ex(ctx, cipher, nullptr,
                          reinterpret_cast<const unsigned char *>(key.constData()),
                          reinterpret_cast<const unsigned char *>(iv.constData()),
                          encrypt ? 1 : 0) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }

    EVP_CIPHER_CTX_set_padding(ctx, padding ? 1 : 0);

    QByteArray output(data.size() + EVP_CIPHER_CTX_block_size(ctx), '\0');
    int outLen = 0;

    if (EVP_CipherUpdate(ctx,
                         reinterpret_cast<unsigned char *>(output.data()), &outLen,
                         reinterpret_cast<const unsigned char *>(data.constData()), data.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }

    int finalLen = 0;
    if (EVP_CipherFinal_ex(ctx,
                           reinterpret_cast<unsigned char *>(output.data()) + outLen, &finalLen) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }

    output.resize(outLen + finalLen);
    EVP_CIPHER_CTX_free(ctx);
    return output;
}

static const EVP_CIPHER *aesGcm(int keySize)
{
    switch (keySize) {
    case 16:
        return EVP_aes_128_gcm();
    case 32:
        return EVP_aes_256_gcm();
    default:
        return nullptr;
    }
}

static EVP_CIPHER_CTX *createGcmContext(const EVP_CIPHER *cipher, bool encrypt, const QByteArray &key, const QByteArray &iv)
{
    if (!validKeyAndIv(cipher, key, iv)) {
        return nullptr;
    }
    auto *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return nullptr;
    }
    const int enc = encrypt ? 1 : 0;
    if (EVP_CipherInit_ex(ctx, cipher, nullptr, nullptr, nullptr, enc) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, iv.size(), nullptr) != 1 ||
        EVP_CipherInit_ex(ctx, nullptr, nullptr,
                          reinterpret_cast<const unsigned char *>(key.constData()),
                          reinterpret_cast<const unsigned char *>(iv.constData()),
                          enc) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return nullptr;
    }
    return ctx;
}

static bool finalizeGcmDecryption(EVP_CIPHER_CTX *ctx, const QByteArray &tag)
{
    if (tag.size() != GCM_TAG_SIZE) {
        return false;
    }
    // GCM does not output data on finalization
    unsigned char unused[EVP_MAX_BLOCK_LENGTH];
    int outLen = 0;
    return EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG_SIZE, const_cast<char *>(tag.constData())) == 1 &&
        EVP_DecryptFinal_ex(ctx, unused, &outLen) == 1;
}

QByteArray aesGcmEncrypt(const QByteArray &data, const QByteArray &key, const QByteArray &iv)
{
    ErrorQueueGuard errorQueueGuard;

    const auto *cipher = aesGcm(key.size());
    if (!cipher) {
        return {};
    }
    auto *ctx = createGcmContext(cipher, true, key, iv);
    if (!ctx) {
        return {};
    }

    QByteArray output(data.size() + GCM_TAG_SIZE, Qt::Uninitialized);
    int outLen = 0;
    int finalLen = 0;
    const auto success = EVP_EncryptUpdate(ctx,
                                           reinterpret_cast<unsigned char *>(output.data()), &outLen,
                                           reinterpret_cast<const unsigned char *>(data.constData()), data.size()) == 1 &&
        EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char *>(output.data()) + outLen, &finalLen) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_SIZE, output.data() + outLen + finalLen) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!success) {
        return {};
    }
    output.resize(outLen + finalLen + GCM_TAG_SIZE);
    return output;
}

QByteArray aesGcmDecrypt(const QByteArray &data, const QByteArray &key, const QByteArray &iv)
{
    ErrorQueueGuard errorQueueGuard;

    const auto *cipher = aesGcm(key.size());
    if (!cipher || data.size() < GCM_TAG_SIZE) {
        return {};
    }
    auto *ctx = createGcmContext(cipher, false, key, iv);
    if (!ctx) {
        return {};
    }

    const auto ciphertextSize = data.size() - GCM_TAG_SIZE;
    QByteArray output(ciphertextSize, Qt::Uninitialized);
    int outLen = 0;
    const auto success = EVP_DecryptUpdate(ctx,
                                           reinterpret_cast<unsigned char *>(output.data()), &outLen,
                                           reinterpret_cast<const unsigned char *>(data.constData()), ciphertextSize) == 1 &&
        finalizeGcmDecryption(ctx, data.right(GCM_TAG_SIZE));
    EVP_CIPHER_CTX_free(ctx);
    if (!success) {
        return {};
    }
    output.resize(outLen);
    return output;
}

static const EVP_CIPHER *aesCbc(int keySize)
{
    switch (keySize) {
    case 16:
        return EVP_aes_128_cbc();
    case 24:
        return EVP_aes_192_cbc();
    case 32:
        return EVP_aes_256_cbc();
    default:
        return nullptr;
    }
}

QByteArray aesCbcEncrypt(const QByteArray &data, const QByteArray &key, const QByteArray &iv)
{
    const auto *evp = aesCbc(key.size());
    if (!evp) {
        return {};
    }
    return aesProcess(data, key, iv, evp, true, true);
}

QByteArray aesCbcDecrypt(const QByteArray &data, const QByteArray &key, const QByteArray &iv)
{
    const auto *evp = aesCbc(key.size());
    if (!evp) {
        return {};
    }
    return aesProcess(data, key, iv, evp, false, true);
}

QByteArray aesCtrProcess(const QByteArray &data, const QByteArray &key, const QByteArray &iv)
{
    const EVP_CIPHER *cipher;
    switch (key.size()) {
    case 16:
        cipher = EVP_aes_128_ctr();
        break;
    case 24:
        cipher = EVP_aes_192_ctr();
        break;
    case 32:
        cipher = EVP_aes_256_ctr();
        break;
    default:
        return {};
    }
    // CTR mode: no padding, encrypt and decrypt are the same operation
    return aesProcess(data, key, iv, cipher, true, false);
}

SecureByteArray hkdfSha256(const QByteArray &key, const QByteArray &salt, const QByteArray &info, int outputLen)
{
    ErrorQueueGuard errorQueueGuard;

    auto *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!pctx) {
        return {};
    }

    if (EVP_PKEY_derive_init(pctx) != 1) {
        EVP_PKEY_CTX_free(pctx);
        return {};
    }

    if (EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) != 1) {
        EVP_PKEY_CTX_free(pctx);
        return {};
    }

    if (EVP_PKEY_CTX_set1_hkdf_salt(pctx,
                                    reinterpret_cast<const unsigned char *>(salt.constData()),
                                    salt.size()) != 1) {
        EVP_PKEY_CTX_free(pctx);
        return {};
    }

    if (EVP_PKEY_CTX_set1_hkdf_key(pctx,
                                   reinterpret_cast<const unsigned char *>(key.constData()),
                                   key.size()) != 1) {
        EVP_PKEY_CTX_free(pctx);
        return {};
    }

    if (EVP_PKEY_CTX_add1_hkdf_info(pctx,
                                    reinterpret_cast<const unsigned char *>(info.constData()),
                                    info.size()) != 1) {
        EVP_PKEY_CTX_free(pctx);
        return {};
    }

    SecureByteArray output(outputLen);
    size_t outLen = outputLen;
    if (EVP_PKEY_derive(pctx,
                        reinterpret_cast<unsigned char *>(output.data()),
                        &outLen) != 1) {
        EVP_PKEY_CTX_free(pctx);
        return {};
    }

    output.resize(int(outLen));
    EVP_PKEY_CTX_free(pctx);
    return output;
}

QByteArray hmacSha256(const QByteArray &key, const QByteArray &data)
{
    return QMessageAuthenticationCode::hash(data, key, QCryptographicHash::Sha256);
}

bool constTimeEqual(const QByteArray &a, const QByteArray &b)
{
    if (a.size() != b.size()) {
        return false;
    }
    return CRYPTO_memcmp(a.constData(), b.constData(), a.size()) == 0;
}

QByteArray randomBytes(int count)
{
    ErrorQueueGuard errorQueueGuard;

    QByteArray output(count, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char *>(output.data()), count) != 1) {
        return {};
    }
    return output;
}

// CipherContext

CipherContext::CipherContext(Cipher cipher, Direction direction, const QByteArray &key, const QByteArray &iv)
    : m_cipher(cipher), m_direction(direction)
{
    ErrorQueueGuard errorQueueGuard;

    const auto *evp = evpCipher(cipher);
    if (isGcm(cipher)) {
        m_ctx = createGcmContext(evp, direction == Encrypt, key, iv);
        return;
    }
    if (!validKeyAndIv(evp, key, iv)) {
        return;
    }

    m_ctx = EVP_CIPHER_CTX_new();
    if (!m_ctx) {
        return;
    }
    if (EVP_CipherInit_ex(m_ctx, evp, nullptr,
                          reinterpret_cast<const unsigned char *>(key.constData()),
                          reinterpret_cast<const unsigned char *>(iv.constData()),
                          direction == Encrypt ? 1 : 0) != 1) {
        EVP_CIPHER_CTX_free(m_ctx);
        m_ctx = nullptr;
        return;
    }
    EVP_CIPHER_CTX_set_padding(m_ctx, isCbc(cipher) ? 1 : 0);
}

CipherContext::~CipherContext()
{
    if (m_ctx) {
        EVP_CIPHER_CTX_free(m_ctx);
    }
}

QByteArray CipherContext::update(const QByteArray &data)
{
    if (!m_ctx) {
        return {};
    }

    ErrorQueueGuard errorQueueGuard;

    QByteArray output(data.size() + EVP_CIPHER_CTX_block_size(m_ctx), '\0');
    int outLen = 0;

    if (EVP_CipherUpdate(m_ctx,
                         reinterpret_cast<unsigned char *>(output.data()), &outLen,
                         reinterpret_cast<const unsigned char *>(data.constData()), data.size()) != 1) {
        return {};
    }

    output.resize(outLen);
    return output;
}

std::optional<QByteArray> CipherContext::finalize(const QByteArray &tag)
{
    if (!m_ctx) {
        return {};
    }

    ErrorQueueGuard errorQueueGuard;

    if (isGcm(m_cipher) && m_direction == Decrypt) {
        // a copy, so the decryption can be continued if the tag does not match
        auto *ctx = EVP_CIPHER_CTX_new();
        const auto success = ctx && EVP_CIPHER_CTX_copy(ctx, m_ctx) == 1 && finalizeGcmDecryption(ctx, tag);
        EVP_CIPHER_CTX_free(ctx);
        return success ? std::optional(QByteArray()) : std::nullopt;
    }

    QByteArray output(EVP_CIPHER_CTX_block_size(m_ctx), '\0');
    int outLen = 0;

    if (EVP_CipherFinal_ex(m_ctx,
                           reinterpret_cast<unsigned char *>(output.data()), &outLen) != 1) {
        return {};
    }
    output.resize(outLen);

    if (isGcm(m_cipher)) {
        QByteArray gcmTag(GCM_TAG_SIZE, Qt::Uninitialized);
        if (EVP_CIPHER_CTX_ctrl(m_ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_SIZE, gcmTag.data()) != 1) {
            return {};
        }
        output += gcmTag;
    }
    return output;
}

bool CipherContext::isValid() const
{
    return m_ctx != nullptr;
}

// SecureByteArray

SecureByteArray::SecureByteArray(int size)
    : m_data(size, '\0')
{
}

SecureByteArray::SecureByteArray(const QByteArray &data)
    : m_data(data)
{
}

SecureByteArray::SecureByteArray(const char *data, int size)
    : m_data(data, size)
{
}

SecureByteArray::~SecureByteArray()
{
    cleanse();
}

SecureByteArray::SecureByteArray(const SecureByteArray &other)
    : m_data(other.m_data)
{
}

SecureByteArray &SecureByteArray::operator=(const SecureByteArray &other)
{
    if (this != &other) {
        cleanse();
        m_data = other.m_data;
    }
    return *this;
}

SecureByteArray::SecureByteArray(SecureByteArray &&other) noexcept
    : m_data(std::move(other.m_data))
{
}

SecureByteArray &SecureByteArray::operator=(SecureByteArray &&other) noexcept
{
    if (this != &other) {
        cleanse();
        m_data = std::move(other.m_data);
    }
    return *this;
}

void SecureByteArray::resize(int size)
{
    if (size < m_data.size()) {
        OPENSSL_cleanse(m_data.data() + size, m_data.size() - size);
    }
    Q_ASSERT_X(size <= m_data.size(), "SecureByteArray::resize",
               "Growing a SecureByteArray may leak sensitive data due to reallocation");
    m_data.resize(size);
}

SecureByteArray &SecureByteArray::append(const SecureByteArray &other)
{
    // copied into a new buffer, since growing may reallocate without cleansing the old buffer
    SecureByteArray result(m_data.size() + other.size());
    if (!m_data.isEmpty()) {
        std::memcpy(result.data(), m_data.constData(), m_data.size());
    }
    if (!other.isEmpty()) {
        std::memcpy(result.data() + m_data.size(), other.constData(), other.size());
    }
    *this = std::move(result);
    return *this;
}

void SecureByteArray::cleanse()
{
    // A shared buffer is cleansed by its last owner. Writing to it would detach it, i.e. copy the
    // data and only cleanse the copy.
    if (!m_data.isEmpty() && m_data.isDetached()) {
        OPENSSL_cleanse(m_data.data(), m_data.size());
    }
}

static const EVP_MD *evpDigest(HashAlgorithm algorithm)
{
    switch (algorithm) {
    case HashAlgorithm::Sha224:
        return EVP_sha224();
    case HashAlgorithm::Sha256:
        return EVP_sha256();
    case HashAlgorithm::Sha384:
        return EVP_sha384();
    case HashAlgorithm::Sha512:
        return EVP_sha512();
    default:
        return nullptr;
    }
}

bool DigestContext::isSupported(HashAlgorithm algorithm)
{
    return evpDigest(algorithm) != nullptr;
}

DigestContext::DigestContext(HashAlgorithm algorithm)
    : m_ctx(EVP_MD_CTX_new())
{
    ErrorQueueGuard errorQueueGuard;

    const auto *digest = evpDigest(algorithm);
    if (!m_ctx || !digest || EVP_DigestInit_ex(m_ctx, digest, nullptr) != 1) {
        EVP_MD_CTX_free(m_ctx);
        m_ctx = nullptr;
    }
}

DigestContext::~DigestContext()
{
    EVP_MD_CTX_free(m_ctx);
}

void DigestContext::addData(QByteArrayView data)
{
    ErrorQueueGuard errorQueueGuard;

    if (m_ctx && EVP_DigestUpdate(m_ctx, data.data(), size_t(data.size())) != 1) {
        EVP_MD_CTX_free(m_ctx);
        m_ctx = nullptr;
    }
}

QByteArray DigestContext::result()
{
    ErrorQueueGuard errorQueueGuard;

    if (!m_ctx) {
        return {};
    }
    QByteArray digest(EVP_MD_CTX_get_size(m_ctx), Qt::Uninitialized);
    if (EVP_DigestFinal_ex(m_ctx, reinterpret_cast<unsigned char *>(digest.data()), nullptr) != 1) {
        return {};
    }
    return digest;
}

}  // namespace QXmpp::Private::Crypto
