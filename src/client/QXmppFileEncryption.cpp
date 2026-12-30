// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppFileEncryption.h"

#include "Crypto.h"
#include "StringLiterals.h"

#include <algorithm>

#include <QByteArray>
#include <QFileDevice>
#include <QFileInfo>

#undef max
#undef min

using namespace QXmpp::Private::Crypto;

constexpr std::size_t AES_BLOCK_SIZE = 128 / 8;
constexpr std::size_t AES128_KEY_SIZE = 128 / 8;
constexpr std::size_t AES256_KEY_SIZE = 256 / 8;
constexpr int GCM_IV_SIZE = 12;

namespace QXmpp::Private::Encryption {

static std::size_t keySize(QXmpp::Cipher cipher)
{
    switch (cipher) {
    case Aes128GcmNoPad:
        return AES128_KEY_SIZE;
    case Aes256GcmNoPad:
    case Aes256CbcPkcs7:
        return AES256_KEY_SIZE;
    }
    Q_UNREACHABLE();
}

static qsizetype tagSize(QXmpp::Cipher cipher)
{
    switch (cipher) {
    case Aes128GcmNoPad:
    case Aes256GcmNoPad:
        return 16;
    case Aes256CbcPkcs7:
        return 0;
    }
    Q_UNREACHABLE();
}

static std::size_t roundUpToBlockSize(qint64 size, std::size_t blockSize)
{
    Q_ASSERT(size >= 0);
    return (size / blockSize + 1) * blockSize;
}

QByteArray process(const QByteArray &data, QXmpp::Cipher cipherConfig, Direction direction, const QByteArray &key, const QByteArray &iv)
{
    switch (cipherConfig) {
    case Aes128GcmNoPad:
    case Aes256GcmNoPad:
        // the AES variant is chosen by the size of the key
        if (std::size_t(key.size()) != keySize(cipherConfig)) {
            return {};
        }
        return direction == Encode
            ? aesGcmEncrypt(data, key, iv)
            : aesGcmDecrypt(data, key, iv);
    case Aes256CbcPkcs7:
        return direction == Encode
            ? aesCbcEncrypt(data, key, iv)
            : aesCbcDecrypt(data, key, iv);
    }
    Q_UNREACHABLE();
}

QByteArray generateKey(QXmpp::Cipher cipher)
{
    return randomBytes(int(keySize(cipher)));
}

QByteArray generateInitializationVector(QXmpp::Cipher config)
{
    switch (config) {
    case Aes128GcmNoPad:
    case Aes256GcmNoPad:
        return randomBytes(GCM_IV_SIZE);
    case Aes256CbcPkcs7:
        // XEP-0448: 128 bits, the block size of AES
        return randomBytes(int(AES_BLOCK_SIZE));
    }
    Q_UNREACHABLE();
}

// The size and modification time of a file, to detect changes.
static std::optional<std::pair<qint64, QDateTime>> fileState(const QIODevice &device)
{
    if (const auto *file = qobject_cast<const QFileDevice *>(&device); file && !file->fileName().isEmpty()) {
        const QFileInfo info(file->fileName());
        return std::pair { info.size(), info.lastModified() };
    }
    return {};
}

EncryptionDevice::EncryptionDevice(std::unique_ptr<QIODevice> input,
                                   Cipher config,
                                   const QByteArray &key,
                                   const QByteArray &iv)
    : m_cipherConfig(config),
      m_key(key),
      m_iv(std::make_shared<QByteArray>(iv)),
      m_input(std::move(input)),
      m_cipher(std::make_unique<CipherContext>(
          config,
          Crypto::Encrypt,
          key,
          iv))
{
    // output must not be sequential
    Q_ASSERT(!m_input->isSequential());

    Q_ASSERT(m_outputBuffer.empty());

    setOpenMode(m_input->openMode() & QIODevice::ReadOnly);
    m_fileState = fileState(*m_input);
}

EncryptionDevice::~EncryptionDevice() = default;

bool EncryptionDevice::open(OpenMode mode)
{
    return m_input->open(mode);
}

void EncryptionDevice::close()
{
    m_input->close();
}

bool EncryptionDevice::isSequential() const
{
    return false;
}

qint64 EncryptionDevice::size() const
{
    switch (m_cipherConfig) {
    case Aes128GcmNoPad:
    case Aes256GcmNoPad:
        return m_input->size() + tagSize(m_cipherConfig);
    case Aes256CbcPkcs7: {
        // padding is done with 128 bits blocks
        return roundUpToBlockSize(m_input->size(), AES_BLOCK_SIZE);
    }
    }
    Q_UNREACHABLE();
}

qint64 EncryptionDevice::readData(char *data, qint64 len)
{
    if (!m_cipher->isValid()) {
        setErrorString(u"Invalid key or IV for encryption"_s);
        return -1;
    }

    auto requestedLen = len;
    qint64 read = 0;

    {
        // try to read from output buffer
        qint64 outputBufferRead = std::min(qint64(m_outputBuffer.size()), len);
        std::copy_n(m_outputBuffer.cbegin(), outputBufferRead, data);
        m_outputBuffer.erase(m_outputBuffer.begin(), m_outputBuffer.begin() + outputBufferRead);
        read += outputBufferRead;
        len -= outputBufferRead;
    }

    if (len > 0) {
        // read from input and encrypt new data

        // output buffer is empty here
        Q_ASSERT(m_outputBuffer.empty());

        // read unencrypted data (may read one block more than needed)
        auto inputBufferSize = roundUpToBlockSize(len, AES_BLOCK_SIZE);
        Q_ASSERT(inputBufferSize > 0);
        QByteArray inputBuffer;
        inputBuffer.resize(inputBufferSize);
        inputBuffer.resize(m_input->read(inputBuffer.data(), inputBufferSize));

        // process input buffer
        auto processed = m_cipher->update(inputBuffer);
        if (!m_finalized && m_input->atEnd()) {
            m_finalized = true;
            auto finalized = m_cipher->finalize();
            if (!finalized) {
                setErrorString(u"Could not finalize the encryption"_s);
                return -1;
            }
            processed += *finalized;
        }

        // split up into part for user and put rest into output buffer
        auto processedReadBytes = std::min(qint64(processed.size()), len);
        std::copy_n(processed.constData(), processedReadBytes, data + read);
        read += processedReadBytes;
        len -= processedReadBytes;

        Q_ASSERT(processed.size() >= processedReadBytes);
        auto restBytes = size_t(processed.size() - processedReadBytes);
        m_outputBuffer.resize(restBytes);
        std::copy_n(processed.constData() + processedReadBytes, restBytes, m_outputBuffer.data());
    }

    Q_ASSERT((len + read) == requestedLen);
    return read;
}

qint64 EncryptionDevice::writeData(const char *, qint64)
{
    return 0;
}

bool EncryptionDevice::atEnd() const
{
    return m_finalized && m_outputBuffer.empty();
}

bool EncryptionDevice::seek(qint64 pos)
{
    // e.g. QNetworkAccessManager sends a request again from the start if the connection has been
    // closed before the response
    if (pos == 0) {
        // the metadata would not match
        if (m_fileState && fileState(*m_input) != m_fileState) {
            setErrorString(u"The file has been changed while uploading it"_s);
            return false;
        }
        if (!m_input->seek(0)) {
            setErrorString(m_input->errorString());
            return false;
        }
        // Encrypting other data with the same key and IV would reveal the data (and for AES-GCM the
        // key used for the tag) to anyone getting both. The file may have been changed unnoticed.
        auto iv = generateInitializationVector(m_cipherConfig);
        if (iv.isEmpty()) {
            setErrorString(u"No initialization vector could be generated"_s);
            return false;
        }
        *m_iv = std::move(iv);
        m_cipher = std::make_unique<CipherContext>(m_cipherConfig, Crypto::Encrypt, m_key, *m_iv);
        m_outputBuffer.clear();
        m_finalized = false;
        return QIODevice::seek(0);
    }
    // The encryption can not continue at another position.
    if (pos == QIODevice::pos()) {
        return QIODevice::seek(pos);
    }
    setErrorString(u"Encrypted data can only be read again from the start"_s);
    return false;
}

DecryptionDevice::DecryptionDevice(std::unique_ptr<QIODevice> input,
                                   Cipher config,
                                   const QByteArray &key,
                                   const QByteArray &iv)
    : m_cipherConfig(config),
      m_output(std::move(input)),
      m_cipher(std::make_unique<CipherContext>(
          config,
          Crypto::Decrypt,
          key,
          iv))
{
    // output must not be sequential
    Q_ASSERT(!m_output->isSequential());

    Q_ASSERT(m_outputBuffer.empty());

    setOpenMode(m_output->openMode() & QIODevice::WriteOnly);

    // Key and IV are set by the sender of the file, decrypting fails if they are invalid.
}

DecryptionDevice::~DecryptionDevice() = default;

bool DecryptionDevice::open(OpenMode mode)
{
    return m_output->open(mode);
}

void DecryptionDevice::close()
{
    finish();
    m_output->close();
}

bool DecryptionDevice::isSequential() const
{
    return true;
}

qint64 DecryptionDevice::size() const
{
    return 0;
}

qint64 DecryptionDevice::readData(char *, qint64)
{
    return 0;
}

qint64 DecryptionDevice::writeData(const char *data, qint64 len)
{
    if (!m_cipher->isValid()) {
        setErrorString(u"Invalid key or IV for decryption"_s);
        return -1;
    }

    // The last bytes may be the authentication tag, this is only known in finish().
    m_pending.append(data, len);
    const auto size = std::max<qsizetype>(m_pending.size() - tagSize(m_cipherConfig), 0);

    const auto decrypted = m_cipher->update(m_pending.first(size));
    m_pending.remove(0, size);
    if (m_output->write(decrypted) != decrypted.size()) {
        setErrorString(m_output->errorString());
        return -1;
    }
    return len;
}

DecryptionDevice::Result DecryptionDevice::finish()
{
    // the cipher can only be finalized once
    if (m_finished) {
        return m_result;
    }
    m_finished = true;

    // without a tag, e.g. for AES-CBC, nothing is pending
    auto output = m_cipher->finalize(m_pending);
    if (output) {
        m_result = Success;
    } else if (tagSize(m_cipherConfig) > 0) {
        m_result = Unauthenticated;
        output = m_cipher->update(m_pending);
    }
    if (output && m_output->write(*output) != output->size()) {
        setErrorString(m_output->errorString());
        m_result = WriteError;
    }
    return m_result;
}

}  // namespace QXmpp::Private::Encryption
