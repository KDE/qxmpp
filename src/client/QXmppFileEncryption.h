// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPFILEENCRYPTION_H
#define QXMPPFILEENCRYPTION_H

#include "QXmppGlobal.h"

#include <memory>
#include <optional>

#include <QDateTime>
#include <QIODevice>

namespace QXmpp::Private::Crypto {
class CipherContext;
}

namespace QXmpp::Private::Encryption {

using CipherContext = Crypto::CipherContext;

// Error of downloads of unauthenticated data, see DecryptionDevice::Unauthenticated
struct UnauthenticatedDataError {
};

enum Direction {
    Encode,
    Decode,
};

QXMPP_EXPORT QByteArray process(const QByteArray &data, Cipher cipherConfig, Direction direction, const QByteArray &key, const QByteArray &iv);
QXMPP_EXPORT QByteArray generateKey(Cipher cipher);
QXMPP_EXPORT QByteArray generateInitializationVector(Cipher);

// export for tests
class QXMPP_EXPORT EncryptionDevice : public QIODevice
{
public:
    EncryptionDevice(std::unique_ptr<QIODevice> input, Cipher config, const QByteArray &key, const QByteArray &iv);
    ~EncryptionDevice() override;

    bool open(QIODevice::OpenMode mode) override;
    void close() override;
    bool isSequential() const override;
    qint64 size() const override;
    qint64 readData(char *data, qint64 maxlen) override;
    qint64 writeData(const char *data, qint64 len) override;
    bool atEnd() const override;
    // Only seeking to the start is supported, which starts the encryption again with a new IV. That
    // fails if the input is a file that has been changed.
    bool seek(qint64 pos) override;

    // The IV of the data read since the last seek, also valid after the device has been deleted.
    std::shared_ptr<const QByteArray> iv() const { return m_iv; }

private:
    Cipher m_cipherConfig;
    QByteArray m_key;
    std::shared_ptr<QByteArray> m_iv;
    // size and modification time of an input file
    std::optional<std::pair<qint64, QDateTime>> m_fileState;
    bool m_finalized = false;
    std::vector<char> m_outputBuffer;
    std::unique_ptr<QIODevice> m_input;
    std::unique_ptr<CipherContext> m_cipher;
};

class QXMPP_EXPORT DecryptionDevice : public QIODevice
{
public:
    DecryptionDevice(std::unique_ptr<QIODevice> output, Cipher config, const QByteArray &key, const QByteArray &iv);
    ~DecryptionDevice() override;

    bool open(QIODevice::OpenMode mode) override;
    void close() override;
    bool isSequential() const override;
    qint64 size() const override;
    qint64 readData(char *data, qint64 maxlen) override;
    qint64 writeData(const char *data, qint64 len) override;

    enum Result {
        Success,
        // The data does not end with the authentication tag of AES-GCM: there is no tag or the data
        // has been modified. The data has been written to the output as if there is no tag, it must
        // only be used if its integrity is verified otherwise.
        Unauthenticated,
        Failure,
        // The output could not be written, see errorString().
        WriteError,
    };

    Result finish();

private:
    Cipher m_cipherConfig;
    bool m_finished = false;
    Result m_result = Failure;
    // end of the data written so far, not decrypted yet because it may be the authentication tag
    QByteArray m_pending;
    std::vector<char> m_outputBuffer;
    std::unique_ptr<QIODevice> m_output;
    std::unique_ptr<CipherContext> m_cipher;
};

}  // namespace QXmpp::Private::Encryption

#endif  // QXMPPFILEENCRYPTION_H
