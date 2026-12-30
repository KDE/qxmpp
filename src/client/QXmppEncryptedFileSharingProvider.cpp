// SPDX-FileCopyrightText: 2022 Jonah Brüchert <jbb@kaidan.im>
// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
// SPDX-FileCopyrightText: 2025 Filipe Azevedo <pasnox@gmail.com>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppEncryptedFileSharingProvider.h"

#include "QXmppFileEncryption.h"
#include "QXmppFileMetadata.h"
#include "QXmppFileSharingManager.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "Async.h"
#include "StringLiterals.h"

#include <QFileDevice>
#include <QMimeDatabase>

using namespace QXmpp;
using namespace QXmpp::Private;

/*!
    \class QXmppEncryptedFileSharingProvider
    \inmodule QXmpp
    \inheaderfile QXmppEncryptedFileSharingProvider.h

    Encrypts or decrypts files on the fly when uploading or downloading.

    Since QXmpp 1.18, files are encrypted with AES-256-GCM by default and the authentication tag
    is appended to files encrypted with AES-GCM, as recommended by
    \xep{0448}{Encryption for stateless file sharing}. Downloaded files encrypted with AES-GCM must
    either end with a valid tag or match a strong hash of the file share. QXmpp 1.17 and older do
    not remove the tag, so the hashes of such files do not match there.

    \since QXmpp 1.5
*/

class QXmppEncryptedFileSharingProviderPrivate
{
public:
    QXmppFileSharingManager *manager;
    std::shared_ptr<QXmppFileSharingProvider> uploadBaseProvider;
    Cipher cipher = Aes256GcmNoPad;
};

/*!
    \brief Create a new QXmppEncryptedFileSharingProvider.

    \a manager is the QXmppFileSharingManager to be used to find other providers for
    downloading encrypted files. \a uploadBaseProvider is the provider to be used for uploading
    the encrypted files.
*/
QXmppEncryptedFileSharingProvider::QXmppEncryptedFileSharingProvider(
    QXmppFileSharingManager *manager,
    std::shared_ptr<QXmppFileSharingProvider> uploadBaseProvider)
    : d(std::make_unique<QXmppEncryptedFileSharingProviderPrivate>())
{
    d->manager = manager;
    d->uploadBaseProvider = std::move(uploadBaseProvider);
}

QXmppEncryptedFileSharingProvider::~QXmppEncryptedFileSharingProvider() = default;

/*!
    Returns the cipher used to encrypt uploaded files.

    \since QXmpp 1.18
*/
Cipher QXmppEncryptedFileSharingProvider::cipher() const
{
    return d->cipher;
}

/*!
    Sets the \a cipher used to encrypt uploaded files, by default QXmpp::Aes256GcmNoPad.

    Recipients of an encryption protecting only the body of messages (e.g. OMEMO 0) can only
    receive files encrypted with QXmpp::Aes256GcmNoPad, as an \c aesgcm:// URL in the body
    (\xep{0454}{OMEMO Media Sharing}), see QXmppFileSharingManager.

    \since QXmpp 1.18
*/
void QXmppEncryptedFileSharingProvider::setCipher(Cipher cipher)
{
    d->cipher = cipher;
}

auto QXmppEncryptedFileSharingProvider::downloadFile(const std::any &source,
                                                     std::unique_ptr<QIODevice> target,
                                                     std::function<void(quint64, quint64)> reportProgress,
                                                     std::function<void(DownloadResult)> reportFinished)
    -> std::shared_ptr<Download>
{
    QXmppEncryptedFileSource encryptedSource;
    try {
        encryptedSource = std::any_cast<QXmppEncryptedFileSource>(source);
    } catch (const std::bad_any_cast &) {
        qFatal("QXmppEncryptedFileSharingProvider::downloadFile can only handle QXmppEncryptedFileSource sources");
    }

    const auto httpSources = encryptedSource.httpSources();
    if (httpSources.isEmpty()) {
        reportFinished(QXmppError { u"The encrypted file has no sources."_s, {} });
        return {};
    }

    auto output = std::make_unique<Encryption::DecryptionDevice>(std::move(target), encryptedSource.cipher(), encryptedSource.key(), encryptedSource.iv());

    // find provider for source of encrypted file
    std::any httpSource = httpSources.constFirst();
    if (auto provider = d->manager->providerForSource(httpSource)) {
        auto onFinished = [decryptDevice = output.get(), reportFinished = std::move(reportFinished)](DownloadResult result) {
            const auto decryptResult = decryptDevice->finish();
            if (std::holds_alternative<Success>(result) && decryptResult == Encryption::DecryptionDevice::WriteError) {
                reportFinished(QXmppError { decryptDevice->errorString(), QFileDevice::WriteError });
                return;
            }
            if (std::holds_alternative<Success>(result) && decryptResult != Encryption::DecryptionDevice::Success) {
                std::any error;
                if (decryptResult == Encryption::DecryptionDevice::Unauthenticated) {
                    // accepted by the manager if a hash matches
                    error = Encryption::UnauthenticatedDataError {};
                }
                reportFinished(QXmppError { u"Could not decrypt the downloaded file: the data is invalid or has been modified."_s, std::move(error) });
                return;
            }
            reportFinished(std::move(result));
        };

        return provider->downloadFile(httpSource, std::move(output), std::move(reportProgress), std::move(onFinished));
    }

    reportFinished(QXmppError { u"No basic file sharing provider available for encrypted file."_s, {} });
    return {};
}

auto QXmppEncryptedFileSharingProvider::uploadFile(std::unique_ptr<QIODevice> data,
                                                   const QXmppFileMetadata &originalMetadata,
                                                   std::function<void(quint64, quint64)> reportProgress,
                                                   std::function<void(UploadResult)> reportFinished)
    -> std::shared_ptr<Upload>
{
    auto cipher = d->cipher;
    auto key = Encryption::generateKey(cipher);
    auto iv = Encryption::generateInitializationVector(cipher);
    if (key.isEmpty() || iv.isEmpty()) {
        reportFinished(FileSharing::TransferError { .type = FileSharing::TransferError::Type::EncryptionError, .description = u"No key could be generated for encrypting the file"_s }.toError());
        return {};
    }

    auto encDevice = std::make_unique<Encryption::EncryptionDevice>(std::move(data), cipher, key, iv);
    auto encryptedSize = encDevice->size();
    // changes if the upload is started again
    auto usedIv = encDevice->iv();

    QXmppFileMetadata metadata;
    // chosen by QXmppFileSharingManager::setUploadFilename()
    metadata.setFilename(originalMetadata.filename().value_or(generateSecureRandomName(10)));
    metadata.setMediaType(QMimeDatabase().mimeTypeForName(u"application/octet-stream"_s));
    metadata.setSize(encryptedSize);

    // find provider for source of encrypted file
    Q_ASSERT(d->uploadBaseProvider);
    return d->uploadBaseProvider->uploadFile(
        std::move(encDevice),
        metadata,
        std::move(reportProgress),
        [cipher, key, usedIv, reportFinished = std::move(reportFinished)](UploadResult result) {
            auto *source = std::get_if<std::any>(&result);
            if (!source) {
                reportFinished(std::move(result));
                return;
            }
            const auto *httpSource = std::any_cast<QXmppHttpFileSource>(source);
            if (!httpSource) {
                reportFinished(QXmppError { u"Encrypted files can only be uploaded via HTTP"_s, {} });
                return;
            }

            QXmppEncryptedFileSource encryptedSource;
            encryptedSource.setCipher(cipher);
            encryptedSource.setKey(key);
            encryptedSource.setIv(*usedIv);
            encryptedSource.setHttpSources({ *httpSource });
            reportFinished(std::any(std::move(encryptedSource)));
        });
}
