// SPDX-FileCopyrightText: 2022 Jonah Brüchert <jbb@kaidan.im>
// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPENCRYPTEDHTTPFILESHARINGPROVIDER_H
#define QXMPPENCRYPTEDHTTPFILESHARINGPROVIDER_H

#include "QXmppEncryptedFileSource.h"
#include "QXmppHttpFileSharingProvider.h"

class QXmppFileSharingManager;
class QXmppEncryptedFileSharingProviderPrivate;

namespace QXmpp::FileSharing {

enum class UploadFileName {
    Random,
    RandomWithExtension,
    Original,
};

}  // namespace QXmpp::FileSharing

class QXMPP_EXPORT QXmppEncryptedFileSharingProvider : public QXmppFileSharingProvider
{
public:
    using SourceType = QXmppEncryptedFileSource;

    QXmppEncryptedFileSharingProvider(QXmppFileSharingManager *manager, std::shared_ptr<QXmppFileSharingProvider> uploadBaseProvider);
    ~QXmppEncryptedFileSharingProvider() override;

    QXmpp::Cipher cipher() const;
    void setCipher(QXmpp::Cipher cipher);
    QXmpp::FileSharing::UploadFileName uploadFileName() const;
    void setUploadFileName(QXmpp::FileSharing::UploadFileName uploadFileName);

    auto downloadFile(const std::any &source,
                      std::unique_ptr<QIODevice> target,
                      std::function<void(quint64, quint64)> reportProgress,
                      std::function<void(DownloadResult)> reportFinished) -> std::shared_ptr<Download> override;

    auto uploadFile(std::unique_ptr<QIODevice> source,
                    const QXmppFileMetadata &info,
                    std::function<void(quint64, quint64)> reportProgress,
                    std::function<void(UploadResult)> reportFinished) -> std::shared_ptr<Upload> override;

private:
    std::unique_ptr<QXmppEncryptedFileSharingProviderPrivate> d;
};

#endif  // QXMPPENCRYPTEDHTTPFILESHARINGPROVIDER_H
