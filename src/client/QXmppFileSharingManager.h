// SPDX-FileCopyrightText: 2022 Jonah Brüchert <jbb@kaidan.im>
// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPFILESHARINGMANAGER_H
#define QXMPPFILESHARINGMANAGER_H

#include "QXmppBitsOfBinaryDataList.h"
#include "QXmppClientExtension.h"
#include "QXmppFileShare.h"
#include "QXmppFileSharingProvider.h"
#include "QXmppGlobal.h"
#include "QXmppHash.h"
#include "QXmppMessage.h"
#include "QXmppMessages.h"
#include "QXmppSendStanzaParams.h"
#include "QXmppTask.h"

#include <any>
#include <functional>
#include <memory>
#include <optional>
#include <typeindex>
#include <variant>

#include <QFuture>
#include <QMimeType>
#include <QProperty>
#include <QSize>

class QIODevice;
class QXmppFileDownloadPrivate;
class QXmppFileMetadata;
class QXmppFileShare;
class QXmppFileSharingManagerPrivate;
class QXmppFileUploadPrivate;

namespace QXmpp::Private {
struct FileSharingManagerImpl;
}

namespace QXmpp::FileSharing {

struct QXMPP_EXPORT Uploaded {
    QXmppFileShare fileShare;
    QXmppBitsOfBinaryDataList dataBlobs;

    void addThumbnail(const QByteArray &data, const QMimeType &mimeType, QSize size);
};

}  // namespace QXmpp::FileSharing

class QXMPP_EXPORT QXmppFileUpload : public QObject
{
    Q_OBJECT
    /*!
        \property QXmppFileUpload::progress

        Progress of the file upload between 0.0 and 1.0.
    */
    Q_PROPERTY(float progress READ progress NOTIFY progressChanged)
public:
    using FileResult = QXmpp::FileSharing::Uploaded;

    using Result = std::variant<FileResult, QXmpp::Cancelled, QXmppError>;

    ~QXmppFileUpload();

    float progress() const;
    Q_SIGNAL void progressChanged();

    void cancel();
    bool isFinished() const;
    quint64 bytesTransferred() const;
    quint64 bytesTotal() const;
    Result result() const;

    Q_SIGNAL void finished();

private:
    QXmppFileUpload();

    void reportFinished();

    std::unique_ptr<QXmppFileUploadPrivate> d;
    friend class QXmppFileSharingManager;
    friend struct QXmpp::Private::FileSharingManagerImpl;
};

class QXMPP_EXPORT QXmppFileDownload : public QObject
{
    Q_OBJECT
    /*!
        \property QXmppFileDownload::progress

        Progress of the file download between 0.0 and 1.0.
    */
    Q_PROPERTY(float progress READ progress NOTIFY progressChanged)
public:
    /*!
        \enum QXmppFileDownload::HashVerificationResult
        \brief Result of hash verification after a file download.

        \value NoStrongHashes File did not contain strong hashes (or no hashes
        at all) and no verification was done. This value is not used when a
        hash value did not match — in that case the whole file download
        returns an error.
        \value HashVerified The file integrity could be proved using a strong
        hash algorithm.
    */
    enum HashVerificationResult {
        NoStrongHashes,
        HashVerified,
    };

    struct Downloaded {
        HashVerificationResult hashVerificationResult;
    };

    using Result = std::variant<Downloaded, QXmpp::Cancelled, QXmppError>;

    ~QXmppFileDownload();

    float progress() const;
    Q_SIGNAL void progressChanged();

    void cancel();
    bool isFinished() const;
    quint64 bytesTransferred() const;
    quint64 bytesTotal() const;
    Result result() const;

    Q_SIGNAL void finished();

private:
    QXmppFileDownload();

    void reportProgress(quint64 bytesReceived, quint64 bytesTotal);
    void reportFinished(Result);

    std::unique_ptr<QXmppFileDownloadPrivate> d;
    friend class QXmppFileSharingManager;
    friend struct QXmpp::Private::FileSharingManagerImpl;
};

class QXmppFileSharingManager;

namespace QXmpp::FileSharing {

struct MetadataThumbnail {
    QByteArray data;
    QMimeType mimeType;
    QSize size;
};

class QXMPP_EXPORT MetadataRequest
{
public:
    explicit MetadataRequest(const QString &filePath, const QMimeType &mimeType = {});

    QString filePath() const;
    QMimeType mimeType() const;

    std::optional<QSize> dimensions() const;
    void setDimensions(std::optional<QSize> dimensions);

    std::optional<uint32_t> length() const;
    void setLength(std::optional<uint32_t> length);

    QList<MetadataThumbnail> thumbnails() const;
    void addThumbnail(const QByteArray &data, const QMimeType &mimeType, QSize size);

private:
    struct Data;
    std::shared_ptr<Data> d;
};

struct GenerateMetadata {
    static constexpr QStringView Name = u"org.qxmpp.file-sharing.generate-metadata";
    using Signature = QXmppTask<void>(MetadataRequest request);
};

struct TransferError {
    enum class Type {
        ConnectionFailed,
        ServiceUnavailable,
        NoUploadService,
        FileTooLarge,
        NotFound,
        NoSupportedSource,
        IntegrityError,
        FileError,
        EncryptionError,
        UnencryptedUpload,
        Other,
    };
    enum class Stage {
        Transfer,
        Message,
    };
    Type type = Type::Other;
    QString description;
    std::any details;
    Stage stage = Stage::Transfer;

    QXMPP_EXPORT bool isTemporary() const;
};

enum class UploadFileName {
    Random,
    RandomWithExtension,
    Original,
};

enum class SendMode {
    UploadFirst,
    AttachSources,
};

struct FileToSend {
    QString filePath;
    std::optional<Uploaded> uploaded;
    std::optional<QString> description;
    QString id;
    std::optional<QString> fileName;
    std::optional<QXmppFileShare::Disposition> disposition;
};

class QXMPP_EXPORT SendingFile
{
public:
    enum class State {
        Queued,
        Uploading,
        Uploaded,
        Sent,
        Cancelled,
        Failed,
    };

    QString id() const;
    QBindable<State> state() const;
    std::optional<TransferError> error() const;
    QBindable<quint64> bytesTransferred() const;
    QBindable<quint64> bytesTotal() const;
    QBindable<std::optional<Uploaded>> uploaded() const;

    bool cancel();

private:
    friend class ::QXmppFileSharingManager;
    friend class Sending;
    friend struct QXmpp::Private::FileSharingManagerImpl;
    struct Data;
    SendingFile();

    std::shared_ptr<Data> d;
};

struct Sent {
    std::optional<QXmpp::Messages::Sent> message;
};

struct PartiallySent {
    std::optional<QXmpp::Messages::Sent> message;
};

struct QXMPP_EXPORT AttachTarget {
    QXmpp::Jid chat;
    bool groupChat = false;
    QString id;
    QString encryption;
    QList<QXmppFileShare> files;

    static AttachTarget fromSent(const QXmpp::Messages::Sent &sent);
};

class QXMPP_EXPORT Sending
{
public:
    enum class State {
        Uploading,
        Sending,
        Sent,
        PartiallySent,
        Cancelled,
        Failed,
    };

    using Result = std::variant<Sent, PartiallySent, QXmpp::Cancelled, TransferError>;

    QBindable<State> state() const;
    QList<SendingFile> files() const;

    bool cancel();
    QXmppTask<std::optional<QXmpp::Messages::Sent>> sentMessage() const;
    QXmppTask<Result> result() const;

private:
    friend class ::QXmppFileSharingManager;
    friend struct QXmpp::Private::FileSharingManagerImpl;
    struct Data;
    Sending();

    std::shared_ptr<Data> d;
};

enum class Encryption {
    None,
    Encrypted,
};

class QXMPP_EXPORT Upload
{
public:
    enum class State {
        Queued,
        Uploading,
        Finished,
        Cancelled,
        Failed,
    };

    using Result = std::variant<Uploaded, QXmpp::Cancelled, TransferError>;

    QBindable<State> state() const;
    QBindable<quint64> bytesTransferred() const;
    QBindable<quint64> bytesTotal() const;

    bool cancel();
    QXmppTask<Result> result() const;

private:
    friend class ::QXmppFileSharingManager;
    struct Data;
    Upload();

    std::shared_ptr<Data> d;
};

enum class Integrity {
    Unverified,
    Authenticated,
    HashVerified,
};

struct Downloaded {
    QString filePath;
    Integrity integrity = Integrity::Unverified;
};

class QXMPP_EXPORT Download
{
public:
    enum class State {
        Downloading,
        Finished,
        Cancelled,
        Failed,
    };

    using Result = std::variant<Downloaded, QXmpp::Cancelled, TransferError>;

    QBindable<State> state() const;
    QBindable<quint64> bytesTransferred() const;
    QBindable<quint64> bytesTotal() const;

    bool cancel();
    QXmppTask<Result> result() const;

private:
    friend class ::QXmppFileSharingManager;
    friend struct QXmpp::Private::FileSharingManagerImpl;
    struct Data;
    Download();

    std::shared_ptr<Data> d;
};

struct SourcesTarget {
    QList<QXmppHash> hashes;
    bool sameSender = false;
    bool encrypted = false;
};

struct ReceivedFiles {
    QList<QXmppFileShare> files;
    bool bodyIsUrl = false;
    QString text;
    QList<QXmppFileSourcesAttachment> attachedSources;
};

QXMPP_EXPORT ReceivedFiles receivedFiles(const QXmppMessage &message, bool bodyOnlyEncrypted);
QXMPP_EXPORT ReceivedFiles receivedFiles(const QXmppMessage &message, const QXmpp::Messages::Context &context);
QXMPP_EXPORT std::optional<QXmppFileSourcesAttachment> acceptedSources(const QXmppFileSourcesAttachment &sources, bool contentEncrypted, const SourcesTarget &target);

}  // namespace QXmpp::FileSharing

class QXMPP_EXPORT QXmppFileSharingManager : public QXmppClientExtension
{
public:
#if QXMPP_DEPRECATED_SINCE(1, 18)
    /*!
        \inmodule QXmpp
        \inheaderfile QXmppFileSharingManager.h
        \deprecated [1.18] Use the hook QXmpp::FileSharing::GenerateMetadata.
        \brief Thumbnail image provided by the metadata generator.
    */
    struct MetadataThumbnail {
        uint32_t width;
        uint32_t height;
        QByteArray data;
        QMimeType mimeType;
    };

    /*!
        \inmodule QXmpp
        \inheaderfile QXmppFileSharingManager.h
        \deprecated [1.18] Use the hook QXmpp::FileSharing::GenerateMetadata.
        \brief Result produced by the metadata generator for a file to be shared.
    */
    struct MetadataGeneratorResult {
        std::optional<QSize> dimensions;
        std::optional<uint32_t> length;
        QList<MetadataThumbnail> thumbnails;
        std::unique_ptr<QIODevice> dataDevice;
    };

    using MetadataGenerator = std::function<QFuture<std::shared_ptr<MetadataGeneratorResult>>(std::unique_ptr<QIODevice>)>;
#endif

    QXmppFileSharingManager();
    ~QXmppFileSharingManager();

#if QXMPP_DEPRECATED_SINCE(1, 18)
    [[deprecated("Use QXmpp::FileSharing::GenerateMetadata")]]
    void setMetadataGenerator(MetadataGenerator &&generator);
#endif

    bool fallbacksEnabled() const;
    void setFallbacksEnabled(bool enabled);
    QXmpp::FileSharing::UploadFileName uploadFileName() const;
    void setUploadFileName(QXmpp::FileSharing::UploadFileName uploadFileName);
    bool omemoMediaSharingThumbnailsEnabled() const;
    void setOmemoMediaSharingThumbnailsEnabled(bool enabled);

    /*!
        \brief Register a provider for automatic downloads.

        \a provider is a shared_ptr to a QXmppFileSharingProvider subclass.
        The provider must define SourceType to the type of the accepted file source.
    */
    template<typename ProviderType>
    void registerProvider(std::shared_ptr<ProviderType> provider)
    {
        std::type_index index(typeid(typename ProviderType::SourceType));
        internalRegisterProvider(index, provider);
    }

#if QXMPP_DEPRECATED_SINCE(1, 18)
    [[deprecated("Use uploadFile(filePath, encryption, description)")]]
    std::shared_ptr<QXmppFileUpload> uploadFile(std::shared_ptr<QXmppFileSharingProvider> provider,
                                                const QString &filePath,
                                                const std::optional<QString> &description = {});
#endif
    QXmpp::FileSharing::Upload uploadFile(const QString &filePath, QXmpp::FileSharing::Encryption encryption, const std::optional<QString> &description = {});

#if QXMPP_DEPRECATED_SINCE(1, 18)
    [[deprecated("Use downloadFile(fileShare, directory)")]]
    std::shared_ptr<QXmppFileDownload> downloadFile(const QXmppFileShare &fileShare,
                                                    std::unique_ptr<QIODevice> output);
#endif
    QXmpp::FileSharing::Download downloadFile(const QXmppFileShare &fileShare, const QString &directory);
    QXmppTask<std::variant<quint64, QXmpp::FileSharing::TransferError>> fetchSize(const QXmppFileShare &fileShare);

    QXmpp::FileSharing::Sending sendFiles(QXmppMessage message, QList<QXmpp::FileSharing::FileToSend> files, QXmpp::FileSharing::SendMode mode = QXmpp::FileSharing::SendMode::UploadFirst, QXmppSendStanzaParams params = {});
    QXmpp::FileSharing::Sending attachFiles(const QXmpp::FileSharing::AttachTarget &target, QList<QXmpp::FileSharing::FileToSend> files, QXmppSendStanzaParams params = {});

private:
    friend class QXmppEncryptedFileSharingProvider;
    friend struct QXmpp::Private::FileSharingManagerImpl;

    void internalRegisterProvider(std::type_index, std::shared_ptr<QXmppFileSharingProvider> provider);
    std::shared_ptr<QXmppFileSharingProvider> providerForSource(const std::any &source) const;

    std::unique_ptr<QXmppFileSharingManagerPrivate> d;
};

#endif  // QXMPPFILESHARINGMANAGER_H
