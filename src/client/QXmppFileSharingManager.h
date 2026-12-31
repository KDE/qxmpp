// SPDX-FileCopyrightText: 2022 Jonah Brüchert <jbb@kaidan.im>
// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPFILESHARINGMANAGER_H
#define QXMPPFILESHARINGMANAGER_H

#include "QXmppBitsOfBinaryDataList.h"
#include "QXmppClientExtension.h"
#include "QXmppE2eeMetadata.h"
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

#if QXMPP_DEPRECATED_SINCE(1, 18)
#include <QFuture>
#endif
#include <QMimeType>
#include <QProperty>
#include <QSize>

class QDomElement;
class QIODevice;
class QXmlStreamWriter;
class QXmppFileDownloadPrivate;
class QXmppFileMetadata;
class QXmppFileSharingManagerPrivate;
class QXmppFileUploadPrivate;

namespace QXmpp::FileSharing {

struct QXMPP_EXPORT Uploaded {
    QXmppFileShare fileShare = {};
    QXmppBitsOfBinaryDataList dataBlobs = {};

    bool operator==(const Uploaded &other) const = default;

    void addThumbnail(const QByteArray &data, const QMimeType &mediaType, QSize dimensions);

    static std::optional<Uploaded> fromDom(const QDomElement &el);
    void toXml(QXmlStreamWriter *writer) const;
};

}  // namespace QXmpp::FileSharing

#if QXMPP_DEPRECATED_SINCE(1, 18)
// The deprecated APIs use the deprecated types.
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
class [[deprecated("Use QXmpp::FileSharing::Upload")]]
QXMPP_EXPORT QXmppFileUpload : public QObject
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
    friend class QXmppFileSharingManagerPrivate;
};

class [[deprecated("Use QXmpp::FileSharing::Download")]]
QXMPP_EXPORT QXmppFileDownload : public QObject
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
        hash value did not match; in that case the whole file download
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
    friend class QXmppFileSharingManagerPrivate;
};
QT_WARNING_POP
#endif

class QXmppFileSharingManager;

namespace QXmpp::FileSharing {

struct MetadataThumbnail {
    QByteArray data = {};
    QMimeType mediaType = {};
    QSize dimensions = {};
};

class QXMPP_EXPORT MetadataRequest
{
public:
    explicit MetadataRequest(const QString &filePath, const QMimeType &mediaType = {});

    QString filePath() const;
    QMimeType mediaType() const;

    std::optional<QSize> dimensions() const;
    void setDimensions(std::optional<QSize> dimensions);

    std::optional<uint32_t> length() const;
    void setLength(std::optional<uint32_t> length);

    QList<MetadataThumbnail> thumbnails() const;
    void addThumbnail(const QByteArray &data, const QMimeType &mediaType, QSize dimensions);

private:
    QString m_filePath;
    QMimeType m_mediaType;
    std::optional<QSize> m_dimensions;
    std::optional<uint32_t> m_length;
    QList<MetadataThumbnail> m_thumbnails;
};

struct GenerateMetadata {
    static constexpr QStringView Name = u"org.qxmpp.file-sharing.generate-metadata";
    using Signature = QXmppTask<void>(MetadataRequest &request);
};

struct TransferError {
    enum class Type {
        ConnectionFailed,
        ServiceUnavailable,
        DeliveryUnconfirmed,
        NotAllowed,
        NoUploadService,
        FileTooLarge,
        NotFound,
        NoSupportedSource,
        IntegrityError,
        FileError,
        EncryptionError,
        UnencryptedUpload,
        LocalNetwork,
        Other,
    };
    enum class Stage {
        Transfer,
        Message,
    };
    Type type = Type::Other;
    Stage stage = Stage::Transfer;
    QString description = {};
    std::any details = {};

    template<typename T>
    bool holdsType() const
    {
        return details.type() == typeid(T);
    }
    template<typename T>
    std::optional<T> value() const
    {
        if (const auto *value = std::any_cast<T>(&details)) {
            return *value;
        }
        return {};
    }

    QXMPP_EXPORT bool isTemporary() const;
    QXMPP_EXPORT QXmppError toError() const;
};

enum class UploadFilename {
    Random,
    RandomWithExtension,
    Original,
};

enum class SendMode {
    UploadFirst,
    AttachSources,
};

struct SendOptions {
    SendMode mode = SendMode::UploadFirst;
    std::optional<UploadFilename> uploadFilename = {};
    QString correctedArchiveId = {};
};

struct UploadOptions {
    std::optional<QString> description = {};
    std::optional<QString> filename = {};
    std::optional<UploadFilename> uploadFilename = {};
};

struct FileToSend {
    QString filePath = {};
    std::optional<Uploaded> uploaded = {};
    std::optional<QString> description = {};
    QString id = {};
    std::optional<QString> filename = {};
    std::optional<QXmppFileShare::Disposition> disposition = {};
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
    QString sourcesMessageId() const;

    bool cancel();

private:
    friend class ::QXmppFileSharingManager;
    friend class ::QXmppFileSharingManagerPrivate;
    friend class Sending;
    struct Data;
    SendingFile();

    std::shared_ptr<Data> d;
};

struct FilesSent {
    std::optional<QXmpp::Messages::Sent> message = {};
};

struct FilesPartiallySent {
    std::optional<QXmpp::Messages::Sent> message = {};
};

struct QXMPP_EXPORT AttachTarget {
    std::optional<QXmpp::Jid> chat = {};
    bool groupChat = false;
    QString id = {};
    QXmpp::Required<QString> encryption;
    QList<QXmppFileShare> files = {};

    static AttachTarget fromSent(const QXmpp::Messages::Sent &sent);
    static AttachTarget fromMessage(const QXmppMessage &message, const QString &encryption, const std::optional<QXmppStanzaId> &archiveId = {});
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

    using Result = std::variant<FilesSent, FilesPartiallySent, QXmpp::Cancelled, TransferError>;

    QBindable<State> state() const;
    QList<SendingFile> files() const;

    bool cancel();
    QXmppTask<std::optional<QXmpp::Messages::Sent>> sentMessage() const;
    std::optional<QXmppMessage> unconfirmedMessage() const;
    QXmppTask<Result> result() const;

private:
    friend class ::QXmppFileSharingManager;
    friend class ::QXmppFileSharingManagerPrivate;
    struct Data;
    Sending();

    std::shared_ptr<Data> d;
};

enum class UploadEncryption {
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

struct DownloadOptions {
    std::optional<QString> filename = {};
    std::optional<quint64> maxSize = {};
    std::optional<quint64> maxSizeIfUnknown = {};
    bool requireTls = false;
    bool rejectLocalNetwork = true;
    bool useThirdPartySources = false;
};

struct Downloaded {
    QString filePath = {};
    Integrity integrity = Integrity::Unverified;
};

class QXMPP_EXPORT Download
{
public:
    enum class State {
        Queued,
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
    friend class ::QXmppFileSharingManagerPrivate;
    struct Data;
    Download();

    std::shared_ptr<Data> d;
};

struct SourcesTarget {
    QList<QXmppHash> hashes = {};
    bool sameSender = false;
    bool encrypted = false;
};

struct AcceptedSources {
    QXmppFileSourcesAttachment sources = {};
    bool fromThirdParty = false;
};

struct ThirdPartySources {
    QString senderId = {};
    QXmppFileSourcesAttachment sources = {};

    bool operator==(const ThirdPartySources &other) const = default;
};

struct QXMPP_EXPORT StoredFile {
    Uploaded file = {};
    QList<ThirdPartySources> thirdPartySources = {};
    QList<QString> sourcesMessageIds = {};

    bool operator==(const StoredFile &other) const = default;

    void addSources(const AcceptedSources &accepted, const QString &senderId, const QString &messageId);

    static std::optional<StoredFile> fromDom(const QDomElement &el);
    void toXml(QXmlStreamWriter *writer) const;
};

struct ReceivedFiles {
    QList<StoredFile> files = {};
    bool bodyIsUrl = false;
    QString text = {};
    QList<QXmppFileSourcesAttachment> attachedSources = {};
};

QXMPP_EXPORT QString safeFilename(const QXmppFileMetadata &metadata);
QXMPP_EXPORT ReceivedFiles receivedFiles(const QXmppMessage &message, std::optional<QXmpp::E2ee::ContentEncryption> encryption);
QXMPP_EXPORT ReceivedFiles receivedFiles(const QXmpp::Messages::Context &context);
QXMPP_EXPORT std::optional<AcceptedSources> acceptedSources(const QXmppFileSourcesAttachment &sources, std::optional<QXmpp::E2ee::ContentEncryption> encryption, const SourcesTarget &target);
QXMPP_EXPORT std::optional<AcceptedSources> acceptedSources(const QXmppFileSourcesAttachment &sources, const QXmpp::Messages::Context &context, const SourcesTarget &target);

}  // namespace QXmpp::FileSharing

#if QXMPP_DEPRECATED_SINCE(1, 18)
// The deprecated APIs use the deprecated types.
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
#endif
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
    struct [[deprecated("Use QXmpp::FileSharing::GenerateMetadata")]] MetadataThumbnail {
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
    struct [[deprecated("Use QXmpp::FileSharing::GenerateMetadata")]] MetadataGeneratorResult {
        std::optional<QSize> dimensions;
        std::optional<uint32_t> length;
        QList<MetadataThumbnail> thumbnails;
        std::unique_ptr<QIODevice> dataDevice;
    };

    using MetadataGenerator [[deprecated("Use QXmpp::FileSharing::GenerateMetadata")]] = std::function<QFuture<std::shared_ptr<MetadataGeneratorResult>>(std::unique_ptr<QIODevice>)>;
#endif

    QXmppFileSharingManager();
    ~QXmppFileSharingManager();

#if QXMPP_DEPRECATED_SINCE(1, 18)
    [[deprecated("Use QXmpp::FileSharing::GenerateMetadata")]]
    void setMetadataGenerator(MetadataGenerator &&generator);
#endif

    bool fallbacksEnabled() const;
    void setFallbacksEnabled(bool enabled);
    QXmpp::FileSharing::UploadFilename uploadFilename() const;
    void setUploadFilename(QXmpp::FileSharing::UploadFilename uploadFilename);
    bool omemoMediaSharingThumbnailsEnabled() const;
    void setOmemoMediaSharingThumbnailsEnabled(bool enabled);

    /*!
        \brief Registers a \a provider for uploading and downloading files.

        \a provider is a shared_ptr to a QXmppFileSharingProvider subclass.
        The provider must define SourceType to the type of the file source it
        uploads and downloads. An earlier provider for the same type is replaced. See
        \l {QXmppFileSharingManager#Setup}{Setup}.
    */
    template<typename ProviderType>
    void registerProvider(std::shared_ptr<ProviderType> provider)
    {
        std::type_index index(typeid(typename ProviderType::SourceType));
        internalRegisterProvider(index, provider);
    }

#if QXMPP_DEPRECATED_SINCE(1, 18)
    [[deprecated("Use uploadFile(filePath, encryption, options)")]]
    std::shared_ptr<QXmppFileUpload> uploadFile(std::shared_ptr<QXmppFileSharingProvider> provider,
                                                const QString &filePath,
                                                const std::optional<QString> &description = {});
#endif
    QXmpp::FileSharing::Upload uploadFile(const QString &filePath, QXmpp::FileSharing::UploadEncryption encryption, const QXmpp::FileSharing::UploadOptions &options = {});

#if QXMPP_DEPRECATED_SINCE(1, 18)
    [[deprecated("Use downloadFile(fileShare, directory) or downloadToDevice()")]]
    std::shared_ptr<QXmppFileDownload> downloadFile(const QXmppFileShare &fileShare,
                                                    std::unique_ptr<QIODevice> output);
#endif
    QXmpp::FileSharing::Download downloadFile(const QXmppFileShare &fileShare, const QString &directory, const QXmpp::FileSharing::DownloadOptions &options = {});
    QXmpp::FileSharing::Download downloadFile(const QXmpp::FileSharing::StoredFile &file, const QString &directory, const QXmpp::FileSharing::DownloadOptions &options = {});
    QXmpp::FileSharing::Download downloadToDevice(const QXmppFileShare &fileShare, std::unique_ptr<QIODevice> output, const QXmpp::FileSharing::DownloadOptions &options = {});
    QXmpp::FileSharing::Download downloadToDevice(const QXmpp::FileSharing::StoredFile &file, std::unique_ptr<QIODevice> output, const QXmpp::FileSharing::DownloadOptions &options = {});
    QXmppTask<std::variant<quint64, QXmpp::FileSharing::TransferError>> fetchSize(const QXmppFileShare &fileShare, const QXmpp::FileSharing::DownloadOptions &options = {});

    QXmpp::FileSharing::Sending sendFiles(QXmppMessage message, QList<QXmpp::FileSharing::FileToSend> files, const QXmpp::FileSharing::SendOptions &options = {}, QXmppSendStanzaParams params = {});
    QXmpp::FileSharing::Sending attachSources(const QXmpp::FileSharing::AttachTarget &target, QList<QXmpp::FileSharing::FileToSend> files, QXmppSendStanzaParams params = {});

private:
    friend class QXmppEncryptedFileSharingProvider;
    friend class QXmppFileSharingManagerPrivate;

    void internalRegisterProvider(std::type_index, std::shared_ptr<QXmppFileSharingProvider> provider);
    std::shared_ptr<QXmppFileSharingProvider> providerForSource(const std::any &source) const;

    std::unique_ptr<QXmppFileSharingManagerPrivate> d;
};
#if QXMPP_DEPRECATED_SINCE(1, 18)
QT_WARNING_POP
#endif

#endif  // QXMPPFILESHARINGMANAGER_H
