// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPFILESHARE_H
#define QXMPPFILESHARE_H

#include "QXmppConstants_p.h"
#include "QXmppGlobal.h"

#include <any>
#include <functional>
#include <optional>

#include <QSharedDataPointer>

class QDomElement;
class QUrl;
class QXmlStreamWriter;
class QXmppBitsOfBinaryDataList;
class QXmppFileSourcesAttachmentPrivate;
class QXmppFileSharePrivate;
class QXmppFileMetadata;
class QXmppHttpFileSource;
class QXmppEncryptedFileSource;

namespace QXmpp::Private {
class XmlWriter;
}  // namespace QXmpp::Private

class QXMPP_EXPORT QXmppFileSourcesAttachment
{
public:
    QXmppFileSourcesAttachment();
    QXMPP_PRIVATE_DECLARE_RULE_OF_SIX(QXmppFileSourcesAttachment)

    bool operator==(const QXmppFileSourcesAttachment &other) const;

    const QString &id() const;
    void setId(const QString &);

    const QList<QXmppHttpFileSource> &httpSources() const;
    void setHttpSources(const QList<QXmppHttpFileSource> &newHttpSources);

    const QList<QXmppEncryptedFileSource> &encryptedSources() const;
    void setEncryptedSources(const QList<QXmppEncryptedFileSource> &newEncryptedSources);

    void toXml(QXmpp::Private::XmlWriter &writer) const;

private:
    friend class QXmppMessage;

    static std::optional<QXmppFileSourcesAttachment> fromDom(const QDomElement &el);

    QSharedDataPointer<QXmppFileSourcesAttachmentPrivate> d;
};

class QXMPP_EXPORT QXmppFileShare
{
public:
    enum Disposition {
        Inline,
        Attachment,
    };

    QXmppFileShare();
    QXMPP_PRIVATE_DECLARE_RULE_OF_SIX(QXmppFileShare)

    bool operator==(const QXmppFileShare &other) const;

#if QXMPP_DEPRECATED_SINCE(1, 16)
    [[deprecated("Use dispositionOpt() instead.")]]
    Disposition disposition() const;
#endif
    std::optional<Disposition> dispositionOpt() const;
    void setDisposition(std::optional<Disposition>);

    const QString &id() const;
    void setId(const QString &);

    const QXmppFileMetadata &metadata() const;
    void setMetadata(const QXmppFileMetadata &);
    std::optional<QByteArray> thumbnailData(const QXmppBitsOfBinaryDataList &dataBlobs) const;

    const QList<QXmppHttpFileSource> &httpSources() const;
    void setHttpSources(const QList<QXmppHttpFileSource> &newHttpSources);

    const QList<QXmppEncryptedFileSource> &encryptedSources() const;
    void setEncryptedSources(const QList<QXmppEncryptedFileSource> &newEncryptedSources);
#if QXMPP_DEPRECATED_SINCE(1, 18)
    [[deprecated("Use setEncryptedSources()")]]
    void setEncryptedSourecs(const QList<QXmppEncryptedFileSource> &newEncryptedSources);
#endif

    static constexpr std::tuple XmlTag = { u"file-sharing", QXmpp::Private::ns_sfs };
    bool parse(const QDomElement &el);
    void toXml(QXmlStreamWriter *writer) const;

private:
    friend class QXmppFileSharingManager;
    friend class QXmppFileUpload;
    friend class QXmppFileSharingManagerPrivate;

    void visitSources(std::function<bool(const std::any &)> &&visitor) const;
    void addSource(const std::any &source);

    QSharedDataPointer<QXmppFileSharePrivate> d;
};

#endif  // QXMPPFILESHARE_H
