// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppFileShare.h"

#include "QXmppBitsOfBinaryContentId.h"
#include "QXmppBitsOfBinaryDataList.h"
#include "QXmppConstants_p.h"
#include "QXmppEncryptedFileSource.h"
#include "QXmppFileMetadata.h"
#include "QXmppHttpFileSource.h"
#include "QXmppThumbnail.h"
#include "QXmppUtils.h"
#include "QXmppUtils_p.h"

#include "StringLiterals.h"
#include "XmlWriter.h"

#include <optional>

#include <QCryptographicHash>
#include <QDomElement>
#include <QUrl>
#include <QXmlStreamWriter>

using namespace QXmpp::Private;
using Disposition = QXmppFileShare::Disposition;

namespace QXmpp::Private {

template<>
struct Enums::Data<Disposition> {
    using enum Disposition;
    static constexpr auto Values = makeValues<Disposition>({
        { Inline, u"inline" },
        { Attachment, u"attachment" },
    });
};

struct FileSources {
    static FileSources fromDom(const QDomElement &el);
    void toXml(XmlWriter &writer) const;
    bool isEmpty() const { return httpSources.isEmpty() && encryptedSources.isEmpty(); }

    QList<QXmppHttpFileSource> httpSources;
    QList<QXmppEncryptedFileSource> encryptedSources;

    bool operator==(const FileSources &other) const = default;
};

FileSources FileSources::fromDom(const QDomElement &el)
{
    return {
        parseChildElements<QList<QXmppHttpFileSource>>(el),
        parseChildElements<QList<QXmppEncryptedFileSource>>(el),
    };
}

// only inner (without <sources/> element)
void FileSources::toXml(XmlWriter &writer) const
{
    writer.write(httpSources);
    writer.write(encryptedSources);
}

}  // namespace QXmpp::Private

class QXmppFileSourcesAttachmentPrivate : public QSharedData
{
public:
    QString id;
    FileSources sources;
};

/*!
    \class QXmppFileSourcesAttachment
    \inmodule QXmpp
    \inheaderfile QXmppFileShare.h

    Attachment of file sources to a previous file sharing element from \xep{0447}{Stateless file
    sharing}.

    \since QXmpp 1.7
*/

/*! Default constructor */
QXmppFileSourcesAttachment::QXmppFileSourcesAttachment()
    : d(new QXmppFileSourcesAttachmentPrivate)
{
}

/*!
    Returns whether \a other contains the same data.

    \since QXmpp 1.18
*/
bool QXmppFileSourcesAttachment::operator==(const QXmppFileSourcesAttachment &other) const
{
    return d == other.d ||
        (d->id == other.d->id &&
         d->sources == other.d->sources);
}

QXMPP_PRIVATE_DEFINE_RULE_OF_SIX(QXmppFileSourcesAttachment)

/*! Returns the ID of the referenced file-sharing element. */
const QString &QXmppFileSourcesAttachment::id() const
{
    return d->id;
}

/*!
    Sets the ID of the referenced file-sharing element.

    \a id.
*/
void QXmppFileSourcesAttachment::setId(const QString &id)
{
    d->id = id;
}

/*! Returns the HTTP sources for this file. */
const QList<QXmppHttpFileSource> &QXmppFileSourcesAttachment::httpSources() const
{
    return d->sources.httpSources;
}

/*!
    Sets the HTTP sources for this file.

    \a newHttpSources.
*/
void QXmppFileSourcesAttachment::setHttpSources(const QList<QXmppHttpFileSource> &newHttpSources)
{
    d->sources.httpSources = newHttpSources;
}

/*! Returns the encrypted sources for this file. */
const QList<QXmppEncryptedFileSource> &QXmppFileSourcesAttachment::encryptedSources() const
{
    return d->sources.encryptedSources;
}

/*!
    Sets the encrypted sources of this file to \a newEncryptedSources.
*/
void QXmppFileSourcesAttachment::setEncryptedSources(const QList<QXmppEncryptedFileSource> &newEncryptedSources)
{
    d->sources.encryptedSources = newEncryptedSources;
}

std::optional<QXmppFileSourcesAttachment> QXmppFileSourcesAttachment::fromDom(const QDomElement &el)
{
    if (el.tagName() != u"sources" || el.namespaceURI() != ns_sfs) {
        return {};
    }
    QXmppFileSourcesAttachment result;
    result.d->id = el.attribute(u"id"_s);
    result.d->sources = FileSources::fromDom(el);
    return result;
}

/*!
    Serialize to XML

    \a writer.
*/
void QXmppFileSourcesAttachment::toXml(QXmpp::Private::XmlWriter &writer) const
{
    writer.write(Element {
        { u"sources", ns_sfs },
        OptionalAttribute { u"id", d->id },
        d->sources,
    });
}

class QXmppFileSharePrivate : public QSharedData
{
public:
    QXmppFileMetadata metadata;
    QString id;
    FileSources sources;
    std::optional<QXmppFileShare::Disposition> disposition;
};

/*!
    \class QXmppFileShare
    \inmodule QXmpp
    \inheaderfile QXmppFileShare.h

    File sharing element from \xep{0447}{Stateless file sharing}. Contains
    metadata and source URLs.

    \note jinglepub references are currently missing

    \since QXmpp 1.5
*/

/*!
    \enum QXmppFileShare::Disposition

    \brief Decides whether to display the file contents (e.g. an image) inline in the chat or as
    a file.

    \value Inline The file should be displayed inline in the conversation.
    \value Attachment The file should be offered as a downloadable attachment.
*/

/*! Default constructor */
QXmppFileShare::QXmppFileShare()
    : d(new QXmppFileSharePrivate)
{
}

/*!
    Returns whether \a other contains the same data.

    \since QXmpp 1.18
*/
bool QXmppFileShare::operator==(const QXmppFileShare &other) const
{
    return d == other.d ||
        (d->metadata == other.d->metadata &&
         d->id == other.d->id &&
         d->sources == other.d->sources &&
         d->disposition == other.d->disposition);
}

QXMPP_PRIVATE_DEFINE_RULE_OF_SIX(QXmppFileShare)

/*!
    Returns the disposition setting for this file.

    \deprecated Use dispositionOpt() instead, which distinguishes "no \c disposition attribute"
    from an explicit value. This getter returns \c Inline when no disposition was set.
*/
QXmppFileShare::Disposition QXmppFileShare::disposition() const
{
    return d->disposition.value_or(Disposition::Inline);
}

/*!
    Returns the disposition setting for this file.

    \c std::nullopt means no \c disposition attribute was set.

    \since QXmpp 1.16
*/
std::optional<QXmppFileShare::Disposition> QXmppFileShare::dispositionOpt() const
{
    return d->disposition;
}

/*!
    Sets the disposition setting for this file.

    \a disp.
*/
void QXmppFileShare::setDisposition(std::optional<Disposition> disp)
{
    d->disposition = disp;
}

/*!
    Returns the ID of this file element.

    This is useful for attaching sources to one of multiple files in a message.

    \since QXmpp 1.7
*/
const QString &QXmppFileShare::id() const
{
    return d->id;
}

/*!
    Sets the ID of this file element.

    This is useful for attaching sources to one of multiple files in a message.

    \since QXmpp 1.7

    \a id.
*/
void QXmppFileShare::setId(const QString &id)
{
    d->id = id;
}

/*! Returns the metadata of the shared file. */
const QXmppFileMetadata &QXmppFileShare::metadata() const
{
    return d->metadata;
}

/*! Sets the \a metadata of the shared file. */
void QXmppFileShare::setMetadata(const QXmppFileMetadata &metadata)
{
    d->metadata = metadata;
}

/*!
    Returns the data of the first thumbnail of the file contained in \a dataBlobs, e.g. those of a
    received message (QXmppMessage::bitsOfBinaryData()) or of an upload
    (QXmpp::FileSharing::Uploaded::dataBlobs).

    Data that does not match the hash in its content ID is skipped.

    \since QXmpp 1.18
*/
std::optional<QByteArray> QXmppFileShare::thumbnailData(const QXmppBitsOfBinaryDataList &dataBlobs) const
{
    const auto thumbnails = d->metadata.thumbnails();
    for (const auto &thumbnail : thumbnails) {
        const auto cid = QXmppBitsOfBinaryContentId::fromCidUrl(thumbnail.uri());
        if (!cid.isValid()) {
            continue;
        }
        // XEP-0231, 2. Protocol: the content ID contains the hash of the data
        if (const auto blob = dataBlobs.find(cid); blob && QCryptographicHash::hash(blob->data(), cid.algorithm()) == cid.hash()) {
            return blob->data();
        }
    }
    return {};
}

/*! Returns the HTTP sources for this file. */
const QList<QXmppHttpFileSource> &QXmppFileShare::httpSources() const
{
    return d->sources.httpSources;
}

/*!
    Sets the HTTP sources for this file.

    \a newHttpSources.
*/
void QXmppFileShare::setHttpSources(const QList<QXmppHttpFileSource> &newHttpSources)
{
    d->sources.httpSources = newHttpSources;
}

/*! Returns the encrypted sources for this file. */
const QList<QXmppEncryptedFileSource> &QXmppFileShare::encryptedSources() const
{
    return d->sources.encryptedSources;
}

/*!
    Sets the encrypted sources of this file to \a newEncryptedSources.

    \since QXmpp 1.18
*/
void QXmppFileShare::setEncryptedSources(const QList<QXmppEncryptedFileSource> &newEncryptedSources)
{
    d->sources.encryptedSources = newEncryptedSources;
}

/*!
    Sets the encrypted sources of this file to \a newEncryptedSources.

    \deprecated [1.18] Use setEncryptedSources().
*/
void QXmppFileShare::setEncryptedSourecs(const QList<QXmppEncryptedFileSource> &newEncryptedSources)
{
    setEncryptedSources(newEncryptedSources);
}

void QXmppFileShare::visitSources(std::function<bool(const std::any &)> &&visitor) const
{
    for (const auto &httpSource : d->sources.httpSources) {
        if (visitor(httpSource)) {
            return;
        }
    }
    for (const auto &encryptedSource : d->sources.encryptedSources) {
        if (visitor(encryptedSource)) {
            return;
        }
    }
}

void QXmppFileShare::addSource(const std::any &source)
{
    if (source.type() == typeid(QXmppHttpFileSource)) {
        d->sources.httpSources.push_back(std::any_cast<QXmppHttpFileSource>(source));
    } else if (source.type() == typeid(QXmppEncryptedFileSource)) {
        d->sources.encryptedSources.push_back(std::any_cast<QXmppEncryptedFileSource>(source));
    }
}

bool QXmppFileShare::parse(const QDomElement &el)
{
    if (elementXmlTag(el) == XmlTag) {
        // disposition
        d->disposition = Enums::fromString<Disposition>(el.attribute(u"disposition"_s));
        d->id = el.attribute(u"id"_s);

        // file metadata
        if (auto metadata = parseElement<QXmppFileMetadata>(firstChildElement(el, u"file", ns_file_metadata))) {
            d->metadata = std::move(*metadata);
        } else {
            return false;
        }

        // sources
        if (auto sourcesEl = firstChildElement(el, u"sources", ns_sfs); !sourcesEl.isNull()) {
            d->sources = FileSources::fromDom(sourcesEl);
        }
        return true;
    }
    return false;
}

void QXmppFileShare::toXml(QXmlStreamWriter *writer) const
{
    XmlWriter(writer).write(Element {
        XmlTag,
        OptionalAttribute { u"disposition", d->disposition },
        OptionalAttribute { u"id", d->id },
        d->metadata,
        // XEP-0447: without sources, the element is left out, so that the file is pending
        OptionalContent { !d->sources.isEmpty(), Element { u"sources", d->sources } },
    });
}
