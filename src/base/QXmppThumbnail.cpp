// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppThumbnail.h"

#include "QXmppBitsOfBinaryContentId.h"
#include "QXmppBitsOfBinaryDataList.h"
#include "QXmppConstants_p.h"
#include "QXmppUtils.h"
#include "QXmppUtils_p.h"

#include "StringLiterals.h"
#include "XmlWriter.h"

#include <QCryptographicHash>
#include <QDomElement>
#include <QMimeDatabase>
#include <QMimeType>
#include <QUrl>
#include <QXmlStreamWriter>

using namespace QXmpp::Private;

class QXmppThumbnailPrivate : public QSharedData
{
public:
    QString uri;
    QMimeType mediaType;
    std::optional<uint32_t> width;
    std::optional<uint32_t> height;
};

/*!
    \class QXmppThumbnail
    \inmodule QXmpp
    \inheaderfile QXmppThumbnail.h

    Thumbnail from \xep{0264}{Jingle Content Thumbnails}.

    \since QXmpp 1.5
*/

/*! Default constructor */
QXmppThumbnail::QXmppThumbnail()
    : d(new QXmppThumbnailPrivate)
{
}

/*!
    Returns whether \a other contains the same data.

    \since QXmpp 1.18
*/
bool QXmppThumbnail::operator==(const QXmppThumbnail &other) const
{
    return d == other.d ||
        (d->uri == other.d->uri &&
         d->mediaType == other.d->mediaType &&
         d->width == other.d->width &&
         d->height == other.d->height);
}
/*! Default copy-constructor */
QXmppThumbnail::QXmppThumbnail(const QXmppThumbnail &) = default;
/*! Default move-constructor */
QXmppThumbnail::QXmppThumbnail(QXmppThumbnail &&) noexcept = default;
QXmppThumbnail::~QXmppThumbnail() = default;
/*! Default assignment operator */
QXmppThumbnail &QXmppThumbnail::operator=(const QXmppThumbnail &) = default;
/*! Default move-assignment operator */
QXmppThumbnail &QXmppThumbnail::operator=(QXmppThumbnail &&) noexcept = default;

/*! Returns the URI with the location for the data (usually a \xep{0231}{Bits of Binary} content ID) */
const QString &QXmppThumbnail::uri() const
{
    return d->uri;
}

/*!
    Sets the URI with the location for the data (usually a \xep{0231}{Bits of Binary} content ID)

    \a newUri.
*/
void QXmppThumbnail::setUri(const QString &newUri)
{
    d->uri = newUri;
}

/*! Returns the MIME type of the thumbnail data. */
const QMimeType &QXmppThumbnail::mediaType() const
{
    return d->mediaType;
}

/*!
    Sets the MIME type of the thumbnail data.

    \a newMediaType.
*/
void QXmppThumbnail::setMediaType(const QMimeType &newMediaType)
{
    d->mediaType = newMediaType;
}

/*! Returns the width of the thumbnail image. */
std::optional<uint32_t> QXmppThumbnail::width() const
{
    return d->width;
}

/*!
    Sets the width of the thumbnail image.

    \a newWidth.
*/
void QXmppThumbnail::setWidth(std::optional<uint32_t> newWidth)
{
    d->width = newWidth;
}

/*! Returns the height of the thumbnail image. */
std::optional<uint32_t> QXmppThumbnail::height() const
{
    return d->height;
}

/*!
    Sets the height of the thumbnail image.

    \a newHeight.
*/
void QXmppThumbnail::setHeight(std::optional<uint32_t> newHeight)
{
    d->height = newHeight;
}

// The data of a data URI with base64 encoded data (RFC 2397).
static std::optional<QByteArray> dataUriData(QStringView uri)
{
    const auto separator = uri.indexOf(u',');
    if (!uri.startsWith(u"data:") || separator < 0 || !uri.left(separator).endsWith(u";base64")) {
        return {};
    }
    auto decoded = QByteArray::fromBase64Encoding(uri.mid(separator + 1).toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    if (!decoded) {
        return {};
    }
    return std::move(decoded.decoded);
}

/*!
    Returns the data of the thumbnail if its URI is a data URI with base64 encoded data (RFC 2397),
    e.g. of \xep{0454}{OMEMO Media Sharing}, or if it is contained in \a dataBlobs, e.g. those of a
    received message (QXmppMessage::bitsOfBinaryData()) or of an upload
    (QXmpp::FileSharing::Uploaded::dataBlobs). Other URIs are not loaded.

    Data that does not match the hash in its content ID is skipped.

    \since QXmpp 1.18
*/
std::optional<QByteArray> QXmppThumbnail::data(const QXmppBitsOfBinaryDataList &dataBlobs) const
{
    if (auto data = dataUriData(d->uri)) {
        return data;
    }
    const auto cid = QXmppBitsOfBinaryContentId::fromCidUrl(d->uri);
    if (!cid.isValid()) {
        return {};
    }
    // XEP-0231, 2. Protocol: the content ID contains the hash of the data
    if (const auto blob = dataBlobs.find(cid); blob && QCryptographicHash::hash(blob->data(), cid.algorithm()) == cid.hash()) {
        return blob->data();
    }
    return {};
}

bool QXmppThumbnail::parse(const QDomElement &el)
{
    if (elementXmlTag(el) == XmlTag) {
        if (!el.hasAttribute(u"uri"_s)) {
            return false;
        }

        d->uri = el.attribute(u"uri"_s);
        if (el.hasAttribute(u"media-type"_s)) {
            d->mediaType = QMimeDatabase().mimeTypeForName(el.attribute(u"media-type"_s));
        }

        bool success = false;
        if (auto string = el.attribute(u"width"_s); !string.isEmpty()) {
            if (auto parsedInt = string.toUInt(&success); success) {
                d->width = parsedInt;
            } else {
                return false;
            }
        }
        if (auto string = el.attribute(u"height"_s); !string.isEmpty()) {
            if (auto parsedInt = string.toUInt(&success); success) {
                d->height = parsedInt;
            } else {
                return false;
            }
        }
        return true;
    }
    return false;
}

void QXmppThumbnail::toXml(QXmlStreamWriter *writer) const
{
    XmlWriter(writer).write(Element {
        XmlTag,
        Attribute { u"uri", d->uri },
        OptionalAttribute { u"media-type", d->mediaType },
        OptionalAttribute { u"width", d->width },
        OptionalAttribute { u"height", d->height },
    });
}
