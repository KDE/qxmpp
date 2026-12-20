// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "MlsElements.h"

#include "QXmppUtils_p.h"

#include "StringLiterals.h"
#include "XmlWriter.h"

#include <QDomElement>

using namespace QXmpp::Private;

namespace QXmpp::Mls::Private {

static std::optional<Data> parseData(const QDomElement &element)
{
    if (element.hasAttribute(u"parts"_s)) {
        const auto hash = parseBase64(element.attribute(u"hash"_s));
        const auto parts = parseInt<quint32>(element.attribute(u"parts"_s));
        if (!hash || hash->isEmpty() || !parts || *parts == 0) {
            return {};
        }
        return Data::reference(*hash, *parts);
    }
    auto content = parseBase64(element.text());
    if (!content) {
        return {};
    }
    return Data(std::move(*content));
}

static void writeData(QXmlStreamWriter *writer, const QString &name, const Data &data)
{
    writer->writeStartElement(name);
    if (data.isReference()) {
        writer->writeAttribute(u"hash"_s, QString::fromUtf8(data.hash.toBase64()));
        writer->writeAttribute(u"parts"_s, QString::number(data.parts));
    } else {
        writer->writeCharacters(QString::fromUtf8(data.content.toBase64()));
    }
    writer->writeEndElement();
}

std::optional<Element> Element::fromDom(const QDomElement &element)
{
    if (element.tagName() != u"mls" || element.namespaceURI() != ns_mls) {
        return {};
    }
    Element result;
    const auto groupId = parseBase64(element.attribute(u"group"_s));
    if (!groupId || groupId->isEmpty()) {
        return {};
    }
    result.groupId = *groupId;

    if (const auto welcome = firstChildElement(element, u"welcome", ns_mls); !welcome.isNull()) {
        auto data = parseData(welcome);
        if (!data) {
            return {};
        }
        result.welcome = std::move(*data);
    }
    for (const auto &commit : iterChildElements(element, u"commit", ns_mls)) {
        auto data = parseData(commit);
        if (!data) {
            return {};
        }
        result.commits.append(std::move(*data));
    }
    if (const auto payload = firstChildElement(element, u"payload", ns_mls); !payload.isNull()) {
        auto data = parseBase64(payload.text());
        if (!data) {
            return {};
        }
        result.payload = std::move(*data);
    }
    if (const auto part = firstChildElement(element, u"part", ns_mls); !part.isNull()) {
        auto hash = parseBase64(part.attribute(u"hash"_s));
        auto index = parseInt<quint32>(part.attribute(u"index"_s));
        auto content = parseBase64(part.text());
        if (!hash || hash->isEmpty() || !index || !content || content->isEmpty()) {
            return {};
        }
        result.part = Part { std::move(*hash), *index, std::move(*content) };
    }
    return result;
}

void Element::toXml(QXmlStreamWriter *writer) const
{
    writer->writeStartElement(u"mls"_s);
    writer->writeDefaultNamespace(ns_mls.toString());
    writer->writeAttribute(u"group"_s, QString::fromUtf8(groupId.toBase64()));
    if (!welcome.isEmpty()) {
        writeData(writer, u"welcome"_s, welcome);
    }
    for (const auto &commit : commits) {
        writeData(writer, u"commit"_s, commit);
    }
    if (!payload.isEmpty()) {
        writer->writeTextElement(u"payload"_s, QString::fromUtf8(payload.toBase64()));
    }
    if (part) {
        writer->writeStartElement(u"part"_s);
        writer->writeAttribute(u"hash"_s, QString::fromUtf8(part->hash.toBase64()));
        writer->writeAttribute(u"index"_s, QString::number(part->index));
        writer->writeCharacters(QString::fromUtf8(part->content.toBase64()));
        writer->writeEndElement();
    }
    writer->writeEndElement();
}

bool DeviceItem::isItem(const QDomElement &itemElement)
{
    return QXmppPubSubBaseItem::isItem(itemElement, [](const QDomElement &payload) {
        return payload.tagName() == u"device" && payload.namespaceURI() == ns_mls;
    });
}

void DeviceItem::parsePayload(const QDomElement &payloadElement)
{
    keyPackage = parseBase64(firstChildElement(payloadElement, u"key-package", ns_mls).text()).value_or(QByteArray());
}

void DeviceItem::serializePayload(QXmlStreamWriter *writer) const
{
    XmlWriter(writer).write(QXmpp::Private::Element {
        Tag { u"device", ns_mls },
        TextElement { u"key-package", Base64 { keyPackage } },
    });
}

}  // namespace QXmpp::Mls::Private
