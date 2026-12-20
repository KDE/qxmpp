// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "MlsElements.h"

#include "QXmppConstants_p.h"
#include "QXmppHashing_p.h"
#include "QXmppUtils_p.h"

#include "StringLiterals.h"
#include "XmlWriter.h"

#include <QCryptographicHash>
#include <QDomElement>

using namespace QXmpp;
using namespace QXmpp::Private;

namespace QXmpp::Mls::Private {

static bool equal(const QList<QXmppHash> &a, const QList<QXmppHash> &b)
{
    return std::ranges::equal(a, b, [](const QXmppHash &x, const QXmppHash &y) {
        return x.algorithm() == y.algorithm() && x.hash() == y.hash();
    });
}

bool Data::operator==(const Data &other) const
{
    return content == other.content && parts == other.parts && equal(hashes, other.hashes);
}

bool Part::operator==(const Part &other) const
{
    return index == other.index && content == other.content && equal(hashes, other.hashes);
}

std::optional<QXmppHash> strongestHash(const QList<QXmppHash> &hashes)
{
    std::optional<QXmppHash> strongest;
    for (const auto &hash : hashes) {
        if (!toQCryptographicHashAlgorithm(hash.algorithm()) || !isHashingAlgorithmSecure(hash.algorithm()) || hash.hash().isEmpty()) {
            continue;
        }
        if (!strongest || hashPriority(hash.algorithm()) > hashPriority(strongest->algorithm())) {
            strongest = hash;
        }
    }
    return strongest;
}

QXmppHash calculateHash(HashAlgorithm algorithm, const QByteArray &data)
{
    QXmppHash hash;
    hash.setAlgorithm(algorithm);
    hash.setHash(QCryptographicHash::hash(data, *toQCryptographicHashAlgorithm(algorithm)));
    return hash;
}

bool matches(const QXmppHash &hash, const QByteArray &data)
{
    const auto algorithm = toQCryptographicHashAlgorithm(hash.algorithm());
    return algorithm && QCryptographicHash::hash(data, *algorithm) == hash.hash();
}

static std::optional<QList<QXmppHash>> parseHashes(const QDomElement &parent)
{
    QList<QXmppHash> hashes;
    for (const auto &element : iterChildElements(parent, u"hash", ns_hashes)) {
        QXmppHash hash;
        if (!hash.parse(element)) {
            return {};
        }
        hashes.append(std::move(hash));
    }
    if (hashes.isEmpty()) {
        return {};
    }
    return hashes;
}

static void writeHashes(QXmlStreamWriter *writer, const QList<QXmppHash> &hashes)
{
    for (const auto &hash : hashes) {
        hash.toXml(writer);
    }
}

static std::optional<Data> parseData(const QDomElement &element)
{
    if (element.hasAttribute(u"parts"_s)) {
        auto hashes = parseHashes(element);
        const auto parts = parseInt<quint32>(element.attribute(u"parts"_s));
        if (!hashes || !parts || *parts == 0) {
            return {};
        }
        return Data::reference(std::move(*hashes), *parts);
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
        writer->writeAttribute(u"parts"_s, QString::number(data.parts));
        writeHashes(writer, data.hashes);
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
        auto hashes = parseHashes(part);
        auto index = parseInt<quint32>(part.attribute(u"index"_s));
        auto content = parseBase64(firstChildElement(part, u"data", ns_mls).text());
        if (!hashes || !index || !content || content->isEmpty()) {
            return {};
        }
        result.part = Part { std::move(*hashes), *index, std::move(*content) };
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
        writer->writeAttribute(u"index"_s, QString::number(part->index));
        writeHashes(writer, part->hashes);
        writer->writeTextElement(u"data"_s, QString::fromUtf8(part->content.toBase64()));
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
