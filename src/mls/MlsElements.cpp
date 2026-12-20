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

static std::optional<QByteArray> optionalBase64(const QDomElement &parent, QStringView name)
{
    const auto element = firstChildElement(parent, name, ns_mls);
    if (element.isNull()) {
        return QByteArray();
    }
    return parseBase64(element.text());
}

std::optional<Element> Element::fromDom(const QDomElement &element)
{
    if (element.tagName() != u"mls" || element.namespaceURI() != ns_mls) {
        return {};
    }
    auto groupId = parseBase64(element.attribute(u"group"_s));
    auto welcome = optionalBase64(element, u"welcome");
    auto payload = optionalBase64(element, u"payload");
    if (!groupId || groupId->isEmpty() || !welcome || !payload) {
        return {};
    }
    QList<QByteArray> commits;
    for (const auto &commit : iterChildElements(element, u"commit", ns_mls)) {
        auto data = parseBase64(commit.text());
        if (!data) {
            return {};
        }
        commits.append(std::move(*data));
    }
    return Element {
        .groupId = std::move(*groupId),
        .welcome = std::move(*welcome),
        .commits = std::move(commits),
        .payload = std::move(*payload),
    };
}

void Element::toXml(QXmlStreamWriter *writer) const
{
    QList<Base64> commitData;
    for (const auto &commit : commits) {
        commitData.append(Base64 { commit });
    }
    XmlWriter(writer).write(QXmpp::Private::Element {
        XmlTag,
        Attribute { u"group", Base64 { groupId } },
        OptionalTextElement { u"welcome", Base64 { welcome } },
        TextElements { u"commit", commitData },
        OptionalTextElement { u"payload", Base64 { payload } },
    });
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
