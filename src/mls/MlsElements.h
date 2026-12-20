// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef MLSELEMENTS_H
#define MLSELEMENTS_H

#include "QXmppPubSubBaseItem.h"

#include <optional>
#include <tuple>

#include <QByteArray>
#include <QList>

class QDomElement;
class QXmlStreamWriter;

namespace QXmpp::Mls::Private {

// Experimental protocol, not specified in a XEP yet.
inline constexpr QStringView ns_mls = u"urn:qxmpp:mls:0";
// PEP node with one item per device, the item ID is the device ID.
inline constexpr QStringView ns_mls_devices = u"urn:qxmpp:mls:0:devices";

// The element of an encrypted message:
//
// <mls xmlns='urn:qxmpp:mls:0' group='base64'>
//   <welcome>base64</welcome>       for devices added by the commit
//   <commit>base64</commit>         handshake messages to apply before the payload
//   <payload>base64</payload>       the SCE envelope, encrypted as MLS application message
// </mls>
struct Element {
    static constexpr std::tuple XmlTag = { u"mls", ns_mls };

    QByteArray groupId;
    QByteArray welcome;
    QList<QByteArray> commits;
    QByteArray payload;

    static std::optional<Element> fromDom(const QDomElement &element);
    void toXml(QXmlStreamWriter *writer) const;

    bool operator==(const Element &) const = default;
};

// <device xmlns='urn:qxmpp:mls:0'><key-package>base64</key-package></device>
class DeviceItem : public QXmppPubSubBaseItem
{
public:
    QByteArray keyPackage;

    static bool isItem(const QDomElement &itemElement);

protected:
    void parsePayload(const QDomElement &payloadElement) override;
    void serializePayload(QXmlStreamWriter *writer) const override;
};

}  // namespace QXmpp::Mls::Private

#endif  // MLSELEMENTS_H
