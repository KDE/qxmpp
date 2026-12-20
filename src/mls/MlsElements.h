// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef MLSELEMENTS_H
#define MLSELEMENTS_H

#include "QXmppHash.h"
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

// An MLS message contained in the element or, if it is too large, sent in parts in the messages
// before. The parts are referenced by hashes of the complete MLS message (XEP-0300) and their
// number.
struct Data {
    QByteArray content;
    QList<QXmppHash> hashes;
    quint32 parts = 0;

    Data() = default;
    Data(QByteArray content) : content(std::move(content)) { }
    static Data reference(QList<QXmppHash> hashes, quint32 parts)
    {
        Data data;
        data.hashes = std::move(hashes);
        data.parts = parts;
        return data;
    }

    bool isEmpty() const { return content.isEmpty() && parts == 0; }
    bool isReference() const { return parts > 0; }

    bool operator==(const Data &other) const;
};

// A part of a large MLS message, with the hashes of the complete message.
struct Part {
    QList<QXmppHash> hashes;
    quint32 index = 0;
    QByteArray content;

    bool operator==(const Part &other) const;
};

// The strongest hash with a secure algorithm supported by QXmpp.
std::optional<QXmppHash> strongestHash(const QList<QXmppHash> &hashes);
// Whether the hash matches the data, it must be supported.
bool matches(const QXmppHash &hash, const QByteArray &data);
QXmppHash calculateHash(QXmpp::HashAlgorithm algorithm, const QByteArray &data);

// The element of an encrypted message:
//
// <mls xmlns='urn:qxmpp:mls:0' group='base64'>
//   <welcome>base64</welcome>              for devices added by the commit
//   <commit>base64</commit>                handshake messages to apply before the payload
//   <commit parts='2'>                     a handshake message sent in parts
//     <hash xmlns='urn:xmpp:hashes:2' algo='sha-256'>base64</hash>
//   </commit>
//   <payload>base64</payload>              the SCE envelope, encrypted as MLS application message
// </mls>
//
// The parts are sent in messages of their own, before the message referencing them:
//
// <mls xmlns='urn:qxmpp:mls:0' group='base64'>
//   <part index='0'>
//     <hash xmlns='urn:xmpp:hashes:2' algo='sha-256'>base64</hash>
//     <data>base64</data>
//   </part>
// </mls>
struct Element {
    static constexpr std::tuple XmlTag = { u"mls", ns_mls };

    QByteArray groupId;
    Data welcome;
    QList<Data> commits;
    QByteArray payload;
    std::optional<Part> part;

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
