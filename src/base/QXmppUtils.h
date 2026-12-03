// SPDX-FileCopyrightText: 2009 Manjeet Dahiya <manjeetdahiya@gmail.com>
// SPDX-FileCopyrightText: 2010 Jeremy Lainé <jeremy.laine@m4x.org>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPUTILS_H
#define QXMPPUTILS_H

// forward declarations of QXmlStream* classes will not work on Mac, we need to
// include the whole header.
// See http://lists.trolltech.com/qt-interest/2008-07/thread00798-0.html
// for an explanation.
#include "QXmppGlobal.h"
#include "QXmppXmlTags_p.h"

#include <QXmlStreamWriter>

class QByteArray;
class QDateTime;
class QDomElement;
class QString;

/*!
    \inmodule QXmpp
    \inheaderfile QXmppUtils.h

    \brief The QXmppUtils class contains static utility functions.
*/
class QXMPP_EXPORT QXmppUtils
{
public:
    // XEP-0082: XMPP Date and Time Profiles
    static QDateTime datetimeFromString(QStringView str);
    static QString datetimeToString(const QDateTime &dt);
    static int timezoneOffsetFromString(const QString &str);
    static QString timezoneOffsetToString(int secs);

#if QXMPP_DEPRECATED_SINCE(1, 18)
    [[deprecated("Use QXmpp::Jid::domain()")]]
    static QString jidToDomain(const QString &jid);
    [[deprecated("Use QXmpp::Jid::resource()")]]
    static QString jidToResource(const QString &jid);
    [[deprecated("Use QXmpp::Jid::localpart()")]]
    static QString jidToUser(const QString &jid);
    [[deprecated("Use QXmpp::Jid::bare()")]]
    static QString jidToBareJid(const QString &jid);
#endif

    static quint32 generateCrc32(const QByteArray &input);
    static QByteArray generateHmacMd5(const QByteArray &key, const QByteArray &text);
    static QByteArray generateHmacSha1(const QByteArray &key, const QByteArray &text);
    static int generateRandomInteger(int N);
    static QByteArray generateRandomBytes(int length);
    static QString generateStanzaUuid();
    static QString generateStanzaHash(int length = 36);
};

namespace QXmpp {

namespace Private {

QXMPP_EXPORT std::tuple<QString, QString> elementXmlTag(const QDomElement &el);
QXMPP_EXPORT std::tuple<QString, QString> iqPayloadXmlTag(const QDomElement &el);

}  // namespace Private

QXMPP_EXPORT QString generateSequentialStanzaId();

/*!
    \brief Returns true if a QDomElement is an IQ stanza of a specific type T.

    \a el.
*/
template<typename T>
bool isIqElement(const QDomElement &el) { return Private::isPayloadType<T>(Private::iqPayloadXmlTag(el)); }

/*!
    \brief Returns true if an XML element has the correct tag name and namespace URI for type T.

    \a el.
*/
template<Private::HasXmlTag T>
bool isElement(const QDomElement &el) { return Private::elementXmlTag(el) == T::XmlTag; }

}  // namespace QXmpp

#endif  // QXMPPUTILS_H
