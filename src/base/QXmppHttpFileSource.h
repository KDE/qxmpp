// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPHTTPFILESOURCE_H
#define QXMPPHTTPFILESOURCE_H

#include "QXmppConstants_p.h"
#include "QXmppGlobal.h"

#include <QUrl>

class QDomElement;
class QXmlStreamWriter;

class QXMPP_EXPORT QXmppHttpFileSource
{
public:
    QXmppHttpFileSource();
    QXmppHttpFileSource(QUrl url);
    QXMPP_PRIVATE_DECLARE_RULE_OF_SIX(QXmppHttpFileSource)

    bool operator==(const QXmppHttpFileSource &other) const;

    const QUrl &url() const;
    void setUrl(QUrl url);

    static constexpr std::tuple XmlTag = { u"url-data", QXmpp::Private::ns_url_data };
    bool parse(const QDomElement &el);
    void toXml(QXmlStreamWriter *writer) const;

private:
    static_assert(sizeof(QUrl) == sizeof(void *));
    QUrl m_url;
};

#endif  // QXMPPHTTPFILESOURCE_H
