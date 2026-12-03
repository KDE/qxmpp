// SPDX-FileCopyrightText: 2010 Manjeet Dahiya <manjeetdahiya@gmail.com>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPENTITYTIMEIQ_H
#define QXMPPENTITYTIMEIQ_H

#include "QXmppIq.h"

#include <QDateTime>

/*!
    \inmodule QXmpp
    \inheaderfile QXmppEntityTimeIq.h

    \brief QXmppEntityTimeIq represents an entity time request/response as
    defined in \xep{0202}{Entity Time}.

    \ingroup qxmpp-stanzas
*/
class QXMPP_EXPORT QXmppEntityTimeIq : public QXmppIq
{
public:
    int tzo() const;
    void setTzo(int tzo);

    QDateTime utc() const;
    void setUtc(const QDateTime &utc);

    static constexpr std::tuple PayloadXmlTag = { u"time", QXmpp::Private::ns_entity_time };
    [[deprecated("Use QXmpp::isIqElement()")]]
    static bool isEntityTimeIq(const QDomElement &element);
    [[deprecated("Use QXmpp::isIqElement()")]]
    static bool checkIqType(const QString &tagName, const QString &xmlns);

protected:
    void parseElementFromChild(const QDomElement &element) override;
    void toXmlElementFromChild(QXmlStreamWriter *writer) const override;

private:
    int m_tzo;
    QDateTime m_utc;
};

#endif  // QXMPPENTITYTIMEIQ_H
