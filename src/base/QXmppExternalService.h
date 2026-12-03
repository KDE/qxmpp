// SPDX-FileCopyrightText: 2023 Tibor Csötönyi <work@taibsu.de>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPEXTERNALSERVICE_H
#define QXMPPEXTERNALSERVICE_H

#include "QXmppConstants_p.h"
#include "QXmppGlobal.h"

#include <optional>

#include <QSharedDataPointer>

class QDateTime;
class QDomElement;
class QXmlStreamWriter;
class QXmppExternalServicePrivate;

/*!
    \inmodule QXmpp
    \inheaderfile QXmppExternalService.h

    \brief The QXmppExternalService class represents an external service as
    defined by \xep{0215}{External Service Discovery}.

    \since QXmpp 1.6
*/
class QXMPP_EXPORT QXmppExternalService
{
public:
    /*!
        Describes the action type of an external service IQ.

        \since QXmpp 1.6

        \value Add
        \value Delete
        \value Modify
    */
    enum class Action {
        Add,
        Delete,
        Modify
    };

    /*!
        Describes the packet type of an external service IQ.

        \since QXmpp 1.6

        \value Tcp
        \value Udp
    */
    enum class Transport {
        Tcp,
        Udp
    };

    QXmppExternalService();

    QXMPP_PRIVATE_DECLARE_RULE_OF_SIX(QXmppExternalService)

    QString host() const;
    void setHost(const QString &);

    QString type() const;
    void setType(const QString &);

    std::optional<Action> action() const;
    void setAction(std::optional<Action>);

    std::optional<QDateTime> expires() const;
    void setExpires(std::optional<QDateTime>);

    std::optional<QString> name() const;
    void setName(std::optional<QString>);

    std::optional<QString> password() const;
    void setPassword(std::optional<QString>);

    std::optional<quint16> port() const;
    void setPort(std::optional<quint16>);

    std::optional<bool> restricted() const;
    void setRestricted(std::optional<bool>);

    std::optional<Transport> transport() const;
    void setTransport(std::optional<Transport>);

    std::optional<QString> username() const;
    void setUsername(std::optional<QString>);

    static bool isExternalService(const QDomElement &);

    static constexpr std::tuple XmlTag = { u"service", QXmpp::Private::ns_external_service_discovery };
    void parse(const QDomElement &);
    void toXml(QXmlStreamWriter *) const;

private:
    QSharedDataPointer<QXmppExternalServicePrivate> d;
};

#endif  // QXMPPEXTERNALSERVICE_H
