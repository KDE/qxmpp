// SPDX-FileCopyrightText: 2019 Linus Jahn <lnj@kaidan.im>
// SPDX-FileCopyrightText: 2019 Melvin Keskin <melvo@olomono.de>
// SPDX-FileCopyrightText: 2020 Jonah Brüchert <jbb@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPURI_H
#define QXMPPURI_H

#include <QXmppError.h>
#include <QXmppMessage.h>

#include <variant>

class QUrlQuery;

struct QXmppUriPrivate;

namespace QXmpp::Uri {

struct Command {
    /*! the command node */
    QString node;
    /*! the ad-hoc commands action type */
    QString action;

    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const Command &) const = default;
};

struct Invite {
    /*! the JID of the invitee */
    QString inviteeJid;
    /*! the password required to enter a multi-user chat room */
    QString password;

    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const Invite &) const = default;
};

struct Join {
    /*! the password required to enter a multi-user chat room */
    QString password;

    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const Join &) const = default;
};

struct Login {
    /*! the password required to connect to the account */
    QString password;

    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const Login &) const = default;
};

struct Message {
    /*! a subject for the message per the "jabber:client" schema */
    QString subject;
    /*! a body for the message per the "jabber:client" schema */
    QString body;
    /*! a Thread ID for the message per the "jabber:client" schema */
    QString thread;
    /*! a from address for the message per the "jabber:client" schema */
    QString id;
    /*! an ID for the message per the "jabber:client" schema */
    QString from;
    /*! the message type per the "jabber:client" schema */
    std::optional<QXmppMessage::Type> type;

    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const Message &) const = default;
};

struct Unregister {
    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const Unregister &) const = default;
};

struct Unsubscribe {
    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const Unsubscribe &) const = default;
};

struct Register {
    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const Register &) const = default;
};

struct Remove {
    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const Remove &) const = default;
};

struct Roster {
    /*! the user-assigned group for the roster item */
    QString name;
    /*! the user-assigned name for the roster item */
    QString group;

    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const Roster &) const = default;
};

struct Subscribe {
    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const Subscribe &) const = default;
};

struct TrustMessage {
    /*! encryption of the keys to trust or distrust */
    QString encryption;
    /*! list of Base16 encoded key identifiers to be trusted */
    QList<QString> trustKeyIds;
    /*! list of Base16 encoded key identifiers to be distrusted */
    QList<QString> distrustKeyIds;

    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const TrustMessage &) const = default;
};

struct OmemoFingerprint {
    /*! the ID of the OMEMO device, 0 for the legacy format without device ID */
    uint32_t deviceId = 0;
    /*! the public identity key of the device, as it is encoded in the URI (not converted) */
    QByteArray keyId;

    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const OmemoFingerprint &) const = default;
};

struct CustomQuery {
    /*! query name as string */
    QString query;
    /*! list of parameters as key-value pairs */
    QList<std::pair<QString, QString>> parameters;

    /*! Returns true if the two objects are equal (default comparison). */
    bool operator==(const CustomQuery &) const = default;
};

}  // namespace QXmpp::Uri

/*!
    \class QXmppUri
    \inmodule QXmpp
    \inheaderfile QXmppUri.h
    \brief Represents an XMPP URI as defined in \xep{0147}{XMPP URI Scheme Query Components}.

    This class represents an XMPP URI as specified by \rfc{5122} -  Internationalized Resource
    Identifiers (IRIs) and Uniform Resource Identifiers (URIs) for the Extensible Messaging and
    Presence Protocol (XMPP) and XEP-0147: XMPP URI Scheme Query Components.

    A QUrlQuery is used by this class to represent a query (component) of an XMPP URI. A query
    conisists of query items which can be the query type or a key-value pair.

    A query type is used to perform an action while the key-value pairs are used to define its
    behavior.

    Example:
    xmpp:alice@example.org?message;subject=Hello;body=world

    query (component): message;subject=Hello;body=world
    query items: message, subject=Hello, body=world
    query type: message
    key-value pair 1: subject=Hello
    key-value pair 2: body=world

    \since QXmpp 1.8
*/
class QXMPP_EXPORT QXmppUri
{
public:
    QXmppUri();
    QXMPP_PRIVATE_DECLARE_RULE_OF_SIX(QXmppUri)

    static std::variant<QXmppUri, QXmppError> fromString(const QString &);

    QString toString();

    QString jid() const;
    void setJid(const QString &jid);

    std::any query() const;
    /*!
        Sets a "command" query.

        \a q.
    */
    void setQuery(QXmpp::Uri::Command &&q) { setQuery(std::any(std::move(q))); }
    /*! Sets a MUC invite query. */
    void setQuery(QXmpp::Uri::Invite &&q) { setQuery(std::any(std::move(q))); }
    /*! Sets a MUC join query. */
    void setQuery(QXmpp::Uri::Join &&q) { setQuery(std::any(std::move(q))); }
    /*! Sets a login query. */
    void setQuery(QXmpp::Uri::Login &&q) { setQuery(std::any(std::move(q))); }
    /*! Sets a message query. */
    void setQuery(QXmpp::Uri::Message &&q) { setQuery(std::any(std::move(q))); }
    /*! Sets a unregister query. */
    void setQuery(QXmpp::Uri::Unregister &&q) { setQuery(std::any(std::move(q))); }
    /*! Sets a register query. */
    void setQuery(QXmpp::Uri::Register &&q) { setQuery(std::any(std::move(q))); }
    /*! Sets a remove query. */
    void setQuery(QXmpp::Uri::Remove &&q) { setQuery(std::any(std::move(q))); }
    /*! Sets a roster query. */
    void setQuery(QXmpp::Uri::Roster &&q) { setQuery(std::any(std::move(q))); }
    /*! Sets a subscribe query. */
    void setQuery(QXmpp::Uri::Subscribe &&q) { setQuery(std::any(std::move(q))); }
    /*! Sets a trust message query. */
    void setQuery(QXmpp::Uri::TrustMessage &&q) { setQuery(std::any(std::move(q))); }
    /*! Sets a query with custom name and key-value pairs. */
    void setQuery(QXmpp::Uri::CustomQuery &&q) { setQuery(std::any(std::move(q))); }
    /*! Removes any query from the URI. */
    void resetQuery() { setQuery(std::any()); }

    QList<QXmpp::Uri::OmemoFingerprint> omemoFingerprints() const;
    void setOmemoFingerprints(const QList<QXmpp::Uri::OmemoFingerprint> &fingerprints);

private:
    void setQuery(std::any &&);

    QSharedDataPointer<QXmppUriPrivate> d;
};

#endif  // QXMPPURI_H
