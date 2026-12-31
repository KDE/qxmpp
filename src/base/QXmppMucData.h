// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPMUCDATA_H
#define QXMPPMUCDATA_H

#include "QXmppConstants_p.h"
#include "QXmppError.h"
#include "QXmppGlobal.h"
#include "QXmppJid.h"

#include <chrono>
#include <optional>

#include <QDateTime>

class QDomElement;
class QXmlStreamWriter;

namespace QXmpp {

/*!
    \namespace QXmpp::Muc
    \inmodule QXmpp

    \brief Contains types for \xep{0045}{Multi-User Chat} used by the V2 API.

    \since QXmpp 1.16
*/
namespace Muc {

/*!
    \class QXmpp::Muc::HistoryOptions
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief History options for joining a \xep{0045}{Multi-User Chat} room (§7.2.14).

    This class allows you to restrict the room history sent to the client upon joining.
    All options are optional; if none are set, the server's default history is sent.

    To request no history, set the maximum number of characters to 0 (setMaxChars()) as specified by
    \xep{0045}{Multi-User Chat}, or the maximum number of stanzas (setMaxStanzas()). No history is
    then requested for automatic rejoins either.

    \since QXmpp 1.16
*/
class QXMPP_EXPORT HistoryOptions
{
public:
    /*! Returns the maximum number of characters of history to request, or \c std::nullopt if unrestricted. */
    std::optional<int> maxChars() const { return m_maxChars; }
    /*! Sets the maximum number of characters of history to request to \a value. Pass \c std::nullopt for unrestricted. */
    void setMaxChars(std::optional<int> value) { m_maxChars = value; }

    /*! Returns the maximum number of history stanzas to request, or \c std::nullopt if unrestricted. */
    std::optional<int> maxStanzas() const { return m_maxStanzas; }
    /*! Sets the maximum number of history stanzas to request to \a value. Pass \c std::nullopt for unrestricted. */
    void setMaxStanzas(std::optional<int> value) { m_maxStanzas = value; }

    /*! Returns the seconds window for history, or \c std::nullopt if unrestricted. */
    std::optional<std::chrono::seconds> seconds() const { return m_seconds; }
    /*! Sets the seconds window for history to \a value. Pass \c std::nullopt for unrestricted. */
    void setSeconds(std::optional<std::chrono::seconds> value) { m_seconds = value; }

    /*! Returns the earliest time to include in history, or \c std::nullopt if unrestricted. */
    std::optional<QDateTime> since() const { return m_since; }
    /*! Sets the earliest time to include in history to \a value. Pass \c std::nullopt for unrestricted. */
    void setSince(std::optional<QDateTime> value) { m_since = value; }

    static constexpr std::tuple XmlTag = { u"history", QXmpp::Private::ns_muc };
    static std::optional<HistoryOptions> fromDom(const QDomElement &el);
    void toXml(QXmlStreamWriter *writer) const;

private:
    std::optional<int> m_maxChars;
    std::optional<int> m_maxStanzas;
    std::optional<std::chrono::seconds> m_seconds;
    std::optional<QDateTime> m_since;
};

/*!
    \enum QXmpp::Muc::Affiliation
    \inmodule QXmpp

    \brief Long-lived affiliation of a user with a \xep{0045}{Multi-User Chat} room (§5.2).

    The affiliation is bound to the user's bare JID and persists across visits to the room.

    The values are ordered by privileges, so they can be compared, e.g.
    \c {affiliation >= Affiliation::Admin}.

    \since QXmpp 1.16

    \value Outcast The user is banned from the room.
    \value None The user has no affiliation with the room.
    \value Member The user is a member of the room and can enter members-only rooms.
    \value Admin The user is an administrator and can manage members and outcasts.
    \value Owner The user is an owner and can additionally configure or destroy the room and
    manage admins and owners.
*/
enum class Affiliation {
    Outcast,
    None,
    Member,
    Admin,
    Owner,
};

/*!
    \enum QXmpp::Muc::Role
    \inmodule QXmpp

    \brief Role of an occupant in a \xep{0045}{Multi-User Chat} room (§5.1).

    In contrast to the affiliation, the role only lasts for the duration of a visit to the room.

    The values are ordered by privileges, so they can be compared, e.g.
    \c {role >= Role::Participant}.

    \since QXmpp 1.16

    \value None The user is not present in the room.
    \value Visitor The occupant can be present, but cannot send messages in moderated rooms.
    \value Participant The occupant can send messages to all occupants.
    \value Moderator The occupant can additionally kick participants and grant or revoke voice.
*/
enum class Role {
    None,
    Visitor,
    Participant,
    Moderator,
};

/*!
    \enum QXmpp::Muc::RoomState
    \inmodule QXmpp

    \brief State of a \xep{0045}{Multi-User Chat} room of the client.

    \since QXmpp 1.18

    \value NotJoined The room is not joined.
    \value Joining The room is being joined or created.
    \value Rejoining The room was joined and is being joined again, or waits for the connection.
    \value AwaitingConfig The room has been created and is locked until it is configured (§10.1).
    \value Joined The user is in the room.
*/
enum class RoomState {
    NotJoined,
    Joining,
    Rejoining,
    AwaitingConfig,
    Joined,
};

/*!
    \enum QXmpp::Muc::LeaveReason
    \inmodule QXmpp

    \brief Reason why a participant left a \xep{0045}{Multi-User Chat} room.

    \since QXmpp 1.16

    \value Left The participant left the room voluntarily.
    \value Kicked The participant was kicked by a moderator (§8.2, status 307).
    \value Banned The participant was banned from the room (§9.1, status 301).
    \value AffiliationChanged The participant was removed because their affiliation changed (status 321).
    \value MembersOnly The participant was removed because the room became members-only (status 322).
    \value RoomDestroyed The room was destroyed by its owner (§10.9).
    \value ServiceShutdown The participant was removed because the MUC service is being shut down (status 332).
    \value Error The participant was removed because of a technical problem (status 333, also
    together with status 307). A joined room is rejoined automatically if the own participant is
    removed because of a technical problem.
    \value ConnectionLost The client disconnected from the server.
    \value RejoinFailed The room could not be rejoined and none of the other reasons is known to be
    the cause, e.g. it did not answer (since QXmpp 1.18).
*/
enum class LeaveReason {
    Left,
    Kicked,
    Banned,
    AffiliationChanged,
    MembersOnly,
    RoomDestroyed,
    ServiceShutdown,
    Error,
    ConnectionLost,
    RejoinFailed,
};

/*!
    \class QXmpp::Muc::Destroy
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief Information about a destroyed \xep{0045}{Multi-User Chat} room (§10.9).

    When a room owner destroys a room, the server sends an unavailable presence
    containing a \c <destroy/> element. This may include an alternate room
    JID and a human-readable reason.

    \since QXmpp 1.16
*/
class QXMPP_EXPORT Destroy
{
public:
    /*! Returns the JID of an alternate room, or \c std::nullopt if none was provided or it is invalid. */
    std::optional<QXmpp::Jid> alternateRoom() const { return m_alternateRoom; }
    /*! Sets the JID of an \a alternateRoom. */
    void setAlternateRoom(std::optional<QXmpp::Jid> alternateRoom) { m_alternateRoom = std::move(alternateRoom); }

    /*!
        Returns the password of the alternate room, or an empty string if none was provided.

        \since QXmpp 1.18
    */
    QString password() const { return m_password; }
    /*!
        Sets the \a password of the alternate room.

        \since QXmpp 1.18
    */
    void setPassword(const QString &password) { m_password = password; }

    /*! Returns the human-readable reason for the room destruction. */
    QString reason() const { return m_reason; }
    /*! Sets the human-readable \a reason for the room destruction. */
    void setReason(const QString &reason) { m_reason = reason; }

    static constexpr std::tuple XmlTag = { u"destroy", QXmpp::Private::ns_muc_user };
    static std::optional<Destroy> fromDom(const QDomElement &el);
    void toXml(QXmlStreamWriter *writer) const;

private:
    std::optional<QXmpp::Jid> m_alternateRoom;
    QString m_password;
    QString m_reason;
};

/*!
    \class QXmpp::Muc::Item
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief A \xep{0045}{Multi-User Chat} room item carrying role and/or affiliation data.

    Used as a typed, modern replacement for QXmppMucItem in the V2 API.
    Items are returned from QXmpp::Muc::Room::requestAffiliationList() and
    can represent any combination of JID, nickname, role, affiliation,
    reason, and actor.

    \since QXmpp 1.16
*/
class QXMPP_EXPORT Item
{
public:
    /*! Returns the (bare) JID of the user, or \c std::nullopt if it is not set or invalid. */
    std::optional<QXmpp::Jid> jid() const { return m_jid; }
    /*! Sets the (bare) \a jid of the user. */
    void setJid(std::optional<QXmpp::Jid> jid) { m_jid = std::move(jid); }

    /*!
        Returns the nickname of the occupant or the reserved nickname of a member, or
        \c std::nullopt if not set.

        An empty nickname unsets the reserved nickname when changing the member list
        (\xep{0045}{Multi-User Chat} §9.5).
    */
    std::optional<QString> nick() const { return m_nick; }
    /*! Sets the \a nick. */
    void setNick(std::optional<QString> nick) { m_nick = std::move(nick); }

    /*! Returns the affiliation, or \c std::nullopt if unspecified. */
    std::optional<Affiliation> affiliation() const { return m_affiliation; }
    /*! Sets the \a affiliation. */
    void setAffiliation(std::optional<Affiliation> affiliation) { m_affiliation = affiliation; }

    /*! Returns the role, or \c std::nullopt if unspecified. */
    std::optional<Role> role() const { return m_role; }
    /*! Sets the \a role. */
    void setRole(std::optional<Role> role) { m_role = role; }

    /*! Returns the human-readable reason, or an empty string if not set. */
    QString reason() const { return m_reason; }
    /*! Sets the human-readable \a reason. */
    void setReason(const QString &reason) { m_reason = reason; }

    /*! Returns the JID of the actor who performed the action, or \c std::nullopt if it is not set or invalid. */
    std::optional<QXmpp::Jid> actor() const { return m_actor; }
    /*! Sets the JID of the \a actor. */
    void setActor(std::optional<QXmpp::Jid> actor) { m_actor = std::move(actor); }

    /*!
        Returns the nickname of the actor who performed the action, or an empty string if not set.
        Semi-anonymous rooms do not disclose the JID of the actor to everyone.

        \since QXmpp 1.18
    */
    QString actorNick() const { return m_actorNick; }
    /*! Sets the nickname of the actor to \a nick. \since QXmpp 1.18 */
    void setActorNick(const QString &nick) { m_actorNick = nick; }

    static constexpr std::tuple XmlTag = { u"item", QXmpp::Private::ns_muc_admin };
    static std::optional<Item> fromDom(const QDomElement &el);
    void toXml(QXmlStreamWriter *writer) const;

private:
    std::optional<QXmpp::Jid> m_jid;
    std::optional<QString> m_nick;
    std::optional<Affiliation> m_affiliation;
    std::optional<Role> m_role;
    QString m_reason;
    std::optional<QXmpp::Jid> m_actor;
    QString m_actorNick;
};

/*!
    \struct QXmpp::Muc::Removal
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief Details about why an occupant is no longer in a \xep{0045}{Multi-User Chat} room.

    \sa QXmpp::MucManager::occupantLeft(), QXmpp::MucManager::removedFromRoom()
    \since QXmpp 1.18
*/
struct Removal {
    /*! Kind of the removal. */
    LeaveReason reason = LeaveReason::Left;
    /*! Human-readable reason, e.g. entered by the moderator. */
    QString reasonText = {};
    /*! Nickname of the user who removed the occupant, if known. */
    QString actorNick = {};
    /*! JID of the user who removed the occupant, if known. */
    std::optional<QXmpp::Jid> actorJid = {};
    /*! Details if the room has been destroyed, e.g. an alternate room. */
    std::optional<Destroy> destroy = {};
    /*! The error if the room could not be rejoined. */
    std::optional<QXmppError> error = {};
};

/*!
    \enum QXmpp::Muc::RoomRequirement
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief Property a \xep{0045}{Multi-User Chat} room must have to be joined.

    \since QXmpp 1.18

    \value OccupantIds The room identifies its occupants (\xep{0421}{Occupant identifiers for
    semi-anonymous MUCs}). Otherwise, the author of a message can only be identified by the
    nickname, which others can use later.
    \value SemiAnonymous The room is at least semi-anonymous: the real JIDs of the occupants are not
    visible to everyone, but moderators may see them. Rooms that do not state it are rejected.
    \value NonAnonymous The real JIDs of the occupants are visible to everyone in the room, e.g. for
    end-to-end encryption.

    \sa QXmpp::Muc::JoinOptions::requirements
*/
enum class RoomRequirement {
    OccupantIds,
    SemiAnonymous,
    NonAnonymous,
};

/*!
    \struct QXmpp::Muc::JoinOptions
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief Options for joining a \xep{0045}{Multi-User Chat} room.

    \sa QXmpp::Muc::Room::join()
    \since QXmpp 1.18
*/
struct JoinOptions {
    /*! Limits of the requested discussion history, the default of the service if not set. */
    std::optional<HistoryOptions> history = {};
    /*! Password for password-protected rooms. */
    QString password = {};
    /*! Requirements the room must all meet. They are checked before entering the room. */
    QList<RoomRequirement> requirements = {};
};

/*!
    \struct QXmpp::Muc::UnmetRequirementsError
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief Error of joining a room that does not meet all requirements.

    It is contained in the QXmppError of QXmpp::Muc::Room::join().

    \sa QXmpp::Muc::JoinOptions::requirements
    \since QXmpp 1.18
*/
struct UnmetRequirementsError {
    /*! Requirements the room does not meet. */
    QList<RoomRequirement> requirements;
};

/*!
    \enum QXmpp::Muc::Error
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief Errors of QXmpp::MucManager that are not reported by the service.

    They are contained in the QXmppError of the tasks:

    \code
    if (error.value<QXmpp::Muc::Error>() == QXmpp::Muc::Error::RoomNotFound) {
        // e.g. offer to create the room
    }
    \endcode

    Timeouts are reported as QXmpp::TimeoutError, errors of the service as QXmppStanza::Error.

    \since QXmpp 1.18

    \value NotJoined The room is not joined, or it has been left before the request finished.
    \value AlreadyJoined The room is already joined.
    \value JoinInProgress The room is already being joined or created.
    \value RoomNotFound The room does not exist. When joining, the service created a new one instead,
    which has been cancelled.
    \value RoomExists The room to create already exists.
    \value OccupantNotPresent The occupant has left the room.
    \value InviteeBanned The user to invite is banned from the room, see
    QXmpp::Muc::InviteOptions::allowUnban.
    \value UnsupportedConfig The service does not offer an option of the room configuration.
    \value ProtocolViolation The service sent an invalid response.
    \value ManagerUnavailable The manager has been destroyed or removed from the client.
*/
enum class Error {
    NotJoined,
    AlreadyJoined,
    JoinInProgress,
    RoomNotFound,
    RoomExists,
    OccupantNotPresent,
    InviteeBanned,
    UnsupportedConfig,
    ProtocolViolation,
    ManagerUnavailable,
};

/*!
    \struct QXmpp::Muc::Member
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief Member, admin or owner of a \xep{0045}{Multi-User Chat} room.

    \sa QXmpp::Muc::Room::watchMembers()
    \since QXmpp 1.18
*/
struct Member {
    /*! Bare JID of the user. */
    QXmpp::Jid jid;
    /*! Affiliation::Member, Affiliation::Admin or Affiliation::Owner. */
    Affiliation affiliation = Affiliation::Member;

    /*! Returns true if both are equal. */
    bool operator==(const Member &) const = default;
};

/*!
    \struct QXmpp::Muc::Avatar
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief Room avatar data containing a MIME content type and raw image bytes.

    \since QXmpp 1.16
*/
struct QXMPP_EXPORT Avatar {
    /*! MIME type of the image, e.g. \c image/png. */
    QString contentType;
    /*! Raw image data. */
    QByteArray data;

    /*! Returns true if both are equal. */
    bool operator==(const Avatar &) const = default;
};

/*!
    \struct QXmpp::Muc::Subject
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief The subject of a \xep{0045}{Multi-User Chat} room, with who set it and when.

    \since QXmpp 1.18
*/
struct QXMPP_EXPORT Subject {
    /*! The text of the subject, empty if no subject is set. */
    QString text;
    /*!
        The occupant ID (\xep{0421}{Anonymous unique occupant identifiers for MUCs}) of the occupant
        who set the subject, if the room provides it. Unlike the nickname, it stays the same when
        the occupant changes their nickname, so it can be used to find the current participant,
        see QXmpp::Muc::Occupant::occupantId().
    */
    QString occupantId;
    /*!
        The nickname of the occupant who set the subject at that time, empty if the room set it.
    */
    QString nickname;
    /*!
        The real bare JID of the occupant who set the subject, if known, e.g. in non-anonymous
        rooms while the occupant is in the room.
    */
    std::optional<QXmpp::Jid> jid;
    /*!
        When the subject was set: the time announced by the room while joining (\xep{0203}{Delayed
        Delivery}), otherwise the time it has been received.
    */
    QDateTime stamp;

    /*! Returns true if both are equal. */
    bool operator==(const Subject &) const = default;
};

/*!
    \class QXmpp::Muc::DirectInvitation
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief A direct \xep{0045}{Multi-User Chat} invitation as defined by
    \xep{0249}{Direct MUC Invitations}.

    Direct invitations are sent peer-to-peer and are not routed through the MUC room.
    The \e continue and \e thread attributes are used when converting a 1-to-1 chat
    to a group chat (\xep{0045}{Multi-User Chat} §7.9).

    \since QXmpp 1.16
*/
class QXMPP_EXPORT DirectInvitation
{
public:
    DirectInvitation() = default;
    explicit DirectInvitation(std::optional<QXmpp::Jid> jid, QString password = {}, QString reason = {},
                              bool isContinue = false, QString thread = {});

    /*! Returns the JID of the MUC room to join (required), \c std::nullopt if it is not set or invalid. */
    std::optional<QXmpp::Jid> jid() const { return m_jid; }
    /*! Sets the \a jid of the MUC room. */
    void setJid(std::optional<QXmpp::Jid> jid) { m_jid = std::move(jid); }

    /*! Returns the optional room password. */
    QString password() const { return m_password; }
    /*! Sets the optional room \a password. */
    void setPassword(const QString &password) { m_password = password; }

    /*! Returns the optional human-readable reason for the invitation. */
    QString reason() const { return m_reason; }
    /*! Sets the optional human-readable \a reason. */
    void setReason(const QString &reason) { m_reason = reason; }

    /*! Returns whether this invitation indicates a continuation of a 1-to-1 chat. */
    bool isContinue() const { return m_continue; }
    /*! Sets the continue flag to \a isContinue. */
    void setIsContinue(bool isContinue) { m_continue = isContinue; }

    /*! Returns the thread ID from the original 1-to-1 conversation. */
    QString thread() const { return m_thread; }
    /*! Sets the \a thread ID. */
    void setThread(const QString &thread) { m_thread = thread; }

    static constexpr std::tuple XmlTag = { u"x", QXmpp::Private::ns_conference };
    static std::optional<DirectInvitation> fromDom(const QDomElement &el);
    void toXml(QXmlStreamWriter *writer) const;

private:
    std::optional<QXmpp::Jid> m_jid;
    QString m_password;
    QString m_reason;
    bool m_continue = false;
    QString m_thread;
};

/*!
    \class QXmpp::Muc::Invite
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief A mediated \xep{0045}{Multi-User Chat} invitation (§7.8.2).

    When sending an invitation, set \e to to the invitee's JID.
    When receiving a forwarded invitation from the room, \e from holds the inviter's JID.

    \since QXmpp 1.16
*/
class QXMPP_EXPORT Invite
{
public:
    /*! Returns the invitee's JID this invitation is addressed to (set when sending). */
    std::optional<QXmpp::Jid> to() const { return m_to; }
    /*! Sets the invitee's \a jid. */
    void setTo(std::optional<QXmpp::Jid> jid) { m_to = std::move(jid); }

    /*! Returns the inviter's JID (set by the room when forwarding to the invitee). */
    std::optional<QXmpp::Jid> from() const { return m_from; }
    /*! Sets the from \a jid. */
    void setFrom(std::optional<QXmpp::Jid> jid) { m_from = std::move(jid); }

    /*! Returns the optional human-readable reason. */
    QString reason() const { return m_reason; }
    /*! Sets the optional human-readable \a reason. */
    void setReason(const QString &reason) { m_reason = reason; }

    /*!
        Returns whether the room continues a one-to-one chat (\xep{0045}{Multi-User Chat} §7.9).

        \since QXmpp 1.18
    */
    bool isContinue() const { return m_continue; }
    /*!
        Sets whether the room continues a one-to-one chat to \a isContinue.

        \since QXmpp 1.18
    */
    void setIsContinue(bool isContinue) { m_continue = isContinue; }
    /*!
        Returns the thread ID of the continued one-to-one chat.

        \since QXmpp 1.18
    */
    QString thread() const { return m_thread; }
    /*!
        Sets the \a thread ID of the continued one-to-one chat, it is only sent if isContinue() is
        \c true.

        \since QXmpp 1.18
    */
    void setThread(const QString &thread) { m_thread = thread; }

    static constexpr std::tuple XmlTag = { u"invite", QStringView {} };
    static std::optional<Invite> fromDom(const QDomElement &el);
    void toXml(QXmlStreamWriter *writer) const;

private:
    std::optional<QXmpp::Jid> m_to;
    std::optional<QXmpp::Jid> m_from;
    QString m_reason;
    QString m_thread;
    bool m_continue = false;
};

/*!
    \class QXmpp::Muc::Decline
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief A mediated \xep{0045}{Multi-User Chat} invitation decline (§7.8.2).

    When sending a decline, set \e to to the original inviter's JID.
    When receiving a forwarded decline from the room, \e from holds the invitee's JID.

    \since QXmpp 1.16
*/
class QXMPP_EXPORT Decline
{
public:
    /*! Returns the JID of the inviter this decline is addressed to (set when sending). */
    std::optional<QXmpp::Jid> to() const { return m_to; }
    /*! Sets the \a jid to send the decline to. */
    void setTo(std::optional<QXmpp::Jid> jid) { m_to = std::move(jid); }

    /*! Returns the JID of the invitee who declined (set by the room when forwarding). */
    std::optional<QXmpp::Jid> from() const { return m_from; }
    /*! Sets the from \a jid. */
    void setFrom(std::optional<QXmpp::Jid> jid) { m_from = std::move(jid); }

    /*! Returns the optional human-readable reason. */
    QString reason() const { return m_reason; }
    /*! Sets the optional human-readable \a reason. */
    void setReason(const QString &reason) { m_reason = reason; }

    static constexpr std::tuple XmlTag = { u"decline", QStringView {} };
    static std::optional<Decline> fromDom(const QDomElement &el);
    void toXml(QXmlStreamWriter *writer) const;

private:
    std::optional<QXmpp::Jid> m_to;
    std::optional<QXmpp::Jid> m_from;
    QString m_reason;
};

/*!
    \struct QXmpp::Muc::Invitation
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief Received invitation to a \xep{0045}{Multi-User Chat} room.

    \sa QXmpp::MucManager::invitationReceived()
    \since QXmpp 1.18
*/
struct Invitation {
    /*!
        \enum QXmpp::Muc::Invitation::Kind

        \value Direct The invitation was sent by the inviting user directly
        (\xep{0249}{Direct MUC Invitations}).
        \value Mediated The invitation was sent via the room (\xep{0045}{Multi-User Chat} §7.8.2).
    */
    enum class Kind {
        Direct,
        Mediated,
    };

    /*! How the invitation was sent. */
    Kind kind = Kind::Direct;
    /*! Bare JID of the room. */
    QXmpp::Jid roomJid;
    /*!
        JID of the inviting user if known, may be a full JID. For mediated invitations, it is only claimed by
        the room, which could fake it. It should not be used to decide whether the invitation is
        trusted then, e.g. via the roster.
    */
    std::optional<QXmpp::Jid> inviterJid = {};
    /*! Password of the room, if any. */
    QString password = {};
    /*! Human-readable reason, if any. */
    QString reason = {};
    /*! Whether the room continues a one-to-one chat. */
    bool isContinuation = false;
    /*! Thread ID of the continued one-to-one chat, if any. */
    QString thread = {};

    /*! Returns true if both are equal. */
    bool operator==(const Invitation &) const = default;
};

/*!
    \struct QXmpp::Muc::InviteOptions
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief Options for inviting a user to a \xep{0045}{Multi-User Chat} room.

    \sa QXmpp::Muc::Room::invite()
    \since QXmpp 1.18
*/
struct InviteOptions {
    /*! Human-readable reason. */
    QString reason = {};
    /*!
        Whether a ban of the invitee is removed. Otherwise, inviting banned users fails with
        QXmpp::Muc::Error::InviteeBanned, e.g. to ask the user for a confirmation and try again.
    */
    bool allowUnban = false;
    /*! Whether the room continues a one-to-one chat. */
    bool isContinuation = false;
    /*! Thread ID of the continued one-to-one chat, only sent if isContinuation is \c true. */
    QString thread = {};
};

/*!
    \class QXmpp::Muc::UserQuery
    \inmodule QXmpp
    \inheaderfile QXmppMucData.h

    \brief The \c x element with namespace \c muc#user as defined by \xep{0045}{Multi-User Chat}.

    Used in messages to carry mediated invitations, invitation declines, and status codes.

    \since QXmpp 1.16
*/
class QXMPP_EXPORT UserQuery
{
public:
    /*! Returns the MUC status codes carried in this element. */
    QList<uint32_t> statusCodes() const { return m_statusCodes; }
    /*! Sets the MUC status \a codes. */
    void setStatusCodes(QList<uint32_t> codes) { m_statusCodes = std::move(codes); }

    /*! Returns the mediated invitation, if present. */
    std::optional<Invite> invite() const { return m_invite; }
    /*! Sets the mediated \a invite. */
    void setInvite(std::optional<Invite> invite) { m_invite = std::move(invite); }

    /*! Returns the room password for password-protected rooms (empty if none). */
    QString password() const { return m_password; }
    /*! Sets the room \a password. */
    void setPassword(const QString &password) { m_password = password; }

    /*! Returns the invitation decline, if present. */
    std::optional<Decline> decline() const { return m_decline; }
    /*! Sets the invitation \a decline. */
    void setDecline(std::optional<Decline> decline) { m_decline = std::move(decline); }

    /*!
        Returns the items, e.g. of an affiliation change announced by the room.

        \since QXmpp 1.18
    */
    QList<Item> items() const { return m_items; }
    /*!
        Sets the \a items.

        \since QXmpp 1.18
    */
    void setItems(QList<Item> items) { m_items = std::move(items); }

    static constexpr std::tuple XmlTag = { u"x", QXmpp::Private::ns_muc_user };
    static std::optional<UserQuery> fromDom(const QDomElement &el);
    void toXml(QXmlStreamWriter *writer) const;

private:
    QList<uint32_t> m_statusCodes;
    std::optional<Invite> m_invite;
    QString m_password;
    std::optional<Decline> m_decline;
    QList<Item> m_items;
};

}  // namespace Muc

}  // namespace QXmpp

#endif  // QXMPPMUCDATA_H
