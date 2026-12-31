// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPMUCMANAGERV2_H
#define QXMPPMUCMANAGERV2_H

#include "QXmppClientExtension.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppMessage.h"
#include "QXmppMessageContext.h"
#include "QXmppMucData.h"
#include "QXmppMucForms.h"
#include "QXmppPresence.h"
#include "QXmppTask.h"

#include <chrono>
#include <memory>
#include <optional>
#include <variant>
#include <vector>

class QXmppDataForm;
namespace QXmpp::Private {
struct MucRoomData;
struct MucOccupantData;
struct MucMembersWatchData;
struct MucRoomWatchData;
struct MucManagerPrivate;
}  // namespace QXmpp::Private

class QXmppError;
class QXmppMessageRetraction;
class tst_QXmppMuc;

namespace QXmpp::Muc {

class Occupant;
class Room;

/*!
    \struct QXmpp::Muc::History
    \inmodule QXmpp
    \inheaderfile QXmppMucManagerV2.h

    \brief Discussion history a \xep{0045}{Multi-User Chat} room sent when it was joined.

    \sa QXmpp::MucManager::roomHistoryReceived()
    \since QXmpp 1.18
*/
struct History {
    History(Jid roomJid, std::vector<Messages::Context> messages)
        : roomJid(std::move(roomJid)), messages(std::move(messages)) { }
    // otherwise, Qt tries to copy the messages
    History(const History &) = delete;
    History(History &&) = default;
    History &operator=(const History &) = delete;
    History &operator=(History &&) = default;

    /*! Bare JID of the room. */
    Jid roomJid;
    /*!
        Messages in the order they were sent by the room, usually from old to new. The contexts
        contain e.g. the real JID of the sender and whether decrypting a message failed.
    */
    std::vector<Messages::Context> messages;
};

/*!
    \struct QXmpp::Muc::Registration
    \inmodule QXmpp
    \inheaderfile QXmppMucManagerV2.h

    \brief Registration of the user with a \xep{0045}{Multi-User Chat} room.

    \sa QXmpp::Muc::Room::requestRegistration()
    \since QXmpp 1.18
*/
struct Registration {
    /*! Whether the user is already registered. */
    bool isRegistered = false;
    /*! Form for registering or changing the registration, not all rooms send it to registered users. */
    std::optional<QXmppDataForm> form = {};
};

/*!
    \struct QXmpp::Muc::Service
    \inmodule QXmpp
    \inheaderfile QXmppMucManagerV2.h

    \brief Service hosting \xep{0045}{Multi-User Chat} rooms.

    \sa QXmpp::MucManager::watchServices()
    \since QXmpp 1.18
*/
struct Service {
    /*! JID of the service, rooms can be created there. */
    Jid jid;
    /*! Human-readable name of the service, may be empty. */
    QString name;
    /*! Whether the service generates room names (\xep{0307}{Unique Room Names for Multi-User Chat}). */
    bool supportsUniqueRoomNames = false;

    /*! Returns true if both are equal. */
    bool operator==(const Service &) const = default;
};

class QXMPP_EXPORT RoomConfigWatch
{
public:
    RoomConfigWatch();

    QBindable<std::optional<RoomConfig>> config() const;

private:
    friend class Room;
    explicit RoomConfigWatch(std::shared_ptr<Private::MucRoomWatchData> data);

    std::shared_ptr<Private::MucRoomWatchData> d;
};

class QXMPP_EXPORT AvatarWatch
{
public:
    AvatarWatch();

    QBindable<std::optional<Avatar>> avatar() const;

private:
    friend class Room;
    explicit AvatarWatch(std::shared_ptr<Private::MucRoomWatchData> data);

    std::shared_ptr<Private::MucRoomWatchData> d;
};

class QXMPP_EXPORT MembersWatch
{
public:
    enum class State {
        NotJoined,
        Loading,
        Loaded,
        Incomplete,
        Error,
    };

    MembersWatch();

    QBindable<State> state() const;
    QBindable<QList<Member>> members() const;

private:
    friend class Room;
    explicit MembersWatch(std::shared_ptr<Private::MucMembersWatchData> data);

    std::shared_ptr<Private::MucMembersWatchData> d;
};

}  // namespace QXmpp::Muc

namespace QXmpp {

class QXMPP_EXPORT MucManager : public QXmppClientExtension
{
    Q_OBJECT

public:
    MucManager();
    ~MucManager() override;

    QXmpp::Disco::ServicesWatch<QXmpp::Muc::Service> watchServices() const;

#if QXMPP_DEPRECATED_SINCE(1, 18)
    [[deprecated("Use watchServices()")]]
    QBindable<QStringList> mucServices() const;
    [[deprecated("Use watchServices()")]]
    QBindable<QList<QXmppDiscoService>> mucServiceInfos() const;
    [[deprecated("Use watchServices()")]]
    QBindable<bool> mucServicesLoaded() const;
#endif

    std::chrono::milliseconds selfPingSilenceThreshold() const;
    void setSelfPingSilenceThreshold(std::chrono::milliseconds threshold);

    /*!
        Returns a handle for the room at \a jid. The resource of occupant JIDs is ignored.

        This does not join the room or send any request, use QXmpp::Muc::Room::state() to check
        whether the room is joined. All handles of a room refer to the same state. The last known
        state of a room that is not joined is kept as long as a handle exists.
    */
    QXmpp::Muc::Room room(const QXmpp::Jid &jid) const;

    QXmppTask<QXmpp::Result<bool>> isMucRoom(QXmpp::Jid jid);
    QXmppTask<QXmpp::Result<QXmpp::Muc::Room>> createRoom(QXmpp::Jid serviceJid,
                                                          QString nickname,
                                                          std::optional<QString> roomId = std::nullopt);
    QXmppTask<QXmpp::Result<QXmpp::Muc::Room>> createRoom(QXmpp::Jid serviceJid,
                                                          QString nickname,
                                                          std::optional<QString> roomId,
                                                          QXmpp::Muc::RoomConfig config);
    /*! Emitted when \a occupant joins the room at \a roomJid. */
    Q_SIGNAL void occupantJoined(const QXmpp::Jid &roomJid, const QXmpp::Muc::Occupant &occupant);
    /*! Emitted when \a occupant leaves the room at \a roomJid, \a removal contains the reason. */
    Q_SIGNAL void occupantLeft(const QXmpp::Jid &roomJid, const QXmpp::Muc::Occupant &occupant, const QXmpp::Muc::Removal &removal);
    /*!
        Emitted when the room at \a roomJid announces a new affiliation of a user who is not in
        the room (\xep{0045}{Multi-User Chat} §9, §10), e.g. Muc::Affiliation::None after a ban
        has been removed. \a item contains the bare JID and the affiliation.

        Services are not required to send these. Use QXmpp::Muc::Room::requestAffiliationList()
        for the current lists and QXmpp::Muc::Occupant::affiliation() for occupants.

        \since QXmpp 1.18
    */
    Q_SIGNAL void affiliationChanged(const QXmpp::Jid &roomJid, const QXmpp::Muc::Item &item);
    /*!
        Emitted when we are forcibly removed from the room at \a roomJid (kicked, banned, etc.)
        \a removal contains the reason and, depending on the room, who has removed us.

        The room state is still accessible during this signal's emission.
        After all handlers return, the room state is cleaned up.

        Not emitted for QXmpp::Muc::Room::leave(), QXmpp::Muc::Room::destroyRoom() and
        QXmpp::Muc::Room::cancelRoomCreation().

        Rooms are rejoined automatically when the connection is lost and the stream is not
        resumed, see \l{Rejoining rooms}. If rejoining fails, it is emitted with the reason of the
        failure, e.g. \c LeaveReason::Banned, or \c LeaveReason::RejoinFailed if it is unknown or the
        room did not answer. The error is set then. Rooms still being
        joined are not rejoined, the tasks of QXmpp::Muc::Room::join() fail instead.

        After QXmppClient::disconnectFromServer(), it is emitted with
        \c LeaveReason::ConnectionLost for each joined room, and the rooms are not rejoined.

        To clean up whenever the room is no longer joined, including after QXmpp::Muc::Room::leave()
        and QXmpp::Muc::Room::destroyRoom(), use QXmpp::Muc::Room::joined() instead.
    */
    Q_SIGNAL void removedFromRoom(const QXmpp::Jid &roomJid, const QXmpp::Muc::Removal &removal);
    /*!
        Emitted with the discussion \a history of a room received during joining.

        The messages have been processed like the messages received after joining, which are
        delivered via QXmppClient::messageReceived(), i.e. they have been decrypted and passed to
        the QXmpp::Messages::Received hook.

        QXmpp::Muc::History can not be copied, so only direct connections are possible.
    */
    Q_SIGNAL void roomHistoryReceived(const QXmpp::Muc::History &history);
    /*!
        Emitted when a voice \a request is received in the joined moderated room at \a roomJid.

        This signal is only emitted for moderators. The moderator can approve or
        deny the request by calling QXmpp::Muc::Room::approveVoiceRequest() or
        QXmpp::Muc::Room::denyVoiceRequest().

        \since QXmpp 1.16
    */
    Q_SIGNAL void voiceRequestReceived(const QXmpp::Jid &roomJid, const QXmpp::Muc::VoiceRequest &request);
    /*!
        Emitted when an \a invitation to a room is received in \a message.

        Direct invitations can be sent by anyone, so the same rules as for messages of unknown
        senders should be applied. Mediated ones are only accepted from rooms.

        The user is not yet in the room at this point. Call QXmpp::Muc::Room::join() to accept
        or declineInvitation() to decline.

        \since QXmpp 1.18
    */
    Q_SIGNAL void invitationReceived(const QXmpp::Muc::Invitation &invitation, const QXmppMessage &message);
    /*!
        Emitted when the room at \a roomJid reports that an invitee declined an invitation via
        \a decline in \a message.

        \since QXmpp 1.16
    */
    Q_SIGNAL void invitationDeclined(const QXmpp::Jid &roomJid, const QXmpp::Muc::Decline &decline, const QXmppMessage &message);

    QXmppTask<QXmpp::Result<>> declineInvitation(const QXmpp::Muc::Invitation &invitation, const QString &reason = {});

protected:
    void onRegistered(QXmppClient *client) override;
    void onUnregistered(QXmppClient *client) override;

private:
    bool handleMessage(QXmpp::Messages::Context &context);
    QXmppTask<QXmpp::Result<QXmpp::Jid>> requestUniqueRoomId(QXmpp::Jid serviceJid);
    QXmppTask<QXmpp::Result<QXmpp::Muc::Room>> createRoomAtJid(const QXmpp::Jid &roomJid, const QString &nickname);

    friend struct Private::MucManagerPrivate;
    friend class Muc::Room;
    friend class Muc::Occupant;
    friend class ::tst_QXmppMuc;
    const std::unique_ptr<Private::MucManagerPrivate> d;
};

}  // namespace QXmpp

namespace QXmpp::Muc {

/*!
    \class QXmpp::Muc::Room
    \inmodule QXmpp
    \inheaderfile QXmppMucManagerV2.h

    \brief Handle to a \xep{0045}{Multi-User Chat} room. Copies refer to the same room.

    A handle is obtained from QXmpp::MucManager::room() or QXmpp::MucManager::createRoom(). It owns a strong reference to the underlying room state so its
    QBindable getters are always safe to read — the state lives as long as any handle does.

    \section1 Lifetime

    When you leave a room or are kicked, the manager drops its own reference but keeps a \c weak_ptr
    so that caller handles can continue to observe the final state as a frozen snapshot. Rejoining
    the same room while a handle is still held revives the existing state in place, preserving
    cached roomInfo, roomConfig, avatars, etc. When the last handle is dropped, memory is freed.

    \section1 Bindable properties

    Most observable state (subject(), nickname(), joined(), canSendMessages(), …) is exposed as
    \c QBindable<T>. You can read them directly or observe them:

    \code
    // Member variables — both handles must outlive the observation.
    QXmpp::Muc::Room m_room = ...;
    QPropertyNotifier m_canSendNotifier;

    m_canSendNotifier = m_room.canSendMessages().addNotifier([this]() {
        qDebug() << "canSendMessages changed:" << m_room.canSendMessages().value();
    });
    \endcode

    Two rules matter here. \c addNotifier() returns a QPropertyNotifier that unsubscribes in its
    destructor, so the returned handle must be stored; discarding it silently disables the
    callback. And the QBindable itself does not keep the room alive, so the QXmpp::Muc::Room handle
    must be kept as well. See \l{Reactive Properties} for the full picture.

    \section1 Occupants

    occupants() returns a snapshot list of QXmpp::Muc::Occupant handles. Each occupant handle
    likewise owns a strong reference to its occupant data, so it is safe to hold across
    occupants coming and going. Connect to QXmpp::MucManager::occupantJoined() and
    QXmpp::MucManager::occupantLeft() (or the convenience helpers onOccupantJoined() /
    onOccupantLeft()) to be notified of changes.

    Handles can be kept after the QXmpp::MucManager has been destroyed or removed from the client.
    The last known state can still be read, all actions fail with
    QXmpp::Muc::Error::ManagerUnavailable or QXmpp::Muc::Error::NotJoined.

    Like the client, the manager and the handles must only be used in one thread.

    \warning THIS API IS NOT FINALIZED YET and may still change in incompatible ways
    before it is released.

    \since QXmpp 1.16
*/
class QXMPP_EXPORT Room
{
public:
    Room() = delete;
    Room(const Room &) = default;
    Room(Room &&) = default;
    Room &operator=(const Room &) = default;
    Room &operator=(Room &&) = default;

    QBindable<QXmpp::Muc::Subject> subject() const;
    QBindable<QString> nickname() const;
    QBindable<RoomState> state() const;
    QBindable<bool> joined() const;
    QList<Occupant> occupants() const;
    std::optional<Occupant> self() const;
    QBindable<Role> role() const;
    QBindable<Affiliation> affiliation() const;

    QBindable<bool> canSendMessages() const;
    QBindable<bool> canChangeSubject() const;
    QBindable<bool> canSetRoles() const;
    QBindable<bool> canSetAffiliations() const;
    QBindable<bool> canInvite() const;
    QBindable<bool> canConfigureRoom() const;
    QBindable<bool> canModerateMessages() const;
    QBindable<bool> isNonAnonymous() const;
    QBindable<bool> isPublic() const;
    QBindable<bool> isMembersOnly() const;
    QBindable<bool> isModerated() const;
    QBindable<bool> isPersistent() const;
    QBindable<bool> isPasswordProtected() const;
    QBindable<bool> isLogged() const;
    QBindable<bool> hasArchive() const;
    QBindable<QString> name() const;
    QBindable<QString> description() const;
    QBindable<QString> language() const;
    QBindable<QList<QXmpp::Jid>> contactJids() const;
    QBindable<std::optional<RoomInfo>> roomInfo() const;
    QBindable<std::optional<RoomConfig>> roomConfig() const;
    QXmpp::Muc::RoomConfigWatch watchConfig() const;

    QXmpp::Muc::MembersWatch watchMembers() const;

    QBindable<QStringList> avatarHashes() const;
    QBindable<std::optional<QXmpp::Muc::Avatar>> avatar() const;
    QXmpp::Muc::AvatarWatch watchAvatar() const;
    QXmppTask<QXmpp::Result<>> setAvatar(std::optional<QXmpp::Muc::Avatar> avatar) const;

    QXmppTask<QXmpp::Result<>> setSubject(const QString &subject) const;
    QXmppTask<QXmpp::Result<>> setNickname(const QString &nickname) const;
    QXmppTask<QXmpp::Result<>> setPresence(QXmppPresence presence) const;
    QXmppTask<QXmpp::Result<>> join(const QString &nickname, const QXmpp::Muc::JoinOptions &options = {}) const;
    QXmppTask<QXmpp::Result<>> waitForJoined() const;
    QXmppTask<QXmpp::Result<>> requestRoomInfo() const;
    QXmppTask<QXmpp::Result<>> leave() const;

    QXmppTask<QXmpp::Result<>> moderateMessage(const QString &stanzaId, const QString &reason = {}) const;

    QXmppTask<QXmpp::Result<>> setRole(const Occupant &occupant, QXmpp::Muc::Role role, const QString &reason = {}) const;
    QXmppTask<QXmpp::Result<>> setRoles(const QList<QXmpp::Muc::Item> &items) const;
    QXmppTask<QXmpp::Result<>> setAffiliation(const QXmpp::Jid &jid, QXmpp::Muc::Affiliation affiliation, const QString &reason = {}) const;
    QXmppTask<QXmpp::Result<>> setAffiliations(const QList<QXmpp::Muc::Item> &items) const;
    QXmppTask<QXmpp::Result<QList<QXmpp::Muc::Item>>> requestAffiliationList(QXmpp::Muc::Affiliation affiliation) const;
    QXmppTask<QXmpp::Result<QList<QXmpp::Muc::Item>>> requestRoleList(QXmpp::Muc::Role role) const;
    QXmppTask<QXmpp::Result<QString>> requestReservedNickname() const;
    QXmppTask<QXmpp::Result<Registration>> requestRegistration() const;
    QXmppTask<QXmpp::Result<>> submitRegistration(const QXmppDataForm &form) const;
    QXmppTask<QXmpp::Result<>> removeRegistration() const;

    QXmppTask<QXmpp::Result<>> requestVoice() const;
    QXmppTask<QXmpp::Result<>> approveVoiceRequest(const QXmpp::Muc::VoiceRequest &request) const;
    QXmppTask<QXmpp::Result<>> denyVoiceRequest(const QXmpp::Muc::VoiceRequest &request) const;
    QXmppTask<QXmpp::Result<QXmppMessage>> invite(QXmpp::Jid jid, QXmpp::Muc::InviteOptions options = {}, QXmppMessage message = {}) const;
    QXmppTask<QXmpp::Result<QXmppMessage>> sendDirectInvitation(QXmpp::Jid to, QXmpp::Muc::DirectInvitation invitation = {}, QXmppMessage message = {}) const;
    QXmppTask<QXmpp::Result<QXmppMessage>> sendMediatedInvitation(QXmpp::Muc::Invite invite, QXmppMessage message = {}) const;

    QXmppTask<QXmpp::Result<RoomConfig>> requestRoomConfig() const;
    QXmppTask<QXmpp::Result<>> setRoomConfig(const RoomConfig &config) const;
    QXmppTask<QXmpp::Result<>> cancelRoomCreation() const;
    QXmppTask<QXmpp::Result<>> destroyRoom(QXmpp::Muc::Destroy destroy = {}) const;

    /*!
        Connects \a f to the QXmpp::MucManager::occupantJoined() signal, filtered for this room,
        with the given \a context object.
    */
    template<typename Func>
    QMetaObject::Connection onOccupantJoined(QObject *context, Func &&f) const
    {
        auto *manager = this->manager();
        if (!manager) {
            return {};
        }
        return QObject::connect(manager, &QXmpp::MucManager::occupantJoined, context, [jid = jid(), f = std::forward<Func>(f)](const QXmpp::Jid &roomJid, const Occupant &occupant) {
            if (roomJid == jid) {
                f(occupant);
            }
        });
    }

    /*!
        Connects \a f to the QXmpp::MucManager::occupantLeft() signal, filtered for this room,
        with the given \a context object.
    */
    template<typename Func>
    QMetaObject::Connection onOccupantLeft(QObject *context, Func &&f) const
    {
        auto *manager = this->manager();
        if (!manager) {
            return {};
        }
        return QObject::connect(manager, &QXmpp::MucManager::occupantLeft, context, [jid = jid(), f = std::forward<Func>(f)](const QXmpp::Jid &roomJid, const Occupant &occupant, const Removal &removal) {
            if (roomJid == jid) {
                f(occupant, removal);
            }
        });
    }

    QXmpp::Jid jid() const;
    QXmpp::MucManager *manager() const;

    /*!
        Returns whether \a a and \a b refer to the same room of the same manager. This does not
        change while a handle exists, also not by leaving and joining the room again.

        \since QXmpp 1.18
    */
    friend bool operator==(const Room &a, const Room &b) noexcept { return a.m_data == b.m_data; }
    /*! Returns the hash of \a room with \a seed. \since QXmpp 1.18 */
    friend size_t qHash(const Room &room, size_t seed = 0) noexcept { return ::qHash(room.m_data.get(), seed); }

private:
    explicit Room(std::shared_ptr<QXmpp::Private::MucRoomData> data)
        : m_data(std::move(data))
    {
    }

    friend class QXmpp::MucManager;
    friend struct QXmpp::Private::MucManagerPrivate;
    friend class ::tst_QXmppMuc;

    QXmppTask<QXmpp::Result<>> answerVoiceRequest(const QXmpp::Muc::VoiceRequest &request, bool allow) const;

    std::shared_ptr<QXmpp::Private::MucRoomData> m_data;
};

/*!
    \class QXmpp::Muc::Occupant
    \inmodule QXmpp
    \inheaderfile QXmppMucManagerV2.h

    \brief Lightweight handle to an occupant in a \xep{0045}{Multi-User Chat} room.

    Each occupant handle owns a strong reference to its occupant data, so it is safe to
    hold across occupants coming and going.

    When a room is rejoined automatically, handles are kept for the occupants that are still in the
    room. They are identified by their occupant ID or real JID. If the room provides neither of
    them, only the nickname is known, which someone else may have taken over meanwhile.

    \warning THIS API IS NOT FINALIZED YET and may still change in incompatible ways
    before it is released.

    \since QXmpp 1.16
*/
class QXMPP_EXPORT Occupant
{
public:
    Occupant() = delete;
    Occupant(const Occupant &) = default;
    Occupant(Occupant &&) = default;
    Occupant &operator=(const Occupant &) = default;
    Occupant &operator=(Occupant &&) = default;

    /*! Returns the occupant's nickname in the room. */
    QBindable<QString> nickname() const;
    /*! Returns the occupant's real JID, \c std::nullopt if it is unknown. */
    QBindable<std::optional<QXmpp::Jid>> jid() const;
    /*! Returns the occupant's role in the room. */
    QBindable<QXmpp::Muc::Role> role() const;
    /*! Returns the occupant's affiliation with the room. */
    QBindable<QXmpp::Muc::Affiliation> affiliation() const;
    /*!
        Returns the last presence of the occupant, e.g. for the availability, the status text or
        the avatar hash.

        \since QXmpp 1.18
    */
    QBindable<QXmppPresence> presence() const;
    /*!
        Returns the occupant's \xep{0421}{Occupant Id} if the room supports it.

        The occupant ID doesn't change while the room is joined, so it isn't bindable. It is final
        once QXmpp::Muc::Room::joined() is \c true. Before, it may still be removed if the room turns
        out not to support occupant IDs.
    */
    QString occupantId() const;
    /*!
        Returns the occupant JID of the occupant (room\@service/nick), which private messages
        are sent to (see QXmpp::MucManager).

        It changes with the nickname().
    */
    QXmpp::Jid occupantJid() const;

    /*!
        Returns whether \a a and \a b refer to the same occupant. This does not change when the
        occupant changes the nickname or the room is rejoined automatically.

        \since QXmpp 1.18
    */
    friend bool operator==(const Occupant &a, const Occupant &b) noexcept { return a.m_data == b.m_data; }
    /*! Returns the hash of \a occupant with \a seed. \since QXmpp 1.18 */
    friend size_t qHash(const Occupant &occupant, size_t seed = 0) noexcept { return ::qHash(occupant.m_data.get(), seed); }

private:
    explicit Occupant(std::shared_ptr<QXmpp::Private::MucOccupantData> data)
        : m_data(std::move(data))
    {
    }

    friend class QXmpp::MucManager;
    friend struct QXmpp::Private::MucManagerPrivate;
    friend class Room;
    friend class ::tst_QXmppMuc;
    std::shared_ptr<QXmpp::Private::MucOccupantData> m_data;
};

}  // namespace QXmpp::Muc

#endif  // QXMPPMUCMANAGERV2_H
