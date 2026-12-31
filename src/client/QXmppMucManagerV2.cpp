// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppMucManagerV2.h"

#include "QXmppAsync_p.h"
#include "QXmppClient.h"
#include "QXmppClient_p.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppDiscoveryManager_p.h"
#include "QXmppIqStanza.h"
#include "QXmppJid_p.h"
#include "QXmppMessageContext.h"
#include "QXmppMessageRetraction.h"
#include "QXmppMucForms.h"
#include "QXmppOutgoingMessages_p.h"
#include "QXmppPubSubManager.h"
#include "QXmppStanza.h"
#include "QXmppStanza_p.h"
#include "QXmppUtils_p.h"
#include "QXmppVCardIq.h"
#include <QXmppUtils.h>

#include "Async.h"
#include "Enums.h"
#include "Global.h"
#include "Ping.h"
#include "StringLiterals.h"
#include "XmlWriter.h"

#include <array>
#include <unordered_map>

#include <QProperty>
#include <QTimer>
#include <QUuid>

using namespace QXmpp;
using namespace QXmpp::Private;

// service discovery features of the room
template<>
struct Enums::Data<Muc::RoomRequirement> {
    using enum Muc::RoomRequirement;
    static constexpr auto Values = makeValues<Muc::RoomRequirement>({
        { OccupantIds, ns_muc_occupant_id },
        { SemiAnonymous, muc_feat_semianonymous },
        { NonAnonymous, muc_feat_nonanonymous },
    });
};

static Muc::LeaveReason leaveReasonFromPresence(const QXmppPresence &presence)
{
    if (presence.mucDestroy()) {
        return Muc::LeaveReason::RoomDestroyed;
    }
    const auto &codes = presence.mucStatusCodes();
    // XEP-0045 §11.1: some services also include 307, which is to be ignored then
    if (codes.contains(333)) {
        return Muc::LeaveReason::Error;
    }
    if (codes.contains(301)) {
        return Muc::LeaveReason::Banned;
    }
    if (codes.contains(307)) {
        return Muc::LeaveReason::Kicked;
    }
    if (codes.contains(321)) {
        return Muc::LeaveReason::AffiliationChanged;
    }
    if (codes.contains(322)) {
        return Muc::LeaveReason::MembersOnly;
    }
    if (codes.contains(332)) {
        return Muc::LeaveReason::ServiceShutdown;
    }
    return Muc::LeaveReason::Left;
}

static Muc::Removal removalFromPresence(const QXmppPresence &presence)
{
    const auto item = presence.mucParticipantItem();
    const auto &destroy = presence.mucDestroy();
    return {
        .reason = leaveReasonFromPresence(presence),
        .reasonText = destroy && item.reason().isEmpty() ? destroy->reason() : item.reason(),
        .actorNick = item.actorNick(),
        .actorJid = item.actor(),
        .destroy = destroy,
    };
}

//
// Manager
//

using EmptyResult = std::variant<Success, QXmppError>;

namespace QXmpp::Private {

struct MucOccupantData {
    QProperty<QString> nickname;
    QProperty<QString> jid;
    QString occupantId;
    QProperty<Muc::Role> role;
    QProperty<Muc::Affiliation> affiliation;
    QProperty<QXmppPresence> presence;

    MucOccupantData(const QXmppPresence &presence)
        : occupantId(presence.mucOccupantId())
    {
        setBindings();
        setPresence(presence);
    }

    void setBindings()
    {
        nickname.setBinding([&] {
            return jidResource(presence.value().from());
        });
        jid.setBinding([&] {
            return presence.value().mucParticipantItem().jid();
        });
        role.setBinding([&] {
            return presence.value().mucParticipantItem().role().value_or(Muc::Role::None);
        });
        affiliation.setBinding([&] {
            return presence.value().mucParticipantItem().affiliation().value_or(Muc::Affiliation::None);
        });
    }
    void setPresence(const QXmppPresence &newPresence) { presence = newPresence; }
};

// XEP-0045 §8.1: "A message with a <subject/> and a <body/> or a <subject/> and a <thread/> is a
// legitimate message, but it SHALL NOT be interpreted as a subject change."
static bool isSubjectChange(const QXmppMessage &message)
{
    return message.hasSubject() && message.body().isEmpty() && message.thread().isEmpty();
}

// The subject announced by a message, the sender JID is resolved by resolveSender().
static Muc::Subject subjectFromMessage(const QXmppMessage &message, const std::optional<Jid> &senderJid)
{
    return Muc::Subject {
        .text = message.subject(),
        .occupantId = message.mucOccupantId(),
        .nickname = jidResource(message.from()),
        .jid = senderJid == parseBareJid(message.from()) ? std::nullopt : senderJid,
        .stamp = message.stamp().isValid() ? message.stamp() : QDateTime::currentDateTimeUtc(),
    };
}

enum class MucRoomState {
    NotJoined,
    // Waiting for the room's disco#info to check the requirements, not in the room yet.
    CheckingRequirements,
    JoiningOccupantPresences,
    JoiningRoomHistory,
    // Subject received, waiting for the room's disco#info to know whether occupant IDs are valid.
    JoiningRoomInfo,
    Creating,
    Joined,
};

struct PendingMessage {
    // the 'id' attribute, it identifies errors without the original payload
    QString stanzaId;
    QXmppPromise<Result<Messages::Confirmation>> promise;
    std::unique_ptr<QTimer, DeleteLaterDeleter> timer;
};

// The options of joining a room, used for rejoining it.
struct MucJoinOptions {
    // the nickname requested in join(), the service may assign another one
    QString nickname;
    std::optional<Muc::HistoryOptions> history;
    QString password;
    QList<Muc::RoomRequirement> requirements;
};

// A room is rejoined after the connection was lost or the room was ghosted (XEP-0410). It stays
// tracked meanwhile, so its handles stay valid. The occupants before are kept to report only the
// changes after the rejoin.
struct MucRejoinState {
    std::unordered_map<QString, std::shared_ptr<MucOccupantData>> previousOccupants;
    std::shared_ptr<MucOccupantData> previousSelfOccupant;
};

// The changes of the occupants while the room was rejoined.
struct MucOccupantChanges {
    std::vector<std::shared_ptr<MucOccupantData>> left;
    std::vector<std::shared_ptr<MucOccupantData>> joined;
};

// A presence sent to an occupant JID of a room, to match the error reply
struct SentPresence {
    QString id;
    QString to;

    bool isReply(const QXmppPresence &presence) const
    {
        return !id.isEmpty() && presence.id() == id && presence.from() == to;
    }
    static SentPresence of(const QXmppPresence &presence) { return { presence.id(), presence.to() }; }
};

struct MucRoomData;

struct MucMembersWatchData {
    // keeps the room like the other handles
    std::shared_ptr<MucRoomData> room;
    QProperty<Muc::MembersWatch::State> state { Muc::MembersWatch::State::NotJoined };
    QProperty<QList<Muc::Member>> members;
};

// Exists as long as the configuration or the avatar of a room is watched.
struct MucRoomWatchData {
    std::shared_ptr<MucRoomData> room;
};

static bool isMemberAffiliation(Muc::Affiliation affiliation)
{
    using enum Muc::Affiliation;
    return affiliation == Member || affiliation == Admin || affiliation == Owner;
}

struct MucRoomData {
    MucManager *manager = nullptr;
    // the bare JID of the room, also as string for lookups and signals
    Jid jid;
    QString roomJid;
    MucRoomState state = MucRoomState::NotJoined;
    QProperty<Muc::Subject> subject;
    QProperty<QString> nickname;
    // the state in the public API
    QProperty<Muc::RoomState> publicState = QProperty<Muc::RoomState> { Muc::RoomState::NotJoined };
    QProperty<bool> joined;
    QProperty<std::shared_ptr<MucOccupantData>> self;
    std::unordered_map<QString, std::shared_ptr<MucOccupantData>> occupants;
    std::optional<QXmppPromise<Result<>>> joinPromise;
    std::optional<QXmppPromise<Result<Muc::Room>>> createPromise;
    // waitForJoined() calls
    std::vector<QXmppPromise<Result<>>> joinedWaiters;
    std::vector<Messages::Context> historyMessages;
    std::unique_ptr<QTimer, DeleteLaterDeleter> joinTimer;
    // restarted by each message of the discussion history
    std::unique_ptr<QTimer, DeleteLaterDeleter> historyTimer;
    std::unordered_map<QString, PendingMessage> pendingMessages;
    std::optional<QXmppPromise<Result<>>> nickChangePromise;
    std::unique_ptr<QTimer, DeleteLaterDeleter> nickChangeTimer;
    // setSubject() waits for the subject change of the own occupant, the room creates a new
    // message (XEP-0045 §8.1), or for an error with the ID of the sent message
    std::optional<QXmppPromise<Result<>>> subjectPromise;
    std::unique_ptr<QTimer, DeleteLaterDeleter> subjectTimer;
    QString subjectMessageId;
    std::optional<QXmppPromise<Result<>>> leavePromise;
    std::unique_ptr<QTimer, DeleteLaterDeleter> leaveTimer;
    // The presences joining, changing the nickname and leaving: only errors with their IDs from
    // the occupant JIDs they were sent to are replies to them (RFC 6120 §8.3.1). The room also
    // bounces e.g. subscription requests, other occupants could send errors with guessed IDs.
    SentPresence joinPresence;
    SentPresence nickChangePresence;
    SentPresence leavePresence;
    // destroyRoom() is waiting for the result; the destroy presence is then not reported
    bool destroying = false;
    // XEP-0410: MUC Self-Ping
    std::chrono::steady_clock::time_point lastActivity;
    bool selfPingInFlight = false;
    // identifies the last self-ping, so that a late result after its timeout is ignored
    uint32_t selfPingGeneration = 0;
    int selfPingRetryCount = 0;
    // last rejoin after being removed because of a technical problem (status 333), not reset
    // with the session, so that a room removing us again right away is not rejoined endlessly
    std::optional<std::chrono::steady_clock::time_point> technicalRemovalRejoin;
    // Room feature flags populated from disco#info after joining (re-fetched on status code 104).
    // isNonAnonymous is additionally updated on status codes 100/172/173.
    QProperty<bool> isNonAnonymous;
    // whether the room announced to be non-anonymous with a status code in the current session
    bool nonAnonymousAnnounced = false;
    // only announced with status codes
    QProperty<bool> isLogged;
    QProperty<bool> isPublic;
    QProperty<bool> isMembersOnly;
    QProperty<bool> isModerated;
    QProperty<bool> isPersistent;
    QProperty<bool> isPasswordProtected;
    // XEP-0313
    QProperty<bool> hasArchive;
    // XEP-0425: whether the room supports moderated message retraction (disco feature).
    QProperty<bool> supportsModeration;
    // Name of the conference identity
    QProperty<QString> name;
    // Room info fields populated from muc#roominfo (re-fetched on status code 104)
    QProperty<std::optional<Muc::RoomInfo>> roomInfo;
    // Room config — populated when subscribeToRoomConfig(true) is called, re-fetched on status 104
    QProperty<std::optional<Muc::RoomConfig>> roomConfig;
    std::weak_ptr<MucRoomWatchData> configWatch;
    bool fetchingRoomConfig = false;
    std::vector<QXmppPromise<Result<Muc::RoomConfig>>> roomConfigWaiters;
    // Avatar — populated while watched, re-fetched on status 104
    QProperty<QStringList> avatarHashes;
    QProperty<std::optional<QXmpp::Muc::Avatar>> avatar;
    bool supportsOccupantIds = false;
    // Bare JIDs of the members, admins and owners, the recipients of encrypted messages
    // (XEP-0384). Retrieved before the first encrypted message of a session and kept up to date
    // by the presences and the messages of the room. In open rooms, lists that may not be
    // retrieved are left out.
    std::optional<std::unordered_map<QString, Muc::Affiliation>> affiliations;
    // whether none of the lists has been left out
    bool affiliationsComplete = true;
    // Existing if the members are watched. The lists are then retrieved each time the room is joined.
    std::weak_ptr<MucMembersWatchData> membersWatch;
    // changes received while the lists are retrieved, applied to the result
    std::unordered_map<QString, Muc::Affiliation> affiliationChanges;
    // messages waiting for the lists, non-empty while they are retrieved
    std::vector<QXmppPromise<Result<>>> affiliationWaiters;
    // Identifies the current session. The results of requests sent in former ones are ignored.
    uint64_t sessionId = 0;
    // The disco#info features of the room in the current session, empty if they are unknown.
    QStringList features;
    // Whether the disco#info result for the current session has been received.
    bool roomInfoFetched = false;
    MucJoinOptions joinOptions;
    // set via setPresence(), sent again when rejoining and changing the nickname
    std::optional<QXmppPresence> ownPresence;
    // the history to request once the requirements have been checked
    std::optional<Muc::HistoryOptions> requestedHistory;
    // when the last message of the room was sent, the history of a rejoin starts there
    std::optional<QDateTime> lastMessageTime;
    // set while the room is rejoined
    std::optional<MucRejoinState> rejoin;
    // messages waiting in resolveSender() for the disco#info result while joining
    std::vector<QXmppPromise<void>> roomInfoWaiters;
    // encrypted messages waiting in resolveRecipients() for the end of the join
    std::vector<QXmppPromise<void>> joinWaiters;
    bool supportsVCard = false;
    std::weak_ptr<MucRoomWatchData> avatarWatch;
    bool fetchingAvatar = false;
    bool avatarOutdated = true;
    // Convenience bindings derived from roomInfo
    QProperty<bool> subjectChangeable;
    QProperty<QString> description;
    QProperty<QString> language;
    QProperty<QStringList> contactJids;
    QProperty<Muc::Role> role;
    QProperty<Muc::Affiliation> affiliation;
    // Permission properties — bindings installed once in the ctor, reactive to self changes.
    QProperty<bool> canSendMessages;
    QProperty<bool> canChangeSubject;
    QProperty<bool> canSetRoles;
    QProperty<bool> canSetAffiliations;
    QProperty<bool> canInvite;
    QProperty<bool> canConfigureRoom;
    QProperty<bool> canModerateMessages;

    explicit MucRoomData(const Jid &roomJid)
        : jid(roomJid), roomJid(roomJid.toString())
    {
        joined.setBinding([this]() { return publicState.value() == Muc::RoomState::Joined; });
        subjectChangeable.setBinding([this]() -> bool {
            const auto &info = roomInfo.value();
            return info && info->subjectChangeable().value_or(false);
        });
        description.setBinding([this]() -> QString {
            const auto &info = roomInfo.value();
            return info ? info->description() : QString {};
        });
        language.setBinding([this]() -> QString {
            const auto &info = roomInfo.value();
            return info ? info->language() : QString {};
        });
        contactJids.setBinding([this]() -> QStringList {
            const auto &info = roomInfo.value();
            return info ? info->contactJids() : QStringList {};
        });
        avatarHashes.setBinding([this]() -> QStringList {
            const auto &info = roomInfo.value();
            return info ? info->avatarHashes() : QStringList {};
        });

        role.setBinding([this]() { auto sp = self.value(); return sp ? sp->role.value() : Muc::Role::None; });
        affiliation.setBinding([this]() { auto sp = self.value(); return sp ? sp->affiliation.value() : Muc::Affiliation::None; });
        auto selfRole = [this]() { return role.value(); };
        auto selfAffil = [this]() { return affiliation.value(); };

        canSendMessages.setBinding([selfRole]() {
            auto r = selfRole();
            return r == Muc::Role::Participant || r == Muc::Role::Moderator;
        });
        canChangeSubject.setBinding([this, selfRole]() {
            auto r = selfRole();
            return r == Muc::Role::Moderator ||
                (r == Muc::Role::Participant && subjectChangeable.value());
        });
        canSetRoles.setBinding([selfRole]() {
            return selfRole() == Muc::Role::Moderator;
        });
        canSetAffiliations.setBinding([selfAffil]() {
            auto a = selfAffil();
            return a == Muc::Affiliation::Admin || a == Muc::Affiliation::Owner;
        });
        canInvite.setBinding([this, selfAffil]() {
            if (!joined.value()) {
                return false;
            }
            // everyone can enter open rooms
            if (!isMembersOnly.value()) {
                return true;
            }
            switch (selfAffil()) {
            case Muc::Affiliation::Owner:
            case Muc::Affiliation::Admin:
                return true;
            case Muc::Affiliation::Member: {
                // XEP-0045 recommends to restrict invitations to members-only rooms to admins
                const auto &info = roomInfo.value();
                return info && info->canMembersInvite().value_or(false);
            }
            case Muc::Affiliation::None:
            case Muc::Affiliation::Outcast:
                return false;
            }
            return false;
        });
        canConfigureRoom.setBinding([selfAffil]() {
            return selfAffil() == Muc::Affiliation::Owner;
        });
        // XEP-0425: moderating messages requires the Moderator role and room support.
        canModerateMessages.setBinding([this, selfRole]() {
            return supportsModeration.value() && selfRole() == Muc::Role::Moderator;
        });
    }

    // Whether joining waits for the disco#info result, which tells whether occupant IDs are valid.
    bool roomInfoPending() const
    {
        using enum MucRoomState;
        return !roomInfoFetched && (state == JoiningOccupantPresences || state == JoiningRoomHistory || state == JoiningRoomInfo);
    }

    // XEP-0421: occupant IDs are only valid if the room supports them, otherwise they could be
    // injected by occupants. While joining they are kept until the disco#info result tells
    // whether they are valid. The join completes only after that.
    bool stripOccupantIds() const
    {
        return !supportsOccupantIds && !roomInfoPending();
    }

    // Ends a rejoin that has not completed. The last known occupants are kept, like after leaving.
    void abortRejoin()
    {
        if (rejoin) {
            occupants = std::move(rejoin->previousOccupants);
            rejoin.reset();
        }
    }

    // Reset per-session state on leave. The occupants map is intentionally kept
    // as a frozen snapshot for caller handles; self (the "who am I"
    // pointer) is reset to null so permission bindings evaluate to false.
    void resetSessionState(Muc::RoomState newPublicState = Muc::RoomState::NotJoined)
    {
        // observers may join or leave the room, so they are notified after everything is reset
        const QScopedPropertyUpdateGroup updateGroup;

        state = MucRoomState::NotJoined;
        publicState = newPublicState;
        self = nullptr;
        historyMessages.clear();
        roomInfoFetched = false;
        features.clear();
        joinPromise.reset();
        createPromise.reset();
        leavePromise.reset();
        destroying = false;
        nickChangePromise.reset();
        subjectPromise.reset();
        subjectTimer.reset();
        joinTimer.reset();
        historyTimer.reset();
        leaveTimer.reset();
        nickChangeTimer.reset();
        pendingMessages.clear();
        // roomConfigWaiters are moved out and finished by deactivateRoom() before this
        // runs; clearing here just resets the (already-empty) vector and fetch flag.
        roomConfigWaiters.clear();
        fetchingRoomConfig = false;
        if (fetchingAvatar) {
            // the result is ignored
            fetchingAvatar = false;
            avatarOutdated = true;
        }
        selfPingInFlight = false;
        selfPingRetryCount = 0;
        lastActivity = {};
        // the affiliations may change while not in the room
        affiliations.reset();
        affiliationChanges.clear();
        affiliationWaiters.clear();
        sessionId++;
        updateMembers();
    }

    // Announcements of the room about its privacy: status codes 100 and 170 when entering the room
    // (XEP-0045 §7.2.3, §7.2.12), 170 to 173 on changes (§10.2.1)
    template<typename StatusCodes>
    void updatePrivacy(const StatusCodes &statusCodes)
    {
        if (statusCodes.contains(100) || statusCodes.contains(172)) {
            nonAnonymousAnnounced = true;
            isNonAnonymous = true;
        } else if (statusCodes.contains(173)) {
            nonAnonymousAnnounced = false;
            isNonAnonymous = false;
        }
        if (statusCodes.contains(170)) {
            isLogged = true;
        } else if (statusCodes.contains(171)) {
            isLogged = false;
        }
    }

    // The password for rejoining and direct invitations, also after changes of the configuration
    void updatePassword(const Muc::RoomConfig &config)
    {
        if (const auto passwordProtected = config.isPasswordProtected()) {
            isPasswordProtected = *passwordProtected;
        }
        if (config.isPasswordProtected() == false) {
            joinOptions.password.clear();
        } else if (const auto password = config.password(); password && !password->isEmpty()) {
            joinOptions.password = *password;
        }
    }

    void updateAffiliation(const QString &jid, Muc::Affiliation affiliation)
    {
        const auto bareJid = jidBare(jid);
        if (bareJid.isEmpty()) {
            return;
        }
        if (affiliations) {
            // called for each presence, so the members are only updated on changes
            auto &current = affiliations->try_emplace(bareJid, Muc::Affiliation::None).first->second;
            const auto previous = std::exchange(current, affiliation);
            if (previous != affiliation && (isMemberAffiliation(previous) || isMemberAffiliation(affiliation))) {
                updateMembers();
            }
        } else if (!affiliationWaiters.empty()) {
            affiliationChanges[bareJid] = affiliation;
        }
    }

    // Updates the watch of the members, whose observers may leave the room.
    void updateMembers()
    {
        using enum Muc::MembersWatch::State;

        const auto watch = membersWatch.lock();
        if (!watch) {
            return;
        }

        const QScopedPropertyUpdateGroup updateGroup;
        if (state != MucRoomState::Joined) {
            watch->state = NotJoined;
        } else if (affiliations) {
            QList<Muc::Member> members;
            for (const auto &[jid, affiliation] : *affiliations) {
                if (auto memberJid = Jid::fromString(jid); memberJid && isMemberAffiliation(affiliation)) {
                    members.append({ std::move(*memberJid), affiliation });
                }
            }
            std::ranges::sort(members, {}, &Muc::Member::jid);
            watch->members = std::move(members);
            watch->state = affiliationsComplete ? Loaded : Incomplete;
        } else {
            watch->state = affiliationWaiters.empty() ? Error : Loading;
        }
    }
};

// Pending requests of a room session. They are moved out before the session state is reset and
// finished once the room state is clean, so that their tasks do not hang forever after a
// leave/destroy/disconnect.
struct MucSessionRequests {
    std::optional<QXmppPromise<Result<Muc::Room>>> createPromise;
    std::vector<QXmppPromise<Result<>>> otherPromises;
    std::vector<QXmppPromise<Result<Messages::Confirmation>>> messagePromises;
    std::vector<QXmppPromise<Result<Muc::RoomConfig>>> configWaiters;
    std::vector<QXmppPromise<void>> roomInfoWaiters;
    std::vector<QXmppPromise<void>> joinWaiters;

    // With \a endRejoin, a running rejoin is aborted and the waitForJoined() calls are finished,
    // too.
    explicit MucSessionRequests(MucRoomData &data, bool endRejoin = false)
        : configWaiters(std::move(data.roomConfigWaiters)),
          roomInfoWaiters(std::move(data.roomInfoWaiters)),
          joinWaiters(std::move(data.joinWaiters))
    {
        data.roomConfigWaiters.clear();
        data.roomInfoWaiters.clear();
        data.joinWaiters.clear();
        if (endRejoin) {
            data.abortRejoin();
            otherPromises = std::exchange(data.joinedWaiters, {});
        }
        createPromise = std::exchange(data.createPromise, {});
        data.subjectTimer.reset();
        for (auto *promise : { &data.joinPromise, &data.leavePromise, &data.nickChangePromise, &data.subjectPromise }) {
            if (auto taken = std::exchange(*promise, {})) {
                otherPromises.push_back(std::move(*taken));
            }
        }
        for (auto &[id, pending] : data.pendingMessages) {
            messagePromises.push_back(std::move(pending.promise));
        }
        data.pendingMessages.clear();
        for (auto &waiter : data.affiliationWaiters) {
            otherPromises.push_back(std::move(waiter));
        }
        data.affiliationWaiters.clear();
    }

    void finish(const QXmppError &error = { u"The room session ended before the request completed."_s, Muc::Error::NotJoined })
    {
        for (auto &p : configWaiters) {
            p.finish(error);
        }
        if (createPromise) {
            createPromise->finish(error);
        }
        for (auto &p : otherPromises) {
            p.finish(error);
        }
        for (auto &p : messagePromises) {
            p.finish(error);
        }
        // the messages continue without the room
        for (auto &p : roomInfoWaiters) {
            p.finish();
        }
        for (auto &p : joinWaiters) {
            p.finish();
        }
    }
};

}  // namespace QXmpp::Private

// The reason reported when rejoining a room failed with \a error.
static Muc::LeaveReason rejoinFailureReason(const QXmppError &error)
{
    if (const auto stanzaError = error.value<QXmppStanza::Error>()) {
        switch (stanzaError->condition()) {
        case QXmppStanza::Error::Forbidden:
            return Muc::LeaveReason::Banned;
        case QXmppStanza::Error::RegistrationRequired:
            return Muc::LeaveReason::MembersOnly;
        case QXmppStanza::Error::ItemNotFound:
        case QXmppStanza::Error::Gone:
            return Muc::LeaveReason::RoomDestroyed;
        default:
            break;
        }
    }
    return Muc::LeaveReason::RejoinFailed;
}

// When a message of the discussion history was sent, not in the future.
static QDateTime sentTime(const QXmppMessage &message)
{
    const auto now = QDateTime::currentDateTimeUtc();
    return message.stamp().isValid() ? std::min(message.stamp().toUTC(), now) : now;
}

static QXmppDiscoServicesWatch watchMucServices(QXmppClient *client)
{
    return watchServices(client, Disco::Category::Conference, Disco::Type::Text, { QXmpp::Namespace::Muc });
}

template<typename Stanza>
static QXmppTask<Result<>> sendWithoutAck(QXmppClient *client, Stanza &&stanza)
{
    return chain<Result<>>(client->send(std::forward<Stanza>(stanza)), client, [](SendResult &&result) -> Result<> {
        if (auto *error = std::get_if<QXmppError>(&result)) {
            return std::move(*error);
        }
        return Success();
    });
}

static QXmppError inviteeBannedError()
{
    return { u"The invitee is banned from the room."_s, Muc::Error::InviteeBanned };
}

static QXmppError notJoinedError()
{
    return { u"Room is not joined."_s, Muc::Error::NotJoined };
}

static bool sentJoinPresence(const MucRoomData &data)
{
    return data.state != MucRoomState::NotJoined && data.state != MucRoomState::CheckingRequirements;
}

// Whether a request can be sent again later.
static bool isTemporaryError(const QXmppError &error)
{
    const auto stanzaError = error.value<QXmppStanza::Error>();
    return stanzaError && (stanzaError->type() == QXmppStanza::Error::Wait || stanzaError->condition() == QXmppStanza::Error::RemoteServerTimeout);
}

static std::optional<QXmppError> unmetRequirementsError(const MucRoomData &data, const QList<Muc::RoomRequirement> &requirements)
{
    QList<Muc::RoomRequirement> unmet;
    QStringList missingFeatures;
    for (auto requirement : requirements) {
        if (const auto feature = Enums::toString(requirement); !data.features.contains(feature)) {
            unmet.append(requirement);
            missingFeatures.append(feature);
        }
    }
    if (unmet.isEmpty()) {
        return {};
    }
    return QXmppError {
        u"The room does not support required features: "_s + missingFeatures.join(u", "_s),
        Muc::UnmetRequirementsError { std::move(unmet) }
    };
}

// Whether a JID with this disco#info is a room. A MUC service advertises the same identity and
// feature, so a localpart is required to tell them apart (XEP-0045 §6.2 vs §6.4).
static bool isRoomInfo(const QString &jid, const QXmppDiscoInfo &info)
{
    const auto identities = info.identities();
    return !jidLocalpart(jid).isEmpty() && info.features().contains(ns_muc) &&
        std::ranges::any_of(identities, [](const auto &identity) { return identity.category() == u"conference"; });
}

// The nickname as it is used in the JIDs of the room (RFC 7622 §3.4).
static Result<QString> normalizeNickname(const Jid &roomJid, const QString &nickname)
{
    if (nickname.isEmpty()) {
        return QXmppError { u"Nickname must not be empty."_s };
    }
    const auto occupantJid = roomJid.withResource(nickname);
    if (const auto *jid = std::get_if<Jid>(&occupantJid)) {
        return jid->resource().toString();
    }
    return QXmppError { u"Invalid nickname '%1'"_s.arg(nickname) };
}

#include "QXmppMucManagerV2_p.h"
#include "QXmppStanzaHandling_p.h"

/*!
    \class QXmpp::MucManager
    \inmodule QXmpp
    \inheaderfile QXmppMucManagerV2.h

    \brief \xep{0045}{Multi-User Chat} manager.

    \section1 Setup

    QXmpp::MucManager requires QXmppDiscoveryManager to be registered with the client:

    \code
    auto *muc   = new QXmpp::MucManager;
    auto *disco = new QXmppDiscoveryManager;
    client.addExtension(muc);
    client.addExtension(disco);
    \endcode

    For bookmark management, see QXmppPepBookmarkManager.

    \section1 Joining a room

    room() returns a handle of a room without any request, also for rooms that are not joined.
    Call QXmpp::Muc::Room::join() to join it. The returned task resolves once all initial occupant presences
    and the discussion history have been received, so the occupant list is already populated
    when the task finishes. The history is complete with the subject of the room
    (\xep{0045}{Multi-User Chat} §7.2.15), or, for services sending no subject, with the first live
    message or when no more messages arrive for 10 seconds.

    \code
    // empty if the JID is invalid
    if (auto room = muc->room(u"room@conference.example.org"_s)) {
        room->join(u"alice"_s).then(this, [room](auto result) {
            if (auto *error = std::get_if<QXmppError>(&result)) {
                qWarning() << "Could not join:" << error->description;
                return;
            }
            qDebug() << "Joined as" << room->nickname().value();
        });
    }
    \endcode

    Before joining, the handle can be used to show a preview of the room via
    QXmpp::Muc::Room::requestRoomInfo(), and to retrieve the reserved nickname of the user or to
    register with the room via QXmpp::Muc::Room::requestReservedNickname() and
    QXmpp::Muc::Room::requestRegistration().

    \section1 Rejoining rooms

    Joined rooms are rejoined automatically when the connection is lost and the stream is not
    resumed (\xep{0198}{Stream Management}), when \xep{0410}{MUC Self-Ping} detects that the
    client has been removed from the room silently, and when the room removes the client because
    of a technical problem (status code 333), unless that happens again right after rejoining. The room handles stay valid:
    QXmpp::Muc::Room::joined() is \c false until the room has been rejoined. Afterwards, only the
    occupants that have joined or left meanwhile are reported via occupantJoined() and
    occupantLeft(). The discussion history is requested from the last message received
    before, unless no history was requested in
    QXmpp::Muc::Room::join(), and delivered via
    roomHistoryReceived(). Because the local clock may differ from the clock of the service, it
    starts some minutes earlier and may contain messages that have been received before.
    QXmpp::Muc::Room::state() is QXmpp::Muc::RoomState::Rejoining meanwhile.

    A temporary room may have been destroyed and created again by someone else while the client was
    disconnected. It is then joined like the old one, \xep{0045}{Multi-User Chat} provides no way to
    detect this.

    QXmpp::Muc::Room::waitForJoined() waits until the room has been rejoined. If rejoining fails,
    removedFromRoom() is emitted.
    After QXmppClient::disconnectFromServer(), the rooms are not rejoined.

    \section1 Receiving messages

    Messages of joined rooms are delivered via QXmppClient::messageReceived(), together with all
    other messages. They run through the same pipeline, so they are decrypted and the real JID of
    the sender is resolved (see QXmpp::Messages::Context::senderJid()). The discussion history
    received while joining is delivered via roomHistoryReceived(). Subject changes are only
    reported via QXmpp::Muc::Room::subject().

    \section2 Retractions

    Retractions (\xep{0424}{Message Retraction}) and moderations (\xep{0425}{Moderated Message
    Retraction}) are delivered like other messages, see QXmppMessage::retraction(). They refer to
    the retracted message by the \xep{0359}{stanza ID} assigned by the room, which has the room
    JID as \c by attribute. Messages referenced by another stanza ID must not be retracted.

    \list
    \li Moderations are only accepted from the room itself, the manager discards moderations
        sent by occupants of joined rooms, also in archive results.
    \li Retractions that are not moderated must only be applied if they are sent by the author of
        the retracted message: by the same occupant ID (\xep{0421}{Anonymous unique occupant
        identifiers for MUCs}, see QXmppMessage::mucOccupantId()), or else by the same occupant
        JID in non-anonymous rooms. The manager can not check this, it does not know the retracted
        message.
    \endlist

    \section1 Sending messages

    Messages to joined rooms are sent via QXmppClient::sendMessage() like all other messages, with
    the type QXmppMessage::GroupChat. An \c origin-id (\xep{0359}{Unique and Stable Stanza IDs})
    is added if not already set and used to match the reflection of the room. The task finishes
    when the room has reflected the message (QXmpp::Messages::DeliveryState::Confirmed), with the
    ID of the message in the archive of the room (QXmpp::Messages::Sent::archiveId()), or with an
    error if the room responds with an error or the reflection times out.

    Messages can also be sent while the room is being joined, e.g. while it is rejoined after a
    reconnect: the room processes them after the join. They are confirmed after the join, or fail
    if the join fails. Encrypted messages are encrypted after the join, for the occupants and
    members known then. Sending to a room that is being created or waiting for the connection to
    be rejoined fails with QXmpp::SendError::Cancelled.

    \code
    QXmppMessage msg(QString(), u"room@conference.example.org"_s, u"Hello, room!"_s);
    msg.setType(QXmppMessage::GroupChat);
    client->sendMessage(std::move(msg)).then(this, [](QXmpp::Result<QXmpp::Messages::Sent> &&result) {
        if (auto *sent = std::get_if<QXmpp::Messages::Sent>(&result); sent && sent->archiveId()) {
            // e.g. use sent->archiveId()->id for reactions
        }
    });
    \endcode

    \section2 Private messages

    Private messages (\xep{0045}{Multi-User Chat} §7.5) are sent via QXmppClient::sendMessage()
    to the occupant JID of the occupant (QXmpp::Muc::Occupant::occupantJid()), with a type other
    than QXmppMessage::GroupChat. The manager adds the \c muc#user element that marks them as
    private messages. Sending fails if the room is not joined or there is no occupant with the
    nickname. Private messages can not be end-to-end encrypted, sending them fails with
    QXmpp::SendError::EncryptionError if an encryption is selected. If the real JID of the occupant
    is known (QXmpp::Muc::Occupant::jid()), an encrypted message can be sent to it instead.

    Received private messages and the ones sent by other devices (\xep{0280}{Message Carbons}, own
    archive) of joined rooms have the occupant JID as QXmpp::Messages::Context::conversationJid().
    The real JID of the sender is resolved like for group chat messages.

    The nickname of an occupant who has left may be used by someone else. Compare
    QXmpp::Muc::Occupant::occupantId() before sending a message to an occupant JID stored earlier.

    Received private messages can be end-to-end encrypted by other clients. The encryption does not
    protect the information that the message is private: the service can turn an encrypted group chat
    message into a private one, both have the room as recipient (\xep{0420}{Stanza Content
    Encryption} §3).

    \section1 Creating a room

    createRoom() with a QXmpp::Muc::RoomConfig creates, configures and joins a room at once:

    \code
    QXmpp::Muc::RoomConfig config;
    config.setName(u"My New Room"_s);
    config.setMembersOnly(true);
    muc->createRoom(u"conference.example.org"_s, u"alice"_s, u"newroom"_s, config).then(this, [](auto result) {
        if (auto *room = std::get_if<QXmpp::Muc::Room>(&result)) {
            qDebug() << "Joined" << room->jid();
        }
    });
    \endcode

    To let the user edit the options offered by the service, use createRoom() without a
    configuration. It creates a reserved (locked) room. The task resolves once the server confirms
    room creation and the configuration form has been fetched. Configure the room via
    QXmpp::Muc::Room::setRoomConfig() to unlock it, or cancel with
    QXmpp::Muc::Room::cancelRoomCreation().

    \code
    muc->createRoom(u"conference.example.org"_s, u"alice"_s, u"newroom"_s).then(this, [](auto result) {
        if (auto *room = std::get_if<QXmpp::Muc::Room>(&result)) {
            auto config = room->roomConfig().value().value_or(QXmpp::Muc::RoomConfig{});
            config.setName(u"My New Room"_s);
            room->setRoomConfig(config);
        }
    });
    \endcode

    \section1 Moderation and affiliation management

    Use QXmpp::Muc::Room::setRole() to change an occupant's role (e.g. kick or grant/revoke voice)
    and QXmpp::Muc::Room::setAffiliation() to change a user's persistent affiliation (e.g. ban or
    grant membership). Use QXmpp::Muc::Room::requestAffiliationList() to retrieve the full list of
    users with a given affiliation.
    affiliationChanged() reports affiliation changes of users not in the room.

    \code
    // Kick an occupant
    r.setRole(occupant, QXmpp::Muc::Role::None, u"Misbehaving"_s);

    // Ban a user
    r.setAffiliation(u"user@example.org"_s, QXmpp::Muc::Affiliation::Outcast);

    // Fetch the member list
    r.requestAffiliationList(QXmpp::Muc::Affiliation::Member).then(this, [](auto result) {
        if (auto *list = std::get_if<QList<QXmpp::Muc::Item>>(&result)) {
            for (const auto &item : *list) {
                qDebug() << item.jid() << item.affiliation();
            }
        }
    });
    \endcode

    \section1 Invitations

    QXmpp::Muc::Room::invite() invites a user to a joined room. It selects the kind of invitation,
    so that the invitee can enter the room, and is allowed if QXmpp::Muc::Room::canInvite() is
    \c true, e.g. to show or hide an invite action.

    \code
    if (r.canInvite().value()) {
        r.invite(u"hecate@shakespeare.lit"_s, { .reason = u"Join us!"_s }).then(this, [](auto result) {
            if (auto *error = std::get_if<QXmppError>(&result)) {
                qWarning() << "Could not invite:" << error->description;
            }
        });
    }
    \endcode

    The tasks of all invitation functions return the sent message, e.g. for displaying the
    invitation in the chat with the invitee. An optional message can be passed, e.g. with an ID
    for storing the invitation before it has been sent, and replacing it with the returned
    message afterwards. Its ID and origin ID (\xep{0359}{Unique and Stable Stanza IDs}) are
    generated if not set.

    \code
    QXmppMessage message;
    message.setId(QXmppUtils::generateStanzaUuid());
    // store a pending invitation with the ID of the message

    r.invite(u"hecate@shakespeare.lit"_s, { .reason = u"Join us!"_s }, message).then(this, [](auto result) {
        if (auto *sent = std::get_if<QXmppMessage>(&result)) {
            // replace the pending invitation with the sent message
        }
    });
    \endcode

    Inviting banned users fails with QXmpp::Muc::Error::InviteeBanned, e.g. to ask for a
    confirmation and invite them again with QXmpp::Muc::InviteOptions::allowUnban.

    There are two kinds of invitations, which can also be sent separately:

    \list
    \li Direct invitations (\xep{0249}{Direct MUC Invitations}) are sent to the invitee directly
        via QXmpp::Muc::Room::sendDirectInvitation(). They contain the password used for
        joining if the room is password-protected. In members-only rooms, the invitee is granted membership
        first, which requires QXmpp::Muc::Room::canSetAffiliations().
    \li Mediated invitations (\xep{0045}{Multi-User Chat} §7.8.2) are sent via the room with
        QXmpp::Muc::Room::sendMediatedInvitation(). The room forwards them to the invitee and adds
        the password of password-protected rooms. In members-only rooms, services commonly grant
        membership to the invitee. This way, also members can invite others to members-only
        rooms if the room allows it. Some clients ignore mediated invitations.
    \endlist

    The password of the room is the one used for joining, or set via
    QXmpp::Muc::Room::setRoomConfig() or received while watching the room configuration.

    Received invitations of both kinds are reported via invitationReceived(). Clients may send
    both for the same room, only one of them should be shown. Invitations to rooms that are joined
    or being joined are discarded (\xep{0249}{Direct MUC Invitations} §4), like the
    copies of invitations sent by other own devices. Accept an invitation by joining the room with
    QXmpp::Muc::Room::join() and the password of the invitation, if any.
    Mediated invitations can be declined with declineInvitation(); the inviting user is notified
    via invitationDeclined().

    \section1 Room configuration

    Call QXmpp::Muc::Room::requestRoomConfig() to retrieve a typed configuration form. Edit the
    returned QXmpp::Muc::RoomConfig and submit it with QXmpp::Muc::Room::setRoomConfig(). Use
    QXmpp::Muc::Room::watchConfig() to keep the configuration up to date while the returned watch
    exists.

    \code
    r.requestRoomConfig().then(this, [r](auto result) {
        if (auto *config = std::get_if<QXmpp::Muc::RoomConfig>(&result)) {
            config->setMaxUsers(50);
            r.setRoomConfig(*config);
        }
    });
    \endcode

    \section1 Occupants and permissions

    QXmpp::Muc::Room::occupants() returns lightweight handles to all current occupants.
    QXmpp::Muc::Room::self() returns your own occupant entry, which exposes your current
    role and affiliation as QBindables.

    The capability QBindables (QXmpp::Muc::Room::canSendMessages(), QXmpp::Muc::Room::canSetRoles(),
    QXmpp::Muc::Room::canConfigureRoom(), …) update automatically whenever the MUC service changes
    your permissions. All QBindables of the manager, the rooms and the occupants are read-only.
    Observer lifetime and the other pitfalls of bindable state are covered in
    \l{Reactive Properties}.

    The \c muc_bot and \c muc_create programs in the \c examples directory show the manager in
    use, from joining and echoing messages to discovering services and creating a room.

    \warning THIS API IS NOT FINALIZED YET and may still change in incompatible ways
    before it is released.

    \include hook-usage.qdocinc QXmpp::MucManager

    \sa {Reactive Properties}

    \ingroup qxmpp-managers
    \since QXmpp 1.13
*/

/*! Default constructor. */
MucManager::MucManager()
    : d(std::make_unique<MucManagerPrivate>(this))
{
    // after the handlers of applications, like the deprecated QXmppMessageHandler
    hooks().add<Messages::Received>([this](Messages::Context &context) {
        // messages sent by other own devices, e.g. invitations
        if (context.origin() == Messages::Origin::CarbonSent) {
            return HookResult::Continue;
        }
        return handleMessage(context) ? HookResult::Stop : HookResult::Continue;
    },
                                    HookSequence::Late);
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << ns_muc.toString();
        // XEP-0424: Message Retraction (delivered via QXmppMessage::retraction(), moderations
        // only from the room)
        features << ns_message_retract.toString();
    });
    hooks().add<Messages::ResolveSender>(d.get(), &MucManagerPrivate::resolveSender);
    hooks().add<Messages::Prepare>(d.get(), &MucManagerPrivate::prepareMessage);
    hooks().add<Messages::ResolveRecipients>(d.get(), &MucManagerPrivate::resolveRecipients);
    hooks().add<Messages::ConfirmDelivery>(d.get(), &MucManagerPrivate::confirmDelivery);
    hooks().add<Connection::SessionStarted>(d.get(), &MucManagerPrivate::rejoinRooms);
    hooks().add<Connection::SessionEnded>([this] {
        // After disconnectFromServer() the server has removed us from all rooms, and they are not
        // rejoined. Only disconnectFromServer() (and setClientPresence() with an unavailable
        // presence) sets the own presence to unavailable.
        if (client()->clientPresence().type() == QXmppPresence::Unavailable) {
            d->handleConnectionLost();
        } else {
            d->suspendAllRooms();
        }
    });
}

MucManager::~MucManager()
{
    // The handles keep the last known state. The client may already be destroyed, so no observers
    // are notified.
    for (const auto &[_, room] : d->activeRooms) {
        room->state = MucRoomState::NotJoined;
        room->manager = nullptr;
    }
    for (const auto &[_, weakRoom] : d->inactiveRooms) {
        if (auto room = weakRoom.lock()) {
            room->manager = nullptr;
        }
    }
}

/*!
    Returns a watch on the MUC services of the own server.

    The services are discovered as long as the watch exists, once per stream. Check the state
    of the watch to distinguish a server without MUC services from a discovery that has not
    finished yet.

    A server with no MUC service cannot host group chats at all. Whether a particular user may
    create rooms on a service is server policy and is not advertised anywhere in
    \xep{0045}{Multi-User Chat}, so that only becomes visible when createRoom() fails.

    \code
    auto watch = muc->watchServices();
    for (const auto &service : co_await watch.resolve()) {
        qDebug() << service.jid << service.name;
    }
    \endcode

    \since QXmpp 1.18
*/
Disco::ServicesWatch<Muc::Service> MucManager::watchServices() const
{
    return { watchMucServices(client()), [](const QXmppDiscoService &service) {
                const auto identities = service.info.identities();
                auto identity = std::ranges::find_if(identities, [](const auto &identity) { return identity.category() == u"conference"; });
                return Muc::Service {
                    service.jid,
                    identity != identities.end() ? identity->name() : QString(),
                    service.info.features().contains(ns_muc_unique),
                };
            } };
}

/*!
    Returns the JIDs of discovered MUC services on the server.

    \since QXmpp 1.16
    \deprecated since QXmpp 1.18, use watchServices() instead.
*/
QBindable<QStringList> MucManager::mucServices() const
{
    return &std::as_const(d->mucServices);
}

/*!
    Returns the discovered MUC services on the server, including their full
    \xep{0030}{Service Discovery} info.

    \since QXmpp 1.17
    \deprecated since QXmpp 1.18, use watchServices() instead.
*/
QBindable<QList<QXmppDiscoService>> MucManager::mucServiceInfos() const
{
    return &std::as_const(d->mucServiceInfos);
}

/*!
    Returns whether MUC service discovery has completed.

    \since QXmpp 1.16
    \deprecated since QXmpp 1.18, use watchServices() instead.
*/
QBindable<bool> MucManager::mucServicesLoaded() const
{
    return &std::as_const(d->mucServicesLoaded);
}

/*!
    Returns the \xep{0410}{MUC Self-Ping} silence threshold.

    After a room has been silent for this duration, the manager sends a self-ping to verify
    that the client is still joined. A zero value disables self-pinging entirely.

    \since QXmpp 1.16
*/
std::chrono::milliseconds MucManager::selfPingSilenceThreshold() const
{
    return d->selfPingSilenceThreshold;
}

/*!
    Sets the \xep{0410}{MUC Self-Ping} silence \a threshold.

    After \a threshold of silence on a joined room, the manager sends an \xep{0199}{XMPP Ping}
    to the user's own occupant JID and interprets the response to detect silent server-side
    eviction ("ghosting"). Defaults to 5 minutes. Pass a zero duration to disable
    self-pinging entirely.

    Ghosted rooms are rejoined, see \l{Rejoining rooms}.

    \since QXmpp 1.16
*/
void MucManager::setSelfPingSilenceThreshold(std::chrono::milliseconds threshold)
{
    d->selfPingSilenceThreshold = threshold;
    d->rescheduleSelfPing();
}

// Room JIDs passed to the API need to be bare JIDs, they are used in their canonical form.
static std::variant<Jid, QXmppError> parseRoomJid(const QString &jid)
{
    auto parsed = parseJidArgument(jid);
    if (const auto *roomJid = std::get_if<Jid>(&parsed); roomJid && !roomJid->isBare()) {
        return QXmppError { u"Invalid room JID '%1': it needs to be a bare JID"_s.arg(jid) };
    }
    return parsed;
}

/*!
    Determines whether \a jid hosts a \xep{0045}{Multi-User Chat} room.

    Sends a \xep{0030}{Service Discovery} info query and inspects the response. The task
    resolves to \c true if the JID is a MUC room, and to \c false if it is anything else — a
    MIX channel, a MUC service, an ordinary account — or if no such room exists
    (\c item-not-found). Any other failure, such as a timeout, resolves to a QXmppError.

    Use this to tell a MUC room from a MIX channel (QXmppMixManager::isMixChannel()) before
    joining. For the room's details, query QXmppDiscoveryManager::info() directly; the same
    response carries the \c muc\#roominfo form and the \c muc_* feature flags.

    \code
    muc->isMucRoom(u"room@conference.example.org"_s).then(this, [](auto result) {
        if (auto *isRoom = std::get_if<bool>(&result); isRoom && *isRoom) {
            // ... join it
        }
    });
    \endcode

    \since QXmpp 1.17
*/
QXmppTask<Result<bool>> MucManager::isMucRoom(QString jid)
{
    auto *disco = client()->findExtension<QXmppDiscoveryManager>();
    if (!disco) {
        co_return QXmppError { u"QXmppDiscoveryManager is not registered."_s };
    }

    // no room, see isRoomInfo()
    if (jidLocalpart(jid).isEmpty()) {
        co_return false;
    }

    auto result = co_await disco->info(jid).withContext(this);
    if (auto *error = std::get_if<QXmppError>(&result)) {
        // A non-existent room is a normal answer, not a failure.
        if (auto stanzaError = error->value<QXmppStanza::Error>();
            stanzaError && stanzaError->condition() == QXmppStanza::Error::ItemNotFound) {
            co_return false;
        }
        co_return std::move(*error);
    }

    co_return isRoomInfo(jid, std::get<QXmppDiscoInfo>(result));
}

// XEP-0307: Unique Room Names for Multi-User Chat
QXmppTask<Result<QString>> MucManager::requestUniqueRoomId(QString serviceJid)
{
    auto service = parseJidArgument(serviceJid);
    if (auto *error = std::get_if<QXmppError>(&service)) {
        co_return std::move(*error);
    }
    auto result = co_await client()->sendIq(Iq::Get<MucUniqueQuery> { .to = std::get<Jid>(service) }).withContext(this);
    if (auto *q = std::get_if<MucUniqueQuery>(&result)) {
        if (q->name.isEmpty()) {
            co_return QXmppError { u"MUC service did not return a unique room ID."_s };
        }
        co_return q->name + u'@' + serviceJid;
    }
    co_return std::get<QXmppError>(std::move(result));
}

/*!

    Creates a new reserved (locked) MUC room on \a serviceJid with the given \a nickname.

    If \a roomId is set, the room is created at \c roomId@serviceJid. The room ID is the
    localpart of the room JID, not the natural-language name of the room, which is set via
    QXmpp::Muc::RoomConfig::setName(). If \a roomId is unset, createRoom() asks the service for a
    unique room ID via \xep{0307}{Unique Room Names for Multi-User Chat};
    if that query fails for any reason (service does not support XEP-0307, IQ error, …), it
    falls back to a client-generated UUID localpart so creation still succeeds against any
    compliant MUC service.

    The room is created in a locked state; no other users can join until the owner submits
    the configuration form via QXmpp::Muc::Room::setRoomConfig(). The task resolves once the
    server has confirmed room creation (XEP-0045 status code 201) and the configuration form
    has been fetched. If the room is already tracked, i.e. joined or being joined or created
    the task fails immediately.

    QXmpp::Muc::Room::joined() is still \c false when the task resolves. It is \c true once the
    task of QXmpp::Muc::Room::setRoomConfig() has resolved, and only then the room is usable, e.g.
    for sending messages.

    If the user may not create rooms on the service, the task fails with the stanza error of
    the service. \xep{0045}{Multi-User Chat} requires \c not-allowed for this, but some
    services use \c forbidden.

    \since QXmpp 1.16
*/
QXmppTask<Result<Muc::Room>> MucManager::createRoom(QString serviceJid,
                                                    QString nickname,
                                                    std::optional<QString> roomId)
{
    QString roomJid;
    if (roomId) {
        roomJid = *roomId + u'@' + serviceJid;
    } else {
        auto unique = co_await requestUniqueRoomId(serviceJid).withContext(this);
        if (auto *jid = std::get_if<QString>(&unique)) {
            roomJid = *jid;
        } else {
            // XEP-0307 not supported / IQ failed — fall back to a locally generated name.
            roomJid = QUuid::createUuid().toString(QUuid::WithoutBraces) + u'@' + serviceJid;
        }
    }
    co_return co_await createRoomAtJid(roomJid, nickname).withContext(this);
}

/*!
    Creates a new MUC room on \a serviceJid with the given \a nickname and \a config, and joins it.

    \a roomId is used like in the other overload. Options that are not set in \a config keep the
    defaults of the service. With an empty configuration, the room uses only the defaults (instant
    room).

    If the service does not offer an option that is set in \a config, the task fails with
    QXmpp::Muc::Error::UnsupportedConfig: a room must not e.g. be public by mistake. If the
    configuration can not be applied, the creation is canceled, so no room is left behind.

    Use the other overload to let the user edit the configuration offered by the service.

    \since QXmpp 1.18
*/
QXmppTask<Result<Muc::Room>> MucManager::createRoom(QString serviceJid,
                                                    QString nickname,
                                                    std::optional<QString> roomId,
                                                    Muc::RoomConfig config)
{
    auto created = co_await createRoom(serviceJid, nickname, roomId).withContext(this);
    if (hasError(created)) {
        co_return created;
    }
    auto room = getValue(std::move(created));
    const auto sessionId = room.m_data->sessionId;

    std::optional<QXmppError> error;
    if (const auto serviceConfig = room.roomConfig().value()) {
        if (const auto fields = config.unsupportedFields(*serviceConfig); !fields.isEmpty()) {
            error = QXmppError { u"The service does not support these options: %1"_s.arg(fields.join(u", "_s)), Muc::Error::UnsupportedConfig };
        }
        config.setOfferedFields(*serviceConfig);
    } else {
        error = QXmppError { u"Server returned an invalid or missing muc#roomconfig form."_s, Muc::Error::ProtocolViolation };
    }

    if (!error) {
        auto result = co_await room.setRoomConfig(config).withContext(this);
        if (!hasError(result)) {
            co_return room;
        }
        error = getError(std::move(result));
    }

    auto isCreating = [&] { return room.m_data->state == MucRoomState::Creating && room.m_data->sessionId == sessionId; };
    if (isCreating()) {
        co_await room.cancelRoomCreation().withContext(this);
    }
    if (isCreating()) {
        // the locked room is destroyed when its owner leaves (XEP-0045 §10.1.3)
        d->sendLeavePresence(room.jid(), room.m_data->nickname.value());
        d->deactivateRoom(room.jid());
        d->rescheduleSelfPing();
    }
    co_return std::move(*error);
}

QXmppTask<Result<Muc::Room>> MucManager::createRoomAtJid(const QString &requestedJid, const QString &requestedNickname)
{
    auto parsedJid = parseRoomJid(requestedJid);
    if (auto *error = std::get_if<QXmppError>(&parsedJid)) {
        return makeReadyTask<Result<Muc::Room>>(std::move(*error));
    }
    auto normalizedNickname = normalizeNickname(std::get<Jid>(parsedJid), requestedNickname);
    if (auto *error = std::get_if<QXmppError>(&normalizedNickname)) {
        return makeReadyTask<Result<Muc::Room>>(std::move(*error));
    }
    const auto nickname = std::get<QString>(std::move(normalizedNickname));
    const auto jid = std::get<Jid>(parsedJid).toString();
    if (auto itr = d->activeRooms.find(jid); itr != d->activeRooms.end()) {
        return makeReadyTask<Result<Muc::Room>>(QXmppError {
            u"Room is already tracked (join or create already in progress)."_s,
            itr->second->state == MucRoomState::Joined ? Muc::Error::RoomExists : Muc::Error::JoinInProgress });
    }

    auto roomData = d->createOrReviveRoom(std::get<Jid>(parsedJid));
    roomData->state = MucRoomState::JoiningOccupantPresences;
    roomData->publicState = Muc::RoomState::Joining;
    roomData->nickname = nickname;
    roomData->joinOptions = { nickname, {}, {}, {} };
    roomData->ownPresence.reset();
    // of a former room with the same JID
    roomData->roomConfig = std::nullopt;
    roomData->lastMessageTime.reset();

    QXmppPromise<Result<Muc::Room>> promise;
    auto task = promise.task();
    roomData->createPromise = std::move(promise);

    QXmppPresence p;
    p.setId(QXmppUtils::generateStanzaUuid());
    p.setTo(jid + u'/' + nickname);
    p.setMucSupported(true);
    roomData->joinPresence = SentPresence::of(p);
    client()->send(std::move(p));

    // start timeout timer (reuse join timeout)
    auto *timer = new QTimer();
    timer->setSingleShot(true);
    QObject::connect(timer, &QTimer::timeout, this, [this, roomJid = jid]() {
        d->handleJoinTimeout(roomJid);
    });
    roomData->joinTimer.reset(timer);
    timer->start(d->timeout);

    return task;
}

// Room-authoritative elements, like the subject and status codes, are not accepted from end-to-end
// encrypted messages: they may come from the encrypted content, which the room can not check.
bool MucManager::handleMessage(Messages::Context &context)
{
    auto &message = context.message();
    const auto encrypted = !context.encryptionNamespace().isEmpty();
    const auto &senderJid = context.senderJid();
    const auto type = message.type();
    auto bareFrom = jidBare(message.from());

    // Invitations, any type is allowed (XEP-0249 does not define one), but not groupchat and error.
    if (type != QXmppMessage::GroupChat && type != QXmppMessage::Error) {
        // XEP-0045 §7.8.2: Mediated invitations, only from the room itself, not from occupants.
        // Checked first: services may also include the jabber:x:conference element of direct
        // invitations for compatibility (implementation note of §7.8.2).
        if (const auto &ue = message.mucUserQuery(); ue && ue->invite() && !ue->invite()->from().isEmpty() &&
            jidResource(message.from()).isEmpty()) {
            d->handleInvitation(message);
            return true;
        }
        // XEP-0249: Direct MUC Invitations
        if (auto inv = message.mucDirectInvitation(); inv && !inv->jid().isEmpty()) {
            // XEP-0249 §4: "If a client receives an invitation to a room in which the user is
            // already an occupant, the client SHOULD silently discard the invitation." Own
            // invitations sent by other devices are discarded, too.
            if (!d->activeRooms.contains(jidBare(inv->jid())) && bareFrom != client()->configuration().jidBare()) {
                Q_EMIT invitationReceived({
                                              .kind = Muc::Invitation::Kind::Direct,
                                              .roomJid = inv->jid(),
                                              .inviterJid = message.from(),
                                              .password = inv->password(),
                                              .reason = inv->reason(),
                                              .isContinuation = inv->isContinue(),
                                              .thread = inv->thread(),
                                          },
                                          message);
            }
            return true;
        }
    }
    if (type != QXmppMessage::GroupChat && type != QXmppMessage::Error && type != QXmppMessage::Normal) {
        return false;
    }

    auto itr = d->activeRooms.find(bareFrom);
    if (itr == d->activeRooms.end()) {
        return false;
    }

    // signal handlers may leave the room, which deactivates it
    auto room = itr->second;
    auto &data = *room;

    // Strip occupant ID if the room does not support XEP-0421 to prevent occupant ID injection.
    if (data.stripOccupantIds()) {
        message.setMucOccupantId({});
    }

    // Error responses to sent messages are handled by resolveSender(), the ones to subject
    // changes here.
    if (message.type() == QXmppMessage::Error) {
        if (data.subjectPromise && !message.id().isEmpty() && message.id() == data.subjectMessageId && message.from() == data.roomJid) {
            auto error = message.error();
            d->finishSubjectChange(data, QXmppError { error.text(), std::move(error) });
            return true;
        }
        return false;
    }

    // Handle Normal-type messages from the room (e.g., voice request approval forms, declines),
    // not from occupants
    if (message.type() == QXmppMessage::Normal) {
        if (data.state == MucRoomState::Joined && jidResource(message.from()).isEmpty()) {
            if (auto voiceRequest = message.mucVoiceRequest()) {
                Q_EMIT voiceRequestReceived(bareFrom, *voiceRequest);
                return true;
            }
            if (const auto &ue = message.mucUserQuery(); ue && ue->decline() && !ue->decline()->from().isEmpty()) {
                Q_EMIT invitationDeclined(bareFrom, *ue->decline(), message);
                return true;
            }
            // Affiliation changes of users not in the room (XEP-0045 §9.3 ff.)
            if (const auto &ue = message.mucUserQuery(); ue && !ue->items().isEmpty()) {
                QList<Muc::Item> changes;
                for (auto item : ue->items()) {
                    const auto jid = jidBare(item.jid());
                    if (const auto affiliation = item.affiliation(); affiliation && !jid.isEmpty()) {
                        data.updateAffiliation(jid, *affiliation);
                        item.setJid(jid);
                        changes.append(std::move(item));
                    }
                }
                // handlers may leave the room
                for (const auto &item : std::as_const(changes)) {
                    Q_EMIT affiliationChanged(bareFrom, item);
                }
                return true;
            }
        }
        return false;
    }

    // The messages of the discussion history have a delay (XEP-0045 §7.2.14) and are followed by the
    // subject, so the service sends no subject if it already sends messages of occupants without
    // one.
    if (data.state == MucRoomState::JoiningRoomHistory && !message.stamp().isValid() && !isSubjectChange(message) &&
        !jidResource(message.from()).isEmpty()) {
        d->finishRoomHistory(bareFrom, data);
    }

    switch (data.state) {
    case MucRoomState::JoiningRoomHistory:
        if (isSubjectChange(message) && !encrypted) {
            // The subject message is the last stanza of the join (XEP-0045 §7.2.15).
            data.subject = subjectFromMessage(message, senderJid);
            d->finishRoomHistory(bareFrom, data);
        } else {
            // The history contains all kinds of messages (XEP-0045 §7.2.14), e.g. also
            // retractions and reactions.
            if (!message.body().isEmpty()) {
                data.lastMessageTime = sentTime(message);
            }
            // the room itself may send notifications without a delay
            if (data.historyTimer && message.stamp().isValid()) {
                data.historyTimer->start(d->historyIdleTimeout);
            }
            data.historyMessages.push_back(std::move(context));
        }
        return true;
    case MucRoomState::Joined: {
        // XEP-0410: any incoming stanza on a joined room counts as activity.
        data.lastActivity = std::chrono::steady_clock::now();
        if (!message.body().isEmpty()) {
            // a delay would be set by the occupant
            data.lastMessageTime = QDateTime::currentDateTimeUtc();
        }
        // Reflections of sent messages and moderations are handled by resolveSender().
        const auto subjectChange = !encrypted && isSubjectChange(message);
        if (subjectChange) {
            data.subject = subjectFromMessage(message, senderJid);
            if (data.subjectPromise && message.from() == data.roomJid + u'/' + data.nickname.value()) {
                d->finishSubjectChange(data, Success());
            }
        }
        const auto fromRoom = jidResource(message.from()).isEmpty();
        const auto userQuery = encrypted ? std::nullopt : message.mucUserQuery();
        // Status 104 of the room (XEP-0045 §10.2.1): room configuration changed, re-fetch roominfo
        // and config (if subscribed)
        if (userQuery && fromRoom && userQuery->statusCodes().contains(104)) {
            // requests sent before the change must not be used
            DiscoInfoTracking::invalidate(client(), bareFrom);
            d->fetchRoomInfo(bareFrom);
            if (!data.configWatch.expired()) {
                d->fetchRoomConfigSubscribed(bareFrom);
            }
        }
        if (userQuery && fromRoom) {
            data.updatePrivacy(userQuery->statusCodes());
        }
        // Status notifications of the room itself (XEP-0045 §10.2.1) without text are handled
        // here, like subject changes. All other messages are delivered by the client.
        const auto isStatusNotification = userQuery && !userQuery->statusCodes().isEmpty() &&
            message.body().isEmpty() && fromRoom;
        return subjectChange || isStatusNotification;
    }
    default:
        return false;
    }
}

/*!
    Declines \a invitation with an optional human-readable \a reason.

    The room forwards it to the inviting user. This is only possible for mediated invitations, the
    task fails for direct ones: the inviting user can be informed with a normal message instead.

    \since QXmpp 1.18
*/
QXmppTask<Result<>> MucManager::declineInvitation(const QXmpp::Muc::Invitation &invitation, const QString &reason)
{
    if (invitation.kind != Muc::Invitation::Kind::Mediated) {
        return makeReadyTask<Result<>>(QXmppError { u"Direct invitations can not be declined."_s });
    }

    Muc::Decline decline;
    decline.setTo(invitation.inviterJid);
    decline.setReason(reason);

    QXmppMessage message;
    message.setTo(invitation.roomJid);
    message.setType(QXmppMessage::Normal);
    QXmpp::Muc::UserQuery ue;
    ue.setDecline(std::move(decline));
    message.setMucUserQuery(std::move(ue));
    return sendWithoutAck(client(), std::move(message));
}

void MucManager::onRegistered(QXmppClient *client)
{
    auto *disco = client->findExtension<QXmppDiscoveryManager>();
    QX_ALWAYS_ASSERT(disco);

    // the deprecated mucServices() needs the services all the time
    d->servicesWatch = watchMucServices(client);
    d->mucServiceInfos.setBinding([this]() {
        return d->servicesWatch.services().value();
    });
    d->mucServices.setBinding([this]() -> QStringList {
        return transform<QStringList>(d->mucServiceInfos.value(), &QXmppDiscoService::jid);
    });
    d->mucServicesLoaded.setBinding([this]() {
        using enum QXmppDiscoInfoWatch::State;
        const auto state = d->servicesWatch.state().value();
        return state == Loaded || state == Error;
    });

    connect(client, &QXmppClient::presenceReceived, this, [this](const auto &p) { d->handlePresence(p); });
}

void MucManager::onUnregistered(QXmppClient *client)
{
    d->deactivateAllRooms({ u"The MUC manager has been removed from the client."_s, Muc::Error::ManagerUnavailable });
    d->mucServices = QStringList();
    d->mucServiceInfos = QList<QXmppDiscoService>();
    d->mucServicesLoaded = false;
    d->servicesWatch = {};
    disconnect(client, nullptr, this, nullptr);
}

std::optional<Muc::Room> MucManager::room(const QString &jid) const
{
    const auto parsed = parseJidArgument(jid);
    const auto *roomJid = std::get_if<Jid>(&parsed);
    if (!roomJid) {
        return std::nullopt;
    }
    return Muc::Room(d->findOrAddRoom(roomJid->bare()));
}

MucManagerPrivate::MucManagerPrivate(MucManager *manager)
    : q(manager)
{
    selfPingTimer.setSingleShot(true);
    QObject::connect(&selfPingTimer, &QTimer::timeout, q, [this]() { onSelfPingTick(); });
}

// The inviting user is only claimed by the room, so any other sender could fake it.
void MucManagerPrivate::handleInvitation(const QXmppMessage &message)
{
    const auto roomJid = jidBare(message.from());
    // no request for JIDs that can not be a room
    if (jidLocalpart(roomJid).isEmpty()) {
        return;
    }
    // XEP-0249 §4 (the same applies to mediated invitations): "If a client receives an invitation
    // to a room in which the user is already an occupant, the client SHOULD silently discard the
    // invitation."
    if (activeRooms.contains(roomJid)) {
        return;
    }
    disco()->info(roomJid).then(q, [this, message, roomJid](auto &&result) {
        if (!hasError(result) && isRoomInfo(roomJid, getValue(result))) {
            const auto userQuery = message.mucUserQuery();
            const auto invite = userQuery->invite();
            Q_EMIT q->invitationReceived({
                                             .kind = Muc::Invitation::Kind::Mediated,
                                             .roomJid = roomJid,
                                             .inviterJid = invite->from(),
                                             .password = userQuery->password(),
                                             .reason = invite->reason(),
                                             .isContinuation = invite->isContinue(),
                                             .thread = invite->thread(),
                                         },
                                         message);
        }
    });
}

// Room handles may outlive the manager or its registration.
std::optional<QXmppError> MucManagerPrivate::managerError(const MucRoomData &data)
{
    if (!data.manager || !data.manager->client()) {
        return QXmppError { u"The MUC manager has been removed from the client."_s, Muc::Error::ManagerUnavailable };
    }
    return {};
}

QXmppDiscoveryManager *MucManagerPrivate::disco()
{
    if (!q->client()) {
        qFatal("MucManagerV2: Not registered.");
    }
    if (auto manager = q->client()->findExtension<QXmppDiscoveryManager>()) {
        return manager;
    }
    qFatal("MucManagerV2: Missing required DiscoveryManager.");
    return nullptr;
}

//
// Manager private: MUC Core
//

void MucManagerPrivate::handlePresence(const QXmppPresence &p)
{
    auto bareFrom = jidBare(p.from());
    if (auto itr = activeRooms.find(bareFrom); itr != activeRooms.end()) {
        // the room may be deactivated while handling the presence, e.g. when we left it
        auto room = itr->second;
        handleRoomPresence(bareFrom, *room, p);
    }
}

// Whether a presence is from the own occupant. Others could inject status code 110 if the service
// does not remove it. While joining, the service may have assigned another nickname.
static bool isSelfPresence(const QXmppPresence &presence, const MucRoomData &data)
{
    return presence.mucStatusCodes().contains(110) &&
        (data.state == MucRoomState::JoiningOccupantPresences || jidResource(presence.from()) == data.nickname);
}

// Self-unavailable without 303: we left the room.
// Status code 110 is missing in kicks and bans of older services (before XEP-0045 1.25) and in room
// destructions of e.g. ejabberd. After the own presence has been received, the own nickname
// identifies us. A room destruction is only sent to each occupant itself (XEP-0045 §10.9).
static bool isSelfUnavailable(const QXmppPresence &presence, const MucRoomData &data)
{
    if (presence.type() != QXmppPresence::Unavailable || presence.mucStatusCodes().contains(303)) {
        return false;
    }
    if (jidResource(presence.from()) == data.nickname && (data.state != MucRoomState::JoiningOccupantPresences || presence.mucDestroy())) {
        return true;
    }
    return isSelfPresence(presence, data);
}

void MucManagerPrivate::handleSelfUnavailable(const QString &roomJid, MucRoomData &data, const QXmppPresence &presence)
{
    // XEP-0045 §11.1: removed because of a technical problem, e.g. the service lost track of us
    // and kicks us when we send a presence (§7.2.18). The client is expected to rejoin.
    if (presence.mucStatusCodes().contains(333) && data.state == MucRoomState::Joined && !data.leavePromise &&
        !presence.mucDestroy()) {
        const auto now = std::chrono::steady_clock::now();
        if (!data.technicalRemovalRejoin || now - *data.technicalRemovalRejoin > MucTechnicalRemovalRejoinInterval) {
            data.technicalRemovalRejoin = now;
            suspendRoom(data);
            if (auto itr = activeRooms.find(roomJid); itr != activeRooms.end() && itr->second->rejoin) {
                startRejoin(*itr->second);
            }
            rescheduleSelfPing();
            return;
        }
    }

    const auto removal = removalFromPresence(presence);
    const auto reason = removal.reason;
    auto promise = std::exchange(data.leavePromise, {});

    if (reason != Muc::LeaveReason::Left && !(reason == Muc::LeaveReason::RoomDestroyed && data.destroying)) {
        Q_EMIT q->removedFromRoom(roomJid, removal);
    }

    deactivateRoom(roomJid);
    rescheduleSelfPing();
    if (presence.mucDestroy()) {
        DiscoInfoTracking::invalidate(q->client(), roomJid);
    }

    if (promise) {
        promise->finish(Success());
    }
}

void MucManagerPrivate::handleRoomPresence(const QString &roomJid, QXmpp::Private::MucRoomData &data, QXmppPresence presence)
{
    using enum MucRoomState;

    auto nickname = jidResource(presence.from());

    // Presences from the room itself (e.g. ejabberd's entity capabilities) are no occupants.
    if (nickname.isEmpty() && presence.type() != QXmppPresence::Error) {
        return;
    }

    // Strip occupant ID if the room does not support XEP-0421 to prevent occupant ID injection.
    if (data.stripOccupantIds()) {
        presence.setMucOccupantId({});
    }

    // XEP-0410: any presence on a joined room counts as activity.
    if (data.state == Joined) {
        data.lastActivity = std::chrono::steady_clock::now();
    }

    // affiliations of occupants, also when they leave
    if (presence.type() != QXmppPresence::Error) {
        const auto item = presence.mucParticipantItem();
        if (const auto affiliation = item.affiliation()) {
            data.updateAffiliation(item.jid(), *affiliation);
        }
    }

    switch (data.state) {
    case NotJoined:
    case CheckingRequirements:
        // did not request to join (yet); ignore
        break;
    case JoiningOccupantPresences:
        if (presence.type() == QXmppPresence::Available) {
            // Store the presence, keyed by the nickname, which is unique (XEP-0045). The occupant
            // ID may be used twice: it identifies the user (XEP-0421 §4.1), who may be in the
            // room with several nicknames.
            // An occupant may also change the presence while we are joining.
            auto &newOccupant = data.occupants[nickname];
            if (newOccupant) {
                newOccupant->setPresence(presence);
            } else {
                newOccupant = std::make_shared<MucOccupantData>(presence);
            }

            // this is our presence (must be last)
            if (presence.mucStatusCodes().contains(110)) {
                data.self = newOccupant;
                if (nickname != data.nickname) {
                    if (presence.mucStatusCodes().contains(210)) {
                        // service modified nickname
                        data.nickname = nickname;
                    } else {
                        sendLeavePresence(roomJid, nickname);
                        throwRoomError(roomJid, QXmppError { u"MUC modified nickname without sending status 210."_s, Muc::Error::ProtocolViolation });
                        return;
                    }
                }

                data.nonAnonymousAnnounced = false;
                data.isLogged = presence.mucStatusCodes().contains(170);
                data.updatePrivacy(presence.mucStatusCodes());

                if (presence.mucStatusCodes().contains(201)) {
                    // New room was created and is locked (XEP-0045 §10.1).
                    if (data.createPromise) {
                        // createRoom() flow: transition to Creating state.
                        // Fetch the config form; the promise is resolved when the form arrives.
                        data.state = Creating;
                        data.publicState = Muc::RoomState::AwaitingConfig;
                        data.joinTimer.reset();
                        fetchConfigForm(roomJid);
                    } else {
                        // join() flow: we accidentally created a new room.
                        // Send cancel IQ to destroy the locked room and fail the join.
                        QXmppDataForm cancelForm;
                        cancelForm.setType(QXmppDataForm::Cancel);
                        q->client()->sendIq(Iq::Set<MucOwnerQuery> { .to = data.jid, .payload = MucOwnerQuery { .form = std::move(cancelForm) } });
                        throwRoomError(roomJid, QXmppError { u"Room does not exist."_s, Muc::Error::RoomNotFound }, Muc::LeaveReason::RoomDestroyed);
                    }
                } else {
                    if (data.createPromise) {
                        // createRoom() flow: the room already existed — fail.
                        sendLeavePresence(roomJid, data.nickname.value());
                        throwRoomError(roomJid, QXmppError { u"Room already exists."_s, Muc::Error::RoomExists });
                    } else {
                        data.state = JoiningRoomHistory;
                        // Some services send no subject (older Openfire versions, gateways), the
                        // history is then complete when no messages arrive anymore.
                        auto *timer = new QTimer();
                        timer->setSingleShot(true);
                        QObject::connect(timer, &QTimer::timeout, q, [this, roomJid]() {
                            handleHistoryIdleTimeout(roomJid);
                        });
                        data.historyTimer.reset(timer);
                        timer->start(historyIdleTimeout);
                    }
                }
            }
        } else if (isSelfUnavailable(presence, data)) {
            // e.g. leave() before the own presence
            handleSelfUnavailable(roomJid, data, presence);
            return;
        } else if (presence.type() == QXmppPresence::Error && (data.joinPresence.isReply(presence) || (data.leavePromise && data.leavePresence.isReply(presence)))) {
            auto error = presence.error();
            auto text = error.text().isEmpty() ? Enums::toString(error.condition()) : error.text();
            auto description = (data.createPromise ? u"Cannot create MUC: "_s : u"Cannot join MUC: "_s) + text;
            throwRoomError(roomJid, QXmppError { std::move(description), std::move(error) });
            return;
        } else if (presence.type() == QXmppPresence::Unavailable) {
            // Another occupant left or changed the nickname, the room sends an available presence
            // for the new one. Messages must not be encrypted for occupants who have left.
            data.occupants.erase(nickname);
        }
        break;
    case JoiningRoomHistory:
    case JoiningRoomInfo:
    case Creating:
    case Joined:
        if (presence.type() == QXmppPresence::Unavailable && presence.mucStatusCodes().contains(303)) {
            // Nickname change (XEP-0045 §7.6): unavailable with 303 + new nick in item
            if (const auto announcedNick = presence.mucParticipantItem().nick().value_or(QString()); !announcedNick.isEmpty()) {
                const auto isSelf = nickname == data.nickname;
                const auto normalizedNick = normalizeNickname(data.jid, announcedNick);

                // The nickname is only checked as part of the address of stanzas, not here. The old
                // address may be used by someone else from now on and the new one cannot be used.
                if (hasError(normalizedNick)) {
                    if (isSelf) {
                        sendLeavePresence(roomJid, nickname);
                        if (data.joined) {
                            Q_EMIT q->removedFromRoom(roomJid, { .reason = Muc::LeaveReason::Error });
                        }
                        throwRoomError(roomJid, QXmppError { u"MUC changed the nickname to an invalid one."_s, Muc::Error::ProtocolViolation });
                    } else if (auto node = data.occupants.extract(nickname); !node.empty()) {
                        Q_EMIT q->occupantLeft(roomJid, Muc::Occupant(node.mapped()), removalFromPresence(presence));
                    }
                    return;
                }
                const auto newNick = getValue(normalizedNick);

                if (isSelf) {
                    data.nickname = newNick;
                    if (data.nickChangePromise) {
                        auto promise = std::move(*data.nickChangePromise);
                        data.nickChangePromise.reset();
                        data.nickChangeTimer.reset();
                        // XEP-0410 §4.1: nick change complete — the room can be self-pinged again.
                        rescheduleSelfPing();
                        promise.finish(Success());
                    }
                }

                // Re-key the occupant under the new nickname.
                if (auto node = data.occupants.extract(nickname); !node.empty()) {
                    // the occupant stays available, the new presence follows
                    auto updated = node.mapped()->presence.value();
                    updated.setFrom(roomJid + u'/' + newNick);
                    node.mapped()->setPresence(updated);
                    node.key() = newNick;
                    auto result = data.occupants.insert(std::move(node));
                    if (!result.inserted) {
                        // newNick is already occupied (server should prevent this, but
                        // guard against it): overwrite the stale entry with the re-keyed
                        // occupant so the live occupant isn't silently dropped.
                        result.position->second = std::move(result.node.mapped());
                    }
                }
            }
        } else if (isSelfUnavailable(presence, data)) {
            handleSelfUnavailable(roomJid, data, presence);
            return;
        } else if (presence.type() == QXmppPresence::Unavailable) {
            // Another occupant left the room
            if (auto node = data.occupants.extract(nickname); !node.empty()) {
                Q_EMIT q->occupantLeft(roomJid, Muc::Occupant(node.mapped()), removalFromPresence(presence));
            }
        } else if (presence.type() == QXmppPresence::Available) {
            if (auto pItr = data.occupants.find(nickname); pItr != data.occupants.end()) {
                // Existing occupant — update presence
                pItr->second->setPresence(presence);
            } else {
                // New occupant joined
                auto newOccupant = std::make_shared<MucOccupantData>(presence);
                data.occupants.emplace(nickname, newOccupant);
                Q_EMIT q->occupantJoined(roomJid, Muc::Occupant(newOccupant));
            }
        } else if (presence.type() == QXmppPresence::Error) {
            if (data.leavePromise && data.leavePresence.isReply(presence)) {
                auto error = presence.error();
                auto promise = std::move(*data.leavePromise);
                data.leavePromise.reset();
                data.leaveTimer.reset();
                promise.finish(QXmppError { error.text(), std::move(error) });
            } else if (data.nickChangePromise && data.nickChangePresence.isReply(presence)) {
                auto error = presence.error();
                auto promise = std::move(*data.nickChangePromise);
                data.nickChangePromise.reset();
                data.nickChangeTimer.reset();
                // XEP-0410 §4.1: nick change ended (with error) — room can be self-pinged again.
                rescheduleSelfPing();
                promise.finish(QXmppError { error.text(), std::move(error) });
            }
        }
        // privacy changes (XEP-0045 §10.2.1), not from other occupants
        if (nickname == data.nickname) {
            data.updatePrivacy(presence.mucStatusCodes());
        }
        break;
    }
}

//
// XEP-0410: MUC Self-Ping
//

void MucManagerPrivate::rescheduleSelfPing()
{
    using namespace std::chrono;
    if (selfPingSilenceThreshold == milliseconds::zero()) {
        selfPingTimer.stop();
        return;
    }
    auto now = steady_clock::now();
    auto earliest = steady_clock::time_point::max();
    for (const auto &[jid, data] : activeRooms) {
        if (data->state != MucRoomState::Joined) {
            continue;
        }
        if (data->selfPingInFlight || data->nickChangePromise) {
            continue;
        }
        auto deadline = data->lastActivity + selfPingSilenceThreshold;
        if (deadline < earliest) {
            earliest = deadline;
        }
    }
    if (earliest == steady_clock::time_point::max()) {
        selfPingTimer.stop();
        return;
    }
    auto delta = duration_cast<milliseconds>(earliest - now);
    if (delta < milliseconds::zero()) {
        delta = milliseconds::zero();
    }
    selfPingTimer.start(delta);
}

void MucManagerPrivate::onSelfPingTick()
{
    using namespace std::chrono;
    if (selfPingSilenceThreshold == milliseconds::zero()) {
        return;
    }
    auto now = steady_clock::now();
    // Collect room JIDs first — runSelfPing() may mutate rooms via async callbacks,
    // but for the synchronous iteration we only trigger the send, not the response path.
    std::vector<QString> due;
    for (const auto &[jid, data] : activeRooms) {
        if (data->state != MucRoomState::Joined) {
            continue;
        }
        if (data->selfPingInFlight || data->nickChangePromise) {
            continue;
        }
        if (now - data->lastActivity >= selfPingSilenceThreshold) {
            due.push_back(jid);
        }
    }
    for (const auto &jid : due) {
        runSelfPing(jid);
    }
    rescheduleSelfPing();
}

void MucManagerPrivate::runSelfPing(const QString &roomJid)
{
    enum class SelfPingOutcome {
        Joined,
        NotJoined,
        Inconclusive,
    };

    auto it = activeRooms.find(roomJid);
    if (it == activeRooms.end() || it->second->state != MucRoomState::Joined) {
        return;
    }
    auto &data = *it->second;
    if (data.selfPingInFlight || data.nickChangePromise) {
        return;
    }
    data.selfPingInFlight = true;
    const auto generation = ++data.selfPingGeneration;
    const QString occupantJid = roomJid + u'/' + data.nickname.value();

    // Handles the outcome of this self-ping, unless it has been handled already (timeout) or
    // the room session has ended meanwhile.
    auto finish = [this, roomJid, generation](SelfPingOutcome outcome) {
        auto it = activeRooms.find(roomJid);
        if (it == activeRooms.end() || !it->second->selfPingInFlight || it->second->selfPingGeneration != generation) {
            return;
        }
        auto &data = *it->second;
        data.selfPingInFlight = false;

        using namespace std::chrono;
        switch (outcome) {
        case SelfPingOutcome::Joined:
            data.selfPingRetryCount = 0;
            data.lastActivity = steady_clock::now();
            rescheduleSelfPing();
            break;
        case SelfPingOutcome::Inconclusive:
            if (++data.selfPingRetryCount < MucSelfPingMaxRetries) {
                // Backoff: 30s, 1m, 2m, 4m. Encode as an earlier lastActivity so
                // the scheduler naturally fires at the right time — keeps the
                // single-timer design free of retry-specific paths.
                auto backoff = seconds(30) * (1u << (data.selfPingRetryCount - 1));
                data.lastActivity = steady_clock::now() - selfPingSilenceThreshold + backoff;
            } else {
                data.selfPingRetryCount = 0;
                data.lastActivity = steady_clock::now();
            }
            rescheduleSelfPing();
            break;
        case SelfPingOutcome::NotJoined:
            // ghosted: the room is rejoined
            suspendRoom(data);
            if (auto itr = activeRooms.find(roomJid); itr != activeRooms.end() && itr->second->rejoin) {
                startRejoin(*itr->second);
            }
            rescheduleSelfPing();
            break;
        }
    };

    // XEP-0410 §3.2: no response, e.g. the room forwarded the ping to another client of the
    // occupant that is gone
    QTimer::singleShot(selfPingTimeout, q, [finish]() { finish(SelfPingOutcome::Inconclusive); });

    q->client()->sendIq(Iq::Get<Ping> { .to = Jid::fromString(occupantJid) }).then(q, [finish](Result<> &&result) {
        using Cond = QXmppStanza::Error::Condition;
        auto outcome = SelfPingOutcome::Inconclusive;
        if (std::holds_alternative<Success>(result)) {
            outcome = SelfPingOutcome::Joined;
        } else {
            auto &err = std::get<QXmppError>(result);
            if (auto stanzaErr = err.value<QXmppStanza::Error>()) {
                switch (stanzaErr->condition()) {
                case Cond::ServiceUnavailable:
                case Cond::FeatureNotImplemented:
                case Cond::ItemNotFound:
                    outcome = SelfPingOutcome::Joined;
                    break;
                case Cond::NotAcceptable:
                case Cond::NotAllowed:
                case Cond::BadRequest:
                    outcome = SelfPingOutcome::NotJoined;
                    break;
                case Cond::RemoteServerNotFound:
                case Cond::RemoteServerTimeout:
                    outcome = SelfPingOutcome::Inconclusive;
                    break;
                default:
                    outcome = SelfPingOutcome::NotJoined;
                    break;
                }
            }
            // else: transport-level error → inconclusive (already default)
        }
        finish(outcome);
    });
}

bool MucManagerPrivate::testSelfPingInFlight(const QString &roomJid) const
{
    auto it = activeRooms.find(roomJid);
    return it != activeRooms.end() && it->second->selfPingInFlight;
}

int MucManagerPrivate::testSelfPingRetryCount(const QString &roomJid) const
{
    auto it = activeRooms.find(roomJid);
    return it != activeRooms.end() ? it->second->selfPingRetryCount : 0;
}

bool MucManagerPrivate::testHasRoom(const QString &roomJid) const
{
    return activeRooms.contains(roomJid);
}

void MucManagerPrivate::testForceDueForSelfPing(const QString &roomJid)
{
    auto it = activeRooms.find(roomJid);
    if (it != activeRooms.end()) {
        it->second->lastActivity = std::chrono::steady_clock::now() - std::chrono::hours(1);
    }
}

std::chrono::steady_clock::time_point MucManagerPrivate::testLastActivity(const QString &roomJid) const
{
    auto it = activeRooms.find(roomJid);
    return it != activeRooms.end() ? it->second->lastActivity : std::chrono::steady_clock::time_point {};
}

// Leaves a room the service has added us to (or may have), although joining or creating it
// failed, so that we don't stay an occupant until the end of the session.
void MucManagerPrivate::sendLeavePresence(const QString &roomJid, const QString &nickname)
{
    if (nickname.isEmpty()) {
        return;
    }
    QXmppPresence presence;
    presence.setTo(roomJid + u'/' + nickname);
    presence.setType(QXmppPresence::Unavailable);
    q->client()->send(std::move(presence));
}

void MucManagerPrivate::throwRoomError(const QString &roomJid, QXmppError &&error, std::optional<Muc::LeaveReason> rejoinReason)
{
    auto itr = activeRooms.find(roomJid);
    if (itr == activeRooms.end()) {
        return;
    }

    // Move promise out before deactivating so we can finish it cleanly after the
    // session state (including the promise slots) is reset.
    auto &data = *itr->second;
    auto joinPromise = std::exchange(data.joinPromise, {});
    auto createPromise = std::exchange(data.createPromise, {});
    if (data.rejoin) {
        Q_EMIT q->removedFromRoom(roomJid, { .reason = rejoinReason.value_or(rejoinFailureReason(error)), .error = error });
    }
    data.abortRejoin();
    auto joinedWaiters = std::exchange(data.joinedWaiters, {});
    deactivateRoom(roomJid);
    rescheduleSelfPing();

    for (auto &waiter : joinedWaiters) {
        waiter.finish(error);
    }
    if (joinPromise) {
        joinPromise->finish(error);
    }
    if (createPromise) {
        createPromise->finish(std::move(error));
    }
}

//
// Room lifetime management
//
// activeRooms holds strong shared_ptr references while the user is joined or joining.
// On leave/kick/disconnect, rooms are moved to inactiveRooms as weak_ptrs. If any
// caller still holds a Muc::Room handle (which also owns a shared_ptr), the
// MucRoomData lives on as a frozen snapshot. Rejoining via createOrReviveRoom()
// upgrades the weak_ptr back to strong ownership, reusing the cached state.
//

std::shared_ptr<MucRoomData> MucManagerPrivate::lookupRoom(const QString &jid)
{
    if (auto itr = activeRooms.find(jid); itr != activeRooms.end()) {
        return itr->second;
    }
    if (auto itr = inactiveRooms.find(jid); itr != inactiveRooms.end()) {
        if (auto locked = itr->second.lock()) {
            return locked;
        }
        inactiveRooms.erase(itr);  // expired — prune inline
    }
    return nullptr;
}

std::shared_ptr<MucRoomData> MucManagerPrivate::createOrReviveRoom(const Jid &roomJid)
{
    const auto jid = roomJid.toString();
    if (auto itr = activeRooms.find(jid); itr != activeRooms.end()) {
        return itr->second;  // caller is responsible for detecting duplicate join
    }
    // Try to revive from inactive so cached state (roomInfo, roomConfig, avatar, feature
    // flags, last known subject/nickname) carries over a leave/rejoin cycle.
    if (auto itr = inactiveRooms.find(jid); itr != inactiveRooms.end()) {
        if (auto locked = itr->second.lock()) {
            inactiveRooms.erase(itr);
            // Clear stale occupants from the previous session. Permission bindings
            // react to self being null — no manual unwiring needed.
            locked->occupants.clear();
            locked->self = nullptr;
            activeRooms[jid] = locked;
            return locked;
        }
        inactiveRooms.erase(itr);
    }
    auto data = newRoom(roomJid);
    activeRooms[jid] = data;
    return data;
}

// Returns the room without activating it. Rooms not joined exist as long as their handles.
std::shared_ptr<MucRoomData> MucManagerPrivate::findOrAddRoom(const Jid &roomJid)
{
    const auto jid = roomJid.toString();
    if (auto data = lookupRoom(jid)) {
        return data;
    }
    auto data = newRoom(roomJid);
    inactiveRooms[jid] = data;
    if (inactiveRooms.size() > 32) {
        pruneInactiveRooms();
    }
    return data;
}

std::shared_ptr<MucRoomData> MucManagerPrivate::newRoom(const Jid &roomJid)
{
    // not make_shared(): the weak_ptr in inactiveRooms would keep the memory of destroyed rooms
    // allocated, so that the address sanitizer couldn't detect uses after the destruction
    auto data = std::shared_ptr<MucRoomData>(new MucRoomData(roomJid));
    data->manager = q;
    return data;
}

void MucManagerPrivate::deactivateRoom(const QString &jid)
{
    auto itr = activeRooms.find(jid);
    if (itr == activeRooms.end()) {
        return;  // already inactive (or never tracked) — idempotent
    }
    auto data = std::move(itr->second);
    activeRooms.erase(itr);
    DiscoInfoTracking::setTracked(q->client(), jid, false);

    // Move out pending promises before resetting so we can finish them with an error
    // once the room state is clean, e.g. after being removed from the room while
    // joining. Callers finishing them differently (throwRoomError(), leave,
    // deactivateAllRooms()) have already moved them out. A rejoin keeps the last known
    // occupants.
    MucSessionRequests requests(*data, true);

    // occupant JIDs may refer to other users once we have left the room
    for (const auto &[nickname, occupant] : data->occupants) {
        DiscoInfoTracking::reset(q->client(), jid + u'/' + nickname);
    }

    // Register a weak_ptr so subsequent join()/room() calls can revive the
    // same MucRoomData instance as long as any caller handle is still holding it.
    // Observers notified by the reset may already do that.
    inactiveRooms[jid] = data;

    // Reset per-session state (promises, timers, state flags). Occupants and
    // permission bindings are intentionally preserved — they serve as a frozen
    // snapshot for caller handles and are cleared on the next join instead.
    data->resetSessionState();

    requests.finish();

    // data shared_ptr goes out of scope here. If no caller holds a handle, the data
    // is freed and the weak_ptr expires (pruned lazily on next lookup or threshold sweep).

    if (inactiveRooms.size() > 32) {
        pruneInactiveRooms();
    }
}

void MucManagerPrivate::handleConnectionLost()
{
    // Collect first: handlers may change the rooms.
    QStringList joinedRooms;
    for (const auto &[jid, data] : activeRooms) {
        if (data->joined || data->rejoin) {
            joinedRooms.append(jid);
        }
    }
    for (const auto &jid : std::as_const(joinedRooms)) {
        Q_EMIT q->removedFromRoom(jid, { .reason = Muc::LeaveReason::ConnectionLost });
    }
    deactivateAllRooms({ u"Disconnected from server."_s, SendError::Disconnected });
}

// Prepares a joined room for rejoining it: the session ends, but the room stays tracked, unless an
// observer leaves it.
void MucManagerPrivate::suspendRoom(MucRoomData &data)
{
    const auto keepAlive = activeRooms.at(data.roomJid);
    if (data.rejoin) {
        // lost again while rejoining
        data.occupants = data.rejoin->previousOccupants;
    } else {
        data.rejoin = MucRejoinState { data.occupants, data.self.value() };
    }
    DiscoInfoTracking::setTracked(q->client(), data.roomJid, false);

    MucSessionRequests requests(data);
    data.resetSessionState(Muc::RoomState::Rejoining);
    requests.finish();
}

// The connection has been lost: joined rooms are rejoined after connecting, the joins in
// progress fail.
void MucManagerPrivate::suspendAllRooms()
{
    // Collect first: handlers may change the rooms.
    std::vector<QString> joinedRooms;
    std::vector<QString> otherRooms;
    for (const auto &[jid, data] : activeRooms) {
        (data->state == MucRoomState::Joined || data->rejoin ? joinedRooms : otherRooms).push_back(jid);
    }
    for (const auto &jid : otherRooms) {
        throwRoomError(jid, QXmppError { u"Disconnected from server."_s, SendError::Disconnected });
    }
    for (const auto &jid : joinedRooms) {
        if (auto itr = activeRooms.find(jid); itr != activeRooms.end()) {
            suspendRoom(*itr->second);
        }
    }
    rescheduleSelfPing();
}

void MucManagerPrivate::rejoinRooms()
{
    std::vector<QString> rooms;
    for (const auto &[jid, data] : activeRooms) {
        if (data->rejoin && data->state == MucRoomState::NotJoined) {
            rooms.push_back(jid);
        }
    }
    for (const auto &jid : rooms) {
        if (auto itr = activeRooms.find(jid); itr != activeRooms.end()) {
            startRejoin(*itr->second);
        }
    }
}

void MucManagerPrivate::startRejoin(MucRoomData &data)
{
    // the occupants are received again
    data.occupants.clear();

    // Only the messages since the last one are requested, unless the application did not request
    // any history, e.g. because it uses the archive of the room.
    // The time of live messages is the local time, so a deviation of the clocks is tolerated.
    auto history = data.joinOptions.history;
    if (data.lastMessageTime && !(history && (history->maxStanzas() == 0 || history->maxChars() == 0))) {
        history = history.value_or(Muc::HistoryOptions {});
        history->setSince(*data.lastMessageTime - MucRejoinClockTolerance);
        history->setSeconds(std::nullopt);
    }

    // the result is reported by finishJoin() and throwRoomError()
    startJoin(data, history);
}

void MucManagerPrivate::startJoin(MucRoomData &data, const std::optional<Muc::HistoryOptions> &history)
{
    data.publicState = data.rejoin ? Muc::RoomState::Rejoining : Muc::RoomState::Joining;
    data.requestedHistory = history;

    // Rooms not meeting the requirements must not be entered, e.g. non-anonymous rooms would
    // disclose the real JID.
    if (!data.joinOptions.requirements.isEmpty()) {
        data.state = MucRoomState::CheckingRequirements;
        startJoinTimer(data);
        fetchRoomInfo(data.roomJid);
        return;
    }

    // Fetch room features in parallel; updates roominfo properties when it arrives.
    data.state = MucRoomState::JoiningOccupantPresences;
    fetchRoomInfo(data.roomJid);
    sendJoinPresence(data);
}

// Sends the presence joining the room.
void MucManagerPrivate::sendJoinPresence(MucRoomData &data)
{
    data.state = MucRoomState::JoiningOccupantPresences;

    auto p = data.ownPresence.value_or(QXmppPresence());
    p.setId(QXmppUtils::generateStanzaUuid());
    p.setTo(data.roomJid + u'/' + data.nickname.value());
    p.setMucSupported(true);
    data.joinPresence = SentPresence::of(p);
    p.setMucHistory(data.requestedHistory);
    p.setMucPassword(data.joinOptions.password);
    q->client()->send(std::move(p));
    startJoinTimer(data);
}

void MucManagerPrivate::startJoinTimer(MucRoomData &data)
{
    auto *timer = new QTimer();
    timer->setSingleShot(true);
    QObject::connect(timer, &QTimer::timeout, q, [this, roomJid = data.roomJid]() {
        handleJoinTimeout(roomJid);
    });
    data.joinTimer.reset(timer);
    timer->start(timeout);
}

// Keeps the occupants of the previous session that are still in the room, so that their
// handles stay valid. Returns the occupants that have left and those that have joined.
MucOccupantChanges MucManagerPrivate::finishRejoin(MucRoomData &data, MucRejoinState &&rejoin)
{
    auto &previous = rejoin.previousOccupants;
    const auto &previousSelf = rejoin.previousSelfOccupant;

    auto isSameOccupant = [](const MucOccupantData &a, const MucOccupantData &b) {
        if (!a.occupantId.isEmpty() && !b.occupantId.isEmpty()) {
            return a.occupantId == b.occupantId;
        }
        const auto aJid = jidBare(a.jid.value());
        const auto bJid = jidBare(b.jid.value());
        if (!aJid.isEmpty() && !bJid.isEmpty()) {
            return aJid == bJid;
        }
        // only the nickname is known
        return true;
    };

    const auto self = data.self.value();
    MucOccupantChanges changes;
    for (auto &[nickname, occupant] : data.occupants) {
        std::shared_ptr<MucOccupantData> kept;
        if (occupant == self) {
            // the own nickname may have been changed by the service
            kept = previousSelf;
            std::erase_if(previous, [&](const auto &entry) { return entry.second == previousSelf; });
        } else if (auto itr = previous.find(nickname);
                   itr != previous.end() && itr->second != previousSelf && isSameOccupant(*itr->second, *occupant)) {
            kept = itr->second;
            previous.erase(itr);
        }
        if (!kept) {
            changes.joined.push_back(occupant);
            continue;
        }
        kept->occupantId = occupant->occupantId;
        kept->setPresence(occupant->presence.value());
        occupant = kept;
    }
    if (previousSelf && self) {
        data.self = previousSelf;
    }

    for (auto &[nickname, occupant] : previous) {
        if (occupant != previousSelf) {
            // the occupant JID may refer to another user now
            DiscoInfoTracking::reset(q->client(), data.roomJid + u'/' + nickname);
            changes.left.push_back(std::move(occupant));
        }
    }
    return changes;
}

void MucManagerPrivate::deactivateAllRooms(const QXmppError &error)
{
    // Collect pending promises before resetting so their error callbacks observe a
    // clean (empty) room state.
    std::vector<MucSessionRequests> requests;
    requests.reserve(activeRooms.size());
    for (auto &[jid, data] : activeRooms) {
        requests.emplace_back(*data, true);
    }

    // Deactivate every room (demote to inactive, reset session state, keep cache).
    // Copy jids first since deactivateRoom() mutates activeRooms.
    std::vector<QString> jids;
    jids.reserve(activeRooms.size());
    for (const auto &[jid, _] : activeRooms) {
        jids.push_back(jid);
    }
    for (const auto &jid : jids) {
        deactivateRoom(jid);
    }

    selfPingTimer.stop();

    for (auto &roomRequests : requests) {
        roomRequests.finish(error);
    }
}

void MucManagerPrivate::pruneInactiveRooms()
{
    for (auto itr = inactiveRooms.begin(); itr != inactiveRooms.end();) {
        if (itr->second.expired()) {
            itr = inactiveRooms.erase(itr);
        } else {
            ++itr;
        }
    }
}

void MucManagerPrivate::fetchRoomInfo(const QString &roomJid)
{
    auto *disco = q->client()->findExtension<QXmppDiscoveryManager>();
    if (!disco) {
        return;
    }
    auto roomItr = activeRooms.find(roomJid);
    if (roomItr == activeRooms.end()) {
        return;
    }
    disco->info(roomJid, {}, QXmppDiscoveryManager::CachePolicy::Strict).then(q, [this, roomJid, sessionId = roomItr->second->sessionId](auto &&result) {
        auto itr = activeRooms.find(roomJid);
        if (itr == activeRooms.end() || itr->second->sessionId != sessionId) {
            return;
        }
        // observers of the properties may leave the room
        const auto room = itr->second;
        auto &data = *room;
        // The features are unknown if they can not be retrieved while joining. Those of a former
        // session must not be trusted.
        if (hasError(result) && !data.roomInfoFetched) {
            data.supportsOccupantIds = false;
            data.isNonAnonymous = data.nonAnonymousAnnounced;
        }
        if (!hasError(result)) {
            data.features = getValue(result).features();
        }
        if (data.state == MucRoomState::CheckingRequirements) {
            if (hasError(result) && isTemporaryError(getError(result))) {
                // the join timeout limits the retries
                QTimer::singleShot(roomInfoRetryInterval, q, [this, roomJid, sessionId]() {
                    if (auto itr = activeRooms.find(roomJid); itr != activeRooms.end() && itr->second->sessionId == sessionId && itr->second->state == MucRoomState::CheckingRequirements) {
                        fetchRoomInfo(roomJid);
                    }
                });
                return;
            }
            auto error = hasError(result) ? std::optional(getError(std::move(result))) : unmetRequirementsError(data, data.joinOptions.requirements);
            if (error) {
                // the conditions of disco#info errors do not tell why we may not be in the room
                throwRoomError(roomJid, std::move(*error), Muc::LeaveReason::RejoinFailed);
                return;
            }
        }
        if (!hasError(result)) {
            updateRoomInfo(data, getValue(result));
        }

        data.roomInfoFetched = true;
        if (!data.supportsOccupantIds) {
            for (const auto &[nickname, occupant] : data.occupants) {
                occupant->occupantId.clear();
            }
        }
        auto waiters = std::move(data.roomInfoWaiters);
        data.roomInfoWaiters.clear();
        if (data.state == MucRoomState::JoiningRoomInfo) {
            finishJoin(roomJid, data);
        } else if (data.state == MucRoomState::CheckingRequirements && data.sessionId == sessionId) {
            sendJoinPresence(data);
        }
        // the messages received meanwhile, in order: the discussion history, the subject that
        // completes the join and live messages
        for (auto &waiter : waiters) {
            waiter.finish();
        }
    });
}

void MucManagerPrivate::updateRoomInfo(MucRoomData &data, const QXmppDiscoInfo &info)
{
    const auto oldHashes = data.avatarHashes.value();
    data.roomInfo = info.dataForm<Muc::RoomInfo>();
    const auto &features = info.features();
    data.supportsOccupantIds = features.contains(ns_muc_occupant_id);
    data.supportsVCard = features.contains(ns_vcard);
    data.supportsModeration = features.contains(ns_message_moderate);
    data.isNonAnonymous = features.contains(muc_feat_nonanonymous) ||
        (data.nonAnonymousAnnounced && !features.contains(muc_feat_semianonymous));
    data.isPublic = features.contains(muc_feat_public);
    data.isMembersOnly = features.contains(muc_feat_membersonly);
    data.isModerated = features.contains(muc_feat_moderated);
    data.isPersistent = features.contains(muc_feat_persistent);
    data.isPasswordProtected = features.contains(muc_feat_passwordprotected);
    data.hasArchive = features.contains(ns_mam);
    const auto identities = info.identities();
    const auto identity = std::ranges::find(identities, u"conference"_s, &QXmppDiscoIdentity::category);
    data.name = identity != identities.end() ? identity->name() : QString();
    if (data.avatarHashes.value() != oldHashes) {
        data.avatarOutdated = true;
    }
    if (!data.avatarWatch.expired() && !data.fetchingAvatar && data.avatarOutdated) {
        fetchAvatar(data.roomJid);
    }
}

void MucManagerPrivate::finishJoin(const QString &roomJid, MucRoomData &data)
{
    // the changes of the occupants since the room was joined before
    MucOccupantChanges changes;
    if (auto rejoin = std::exchange(data.rejoin, {})) {
        changes = finishRejoin(data, std::move(*rejoin));
    }

    data.state = MucRoomState::Joined;
    data.publicState = Muc::RoomState::Joined;
    data.joinTimer.reset();
    data.historyTimer.reset();
    // the room processes messages sent while joining after the join
    for (auto &[_, pending] : data.pendingMessages) {
        if (!pending.timer->isActive()) {
            pending.timer->start(timeout);
        }
    }
    auto joinWaiters = std::move(data.joinWaiters);
    data.joinWaiters.clear();
    // configuration changes are announced with status code 104
    DiscoInfoTracking::setTracked(q->client(), roomJid, true);
    // XEP-0410: start self-ping silence tracking.
    data.lastActivity = std::chrono::steady_clock::now();
    rescheduleSelfPing();

    auto history = std::exchange(data.historyMessages, {});
    // a rejoin has no promise
    auto promise = std::exchange(data.joinPromise, {});
    auto joinedWaiters = std::exchange(data.joinedWaiters, {});

    if (!data.supportsOccupantIds) {
        for (auto &context : history) {
            context.message().setMucOccupantId({});
        }
    }
    const auto room = activeRooms.at(roomJid);
    for (const auto &occupant : changes.left) {
        Q_EMIT q->occupantLeft(roomJid, Muc::Occupant(occupant), {});
    }
    for (const auto &occupant : changes.joined) {
        Q_EMIT q->occupantJoined(roomJid, Muc::Occupant(occupant));
    }
    if (!history.empty()) {
        Q_EMIT q->roomHistoryReceived(Muc::History { roomJid, std::move(history) });
    }
    if (promise) {
        promise->finish(Success());
    }
    for (auto &waiter : joinedWaiters) {
        waiter.finish(Success());
    }
    for (auto &waiter : joinWaiters) {
        waiter.finish();
    }
    // the room may have been left meanwhile
    if (!data.membersWatch.expired() && isJoined(data)) {
        requestAffiliations(data);
    }
    // changes while not being in the room are not announced
    if (!data.configWatch.expired() && isJoined(data) && !data.fetchingRoomConfig) {
        fetchRoomConfigSubscribed(roomJid);
    }
}

void MucManagerPrivate::fetchAvatar(const QString &roomJid)
{
    // also for previews of rooms that are not joined
    const auto room = lookupRoom(roomJid);
    if (!room) {
        return;
    }
    auto &data = *room;
    const auto hashes = data.avatarHashes.value();
    data.avatarOutdated = false;

    if (!data.supportsVCard || hashes.isEmpty()) {
        data.avatar = std::nullopt;
        return;
    }

    data.fetchingAvatar = true;
    q->client()->sendIq(QXmppVCardIq(roomJid)).then(q, [this, roomJid, hashes, sessionId = data.sessionId](auto &&result) mutable {
        const auto room = lookupRoom(roomJid);
        if (!room || room->sessionId != sessionId) {
            return;
        }
        auto &data = *room;
        data.fetchingAvatar = false;

        auto iqResponse = parseIq<QXmppVCardIq>(std::move(result));
        if (hasError(iqResponse)) {
            return;
        }

        const auto &vcard = getValue(iqResponse);
        const auto hexHash = QString::fromUtf8(QCryptographicHash::hash(vcard.photo(), QCryptographicHash::Sha1).toHex());
        if (!contains(hashes, hexHash)) {
            return;
        }
        if (vcard.photo().isEmpty()) {
            data.avatar = std::nullopt;
        } else {
            data.avatar = QXmpp::Muc::Avatar { vcard.photoType(), vcard.photo() };
        }
    });
}

QXmppTask<Result<MucOwnerQuery>> MucManagerPrivate::sendOwnerFormRequest(const QString &roomJid)
{
    return q->client()->sendIq(Iq::Get<MucOwnerQuery> { .to = Jid::fromString(roomJid) });
}

void MucManagerPrivate::fetchConfigForm(const QString &roomJid)
{
    auto roomItr = activeRooms.find(roomJid);
    if (roomItr == activeRooms.end()) {
        return;
    }
    sendOwnerFormRequest(roomJid).then(q, [this, roomJid, sessionId = roomItr->second->sessionId](Result<MucOwnerQuery> &&result) {
        auto itr = activeRooms.find(roomJid);
        if (itr == activeRooms.end() || itr->second->sessionId != sessionId || itr->second->state != MucRoomState::Creating) {
            return;
        }
        auto &data = *itr->second;

        if (auto *error = std::get_if<QXmppError>(&result)) {
            // the locked room is destroyed when its owner leaves (XEP-0045 §10.1.3)
            sendLeavePresence(roomJid, data.nickname.value());
            throwRoomError(roomJid, std::move(*error));
            return;
        }

        // Publish the form so roomConfig() is set when the createRoom() task resolves. An
        // unusable form leaves it unset; creation succeeded, so the promise resolves anyway.
        const auto &ownerQuery = std::get<MucOwnerQuery>(result);
        if (ownerQuery.form) {
            if (auto config = Muc::RoomConfig::fromDataForm(*ownerQuery.form)) {
                data.roomConfig = std::move(*config);
            }
        }

        // Resolve the createPromise — room is locked, owner can now configure it
        auto promise = std::move(*data.createPromise);
        data.createPromise.reset();
        promise.finish(Muc::Room(activeRooms[roomJid]));
    });
}

void MucManagerPrivate::fetchRoomConfigSubscribed(const QString &roomJid)
{
    auto itr = activeRooms.find(roomJid);
    if (itr == activeRooms.end()) {
        return;
    }
    itr->second->fetchingRoomConfig = true;

    sendOwnerFormRequest(roomJid).then(q, [this, roomJid, sessionId = itr->second->sessionId](Result<MucOwnerQuery> &&result) {
        auto itr = activeRooms.find(roomJid);
        if (itr == activeRooms.end() || itr->second->sessionId != sessionId) {
            return;
        }
        auto &data = *itr->second;
        data.fetchingRoomConfig = false;
        auto waiters = std::move(data.roomConfigWaiters);

        if (auto *error = std::get_if<QXmppError>(&result)) {
            for (auto &p : waiters) {
                p.finish(*error);
            }
            return;
        }

        auto &oq = std::get<MucOwnerQuery>(result);
        auto config = oq.form ? Muc::RoomConfig::fromDataForm(*oq.form) : std::nullopt;
        if (!config) {
            for (auto &p : waiters) {
                p.finish(QXmppError { u"Server returned an invalid or missing muc#roomconfig form."_s, Muc::Error::ProtocolViolation });
            }
            return;
        }
        data.roomConfig = *config;
        data.updatePassword(*config);
        for (auto &p : waiters) {
            p.finish(*config);
        }
    });
}

void MucManagerPrivate::finishSubjectChange(MucRoomData &data, Result<> &&result)
{
    auto promise = std::exchange(data.subjectPromise, {});
    data.subjectTimer.reset();
    data.subjectMessageId.clear();
    if (promise) {
        promise->finish(std::move(result));
    }
}

// The discussion history has been received, the join finishes with the disco#info result.
void MucManagerPrivate::finishRoomHistory(const QString &roomJid, MucRoomData &data)
{
    data.historyTimer.reset();
    // Messages from the room wait in resolveSender() for the disco#info result, which is only
    // missing here if the message has not been received via the client.
    if (data.roomInfoFetched) {
        finishJoin(roomJid, data);
    } else {
        data.state = MucRoomState::JoiningRoomInfo;
    }
}

// No subject has been received, but no more messages of the discussion history either.
void MucManagerPrivate::handleHistoryIdleTimeout(const QString &roomJid)
{
    auto itr = activeRooms.find(roomJid);
    if (itr == activeRooms.end() || itr->second->state != MucRoomState::JoiningRoomHistory) {
        return;
    }
    auto &data = *itr->second;
    if (!data.roomInfoFetched) {
        // the history waits in resolveSender() for the disco#info result, see handleJoinTimeout()
        data.historyTimer->start(historyIdleTimeout);
        return;
    }
    finishRoomHistory(roomJid, data);
}

void MucManagerPrivate::handleJoinTimeout(const QString &roomJid)
{
    // Receiving the discussion history may take longer, it is complete with the subject or when
    // no more messages arrive. The timeout only applies to the own presence and the disco#info
    // result.
    if (auto itr = activeRooms.find(roomJid); itr != activeRooms.end() &&
        itr->second->state == MucRoomState::JoiningRoomHistory && itr->second->roomInfoFetched) {
        return;
    }

    // the service may have added us
    if (auto itr = activeRooms.find(roomJid); itr != activeRooms.end() && itr->second->state != MucRoomState::CheckingRequirements) {
        sendLeavePresence(roomJid, itr->second->nickname.value());
    }

    using namespace std::chrono;
    auto secs = duration_cast<seconds>(timeout).count();
    throwRoomError(roomJid, QXmppError { u"Joining room timed out after %1 seconds."_s.arg(secs), TimeoutError() });
}

void MucManagerPrivate::handleLeaveTimeout(const QString &roomJid)
{
    auto itr = activeRooms.find(roomJid);
    if (itr == activeRooms.end()) {
        return;
    }

    auto promise = std::exchange(itr->second->leavePromise, {});
    deactivateRoom(roomJid);
    rescheduleSelfPing();

    if (promise) {
        promise->finish(QXmppError { u"Leaving room timed out."_s, TimeoutError() });
    }
}

void MucManagerPrivate::handleNickChangeTimeout(const QString &roomJid)
{
    auto itr = activeRooms.find(roomJid);
    if (itr == activeRooms.end()) {
        return;
    }

    auto &data = *itr->second;
    if (!data.nickChangePromise) {
        return;
    }

    auto promise = std::move(*data.nickChangePromise);
    data.nickChangePromise.reset();
    data.nickChangeTimer.reset();
    // XEP-0410 §4.1: nick change ended (with timeout) — room can be self-pinged again.
    rescheduleSelfPing();
    promise.finish(QXmppError { u"Changing nickname timed out."_s, TimeoutError() });
}

// The occupant with the occupant ID, preferably the one with the nickname: a user with several
// nicknames has the same occupant ID for all of them (XEP-0421 §4.1).
static std::shared_ptr<MucOccupantData> findByOccupantId(const MucRoomData &data, const QString &occupantId, const QString &nickname)
{
    std::shared_ptr<MucOccupantData> result;
    for (const auto &[candidateNickname, candidate] : data.occupants) {
        if (candidate->occupantId == occupantId) {
            result = candidate;
            if (candidateNickname == nickname) {
                break;
            }
        }
    }
    return result;
}

// Sets the real JID of the sender of messages from joined rooms, so they can be decrypted.
// The nickname in 'from' is set by the room. Messages of occupants not known (anymore) keep the
// room as sender.
QXmppTask<HookResult> MucManagerPrivate::resolveSender(Messages::Context &context)
{
    using enum HookResult;

    const auto &message = context.message();
    if (message.type() == QXmppMessage::Chat || message.type() == QXmppMessage::Normal) {
        resolvePrivateMessage(context);
        co_return Continue;
    }
    if (message.type() != QXmppMessage::GroupChat && message.type() != QXmppMessage::Error) {
        co_return Continue;
    }

    const auto roomJid = jidBare(message.from());
    auto roomItr = activeRooms.find(roomJid);
    if (roomItr == activeRooms.end()) {
        co_return Continue;
    }

    // Any archive could return messages claiming to be from the room: only the archives of the
    // room and of the own account are trusted.
    if (context.origin() == Messages::Origin::Mam) {
        const auto *archive = context.attachment<Messages::ArchiveInfo>();
        const auto ownJid = ownBareJid(q->client());
        if (!archive ||
            !(archive->archiveJid() == roomItr->second->jid || archive->archiveJid() == ownJid)) {
            co_return Continue;
        }
    }

    // XEP-0425 §6: "In MUCs, only moderation messages [...] received from the MUC service itself
    // are legitimate, all other such messages MUST be discarded."
    if (const auto retraction = message.retraction(); retraction && retraction->moderation() && !jidResource(message.from()).isEmpty()) {
        co_return Stop;
    }

    // confirms the delivery of a sent message, see confirmDelivery()
    auto *data = roomItr->second.get();
    auto pendingItr = message.originId().isEmpty() ? data->pendingMessages.end() : data->pendingMessages.find(message.originId());
    // the server may bounce errors without the original payload, but with the 'id' (RFC 6120)
    if (pendingItr == data->pendingMessages.end() && message.type() == QXmppMessage::Error && !message.id().isEmpty()) {
        pendingItr = std::ranges::find_if(data->pendingMessages, [&](const auto &entry) { return entry.second.stanzaId == message.id(); });
    }
    if (pendingItr != data->pendingMessages.end()) {
        if (message.type() == QXmppMessage::Error) {
            // the reply of the room JID the message was sent to (RFC 6120 §8.3.1), not of an
            // occupant
            if (!jidResource(message.from()).isEmpty()) {
                co_return Continue;
            }
            auto promise = std::move(pendingItr->second.promise);
            data->pendingMessages.erase(pendingItr);
            const auto error = message.error();
            promise.finish(QXmppError { error.text(), error });
            // XEP-0045 §7.4: the room rejects messages of non-occupants with <not-acceptable/>,
            // the own occupant may have been removed without notice, which a self-ping (XEP-0410)
            // checks.
            if (error.condition() == QXmppStanza::Error::NotAcceptable) {
                runSelfPing(roomJid);
            }
            // the error is reported to the sender
            co_return Stop;
        }
        // only the room reflects the message with the own nickname
        if (context.origin() != Messages::Origin::Mam && jidResource(message.from()) == data->nickname.value()) {
            auto promise = std::move(pendingItr->second.promise);
            data->pendingMessages.erase(pendingItr);
            const auto stanzaIds = message.stanzaIds();
            auto archiveId = std::ranges::find(stanzaIds, roomJid, &QXmppStanzaId::by);
            promise.finish(Messages::Confirmation { archiveId == stanzaIds.end() ? std::nullopt : std::make_optional(*archiveId) });
        }
    }
    if (message.type() != QXmppMessage::GroupChat) {
        co_return Continue;
    }
    context.setConversationJid(data->jid);

    // The occupant of the message is looked up now: the occupants may change until the
    // disco#info result tells whether occupant IDs are valid.
    const auto nickname = jidResource(message.from());
    std::shared_ptr<MucOccupantData> byOccupantId;
    std::shared_ptr<MucOccupantData> byNickname;
    if (!nickname.isEmpty()) {
        if (const auto occupantId = message.mucOccupantId(); !occupantId.isEmpty()) {
            // The occupant ID stays the same across nickname changes and is kept in the archive.
            byOccupantId = findByOccupantId(*data, occupantId, nickname);
        }
        if (context.origin() != Messages::Origin::Mam && !message.stamp().isValid()) {
            // A nickname only identifies the current occupant: the nickname of an earlier
            // message (room history or archive) may belong to someone else by now.
            if (auto itr = data->occupants.find(nickname); itr != data->occupants.end()) {
                byNickname = itr->second;
            }
        }
    }

    if (data->roomInfoPending()) {
        // Also messages without an occupant ID wait, so that all messages are handled in the
        // order of their arrival after the join.
        QXmppPromise<void> promise;
        auto task = promise.task();
        data->roomInfoWaiters.push_back(std::move(promise));
        co_await task.withContext(q);

        // the room may have been left meanwhile
        roomItr = activeRooms.find(roomJid);
        if (roomItr == activeRooms.end()) {
            co_return Continue;
        }
        data = roomItr->second.get();
    }

    if (data->stripOccupantIds()) {
        context.message().setMucOccupantId({});
    }
    if (nickname.isEmpty()) {
        // message from the room itself
        co_return Continue;
    }

    auto occupant = data->supportsOccupantIds && !message.mucOccupantId().isEmpty() ? byOccupantId : byNickname;
    if (!occupant) {
        // The archive of the room reports the real JID in non-anonymous rooms (XEP-0313), also of
        // occupants that have left. Only the room itself can be trusted for this.
        const auto *archive = context.attachment<Messages::ArchiveInfo>();
        if (context.origin() == Messages::Origin::Mam && archive && archive->archiveJid() == data->jid &&
            data->isNonAnonymous.value() && archive->occupantJid()) {
            context.setSenderJid(archive->occupantJid()->bare());
        }
        co_return Continue;
    }

    if (occupant == data->self.value()) {
        context.setSenderJid(ownBareJid(q->client()));
    } else if (auto jid = parseBareJid(occupant->jid.value())) {
        context.setSenderJid(std::move(jid));
    }
    co_return Continue;
}

// Sets the conversation of private messages of joined rooms (XEP-0045 §7.5) to the occupant JID and
// the sender to the real JID of the occupant if known. The marker of private messages is not
// required: "the receiving client MUST NOT rely on the existence of this element".
void MucManagerPrivate::resolvePrivateMessage(Messages::Context &context)
{
    const auto &message = context.message();
    const auto ownJid = ownBareJid(q->client());
    // messages sent by other devices: carbons and the own archive
    const auto sent = context.origin() == Messages::Origin::CarbonSent || (ownJid && parseBareJid(message.from()) == ownJid);
    const auto occupantJid = Jid::fromString(sent ? message.to() : message.from());
    if (!occupantJid || !occupantJid->hasResource()) {
        return;
    }
    auto roomItr = activeRooms.find(occupantJid->bare().toString());
    if (roomItr == activeRooms.end()) {
        return;
    }
    // private messages are only in the own archive, any other could claim to be from the room
    if (context.origin() == Messages::Origin::Mam) {
        const auto *archive = context.attachment<Messages::ArchiveInfo>();
        if (!archive || archive->archiveJid() != ownJid) {
            return;
        }
    }
    context.setConversationJid(occupantJid);
    if (sent) {
        return;
    }

    const auto &data = *roomItr->second;
    const auto nickname = occupantJid->resource().toString();
    std::shared_ptr<MucOccupantData> occupant;
    if (data.stripOccupantIds()) {
        context.message().setMucOccupantId({});
    }
    if (const auto occupantId = message.mucOccupantId(); data.supportsOccupantIds && !occupantId.isEmpty()) {
        occupant = findByOccupantId(data, occupantId, nickname);
    } else if (context.origin() != Messages::Origin::Mam && !message.stamp().isValid()) {
        // the nickname of an earlier message may belong to someone else by now
        if (auto itr = data.occupants.find(nickname); itr != data.occupants.end()) {
            occupant = itr->second;
        }
    }
    if (!occupant) {
        return;
    }
    if (occupant == data.self.value()) {
        context.setSenderJid(ownJid);
    } else if (auto jid = parseBareJid(occupant->jid.value())) {
        context.setSenderJid(std::move(jid));
    }
}

// The room a private message is sent to (XEP-0045 §7.5): a message that is not of type groupchat
// to an occupant JID of a room that is joined or being joined.
MucRoomData *MucManagerPrivate::privateMessageRoom(const QXmppMessage &message)
{
    if (message.type() == QXmppMessage::GroupChat || message.type() == QXmppMessage::Error || jidResource(message.to()).isEmpty()) {
        return nullptr;
    }
    auto itr = activeRooms.find(jidBare(message.to()));
    return itr == activeRooms.end() ? nullptr : itr->second.get();
}

// The room a groupchat message is sent to, if it is joined or the presence joining it has been
// sent. The room processes the stanzas in order (RFC 6120 §10.1), so it accepts messages sent
// after the join presence if the join succeeds, and rejects them otherwise.
MucRoomData *MucManagerPrivate::sendingRoom(const QXmppMessage &message)
{
    using enum MucRoomState;
    if (message.type() != QXmppMessage::GroupChat) {
        return nullptr;
    }
    auto itr = activeRooms.find(jidBare(message.to()));
    if (itr == activeRooms.end()) {
        return nullptr;
    }
    switch (itr->second->state) {
    case JoiningOccupantPresences:
    case JoiningRoomHistory:
    case JoiningRoomInfo:
    case Joined:
        return itr->second.get();
    case NotJoined:
    case CheckingRequirements:
    case Creating:
        return nullptr;
    }
    return nullptr;
}

HookResult MucManagerPrivate::prepareMessage(Messages::OutgoingMessage &outgoing)
{
    auto &message = outgoing.message();
    if (sendingRoom(message)) {
        setReflectionIds(message);
    } else if (message.type() == QXmppMessage::GroupChat) {
        // A room being created is locked and rejects messages (XEP-0045 §17.2), a
        // rejoin waits for the connection. Nothing would wait for the error.
        if (auto itr = activeRooms.find(jidBare(message.to())); itr != activeRooms.end()) {
            outgoing.setError(QXmppError { u"The room has not been joined yet."_s, SendError::Cancelled });
        }
    } else if (auto *data = privateMessageRoom(message)) {
        // The room would reject it with <item-not-found/> (XEP-0045 §7.5).
        if (!sentJoinPresence(*data) || data->state == MucRoomState::Creating) {
            outgoing.setError(QXmppError { u"The room has not been joined yet."_s, SendError::Cancelled });
        } else if (!data->occupants.contains(jidResource(message.to()))) {
            outgoing.setError(QXmppError { u"There is no occupant with the nickname in the room."_s, SendError::Cancelled });
        } else if (!message.mucUserQuery()) {
            // XEP-0045 §7.5: "the sending client SHOULD add an <x/> element qualified by the
            // http://jabber.org/protocol/muc#user namespace"
            message.setMucUserQuery(Muc::UserQuery());
        }
    }
    return HookResult::Continue;
}

QXmppTask<void> MucManagerPrivate::resolveRecipients(Messages::OutgoingMessage &outgoing)
{
    // The SCE recipient of private messages is the room like for group chat messages
    // (XEP-0420 §3), so the room could turn encrypted group chat messages into private messages.
    // Encryption also requires the real JID, the message can be sent to it instead.
    if (privateMessageRoom(outgoing.message())) {
        outgoing.setError(QXmppError { u"Private messages in MUC rooms can not be encrypted, send the message to the real JID of the occupant instead"_s, SendError::EncryptionError });
        co_return;
    }

    auto *data = sendingRoom(outgoing.message());
    // recipients set by the sender are kept
    if (!data || outgoing.recipientJids() != QList<Jid> { data->jid }) {
        co_return;
    }
    if (data->state != MucRoomState::Joined) {
        // the anonymity and the occupants are known after the join
        const auto roomJid = data->roomJid;
        QXmppPromise<void> promise;
        auto task = promise.task();
        data->joinWaiters.push_back(std::move(promise));
        co_await task.withContext(q);

        auto itr = activeRooms.find(roomJid);
        if (itr == activeRooms.end() || itr->second->state != MucRoomState::Joined) {
            outgoing.setError(QXmppError { u"The room could not be joined"_s, SendError::Disconnected });
            co_return;
        }
        data = itr->second.get();
    }
    if (!data->isNonAnonymous.value()) {
        outgoing.setError(QXmppError { u"Messages to anonymous rooms can not be encrypted"_s, SendError::EncryptionError });
        co_return;
    }

    const auto roomJid = data->roomJid;
    // also the members who are offline (XEP-0384)
    if (auto result = co_await requestAffiliations(*data).withContext(q); std::holds_alternative<QXmppError>(result)) {
        outgoing.setError(QXmppError { u"Could not retrieve the members of the room: "_s + std::get<QXmppError>(result).description, SendError::EncryptionError });
        co_return;
    }

    // the room may have been left meanwhile
    auto itr = activeRooms.find(roomJid);
    if (itr == activeRooms.end() || itr->second->state != MucRoomState::Joined) {
        outgoing.setError(QXmppError { u"The room has been left"_s, SendError::Disconnected });
        co_return;
    }
    data = itr->second.get();

    const auto ownJid = ownBareJid(q->client());
    QList<Jid> recipients;
    QSet<Jid> added;
    auto add = [&](const QString &jidString) {
        const auto jid = parseBareJid(jidString);
        if (jid && jid != ownJid && !added.contains(*jid)) {
            added.insert(*jid);
            recipients.append(*jid);
        }
    };
    if (data->affiliations) {
        for (const auto &[jid, affiliation] : *data->affiliations) {
            if (isMemberAffiliation(affiliation)) {
                add(jid);
            }
        }
    }
    // the occupants, in open rooms they need no affiliation
    const auto self = data->self.value();
    for (const auto &[_, occupant] : data->occupants) {
        if (occupant != self) {
            add(occupant->jid.value());
        }
    }
    outgoing.recipientJids() = recipients;
}

// Whether the room is joined in the session of data, not left and joined again.
bool MucManagerPrivate::isJoined(const MucRoomData &data) const
{
    auto itr = activeRooms.find(data.roomJid);
    return itr != activeRooms.end() && itr->second.get() == &data && data.state == MucRoomState::Joined;
}

// Grants membership of a members-only room to the invitee, unless they are a member, admin or
// owner already.
QXmppTask<Result<>> MucManagerPrivate::grantMembership(std::shared_ptr<MucRoomData> data, QString inviteeJid, bool allowUnban)
{
    // The affiliation lists can not be retrieved by everyone, e.g. not by admins in
    // semi-anonymous rooms. Then membership is granted anyway.
    auto affiliationsResult = co_await requestAffiliations(*data).withContext(q);
    if (!isJoined(*data)) {
        co_return QXmppError { u"The room has been left"_s, SendError::Disconnected };
    }
    if (std::holds_alternative<Success>(affiliationsResult) && data->affiliations) {
        // the cache also contains outcasts and users whose affiliation has been removed
        if (auto itr = data->affiliations->find(inviteeJid); itr != data->affiliations->end() && isMemberAffiliation(itr->second)) {
            co_return Success();
        }
    }
    if (!data->canSetAffiliations.value()) {
        co_return QXmppError { u"Only admins and owners can grant membership of members-only rooms."_s };
    }
    if (!allowUnban) {
        const auto banned = co_await isBanned(data, inviteeJid).withContext(q);
        if (hasError(banned)) {
            co_return getError(banned);
        }
        if (getValue(banned)) {
            co_return inviteeBannedError();
        }
    }

    Muc::Item item;
    item.setJid(inviteeJid);
    item.setAffiliation(Muc::Affiliation::Member);
    auto result = co_await q->client()->sendIq(Iq::Set<MucAdminQuery> { .to = data->jid, .payload = MucAdminQuery { .items = { item } } }).withContext(q);
    if (auto *error = std::get_if<QXmppError>(&result)) {
        co_return QXmppError { u"Could not grant membership of the room: "_s + error->description, std::move(error->error) };
    }
    if (!isJoined(*data)) {
        co_return QXmppError { u"The room has been left"_s, SendError::Disconnected };
    }
    // the service does not need to notify about affiliation changes of users not in the room
    data->updateAffiliation(inviteeJid, Muc::Affiliation::Member);
    co_return Success();
}

// Whether a user is banned. If the user is not allowed to retrieve the outcasts, the invitee is
// treated as not banned.
QXmppTask<Result<bool>> MucManagerPrivate::isBanned(std::shared_ptr<MucRoomData> data, QString jid)
{
    Muc::Item query;
    query.setAffiliation(Muc::Affiliation::Outcast);
    auto outcasts = co_await q->client()->sendIq(Iq::Get<MucAdminQuery> { .to = data->jid, .payload = MucAdminQuery { .items = { query } } }).withContext(q);
    if (!isJoined(*data)) {
        co_return QXmppError { u"The room has been left"_s, SendError::Disconnected };
    }
    if (auto *error = std::get_if<QXmppError>(&outcasts)) {
        const auto stanzaError = error->value<QXmppStanza::Error>();
        if (stanzaError && (stanzaError->condition() == QXmppStanza::Error::Forbidden || stanzaError->condition() == QXmppStanza::Error::NotAllowed)) {
            co_return false;
        }
        co_return QXmppError { u"Could not check whether the invitee is banned: "_s + error->description, std::move(error->error) };
    }
    co_return std::ranges::any_of(std::get<MucAdminQuery>(outcasts).items, [&](const auto &item) { return jidBare(item.jid()) == jid; });
}

// Grants membership of members-only rooms, unbans invitees of open rooms.
QXmppTask<Result<>> MucManagerPrivate::admitInvitee(std::shared_ptr<MucRoomData> data, QString inviteeJid, bool allowUnban)
{
    if (data->isMembersOnly.value()) {
        co_return co_await grantMembership(data, inviteeJid, allowUnban).withContext(q);
    }
    if (!data->canSetAffiliations.value()) {
        co_return Success();
    }

    const auto banned = co_await isBanned(data, inviteeJid).withContext(q);
    if (hasError(banned)) {
        co_return getError(banned);
    }
    if (!getValue(banned)) {
        co_return Success();
    }
    if (!allowUnban) {
        co_return inviteeBannedError();
    }

    Muc::Item item;
    item.setJid(inviteeJid);
    item.setAffiliation(Muc::Affiliation::None);
    auto result = co_await q->client()->sendIq(Iq::Set<MucAdminQuery> { .to = data->jid, .payload = MucAdminQuery { .items = { item } } }).withContext(q);
    if (auto *error = std::get_if<QXmppError>(&result)) {
        co_return QXmppError { u"Could not unban the invitee: "_s + error->description, std::move(error->error) };
    }
    if (!isJoined(*data)) {
        co_return QXmppError { u"The room has been left"_s, SendError::Disconnected };
    }
    data->updateAffiliation(inviteeJid, Muc::Affiliation::None);
    co_return Success();
}

QXmppTask<Result<QXmppMessage>> MucManagerPrivate::sendDirectInvitation(const MucRoomData &data, const QString &to, Muc::DirectInvitation invitation, QXmppMessage message)
{
    invitation.setJid(data.roomJid);
    // a password entered for a room without one could be the one of another room
    const auto featuresKnown = !data.features.isEmpty();
    if (invitation.password().isEmpty() && (data.isPasswordProtected.value() || !featuresKnown)) {
        invitation.setPassword(data.joinOptions.password);
    }
    message.setTo(to);
    message.setType(QXmppMessage::Normal);
    message.setMucDirectInvitation(std::move(invitation));
    return sendInvitation(std::move(message));
}

QXmppTask<Result<QXmppMessage>> MucManagerPrivate::sendMediatedInvitation(const MucRoomData &data, Muc::Invite invite, QXmppMessage message)
{
    message.setTo(data.roomJid);
    message.setType(QXmppMessage::Normal);
    Muc::UserQuery userQuery;
    userQuery.setInvite(std::move(invite));
    message.setMucUserQuery(std::move(userQuery));
    return sendInvitation(std::move(message));
}

// The returned message can be stored, its IDs identify it in archives and carbons.
QXmppTask<Result<QXmppMessage>> MucManagerPrivate::sendInvitation(QXmppMessage message)
{
    setReflectionIds(message);
    auto result = co_await q->client()->send(QXmppMessage(message)).withContext(q);
    if (auto *error = std::get_if<QXmppError>(&result)) {
        co_return std::move(*error);
    }
    co_return message;
}

// Waits until the affiliation lists of the current session have been retrieved.
QXmppTask<Result<>> MucManagerPrivate::requestAffiliations(MucRoomData &data)
{
    if (data.affiliations) {
        return makeReadyTask<Result<>>(Success());
    }
    QXmppPromise<Result<>> promise;
    auto task = promise.task();
    data.affiliationWaiters.push_back(std::move(promise));
    if (data.affiliationWaiters.size() == 1) {
        fetchAffiliations(data.roomJid, data.sessionId);
    }
    data.updateMembers();
    return task;
}

QXmppTask<void> MucManagerPrivate::fetchAffiliations(QString roomJid, uint64_t sessionId)
{
    using Muc::Affiliation;
    auto query = [&](Affiliation affiliation) {
        Muc::Item item;
        item.setAffiliation(affiliation);
        return q->client()->sendIq(Iq::Get<MucAdminQuery> { .to = Jid::fromString(roomJid), .payload = MucAdminQuery { .items = { item } } });
    };
    // requested in parallel
    std::array requests { std::pair { Affiliation::Owner, query(Affiliation::Owner) },
                          std::pair { Affiliation::Admin, query(Affiliation::Admin) },
                          std::pair { Affiliation::Member, query(Affiliation::Member) } };

    std::unordered_map<QString, Affiliation> affiliations;
    std::optional<QXmppError> error;
    auto onlyForbidden = true;
    for (auto &[affiliation, request] : requests) {
        auto result = co_await request.withContext(q);
        if (auto *adminQuery = std::get_if<MucAdminQuery>(&result)) {
            for (const auto &item : adminQuery->items) {
                if (const auto jid = jidBare(item.jid()); !jid.isEmpty()) {
                    affiliations.emplace(jid, affiliation);
                }
            }
            continue;
        }
        auto requestError = std::get<QXmppError>(std::move(result));
        const auto stanzaError = requestError.value<QXmppStanza::Error>();
        onlyForbidden = onlyForbidden && stanzaError &&
            (stanzaError->condition() == QXmppStanza::Error::Forbidden || stanzaError->condition() == QXmppStanza::Error::NotAllowed);
        if (!error) {
            error = std::move(requestError);
        }
    }

    auto itr = activeRooms.find(roomJid);
    if (itr == activeRooms.end() || itr->second->sessionId != sessionId) {
        // the waiters have been finished when the session ended
        co_return;
    }
    // observers of the members may leave the room
    const auto room = itr->second;
    auto &data = *room;
    auto waiters = std::move(data.affiliationWaiters);
    data.affiliationWaiters.clear();
    // Occupants need no affiliation in open rooms, so they are encrypted for without the lists.
    // Lists that may not be retrieved are left out, the others are retrieved again on errors.
    const auto isOpen = !data.isMembersOnly.value();
    if (!error || (isOpen && onlyForbidden)) {
        for (auto &[jid, affiliation] : data.affiliationChanges) {
            affiliations[jid] = affiliation;
        }
        data.affiliations = std::move(affiliations);
        data.affiliationsComplete = !error;
    }
    data.affiliationChanges.clear();
    data.updateMembers();

    for (auto &waiter : waiters) {
        waiter.finish(error && !isOpen ? Result<>(*error) : Result<>(Success()));
    }
}

// Waits for the reflection of a message sent to a joined or joining room or an error.
QXmppTask<void> MucManagerPrivate::confirmDelivery(const Messages::OutgoingMessage &outgoing, std::optional<Result<Messages::Confirmation>> &confirmation)
{
    auto *data = sendingRoom(outgoing.message());
    const auto originId = outgoing.message().originId();
    const auto stanzaId = outgoing.message().id();
    // the room creates a new message for subject changes (XEP-0045 §8.1), see setSubject()
    if (!data || originId.isEmpty() || data->pendingMessages.contains(originId) || isSubjectChange(outgoing.message())) {
        co_return;
    }

    QXmppPromise<Result<Messages::Confirmation>> promise;
    auto reflected = promise.task();

    auto *timer = new QTimer();
    timer->setSingleShot(true);
    QObject::connect(timer, &QTimer::timeout, q, [this, roomJid = data->roomJid, originId]() {
        handleMessageTimeout(roomJid, originId);
    });
    data->pendingMessages.emplace(originId, PendingMessage { stanzaId, std::move(promise), std::unique_ptr<QTimer, DeleteLaterDeleter>(timer) });
    // while joining, the timer is started by finishJoin()
    if (data->state == MucRoomState::Joined) {
        timer->start(timeout);
    }

    // confirmation stays valid until this has finished; the room has processed the message
    confirmation = co_await reflected.withContext(q);
}

void MucManagerPrivate::handleMessageTimeout(const QString &roomJid, const QString &originId)
{
    auto itr = activeRooms.find(roomJid);
    if (itr == activeRooms.end()) {
        return;
    }

    auto pendingItr = itr->second->pendingMessages.find(originId);
    if (pendingItr == itr->second->pendingMessages.end()) {
        return;
    }

    pendingItr->second.promise.finish(QXmppError { u"Sending message timed out."_s, SendError::ConfirmationTimeout });
    itr->second->pendingMessages.erase(pendingItr);
}

//
// MucRoom
//

/*!
    Returns the room JID this handle refers to.
*/
QString Muc::Room::jid() const
{
    return m_data->roomJid;
}

/*!
    Returns the manager that owns this room's state, or \c nullptr if it has been destroyed.
*/
MucManager *Muc::Room::manager() const
{
    return m_data->manager;
}

/*!
    Returns the subject of the room, with the occupant who set it and when, as a bindable
    property.

    It is announced by the room while joining and on each change (\xep{0045}{Multi-User Chat}
    §8.1). Subjects of end-to-end encrypted messages are ignored, the room can not check them.

    \sa setSubject()
*/
QBindable<Muc::Subject> Muc::Room::subject() const
{
    return &std::as_const(m_data->subject);
}

/*!
    Returns the user's nickname in the room as a bindable property.

    Unlike self()->nickname(), this is also set while not joined: it holds the requested
    nickname during QXmpp::Muc::Room::join() and the last used one after leaving. Once joined,
    it contains the nickname confirmed by the service, which may differ from the requested one.
*/
QBindable<QString> Muc::Room::nickname() const
{
    return &std::as_const(m_data->nickname);
}

/*!
    Returns the state of the room as a bindable property, e.g. to tell a room that waits to be
    rejoined (see \l{QXmpp::MucManager#Rejoining rooms}{Rejoining rooms}) from one that has been
    left.

    \sa joined()
    \since QXmpp 1.18
*/
QBindable<Muc::RoomState> Muc::Room::state() const
{
    return &std::as_const(m_data->publicState);
}

/*!
    Returns whether the room is currently joined, i.e. state() is QXmpp::Muc::RoomState::Joined,
    as a bindable property.

    This becomes \c true when QXmpp::Muc::Room::join() resolves, or after
    QXmpp::MucManager::createRoom() once setRoomConfig() has unlocked the room. It becomes
    \c false when leaving the room, being removed from it or losing the connection. After a
    connection loss it becomes \c true again once the room has been rejoined.
*/
QBindable<bool> Muc::Room::joined() const
{
    return &std::as_const(m_data->joined);
}

/*!

    Returns a list of all occupants currently in the room.

    The list is a snapshot. The handles share the state of the occupants and keep it alive, so
    they can be stored.
*/
QList<Muc::Occupant> Muc::Room::occupants() const
{
    QList<Muc::Occupant> result;
    result.reserve(m_data->occupants.size());
    for (const auto &[id, pData] : m_data->occupants) {
        result.append(Muc::Occupant(pData));
    }
    return result;
}

/*!

    Returns a handle to the local user's own occupant entry, if joined.

    It is always set while joined() is \c true. Returns \c std::nullopt before the own presence has
    been received while joining, while waiting to rejoin the room and after leaving it.

    The own role and affiliation can be observed with role() and affiliation() of the room, also
    before joining it.

    The handle can be kept after leaving the room, it then contains the last known state. It stays
    valid when the room is rejoined automatically.
*/
std::optional<Muc::Occupant> Muc::Room::self() const
{
    if (auto sp = m_data->self.value()) {
        return Muc::Occupant(std::move(sp));
    }
    return std::nullopt;
}

/*!
    Returns the own role in the room, QXmpp::Muc::Role::None while not being in the room.

    \since QXmpp 1.18
*/
QBindable<Muc::Role> Muc::Room::role() const
{
    return &std::as_const(m_data->role);
}

/*!
    Returns the own affiliation with the room, QXmpp::Muc::Affiliation::None while not being in the
    room, because it is unknown then.

    \since QXmpp 1.18
*/
QBindable<Muc::Affiliation> Muc::Room::affiliation() const
{
    return &std::as_const(m_data->affiliation);
}

/*!
    Returns whether the local user can send groupchat messages.

    True when the user's role is Participant or Moderator.
    In unmoderated rooms the server assigns Participant by default.
*/
QBindable<bool> Muc::Room::canSendMessages() const
{
    return &std::as_const(m_data->canSendMessages);
}

/*!
    Returns whether the local user can change the room subject.

    True for Moderators, or for Participants when the room allows it
    (\c muc#roominfo_subjectmod or \c muc#roominfo_changesubject). Defaults to false until disco\#info arrives.
*/
QBindable<bool> Muc::Room::canChangeSubject() const
{
    return &std::as_const(m_data->canChangeSubject);
}

/*!
    Returns whether the local user can change other occupants' roles (XEP-0045 §8.2–8.5, §9.6–9.8).

    True when the user's role is Moderator. This covers role changes including kicking
    (setting role to None) and granting/revoking voice.
*/
QBindable<bool> Muc::Room::canSetRoles() const
{
    return &std::as_const(m_data->canSetRoles);
}

/*!
    Returns whether the local user can change affiliations (XEP-0045 §9).

    True when the user's affiliation is Admin or Owner. This covers banning,
    granting and revoking membership, and querying affiliation lists.
*/
QBindable<bool> Muc::Room::canSetAffiliations() const
{
    return &std::as_const(m_data->canSetAffiliations);
}

/*!
    Returns whether the local user can invite others to the room.

    Everyone can invite others to open rooms. Invitations to members-only rooms are only allowed
    for admins and owners, and for members if the room allows it
    (QXmpp::Muc::RoomInfo::canMembersInvite()). It is \c false while the room is not joined.

    invite() is allowed if this is \c true. In members-only rooms, sendDirectInvitation() grants
    membership itself, which requires canSetAffiliations(). Members that are allowed to invite
    others need to use sendMediatedInvitation(); the service then grants membership.

    See \l{QXmpp::MucManager#Invitations}{Invitations}.

    \since QXmpp 1.18
*/
QBindable<bool> Muc::Room::canInvite() const
{
    return &std::as_const(m_data->canInvite);
}

/*!
    Returns whether the local user can configure the room (XEP-0045 §10).

    True when the user's affiliation is Owner.
*/
QBindable<bool> Muc::Room::canConfigureRoom() const
{
    return &std::as_const(m_data->canConfigureRoom);
}

/*!
    Returns whether the local user can moderate (retract) messages in this room
    (\xep{0425}{Moderated Message Retraction}).

    True when the room advertises support for moderated retraction and the user's role is
    Moderator.
*/
QBindable<bool> Muc::Room::canModerateMessages() const
{
    return &std::as_const(m_data->canModerateMessages);
}

/*!

    Returns whether the room is non-anonymous (XEP-0045 §4.2).

    In a non-anonymous room, all occupants can see each other's real JIDs.
    In a semi-anonymous room (the default), only moderators can see real JIDs.

    Populated from the \c muc_nonanonymous disco feature on join and re-fetched
    on status code 104. Also updated immediately on status codes 100 (non-anonymous, when
    entering the room), 172 (now non-anonymous) and 173 (now semi-anonymous), without a
    round-trip.

    Defaults to \c false (semi-anonymous) until disco\#info arrives.

    \since QXmpp 1.16
*/
QBindable<bool> Muc::Room::isNonAnonymous() const
{
    return &std::as_const(m_data->isNonAnonymous);
}

/*!

    Returns whether the room is publicly listed (XEP-0045 §4.2).

    Public rooms (\c muc_public) appear in service discovery results.
    Hidden rooms (\c muc_hidden) do not.

    Populated from the \c muc_public disco feature on join and re-fetched
    on status code 104.

    Defaults to \c false until disco\#info arrives.

    \since QXmpp 1.16
*/
QBindable<bool> Muc::Room::isPublic() const
{
    return &std::as_const(m_data->isPublic);
}

/*!

    Returns whether the room is members-only (XEP-0045 §4.2).

    In a members-only room (\c muc_membersonly), users must be on the member
    list to enter. Open rooms (\c muc_open) allow any non-banned user to join.

    Populated from the \c muc_membersonly disco feature on join and re-fetched
    on status code 104.

    Defaults to \c false until disco\#info arrives.

    \since QXmpp 1.16
*/
QBindable<bool> Muc::Room::isMembersOnly() const
{
    return &std::as_const(m_data->isMembersOnly);
}

/*!

    Returns whether the room is moderated (XEP-0045 §4.2).

    In a moderated room (\c muc_moderated), only occupants with voice
    (role Participant or Moderator) can send messages. Visitors cannot.

    Populated from the \c muc_moderated disco feature on join and re-fetched
    on status code 104.

    Defaults to \c false until disco\#info arrives.

    \since QXmpp 1.16
*/
QBindable<bool> Muc::Room::isModerated() const
{
    return &std::as_const(m_data->isModerated);
}

/*!

    Returns whether the room is persistent (XEP-0045 §4.2).

    A persistent room (\c muc_persistent) is not destroyed when the last
    occupant exits. A temporary room (\c muc_temporary) is destroyed automatically.

    Populated from the \c muc_persistent disco feature on join and re-fetched
    on status code 104.

    Defaults to \c false until disco\#info arrives.

    \since QXmpp 1.16
*/
QBindable<bool> Muc::Room::isPersistent() const
{
    return &std::as_const(m_data->isPersistent);
}

/*!
    Returns whether the room provides an archive of its messages, which can be retrieved via
    \xep{0313}{Message Archive Management}, e.g. with QXmppMamManager::retrieve() and the room
    JID as archive.

    Populated from the \c urn:xmpp:mam:2 disco feature of the room on join and re-fetched on
    status code 104. Prosody and ejabberd only announce it if archiving is enabled for the room
    (QXmpp::Muc::RoomConfig::enableArchiving()). Other services announce it for all rooms if they
    support archives, so the archive of a room may also be empty.

    Defaults to \c false until disco\#info arrives.

    \since QXmpp 1.18
*/
QBindable<bool> Muc::Room::hasArchive() const
{
    return &std::as_const(m_data->hasArchive);
}

/*!

    Returns whether the room requires a password to enter (XEP-0045 §4.2).

    Password-protected rooms (\c muc_passwordprotected) require the correct
    password when joining (XEP-0045 §7.2.5).

    Populated from the \c muc_passwordprotected disco feature on join and
    re-fetched on status code 104.

    Defaults to \c false until disco\#info arrives.

    \since QXmpp 1.16
*/
QBindable<bool> Muc::Room::isPasswordProtected() const
{
    return &std::as_const(m_data->isPasswordProtected);
}

/*!
    Returns whether the discussion in the room is logged publicly (\xep{0045}{Multi-User Chat}
    §7.2.12).

    This is announced by the room when entering it (status code 170) and on changes (170 and 171).
    Users should be warned about it. It is not about archives for the occupants, see hasArchive().

    \since QXmpp 1.18
*/
QBindable<bool> Muc::Room::isLogged() const
{
    return &std::as_const(m_data->isLogged);
}

/*!
    Returns the full \c muc#roominfo data form from \xep{0045}{Multi-User Chat}.

    The form is fetched via \c disco\#info automatically on join and re-fetched whenever
    a status code 104 (room configuration changed) is received.
    It gives access to all available room info fields in one object, including fields
    not individually exposed (e.g. \c muc#roominfo_subject, \c muc#roominfo_occupants,
    \c muc#roominfo_avatarhash).

    Returns \c std::nullopt until the first \c disco\#info response has arrived or if
    the room's disco\#info does not include a \c muc#roominfo form.

    \sa description(), language(), contactJids()
    \since QXmpp 1.16
*/
QBindable<std::optional<Muc::RoomInfo>> Muc::Room::roomInfo() const
{
    return &std::as_const(m_data->roomInfo);
}

/*!

    Returns the current room configuration form from \xep{0045}{Multi-User Chat}.

    This is the last known configuration: it is set by requestRoomConfig(), when creating a room and
    while it is watched. It is only kept up to date while a watch of watchConfig() exists.

    Returns \c std::nullopt until the first response has arrived.

    \sa requestRoomConfig(), watchConfig()
    \since QXmpp 1.16
*/
QBindable<std::optional<Muc::RoomConfig>> Muc::Room::roomConfig() const
{
    return &std::as_const(m_data->roomConfig);
}

/*!
    Watches the configuration of the room.

    The configuration is retrieved now, or once the room is joined, and again whenever the room
    announces a change, as long as the returned watch or a copy of it exists. Only owners can
    retrieve it (see canConfigureRoom()). requestRoomConfig() reports errors.

    \sa requestRoomConfig()
    \since QXmpp 1.18
*/
Muc::RoomConfigWatch Muc::Room::watchConfig() const
{
    auto watch = m_data->configWatch.lock();
    if (!watch) {
        watch = std::make_shared<MucRoomWatchData>(m_data);
        m_data->configWatch = watch;
        // changes have not been tracked before
        if (m_data->state == MucRoomState::Joined && !m_data->fetchingRoomConfig) {
            m_data->manager->d->fetchRoomConfigSubscribed(m_data->roomJid);
        }
    }
    return Muc::RoomConfigWatch(std::move(watch));
}

/*!

    Returns the avatar hashes for the room from \xep{0045}{Multi-User Chat} \c muc#roominfo.

    The hashes are derived from the \c muc#roominfo_avatarhash field of the \c disco\#info
    response. They are automatically updated on join and whenever a status code 104
    (room configuration changed) is received.

    Returns an empty list until the first \c disco\#info response has arrived or if no avatar
    has been published.

    \sa avatar(), watchAvatar()
    \since QXmpp 1.16
*/
QBindable<QStringList> Muc::Room::avatarHashes() const
{
    return &std::as_const(m_data->avatarHashes);
}

/*!

    Returns the cached room avatar.

    This is the last known avatar. It is only retrieved and kept up to date while a watch of
    watchAvatar() exists.

    Returns \c std::nullopt until the first fetch completes, or if the room has no avatar or the
    MUC service does not support vcard-temp.

    \sa avatarHashes(), watchAvatar()
    \since QXmpp 1.16
*/
QBindable<std::optional<QXmpp::Muc::Avatar>> Muc::Room::avatar() const
{
    return &std::as_const(m_data->avatar);
}

/*!
    Watches the avatar of the room.

    The avatar is retrieved once the room info is available, and again whenever its hashes change,
    as long as the returned watch or a copy of it exists.

    \sa avatarHashes(), setAvatar()
    \since QXmpp 1.18
*/
Muc::AvatarWatch Muc::Room::watchAvatar() const
{
    auto watch = m_data->avatarWatch.lock();
    if (!watch) {
        watch = std::make_shared<MucRoomWatchData>(m_data);
        m_data->avatarWatch = watch;
        if (m_data->roomInfo.value() && !m_data->fetchingAvatar && m_data->avatarOutdated && !MucManagerPrivate::managerError(*m_data)) {
            m_data->manager->d->fetchAvatar(m_data->roomJid);
        }
    }
    return Muc::AvatarWatch(std::move(watch));
}

/*!

    Sets or removes the avatar of the room via vcard-temp.

    Pass \a newAvatar to publish a new avatar, or \c std::nullopt to remove the current one.

    Requires the MUC service to support "vcard-temp" and the local user to be an owner or other
    privileged entity of the room.

    \since QXmpp 1.16
*/
QXmppTask<QXmpp::Result<>> Muc::Room::setAvatar(std::optional<QXmpp::Muc::Avatar> newAvatar) const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    QXmppVCardIq vCardIq;
    vCardIq.setTo(m_data->roomJid);
    vCardIq.setFrom({});
    vCardIq.setType(QXmppIq::Set);
    if (newAvatar) {
        vCardIq.setPhotoType(newAvatar->contentType);
        vCardIq.setPhoto(newAvatar->data);
    }
    return m_data->manager->client()->sendGenericIq(std::move(vCardIq));
}

/*!
    Returns the natural-language name of the room.

    The name is populated from the \c conference identity of the \c disco\#info response
    (XEP-0045 §6.4). It is fetched automatically on join and re-fetched whenever a status code
    104 (room configuration changed) is received. It is set via QXmpp::Muc::RoomConfig::setName().
    Services may announce the localpart of the room JID if the room has no name.

    Returns an empty string until the \c disco\#info response has arrived.

    \since QXmpp 1.18
*/
QBindable<QString> Muc::Room::name() const
{
    return &std::as_const(m_data->name);
}

/*!

    The description is populated from the \c muc#roominfo_description field of the
    \c disco\#info response. It is fetched automatically on join and re-fetched whenever
    a status code 104 (room configuration changed) is received.

    Returns an empty string until the \c disco\#info response has arrived.

    \since QXmpp 1.16
*/
QBindable<QString> Muc::Room::description() const
{
    return &std::as_const(m_data->description);
}

/*!

    Returns the language of the room discussion from \xep{0045}{Multi-User Chat} \c muc#roominfo.

    The language tag is populated from the \c muc#roominfo_lang field of the
    \c disco\#info response, following BCP 47 (e.g. \c "en" or \c "de"). It is fetched
    automatically on join and re-fetched whenever a status code 104 is received.

    Returns an empty string until the \c disco\#info response has arrived.

    \since QXmpp 1.16
*/
QBindable<QString> Muc::Room::language() const
{
    return &std::as_const(m_data->language);
}

/*!

    Returns the list of admin contact JIDs for the room from \xep{0045}{Multi-User Chat} \c muc#roominfo.

    The JIDs are populated from the \c muc#roominfo_contactjid field of the
    \c disco\#info response. They represent real JIDs of people responsible for the
    room, which may differ from the room's current affiliations list. The list is fetched
    automatically on join and re-fetched whenever a status code 104 is received.

    Returns an empty list until the \c disco\#info response has arrived or if the
    room has no contact JIDs configured.

    \since QXmpp 1.16
*/
QBindable<QStringList> Muc::Room::contactJids() const
{
    return &std::as_const(m_data->contactJids);
}

/*!

    Returns a watch of the members, admins and owners of the room, including those who are not in
    the room.

    These are the users messages are encrypted for in addition to the occupants (\xep{0384}{OMEMO
    Encryption}).

    Retrieving the members needs three requests and can be a lot of data for large rooms.
    Therefore, it is only done while there is a watch: now, unless the members are already known,
    and each time the room is joined again. The watch should only be kept while the members are
    needed, e.g. while they are displayed. Without a watch, the members are only retrieved before
    the first encrypted message is sent after joining.

    Changes are applied as announced by the room. Services do not have to announce changes of users
    who are not in the room, these are then missing until the room is joined again.

    \code
    m_membersWatch = room.watchMembers();
    m_membersNotifier = m_membersWatch.members().addNotifier([this]() {
        updateMembers(m_membersWatch.members().value());
    });
    \endcode

    \sa requestAffiliationList()
    \since QXmpp 1.18
*/
Muc::MembersWatch Muc::Room::watchMembers() const
{
    auto watch = m_data->membersWatch.lock();
    if (!watch) {
        watch = std::make_shared<MucMembersWatchData>();
        watch->room = m_data;
        m_data->membersWatch = watch;
    }
    if (m_data->state == MucRoomState::Joined) {
        auto *d = m_data->manager->d.get();
        // retries after an error
        d->requestAffiliations(*m_data);
        m_data->updateMembers();
    }
    return Muc::MembersWatch(std::move(watch));
}

/*!
    \class QXmpp::Muc::RoomConfigWatch
    \inmodule QXmpp
    \inheaderfile QXmppMucManagerV2.h

    \brief Watch of the configuration of a \xep{0045}{Multi-User Chat} room.

    The configuration is retrieved and kept up to date while at least one watch of the room exists.
    Copies share the same data. Destroy all of them, or replace them by a default-constructed one,
    to stop watching.

    \warning THIS API IS NOT FINALIZED YET and may still change in incompatible ways
    before it is released.

    \sa QXmpp::Muc::Room::watchConfig()
    \since QXmpp 1.18
*/

/*! Constructs an empty watch that watches nothing. */
Muc::RoomConfigWatch::RoomConfigWatch() = default;

Muc::RoomConfigWatch::RoomConfigWatch(std::shared_ptr<MucRoomWatchData> data)
    : d(std::move(data))
{
}

/*! Returns the configuration, or \c std::nullopt if it is not known. */
QBindable<std::optional<Muc::RoomConfig>> Muc::RoomConfigWatch::config() const
{
    return d ? &std::as_const(d->room->roomConfig) : QBindable<std::optional<Muc::RoomConfig>>();
}

/*!
    \class QXmpp::Muc::AvatarWatch
    \inmodule QXmpp
    \inheaderfile QXmppMucManagerV2.h

    \brief Watch of the avatar of a \xep{0045}{Multi-User Chat} room.

    The avatar is retrieved and kept up to date while at least one watch of the room exists.
    Copies share the same data. Destroy all of them, or replace them by a default-constructed one,
    to stop watching.

    \warning THIS API IS NOT FINALIZED YET and may still change in incompatible ways
    before it is released.

    \sa QXmpp::Muc::Room::watchAvatar()
    \since QXmpp 1.18
*/

/*! Constructs an empty watch that watches nothing. */
Muc::AvatarWatch::AvatarWatch() = default;

Muc::AvatarWatch::AvatarWatch(std::shared_ptr<MucRoomWatchData> data)
    : d(std::move(data))
{
}

/*! Returns the avatar, or \c std::nullopt if it is not known. */
QBindable<std::optional<Muc::Avatar>> Muc::AvatarWatch::avatar() const
{
    return d ? &std::as_const(d->room->avatar) : QBindable<std::optional<Muc::Avatar>>();
}

/*!
    \class QXmpp::Muc::MembersWatch
    \inmodule QXmpp
    \inheaderfile QXmppMucManagerV2.h

    \brief Watch of the members, admins and owners of a \xep{0045}{Multi-User Chat} room.

    The members are retrieved and kept up to date while at least one watch of the room exists.
    Copies share the same data. Destroy all of them, or replace them by a default-constructed one,
    to stop watching.

    The observers of the bindables are only called while the watch exists, see
    \l{Reactive Properties}.

    \warning THIS API IS NOT FINALIZED YET and may still change in incompatible ways
    before it is released.

    \sa QXmpp::Muc::Room::watchMembers()
    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::Muc::MembersWatch::State

    State of the members.

    \value NotJoined The room is not joined, members() contains the last known members.
    \value Loading The members are being retrieved, members() contains the last known members.
    \value Loaded All members are known.
    \value Incomplete Some members are missing because the user may not retrieve all lists. This is
           only used for open rooms.
    \value Error The members could not be retrieved. This is retried by the next call of
           QXmpp::Muc::Room::watchMembers(), before sending an encrypted message and after
           rejoining.
*/

/*! Constructs an empty watch that watches nothing. */
Muc::MembersWatch::MembersWatch()
    : d(std::make_shared<MucMembersWatchData>())
{
}

Muc::MembersWatch::MembersWatch(std::shared_ptr<MucMembersWatchData> data)
    : d(std::move(data))
{
}

/*! Returns the state of the members. */
QBindable<Muc::MembersWatch::State> Muc::MembersWatch::state() const
{
    return &std::as_const(d->state);
}

/*! Returns the members, admins and owners, sorted by their JIDs. */
QBindable<QList<Muc::Member>> Muc::MembersWatch::members() const
{
    return &std::as_const(d->members);
}

/*!

    Changes the room subject to \a subject.

    Sends a groupchat message with only the subject, which is not end-to-end encrypted: the room
    must read it. The returned task finishes when the room announces the subject change by the
    own occupant (\xep{0045}{Multi-User Chat} §8.1), or with an error if the room rejects it or
    does not announce it in time. A subject that is already set is not sent again, rooms do not
    announce unchanged subjects. A running change is cancelled by a new one.

    \sa subject()
*/
QXmppTask<Result<>> Muc::Room::setSubject(const QString &subject) const
{
    if (m_data->state != MucRoomState::Joined) {
        return makeReadyTask<Result<>>(notJoinedError());
    }

    if (subject == m_data->subject.value().text) {
        return makeReadyTask<Result<>>(Success());
    }

    auto *d = m_data->manager->d.get();
    if (m_data->subjectPromise) {
        d->finishSubjectChange(*m_data, QXmppError { u"Superseded by a new subject change."_s });
    }

    QXmppMessage message;
    message.setId(QXmppUtils::generateStanzaUuid());
    message.setTo(m_data->roomJid);
    message.setType(QXmppMessage::GroupChat);
    message.setSubject(subject);

    QXmppPromise<Result<>> promise;
    auto task = promise.task();
    m_data->subjectPromise = std::move(promise);
    m_data->subjectMessageId = message.id();
    auto *timer = new QTimer();
    timer->setSingleShot(true);
    QObject::connect(timer, &QTimer::timeout, m_data->manager, [data = std::weak_ptr(m_data)]() {
        if (auto room = data.lock(); room && room->subjectPromise) {
            room->manager->d->finishSubjectChange(*room, QXmppError { u"Changing the subject timed out."_s, TimeoutError() });
        }
    });
    m_data->subjectTimer.reset(timer);
    timer->start(d->timeout);

    QXmppSendStanzaParams params;
    params.setForcedEncryption(QString());
    m_data->manager->client()->sendMessage(std::move(message), params).then(m_data->manager, [data = std::weak_ptr(m_data), id = m_data->subjectMessageId](Result<Messages::Sent> &&result) {
        auto room = data.lock();
        if (auto *error = std::get_if<QXmppError>(&result); error && room && room->subjectPromise && room->subjectMessageId == id) {
            room->manager->d->finishSubjectChange(*room, std::move(*error));
        }
    });
    return task;
}

/*!

    Changes the user's nickname in the room to \a nickname.

    Sends a presence to the new occupant JID. The returned task completes
    when the MUC service confirms the change (status code 303), or with an
    error if it is rejected.

    \sa nickname()
*/
QXmppTask<Result<>> Muc::Room::setNickname(const QString &nickname) const
{
    if (m_data->state != MucRoomState::Joined) {
        return makeReadyTask<Result<>>(notJoinedError());
    }
    auto normalizedNickname = normalizeNickname(m_data->jid, nickname);
    if (auto *error = std::get_if<QXmppError>(&normalizedNickname)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    const auto newNick = std::get<QString>(std::move(normalizedNickname));

    auto &data = *m_data;

    // Cancel any pending nickname change
    if (data.nickChangePromise) {
        auto oldPromise = std::move(*data.nickChangePromise);
        data.nickChangePromise.reset();
        data.nickChangeTimer.reset();
        oldPromise.finish(QXmppError { u"Superseded by a new nickname change request."_s });
    }

    QXmppPromise<Result<>> promise;
    auto task = promise.task();
    data.nickChangePromise = std::move(promise);

    auto p = data.ownPresence.value_or(QXmppPresence());
    p.setId(QXmppUtils::generateStanzaUuid());
    p.setTo(m_data->roomJid + u'/' + newNick);
    data.nickChangePresence = SentPresence::of(p);
    m_data->manager->client()->send(std::move(p));

    auto *timer = new QTimer();
    timer->setSingleShot(true);
    QObject::connect(timer, &QTimer::timeout, m_data->manager, [d = m_data->manager->d.get(), roomJid = m_data->roomJid]() {
        d->handleNickChangeTimeout(roomJid);
    });
    data.nickChangeTimer.reset(timer);
    timer->start(m_data->manager->d->timeout);

    // XEP-0410 §4.1: suppress self-ping on this room until the nick change completes.
    m_data->manager->d->rescheduleSelfPing();

    return task;
}

/*!

    Changes the user's \a presence in the room.

    The presence is addressed to the user's current occupant JID. The returned
    task completes when the presence has been sent to the server.

    An available presence is kept when changing the nickname and when the room is rejoined
    automatically, until the room is left.
*/
QXmppTask<Result<>> Muc::Room::setPresence(QXmppPresence presence) const
{
    if (m_data->state != MucRoomState::Joined) {
        return makeReadyTask<Result<>>(notJoinedError());
    }

    if (presence.type() == QXmppPresence::Available) {
        m_data->ownPresence = presence;
    }
    presence.setTo(m_data->roomJid + u'/' + m_data->nickname.value());
    return sendWithoutAck(m_data->manager->client(), std::move(presence));
}

/*!
    Joins the room with the given \a nickname, which must not be empty.

    Sends an initial presence to the room and waits for all occupant presences, the discussion
    history and the subject that the MUC service sends back. The returned task resolves once the
    subject and the room's service discovery info have been received, so the occupant list is
    already fully populated when the task finishes. The service discovery info tells whether the
    room supports occupant IDs (\xep{0421}{Occupant identifiers for semi-anonymous MUCs}).

    joined() is already \c true when the task resolves, so a notifier added afterwards does not
    report it. Use QBindable::subscribe() or read the value first, see \l{Reactive Properties}.

    This always starts a new join: it fails with QXmpp::Muc::Error::AlreadyJoined if the room is
    joined, and with QXmpp::Muc::Error::JoinInProgress if it is already being joined, rejoined after
    a connection loss (see \l{Rejoining rooms}) or created. Use waitForJoined() to wait for the end
    of that. To change the nickname in a joined room, use setNickname().

    \a options can contain limits for the history, the password and requirements the room must meet:

    \code
    QXmpp::Muc::JoinOptions options;
    options.requirements = { QXmpp::Muc::RoomRequirement::OccupantIds };
    room.join(nickname, options);
    \endcode

    The requirements are checked before entering the room, so joining takes one more round trip. If
    the room does not meet them, the task fails with a QXmppError containing a
    QXmpp::Muc::UnmetRequirementsError and other occupants do not notice it. If the features of the
    room can not be retrieved, the task fails with the error of the request, temporary errors are
    retried until the join times out.

    The requirements also apply when the room is rejoined, but not to changes of the room
    configuration while being in the room.

    If the service rejects the join, the task fails with its QXmppStanza::Error. The conditions
    have these meanings (\xep{0045}{Multi-User Chat} §7.2):
    \list
    \li \c not-authorized: a password is required or the password is wrong
    \li \c forbidden: the user is banned
    \li \c item-not-found: the room does not exist or is locked
    \li \c not-allowed: the room does not exist and the user may not create it
    \li \c not-acceptable: the reserved nickname must be used
    \li \c registration-required: the room is members-only and the user is not a member
    \li \c conflict: the nickname is in use or reserved
    \li \c service-unavailable: the maximum number of occupants has been reached
    \endlist
    Services that let everyone create rooms create a room that does not exist. It is cancelled
    and the task fails with QXmpp::Muc::Error::RoomNotFound. A timeout is reported as
    QXmpp::TimeoutError and a connection loss as QXmpp::SendError::Disconnected.

    \sa waitForJoined(), leave()
    \since QXmpp 1.18
*/
QXmppTask<Result<>> Muc::Room::join(const QString &nickname, const Muc::JoinOptions &options) const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    auto *d = m_data->manager->d.get();
    const auto roomJid = m_data->roomJid;

    auto normalizedNickname = normalizeNickname(m_data->jid, nickname);
    if (auto *error = std::get_if<QXmppError>(&normalizedNickname)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    if (d->activeRooms.contains(roomJid)) {
        if (m_data->state == MucRoomState::Joined) {
            return makeReadyTask<Result<>>(QXmppError { u"The room is already joined."_s, Muc::Error::AlreadyJoined });
        }
        return makeReadyTask<Result<>>(QXmppError { u"The room is already being joined or created."_s, Muc::Error::JoinInProgress });
    }

    // the cached state of the room carries over a leave/rejoin cycle
    auto roomData = d->createOrReviveRoom(m_data->jid);
    const auto &usedNickname = std::get<QString>(normalizedNickname);
    roomData->nickname = usedNickname;
    roomData->joinOptions = { usedNickname, options.history, options.password, options.requirements };
    roomData->lastMessageTime.reset();
    roomData->ownPresence.reset();

    QXmppPromise<Result<>> promise;
    auto task = promise.task();
    roomData->joinPromise = std::move(promise);
    d->startJoin(*roomData, options.history);

    return task;
}

/*!
    Waits until the room is joined, e.g. while it is being joined, rejoined after a connection loss
    (see \l{Rejoining rooms}) or created.

    Resolves immediately if the room is joined, and fails with QXmpp::Muc::Error::NotJoined if it is
    neither joined nor being joined. If joining fails, the task fails with the same error.

    \sa join(), state()
    \since QXmpp 1.18
*/
QXmppTask<Result<>> Muc::Room::waitForJoined() const
{
    if (MucManagerPrivate::managerError(*m_data) || !m_data->manager->d->activeRooms.contains(m_data->roomJid)) {
        return makeReadyTask<Result<>>(notJoinedError());
    }
    if (m_data->state == MucRoomState::Joined) {
        return makeReadyTask<Result<>>(Success());
    }
    QXmppPromise<Result<>> promise;
    auto task = promise.task();
    m_data->joinedWaiters.push_back(std::move(promise));
    return task;
}

/*!
    Requests the information of the room, e.g. to show a preview before joining it.

    Updates roomInfo(), name(), description(), isMembersOnly(), isPasswordProtected(),
    avatarHashes() and the other properties of the room. They are kept up to date automatically
    while the room is joined. The avatar can be retrieved with watchAvatar().

    Fails with the error of the service, e.g. \c item-not-found, or with
    QXmpp::Muc::Error::RoomNotFound if there is no room at this JID.

    \since QXmpp 1.18
*/
QXmppTask<Result<>> Muc::Room::requestRoomInfo() const
{
    // The handle may be a temporary that is gone when the coroutine resumes.
    auto data = m_data;
    if (auto error = MucManagerPrivate::managerError(*data)) {
        co_return std::move(*error);
    }
    auto *disco = data->manager->d->disco();
    if (!disco) {
        co_return QXmppError { u"QXmppDiscoveryManager is not registered."_s };
    }
    auto result = co_await disco->info(data->roomJid, {}, QXmppDiscoveryManager::CachePolicy::Strict).withContext(data->manager);
    if (hasError(result)) {
        co_return getError(std::move(result));
    }
    const auto &info = getValue(result);
    if (!isRoomInfo(data->roomJid, info)) {
        co_return QXmppError { u"There is no room at this JID."_s, Muc::Error::RoomNotFound };
    }
    // a running join requests the information itself
    if (data->state == MucRoomState::NotJoined || data->state == MucRoomState::Joined) {
        data->manager->d->updateRoomInfo(*data, info);
    }
    co_return Success();
}

/*!

    Leaves the room by sending an unavailable presence (XEP-0045 §7.14).

    The returned task completes when the server confirms the leave with a
    self-unavailable presence containing status code 110.
*/
QXmppTask<Result<>> Muc::Room::leave() const
{
    if (MucManagerPrivate::managerError(*m_data) || !m_data->manager->d->activeRooms.contains(m_data->roomJid)) {
        return makeReadyTask<Result<>>(notJoinedError());
    }

    auto &data = *m_data;
    if (data.leavePromise) {
        return makeReadyTask<Result<>>(QXmppError { u"Already leaving the room."_s });
    }
    if (!sentJoinPresence(data)) {
        // not in the room while waiting for its features or for the connection to rejoin it
        m_data->manager->d->deactivateRoom(m_data->roomJid);
        return makeReadyTask<Result<>>(Success());
    }

    QXmppPresence p;
    p.setId(QXmppUtils::generateStanzaUuid());
    p.setTo(m_data->roomJid + u'/' + data.nickname.value());
    p.setType(QXmppPresence::Unavailable);
    data.leavePresence = SentPresence::of(p);

    auto sendResult = m_data->manager->client()->send(std::move(p));
    // Check if send failed immediately
    if (sendResult.isFinished()) {
        if (std::holds_alternative<QXmppError>(sendResult.result())) {
            return makeReadyTask<Result<>>(std::get<QXmppError>(std::move(sendResult.result())));
        }
    }

    QXmppPromise<Result<>> promise;
    auto task = promise.task();
    data.leavePromise = std::move(promise);

    // Start timeout timer
    auto *timer = new QTimer();
    timer->setSingleShot(true);
    QObject::connect(timer, &QTimer::timeout, m_data->manager, [d = m_data->manager->d.get(), roomJid = m_data->roomJid]() {
        d->handleLeaveTimeout(roomJid);
    });
    data.leaveTimer.reset(timer);
    timer->start(m_data->manager->d->timeout);

    return task;
}

/*!

    Changes the \a role of a room \a occupant for the given \a reason (XEP-0045 §8.2–8.5, §9.6–9.8).

    Role changes are transient and apply only for the current session.
    The \a occupant must still be in the room. Roles are identified by
    the occupant's current nickname.
*/
QXmppTask<Result<>> Muc::Room::setRole(const Muc::Occupant &occupant, QXmpp::Muc::Role role, const QString &reason) const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    // someone else may use the nickname of an occupant who has left
    const auto nickname = occupant.m_data->nickname.value();
    if (auto itr = m_data->occupants.find(nickname); itr == m_data->occupants.end() || itr->second != occupant.m_data) {
        return makeReadyTask<Result<>>(QXmppError { u"The occupant is not in the room."_s, Muc::Error::OccupantNotPresent });
    }

    Muc::Item item;
    item.setNick(nickname);
    item.setRole(role);
    item.setReason(reason);

    return m_data->manager->client()->sendIq(Iq::Set<MucAdminQuery> { .to = m_data->jid, .payload = MucAdminQuery { .items = { item } } });
}

/*!

    Changes the roles of multiple room occupants in a single request (XEP-0045 §8.5),
    described by \a items.

    Each item must have its nick and role set, otherwise the task fails. Other attributes than the
    reason are not sent (§17.4). Role changes are transient and apply only for the current session.
*/
QXmppTask<Result<>> Muc::Room::setRoles(const QList<Muc::Item> &items) const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    auto roleItems = items;
    for (auto &item : roleItems) {
        if (item.nick().value_or(QString()).isEmpty() || !item.role()) {
            return makeReadyTask<Result<>>(QXmppError { u"All items need to have a nickname and a role."_s });
        }
        item.setJid({});
        item.setAffiliation({});
        item.setActor({});
    }
    return m_data->manager->client()->sendIq(Iq::Set<MucAdminQuery> { .to = m_data->jid, .payload = MucAdminQuery { .items = roleItems } });
}

/*!
    Retracts the message with \xep{0359}{stanza id} \a stanzaId from this room as a moderator,
    optionally providing a \a reason (\xep{0425}{Moderated Message Retraction}).

    Requires the Moderator role and room support; see canModerateMessages().
*/
QXmppTask<Result<>> Muc::Room::moderateMessage(const QString &stanzaId, const QString &reason) const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    return m_data->manager->client()->sendIq(Iq::Set<MucModerateQuery> { .to = m_data->jid, .payload = MucModerateQuery { .stanzaId = stanzaId, .reason = reason } });
}

/*!

    Changes the \a affiliation of a user by bare \a jid for the given \a reason (XEP-0045 §9).

    Affiliation changes are persistent. Only the bare JID of \a jid is used.
    The user does not need to be currently in the room.
*/
QXmppTask<Result<>> Muc::Room::setAffiliation(const QString &jid, QXmpp::Muc::Affiliation affiliation, const QString &reason) const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    const auto bareJid = jidBare(jid);
    if (bareJid.isEmpty()) {
        return makeReadyTask<Result<>>(QXmppError { u"Invalid JID '%1'"_s.arg(jid) });
    }

    Muc::Item item;
    item.setJid(bareJid);
    item.setAffiliation(affiliation);
    item.setReason(reason);

    return m_data->manager->client()->sendIq(Iq::Set<MucAdminQuery> { .to = m_data->jid, .payload = MucAdminQuery { .items = { item } } });
}

/*!

    Changes the affiliations of multiple users in a single request (XEP-0045 §9),
    described by \a items.

    Each item must have its jid and affiliation set, otherwise the task fails. Only the bare JIDs
    are used and roles are not sent (§17.4). Affiliation changes are persistent and the users do
    not need to be currently in the room.
*/
QXmppTask<Result<>> Muc::Room::setAffiliations(const QList<Muc::Item> &items) const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    auto affiliationItems = items;
    for (auto &item : affiliationItems) {
        item.setJid(jidBare(item.jid()));
        if (item.jid().isEmpty() || !item.affiliation()) {
            return makeReadyTask<Result<>>(QXmppError { u"All items need to have a valid JID and an affiliation."_s });
        }
        item.setRole({});
        item.setActor({});
    }
    return m_data->manager->client()->sendIq(Iq::Set<MucAdminQuery> { .to = m_data->jid, .payload = MucAdminQuery { .items = affiliationItems } });
}

/*!

    Requests the list of all users with a given \a affiliation (XEP-0045 §9.2, §9.5, §10.5, §10.8).

    Returns a snapshot of the affiliation list. There are no live updates;
    call this method again after making changes if you need a fresh list.

    Admins and owners are allowed to retrieve these lists. Depending on the configuration of the
    room, other occupants may retrieve the member list, too (§9.5).
*/
QXmppTask<Result<QList<Muc::Item>>> Muc::Room::requestAffiliationList(QXmpp::Muc::Affiliation affiliation) const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        co_return std::move(*error);
    }
    Muc::Item item;
    item.setAffiliation(affiliation);

    auto result = co_await m_data->manager->client()->sendIq(Iq::Get<MucAdminQuery> { .to = m_data->jid, .payload = MucAdminQuery { .items = { item } } }).withContext(m_data->manager);
    if (auto *q = std::get_if<MucAdminQuery>(&result)) {
        co_return std::move(q->items);
    }
    co_return std::get<QXmppError>(std::move(result));
}

/*!
    Requests the list of all occupants with a given \a role, e.g. the voice list
    (\xep{0045}{Multi-User Chat} §8.5) or the moderator list (§9.8).

    Only moderators can retrieve the voice list, and only admins and owners the moderator list. The
    roles of the current occupants are also available via occupants().

    \since QXmpp 1.18
*/
QXmppTask<Result<QList<Muc::Item>>> Muc::Room::requestRoleList(Muc::Role role) const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        co_return std::move(*error);
    }
    Muc::Item item;
    item.setRole(role);

    auto result = co_await m_data->manager->client()->sendIq(Iq::Get<MucAdminQuery> { .to = m_data->jid, .payload = MucAdminQuery { .items = { item } } }).withContext(m_data->manager);
    if (auto *q = std::get_if<MucAdminQuery>(&result)) {
        co_return std::move(q->items);
    }
    co_return std::get<QXmppError>(std::move(result));
}

/*!

    Queries the server for the user's reserved nickname in this room (XEP-0045 §7.12).

    Returns the reserved nickname, or an empty string if no nickname is reserved.
*/
QXmppTask<Result<QString>> Muc::Room::requestReservedNickname() const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        co_return std::move(*error);
    }
    // not via the discovery manager: it would cache the result while the room is joined, but the
    // room does not announce changes of the nickname
    auto result = co_await m_data->manager->client()->sendIq(Iq::Get<QXmppDiscoInfo> { .to = m_data->jid, .payload = QXmppDiscoInfo(u"x-roomuser-item"_s) }).withContext(m_data->manager);
    if (auto *info = std::get_if<QXmppDiscoInfo>(&result)) {
        for (const auto &identity : info->identities()) {
            if (identity.category() == u"conference") {
                co_return identity.name();
            }
        }
        co_return QString();
    }
    co_return std::get<QXmppError>(std::move(result));
}

/*!
    Requests whether the user is registered with this room and the registration form
    (\xep{0045}{Multi-User Chat} §7.10).

    Registering reserves a nickname, and may make the user a member of the room, depending on the
    service. This is also possible before joining the room.

    \sa submitRegistration(), removeRegistration(), requestReservedNickname()
    \since QXmpp 1.18
*/
QXmppTask<Result<Muc::Registration>> Muc::Room::requestRegistration() const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        co_return std::move(*error);
    }
    auto result = co_await m_data->manager->client()->sendIq(Iq::Get<MucRegisterQuery> { .to = m_data->jid }).withContext(m_data->manager);
    if (hasError(result)) {
        co_return getError(std::move(result));
    }
    auto &query = getValue(result);
    if (!query.form && !query.isRegistered) {
        co_return QXmppError { u"Server did not return a registration form."_s, Muc::Error::ProtocolViolation };
    }
    co_return Muc::Registration { .isRegistered = query.isRegistered, .form = std::move(query.form) };
}

/*!
    Submits a filled-in registration form to the room (\xep{0045}{Multi-User Chat} §7.10).

    The \a form should be the form returned by requestRegistration(), filled in by the user. Its
    type is set to QXmppDataForm::Submit.
*/
QXmppTask<Result<>> Muc::Room::submitRegistration(const QXmppDataForm &form) const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    auto submittedForm = form;
    submittedForm.setType(QXmppDataForm::Submit);
    return m_data->manager->client()->sendIq(Iq::Set<MucRegisterQuery> { .to = m_data->jid, .payload = MucRegisterQuery { .form = std::move(submittedForm) } });
}

/*!
    Removes the registration of the user with the room, so that the nickname is no longer reserved
    (\xep{0077}{In-Band Registration} §3.2).

    Depending on the service, this also ends the membership.

    \sa requestRegistration()
    \since QXmpp 1.18
*/
QXmppTask<Result<>> Muc::Room::removeRegistration() const
{
    if (auto error = MucManagerPrivate::managerError(*m_data)) {
        return makeReadyTask<Result<>>(std::move(*error));
    }
    return m_data->manager->client()->sendIq(Iq::Set<MucRegisterQuery> { .to = m_data->jid, .payload = MucRegisterQuery { .remove = true } });
}

/*!

    Requests voice in a moderated room as a visitor.

    Sends a \c muc#request data form to the room. The MUC service forwards an
    approval form to all moderators, who can then call approveVoiceRequest()
    or denyVoiceRequest().

    The returned task finishes when the message has been sent. It fails if the room is not joined.

    \since QXmpp 1.16
*/
QXmppTask<Result<>> Muc::Room::requestVoice() const
{
    if (m_data->state != MucRoomState::Joined) {
        return makeReadyTask<Result<>>(notJoinedError());
    }

    QXmppMessage message;
    message.setTo(m_data->roomJid);
    message.setType(QXmppMessage::Normal);
    message.setMucVoiceRequest(Muc::VoiceRequest {});
    return sendWithoutAck(m_data->manager->client(), std::move(message));
}

/*!
    Approves a voice \a request of a visitor as a moderator, the visitor becomes a participant.

    The returned task finishes when the message has been sent. It fails if the room is not joined.

    \since QXmpp 1.18
*/
QXmppTask<Result<>> Muc::Room::approveVoiceRequest(const Muc::VoiceRequest &request) const
{
    return answerVoiceRequest(request, true);
}

/*!
    Denies a voice \a request of a visitor as a moderator.

    The returned task finishes when the message has been sent. It fails if the room is not joined.

    \since QXmpp 1.18
*/
QXmppTask<Result<>> Muc::Room::denyVoiceRequest(const Muc::VoiceRequest &request) const
{
    return answerVoiceRequest(request, false);
}

// Sends the form of the request back to the room.
QXmppTask<Result<>> Muc::Room::answerVoiceRequest(const Muc::VoiceRequest &request, bool allow) const
{
    if (m_data->state != MucRoomState::Joined) {
        return makeReadyTask<Result<>>(notJoinedError());
    }

    auto response = request;
    response.setRequestAllow(allow);

    QXmppMessage message;
    message.setTo(m_data->roomJid);
    message.setType(QXmppMessage::Normal);
    message.setMucVoiceRequest(std::move(response));
    return sendWithoutAck(m_data->manager->client(), std::move(message));
}

/*!
    Invites \a jid to this room, optionally with \a options like a human-readable reason.

    The kind of invitation is selected like this, so that the invitee can enter the room:
    \list
    \li In open rooms, a direct invitation (\xep{0249}{Direct MUC Invitations}) is sent.
    \li In members-only rooms, admins and owners grant membership to the invitee first and
        send a direct invitation, like sendDirectInvitation().
    \li Members that are allowed to invite others to members-only rooms can not grant membership
        themselves. They send a mediated invitation (\xep{0045}{Multi-User Chat} §7.8.2), for
        which services grant membership, and a direct invitation, because some clients ignore
        mediated invitations. Clients should show only one of them.
    \li If the room is password-protected, but no password has been used for joining, only a
        mediated invitation is sent. The room adds the password.
    \endlist

    If admins or owners invite a banned user, the task fails with
    QXmpp::Muc::Error::InviteeBanned, unless QXmpp::Muc::InviteOptions::allowUnban is set. Then the
    ban is removed first. Others can not see bans, their invitations are sent, but the invitee can
    not enter the room.

    The optional \a message is used for the direct invitation like with sendDirectInvitation().
    If only a mediated invitation is sent, only its ID and origin ID are used, because the room
    creates a new message for the invitee.

    The task returns the direct invitation, or the mediated invitation if only that has been
    sent. They can be distinguished via QXmppMessage::mucDirectInvitation(). The task fails if
    canInvite() is \c false or the invitation could not be sent.

    \sa canInvite(), sendDirectInvitation(), sendMediatedInvitation()
    \since QXmpp 1.18
*/
QXmppTask<Result<QXmppMessage>> Muc::Room::invite(QString jid, Muc::InviteOptions options, QXmppMessage message) const
{
    // The handle may be a temporary that is gone when the coroutine resumes.
    auto data = m_data;
    if (data->state != MucRoomState::Joined) {
        co_return notJoinedError();
    }
    auto *d = data->manager->d.get();
    if (!data->canInvite.value()) {
        co_return QXmppError { u"Not allowed to invite others to the room."_s };
    }
    const auto inviteeJid = jidBare(jid);
    if (inviteeJid.isEmpty()) {
        co_return QXmppError { u"Invalid JID of the invitee."_s };
    }

    const auto membersOnly = data->isMembersOnly.value();
    const auto grantsMembership = membersOnly && data->canSetAffiliations.value();
    const auto passwordUnknown = data->isPasswordProtected.value() && data->joinOptions.password.isEmpty();
    // the room grants membership and adds the password
    const auto sendsMediated = (membersOnly && !grantsMembership) || passwordUnknown;

    if (data->canSetAffiliations.value()) {
        if (auto result = co_await d->admitInvitee(data, inviteeJid, options.allowUnban); hasError(result)) {
            co_return getError(std::move(result));
        }
    }

    // both are sent before waiting for the acknowledgements
    std::optional<QXmppTask<Result<QXmppMessage>>> mediated;
    if (sendsMediated) {
        Muc::Invite invite;
        invite.setTo(inviteeJid);
        invite.setReason(options.reason);
        invite.setIsContinue(options.isContinuation);
        invite.setThread(options.thread);
        // only the IDs, the room creates a new message for the invitee
        QXmppMessage mediatedMessage;
        if (passwordUnknown) {
            mediatedMessage.setId(message.id());
            mediatedMessage.setOriginId(message.originId());
        }
        mediated = d->sendMediatedInvitation(*data, std::move(invite), std::move(mediatedMessage));
    }
    std::optional<QXmppTask<Result<QXmppMessage>>> direct;
    if (!passwordUnknown) {
        Muc::DirectInvitation invitation;
        invitation.setReason(options.reason);
        invitation.setIsContinue(options.isContinuation);
        if (options.isContinuation) {
            invitation.setThread(options.thread);
        }
        direct = d->sendDirectInvitation(*data, jid, std::move(invitation), std::move(message));
    }

    if (mediated) {
        auto result = co_await std::move(*mediated);
        if (hasError(result) || !direct) {
            co_return result;
        }
    }
    co_return co_await std::move(*direct);
}

/*!
    Sends a direct invitation (\xep{0249}{Direct MUC Invitations}) to this room to \a to.

    Direct invitations are sent to the invitee directly, not via the room. The room JID and, if
    the room is password-protected and no password is set in \a invitation, the password used to
    join the room are filled in. Further fields
    like the reason can be set in \a invitation. The optional \a message can be used to set
    custom extensions on the message stanza; its \c to, \c type and invitation are overwritten.

    The room must be joined. In members-only rooms, the invitee is granted membership before the
    invitation is sent, unless they are a member, admin or owner already, so that they can enter
    the room. This requires canSetAffiliations(). The task fails if membership can not be granted.

    If canSetAffiliations() is \c true and the invitee is banned, the task fails with
    QXmpp::Muc::Error::InviteeBanned. invite() can also remove the ban.

    The task returns the sent message. The ID and origin ID of the message are generated if not
    set in \a message. invite() selects the kind of invitation automatically.

    \sa canInvite(), sendMediatedInvitation()
    \since QXmpp 1.18
*/
QXmppTask<Result<QXmppMessage>> Muc::Room::sendDirectInvitation(QString to, Muc::DirectInvitation invitation, QXmppMessage message) const
{
    // The handle may be a temporary that is gone when the coroutine resumes.
    auto data = m_data;
    if (data->state != MucRoomState::Joined) {
        co_return notJoinedError();
    }
    auto *d = data->manager->d.get();

    if (data->isMembersOnly.value() || data->canSetAffiliations.value()) {
        const auto inviteeJid = jidBare(to);
        if (inviteeJid.isEmpty()) {
            co_return QXmppError { u"Invalid JID of the invitee."_s };
        }
        if (auto result = co_await d->admitInvitee(data, inviteeJid, false); hasError(result)) {
            co_return getError(std::move(result));
        }
    }
    co_return co_await d->sendDirectInvitation(*data, to, std::move(invitation), std::move(message));
}

/*!
    Sends the mediated \a invite (\xep{0045}{Multi-User Chat} §7.8.2) via this room.

    The room must be joined. The room forwards the invitation to the invitee set via
    QXmpp::Muc::Invite::setTo() and adds the password of password-protected rooms. In members-only
    rooms, services commonly grant membership to the invitee if the inviting user is allowed to
    invite others. Some clients ignore mediated invitations, e.g. because the room could fake
    the inviting user.

    The optional \a message can be used to set custom extensions on the message stanza; its
    \c to, \c type and \c muc#user element are overwritten. The task returns the sent message.
    Its ID and origin ID are generated if not set in \a message. invite() selects the kind of
    invitation automatically.

    \sa canInvite(), sendDirectInvitation()
    \since QXmpp 1.18
*/
QXmppTask<Result<QXmppMessage>> Muc::Room::sendMediatedInvitation(QXmpp::Muc::Invite invite, QXmppMessage message) const
{
    if (m_data->state != MucRoomState::Joined) {
        return makeReadyTask<Result<QXmppMessage>>(notJoinedError());
    }
    return m_data->manager->d->sendMediatedInvitation(*m_data, std::move(invite), std::move(message));
}

/*!

    Requests the current room configuration form from the server.

    Valid in both the \c Creating and \c Joined states. Returns a
    QXmpp::Muc::RoomConfig that can be edited and submitted via setRoomConfig().
    Also updates the roomConfig() bindable on success.

    While the configuration is watched (see watchConfig()) or the room is being created, the
    already received configuration is returned without a request.

    \sa setRoomConfig(), roomConfig(), watchConfig()
    \since QXmpp 1.16
*/
QXmppTask<Result<Muc::RoomConfig>> Muc::Room::requestRoomConfig() const
{
    // The handle may be a temporary that is gone when the coroutine resumes.
    auto data = m_data;
    using enum MucRoomState;
    if (data->state != Creating && data->state != Joined) {
        co_return QXmppError { u"Room is not in Creating or Joined state."_s, Muc::Error::NotJoined };
    }

    // Without a watch, the cached configuration may be outdated.
    if (data->state == Creating || !data->configWatch.expired()) {
        // the result of a running request is newer than the cached configuration
        if (data->fetchingRoomConfig) {
            QXmppPromise<Result<Muc::RoomConfig>> p;
            auto task = p.task();
            data->roomConfigWaiters.push_back(std::move(p));
            co_return co_await std::move(task);
        }
        if (const auto &cached = data->roomConfig.value()) {
            co_return *cached;
        }
    }

    auto result = co_await data->manager->client()->sendIq(Iq::Get<MucOwnerQuery> { .to = data->jid }).withContext(data->manager);
    if (auto *e = std::get_if<QXmppError>(&result)) {
        co_return std::move(*e);
    }
    auto &oq = std::get<MucOwnerQuery>(result);
    auto config = oq.form ? Muc::RoomConfig::fromDataForm(*oq.form) : std::nullopt;
    if (!config) {
        co_return QXmppError { u"Server returned an invalid or missing muc#roomconfig form."_s, Muc::Error::ProtocolViolation };
    }
    data->roomConfig = config;
    data->updatePassword(*config);
    co_return std::move(*config);
}

/*!

    Submits the room \a config to the server.

    In the \c Creating state (after QXmpp::MucManager::createRoom()) this unlocks the room and
    transitions it to the \c Joined state. The task then resolves once the room's service discovery
    info has been received, like QXmpp::Muc::Room::join(), and joined() is \c true. In the \c
    Joined state this updates an existing room's configuration.

    Fields the service does not offer are left out. If \a config has not been received from the
    service, the current configuration form is requested first, unless the configuration is watched
    (see watchConfig()) or the room is being created.

    \since QXmpp 1.16
*/
QXmppTask<Result<>> Muc::Room::setRoomConfig(const Muc::RoomConfig &config) const
{
    // The handle may be a temporary that is gone when the coroutine resumes.
    auto data = m_data;
    using enum MucRoomState;
    if (data->state != Creating && data->state != Joined) {
        co_return QXmppError { u"Room is not in Creating or Joined state."_s, Muc::Error::NotJoined };
    }

    // config may be gone when the coroutine resumes
    auto submittedConfig = config;
    const bool wasCreating = (data->state == Creating);
    const auto sessionId = data->sessionId;

    // configurations not received from the service get its offered fields
    if (!submittedConfig.hasOfferedFields()) {
        // The values of required fields are submitted, too. They must be up to date.
        auto formResult = co_await requestRoomConfig().withContext(data->manager);
        if (data->sessionId != sessionId) {
            co_return QXmppError { u"The room has been left"_s, SendError::Disconnected };
        }
        // without a usable form, the configuration is submitted as it is
        if (auto *error = std::get_if<QXmppError>(&formResult); error && error->value<Muc::Error>() != Muc::Error::ProtocolViolation) {
            co_return std::move(*error);
        }
        if (auto *serviceConfig = std::get_if<Muc::RoomConfig>(&formResult)) {
            submittedConfig.setOfferedFields(*serviceConfig);
        }
    }

    auto form = submittedConfig.toDataForm();
    form.setType(QXmppDataForm::Submit);

    auto result = co_await data->manager->client()->sendIq(Iq::Set<MucOwnerQuery> { .to = data->jid, .payload = MucOwnerQuery { .form = std::move(form) } }).withContext(data->manager);
    if (std::holds_alternative<Success>(result)) {
        data->updatePassword(submittedConfig);
    }
    // Re-check the state: a disconnect during the await may have deactivated the room
    // (state reset to NotJoined), in which case we must not stomp it back to Joined.
    if (std::holds_alternative<Success>(result) && wasCreating && data->state == Creating && data->sessionId == sessionId) {
        // The room is unlocked. Like with join(), it is joined once the disco#info result
        // tells whether the occupant IDs received so far are valid.
        QXmppPromise<Result<>> promise;
        auto joinTask = promise.task();
        data->joinPromise = std::move(promise);
        data->state = JoiningRoomInfo;
        data->publicState = Muc::RoomState::Joining;
        data->manager->d->fetchRoomInfo(data->roomJid);

        auto joinResult = co_await std::move(joinTask);
        if (auto *error = std::get_if<QXmppError>(&joinResult)) {
            co_return std::move(*error);
        }
    }
    co_return result;
}

/*!

    Cancels room creation and destroys the locked room on the server.

    Only valid in the \c Creating state (i.e. after QXmpp::MucManager::createRoom() has resolved
    but before setRoomConfig() has been called). Sending the cancel form
    instructs the server to destroy the still-locked room.

    QXmpp::MucManager::removedFromRoom() is not emitted for the room.

    \since QXmpp 1.16
*/
QXmppTask<Result<>> Muc::Room::cancelRoomCreation() const
{
    // The handle may be a temporary that is gone when the coroutine resumes.
    auto data = m_data;
    if (data->state != MucRoomState::Creating) {
        co_return QXmppError { u"Room is not in Creating state."_s };
    }

    QXmppDataForm cancelForm;
    cancelForm.setType(QXmppDataForm::Cancel);

    // the service may send the destroy presence before the result
    data->destroying = true;
    const auto sessionId = data->sessionId;
    auto result = co_await data->manager->client()->sendIq(Iq::Set<MucOwnerQuery> { .to = data->jid, .payload = MucOwnerQuery { .form = std::move(cancelForm) } }).withContext(data->manager);
    if (data->sessionId == sessionId) {
        data->destroying = false;
    }
    // Only tear down if still the creating session — a disconnect during the await may
    // have already deactivated (and a subsequent rejoin revived) the room.
    if (std::holds_alternative<Success>(result) && data->state == MucRoomState::Creating && data->sessionId == sessionId) {
        data->manager->d->deactivateRoom(data->roomJid);
        data->manager->d->rescheduleSelfPing();
        DiscoInfoTracking::invalidate(data->manager->client(), data->roomJid);
    }
    co_return result;
}

/*!

    Destroys the MUC room on the server.

    Only valid in the \c Joined state. Sends a destroy IQ to the MUC service.
    The occupants are told the reason and the alternate room with its password in \a destroy, if
    set.

    QXmpp::MucManager::removedFromRoom() is not emitted for the room.

    \since QXmpp 1.16
*/
QXmppTask<Result<>> Muc::Room::destroyRoom(Muc::Destroy destroy) const
{
    // The handle may be a temporary that is gone when the coroutine resumes.
    auto data = m_data;
    if (data->state != MucRoomState::Joined) {
        co_return notJoinedError();
    }

    data->destroying = true;
    const auto sessionId = data->sessionId;
    auto result = co_await data->manager->client()->sendIq(Iq::Set<MucOwnerQuery> { .to = data->jid, .payload = MucOwnerQuery { .destroy = MucOwnerDestroy { .alternateJid = destroy.alternateRoom(), .password = destroy.password(), .reason = destroy.reason() } } }).withContext(data->manager);
    if (data->sessionId == sessionId) {
        data->destroying = false;
    }
    // Only tear down if still joined in the same session: a disconnect during the await may have
    // already deactivated (and a subsequent rejoin revived) the room.
    if (std::holds_alternative<Success>(result)) {
        // the room may already have been left because of the destroy presence
        if (data->state == MucRoomState::Joined && data->sessionId == sessionId) {
            data->manager->d->deactivateRoom(data->roomJid);
            data->manager->d->rescheduleSelfPing();
        }
        DiscoInfoTracking::invalidate(data->manager->client(), data->roomJid);
    }
    co_return result;
}

QBindable<QString> Muc::Occupant::nickname() const
{
    return &std::as_const(m_data->nickname);
}

QBindable<QString> Muc::Occupant::jid() const
{
    return &std::as_const(m_data->jid);
}

QBindable<Muc::Role> Muc::Occupant::role() const
{
    return &std::as_const(m_data->role);
}

QBindable<Muc::Affiliation> Muc::Occupant::affiliation() const
{
    return &std::as_const(m_data->affiliation);
}

QBindable<QXmppPresence> Muc::Occupant::presence() const
{
    return &std::as_const(m_data->presence);
}

QString Muc::Occupant::occupantId() const
{
    return m_data->occupantId;
}

QXmpp::Jid Muc::Occupant::occupantJid() const
{
    // always valid: presences with malformed addresses are ignored
    return Jid::fromString(m_data->presence.value().from()).value();
}
