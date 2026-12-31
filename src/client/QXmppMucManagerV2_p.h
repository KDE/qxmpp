// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPMUCMANAGERV2_P_H
#define QXMPPMUCMANAGERV2_P_H

#include "QXmppClient.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppMessageContext.h"
#include "QXmppMessages.h"
#include "QXmppMucData.h"
#include "QXmppMucData_p.h"
#include "QXmppMucManagerV2.h"
#include "QXmppTask.h"

#include <chrono>
#include <memory>
#include <optional>
#include <unordered_map>

#include <QTimer>

namespace QXmpp::Private {
struct MucOccupantChanges;
struct MucRejoinState;
struct MucRoomData;

constexpr auto MucJoinTimeout = std::chrono::seconds(30);
// the discussion history is complete after this time without messages, if the room sends no
// subject (XEP-0045 §7.2.15)
constexpr auto MucHistoryIdleTimeout = std::chrono::seconds(10);
// for temporary errors of the disco#info request if there are requirements
constexpr auto MucRoomInfoRetryInterval = std::chrono::seconds(5);
// how much earlier the history of a rejoin starts, the time of live messages is the local time
constexpr auto MucRejoinClockTolerance = std::chrono::minutes(2);
constexpr auto MucSelfPingDefaultThreshold = std::chrono::minutes(5);
constexpr int MucSelfPingMaxRetries = 4;
// a self-ping without response is inconclusive after this time (XEP-0410 §3.2)
constexpr auto MucSelfPingTimeout = std::chrono::seconds(60);
// a joined room removing us because of a technical problem is only rejoined once in this interval
constexpr auto MucTechnicalRemovalRejoinInterval = std::chrono::minutes(1);

struct MucManagerPrivate {
    QXmpp::MucManager *q = nullptr;
    std::unordered_map<QString, std::shared_ptr<QXmpp::Private::MucRoomData>> activeRooms;
    std::unordered_map<QString, std::weak_ptr<QXmpp::Private::MucRoomData>> inactiveRooms;
    std::chrono::milliseconds timeout { QXmpp::Private::MucJoinTimeout };
    std::chrono::milliseconds historyIdleTimeout { QXmpp::Private::MucHistoryIdleTimeout };

    std::chrono::milliseconds roomInfoRetryInterval { QXmpp::Private::MucRoomInfoRetryInterval };

    // MUC service discovery
    QXmppDiscoServicesWatch servicesWatch;
    QProperty<QList<QXmppDiscoService>> mucServiceInfos;
    QProperty<QStringList> mucServices;
    QProperty<bool> mucServicesLoaded { false };

    // XEP-0410: MUC Self-Ping — manager-wide scheduler state
    QTimer selfPingTimer;
    std::chrono::milliseconds selfPingSilenceThreshold { QXmpp::Private::MucSelfPingDefaultThreshold };
    std::chrono::milliseconds selfPingTimeout { QXmpp::Private::MucSelfPingTimeout };

    MucManagerPrivate(QXmpp::MucManager *manager);

    void handleInvitation(const QXmppMessage &message);
    QXmppDiscoveryManager *disco();
    static std::optional<QXmppError> managerError(const QXmpp::Private::MucRoomData &data);

    // Room lifetime — see the big header comment on activeRooms/inactiveRooms above.
    std::shared_ptr<QXmpp::Private::MucRoomData> lookupRoom(const QString &jid);
    std::shared_ptr<QXmpp::Private::MucRoomData> createOrReviveRoom(const QXmpp::Jid &roomJid);
    void deactivateRoom(const QString &jid);
    void handleConnectionLost();
    void suspendRoom(QXmpp::Private::MucRoomData &data);
    void suspendAllRooms();
    void rejoinRooms();
    void startRejoin(QXmpp::Private::MucRoomData &data);
    void startJoin(QXmpp::Private::MucRoomData &data, const std::optional<QXmpp::Muc::HistoryOptions> &history);
    QXmpp::Private::MucOccupantChanges finishRejoin(QXmpp::Private::MucRoomData &data, QXmpp::Private::MucRejoinState &&rejoin);
    void deactivateAllRooms(const QXmppError &error);
    void pruneInactiveRooms();

    // MUC Core
    void fetchRoomInfo(const QString &roomJid);
    void finishJoin(const QString &roomJid, QXmpp::Private::MucRoomData &data);
    void fetchAvatar(const QString &roomJid);
    QXmppTask<QXmpp::Result<QXmpp::Private::MucOwnerQuery>> sendOwnerFormRequest(const QString &roomJid);
    void fetchConfigForm(const QString &roomJid);
    void fetchRoomConfigSubscribed(const QString &roomJid);
    void handlePresence(const QXmppPresence &);
    void handleRoomPresence(const QString &roomJid, QXmpp::Private::MucRoomData &data, QXmppPresence);
    void handleSelfUnavailable(const QString &roomJid, QXmpp::Private::MucRoomData &data, const QXmppPresence &presence);
    void sendLeavePresence(const QString &roomJid, const QString &nickname);
    void throwRoomError(const QString &roomJid, QXmppError &&error, std::optional<QXmpp::Muc::LeaveReason> rejoinReason = {});
    void sendJoinPresence(QXmpp::Private::MucRoomData &data);
    void startJoinTimer(QXmpp::Private::MucRoomData &data);
    QXmpp::Result<QXmpp::Muc::Room> checkRequirements(const std::shared_ptr<QXmpp::Private::MucRoomData> &data, const QList<QXmpp::Muc::RoomRequirement> &requirements);
    QXmppTask<QXmpp::Result<QXmpp::Muc::Room>> checkRequirements(QXmppTask<QXmpp::Result<QXmpp::Muc::Room>> join, std::shared_ptr<QXmpp::Private::MucRoomData> data, QList<QXmpp::Muc::RoomRequirement> requirements);
    void handleJoinTimeout(const QString &roomJid);
    void handleHistoryIdleTimeout(const QString &roomJid);
    void finishRoomHistory(const QString &roomJid, QXmpp::Private::MucRoomData &data);
    void finishSubjectChange(QXmpp::Private::MucRoomData &data, QXmpp::Result<> &&result);
    void handleLeaveTimeout(const QString &roomJid);
    void handleNickChangeTimeout(const QString &roomJid);
    void handleMessageTimeout(const QString &roomJid, const QString &originId);
    QXmppTask<QXmpp::HookResult> resolveSender(QXmpp::Messages::Context &context);
    void resolvePrivateMessage(QXmpp::Messages::Context &context);
    QXmpp::Private::MucRoomData *sendingRoom(const QXmppMessage &message);
    QXmpp::Private::MucRoomData *privateMessageRoom(const QXmppMessage &message);
    QXmpp::HookResult prepareMessage(QXmpp::Messages::OutgoingMessage &message);
    QXmppTask<void> resolveRecipients(QXmpp::Messages::OutgoingMessage &message);
    QXmppTask<QXmpp::Result<>> requestAffiliations(QXmpp::Private::MucRoomData &data);
    QXmppTask<void> fetchAffiliations(QString roomJid, uint64_t sessionId);
    bool isJoined(const QXmpp::Private::MucRoomData &data) const;
    QXmppTask<QXmpp::Result<>> grantMembership(std::shared_ptr<QXmpp::Private::MucRoomData> data, QString inviteeJid, bool allowUnban);
    QXmppTask<QXmpp::Result<>> admitInvitee(std::shared_ptr<QXmpp::Private::MucRoomData> data, QString inviteeJid, bool allowUnban);
    QXmppTask<QXmpp::Result<bool>> isBanned(std::shared_ptr<QXmpp::Private::MucRoomData> data, QString jid);
    QXmppTask<QXmpp::Result<QXmppMessage>> sendDirectInvitation(const QXmpp::Private::MucRoomData &data, const QString &to, QXmpp::Muc::DirectInvitation invitation, QXmppMessage message);
    QXmppTask<QXmpp::Result<QXmppMessage>> sendMediatedInvitation(const QXmpp::Private::MucRoomData &data, QXmpp::Muc::Invite invite, QXmppMessage message);
    QXmppTask<QXmpp::Result<QXmppMessage>> sendInvitation(QXmppMessage message);
    QXmppTask<void> confirmDelivery(const QXmpp::Messages::OutgoingMessage &message, std::optional<QXmpp::Result<QXmpp::Messages::Confirmation>> &confirmation);

    // XEP-0410: MUC Self-Ping
    void rescheduleSelfPing();
    void onSelfPingTick();
    void runSelfPing(const QString &roomJid);

    // XEP-0410 test accessors — MucRoomData is defined in the .cpp, so tests can't
    // reach it directly. These helpers let tst_QXmppMuc inspect/manipulate per-room
    // self-ping state without exposing the full struct.
    bool testSelfPingInFlight(const QString &roomJid) const;
    int testSelfPingRetryCount(const QString &roomJid) const;
    bool testHasRoom(const QString &roomJid) const;
    void testForceDueForSelfPing(const QString &roomJid);
    std::chrono::steady_clock::time_point testLastActivity(const QString &roomJid) const;
};

}  // namespace QXmpp::Private

#endif  // QXMPPMUCMANAGERV2_P_H
