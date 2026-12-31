// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppAsync_p.h"
#include "QXmppCarbonManagerV2.h"
#include "QXmppConstants_p.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppE2eeProvider.h"
#include "QXmppJid_p.h"
#include "QXmppMamManager.h"
#include "QXmppMessage.h"
#include "QXmppMessageContext.h"
#include "QXmppMessageContext_p.h"
#include "QXmppMessageRetraction.h"
#include "QXmppMessages.h"
#include "QXmppMucData_p.h"
#include "QXmppMucForms.h"
#include "QXmppMucIq.h"
#include "QXmppMucManagerV2.h"
#include "QXmppMucManagerV2_p.h"
#include "QXmppPepBookmarkManager.h"
#include "QXmppPresence.h"
#include "QXmppPubSubManager.h"
#include "QXmppPubSubSubAuthorization.h"
#include "QXmppSendResult.h"
#include "QXmppUtils.h"

#include "Algorithms.h"
#include "TestClient.h"

#include <map>

#include <QRegularExpression>

using namespace QXmpp;
using namespace QXmpp::Private;

// Joins a room, the handle is returned with the result.
static QXmppTask<Result<Muc::Room>> startJoin(MucManager *muc, Jid roomJid, QString nickname, Muc::JoinOptions options = {})
{
    auto room = muc->room(roomJid);
    auto result = co_await room.join(nickname, options);
    if (auto *error = std::get_if<QXmppError>(&result)) {
        co_return std::move(*error);
    }
    co_return room;
}

// QVariant::value() requires a default constructor
template<typename T>
static T firstArgument(const QSignalSpy &spy)
{
    return *static_cast<const T *>(spy.at(0).at(0).constData());
}

static QList<QXmppMessage> historyMessages(const Muc::History &history)
{
    return transform<QList<QXmppMessage>>(history.messages, [](const auto &context) { return context.message(); });
}

class tst_QXmppMuc : public QObject
{
    Q_OBJECT

public:
    // for the helper functions, handleMessage() is private
    static bool handleMessage(MucManager *muc, const QXmppMessage &message, bool encrypted = false)
    {
        Messages::Context context(QXmppMessage(message), Messages::Origin::Stream);
        if (encrypted) {
            Private::MessageContextAccess::d(context).encryptionNamespace = u"urn:xmpp:omemo:2"_s;
        }
        return muc->handleMessage(context);
    }

private:
    // PEP bookmarks
    Q_SLOT void bookmarks2Updates();
    Q_SLOT void bookmarks2FetchError();
    Q_SLOT void bookmarks2MissingNode();
    Q_SLOT void bookmarks2FetchedAgain();
    Q_SLOT void bookmarks2Extensions();
    Q_SLOT void bookmarks2ExtensionsUnknown();
    Q_SLOT void bookmarks2SetOtherNodeConfig();
    Q_SLOT void bookmarks2Set();
    Q_SLOT void bookmarks2SetUpdate();
    Q_SLOT void bookmarks2Remove();
    Q_SLOT void bookmarks2OwnChangeSignals();

    // MUC avatars
    Q_SLOT void avatarFetch();
    Q_SLOT void avatarFetchFormerSession();

    // MUC service discovery
    Q_SLOT void mucServiceDiscovery();
    Q_SLOT void mucServicesStaleOnReconnect();

    // Room probing
    Q_SLOT void isMucRoomTrue();
    Q_SLOT void isMucRoomWithoutRoomInfoForm();
    Q_SLOT void isMucRoomNotFound();
    Q_SLOT void isMucRoomMixChannel();
    Q_SLOT void isMucRoomService();

    // MUC joining
    Q_SLOT void joinRoom();
    Q_SLOT void joinRoomWithHistory();
    Q_SLOT void joinRoomWithPassword();
    Q_SLOT void joinRoomTimeout();
    Q_SLOT void joinRoomTimerStopped();
    Q_SLOT void joinRoomAlreadyInProgress();
    Q_SLOT void joinRoomWithHistoryMessages();
    Q_SLOT void joinRoomWithoutSubject();
    Q_SLOT void joinRoomWithoutSubjectWaitsForRoomInfo();
    Q_SLOT void joinRoomWithoutSubjectLiveMessage();
    Q_SLOT void joinRoomPresenceError();
    Q_SLOT void joinRoomUnrelatedPresenceError();
    Q_SLOT void joinRoomOccupantChanges();
    Q_SLOT void joinRoomNicknameNormalization();
    Q_SLOT void joinRoomSharedOccupantId();
    Q_SLOT void joinRoomNicknameModifiedByService();
    Q_SLOT void joinRoomNicknameModifiedWithoutStatus210();

    // MUC messages
    Q_SLOT void receiveMessage();
    Q_SLOT void resolveSender();
    Q_SLOT void resolveSenderOccupantId();
    Q_SLOT void resolveSenderArchive_data();
    Q_SLOT void resolveSenderArchive();
    Q_SLOT void resolveSenderForeignArchive();
    Q_SLOT void sendMessage();
    Q_SLOT void sendMessageError();
    Q_SLOT void sendMessageErrorWithoutPayload();
    Q_SLOT void sendMessageErrorFromOccupant();
    Q_SLOT void sendMessageNotAcceptable();
    Q_SLOT void sendMessageForgedReflection();
    Q_SLOT void sendMessageConsumedReflection();
    Q_SLOT void sendMessageArchiveId();
    Q_SLOT void sendMessageEncrypted();
    Q_SLOT void sendMessageEncryptedMembersOnly();
    Q_SLOT void sendMessageEncryptedMembersError();
    Q_SLOT void sendMessageEncryptedOpenRoomError();
    Q_SLOT void sendMessageEncryptedAnonymous();
    Q_SLOT void sendPrivateMessage();
    Q_SLOT void receivePrivateMessage();
    Q_SLOT void moderateMessage();
    Q_SLOT void retractionReceived();
    Q_SLOT void moderationSpoofed();
    Q_SLOT void moderationSpoofedInArchive();
    Q_SLOT void canModerateMessages();
    Q_SLOT void setSubject();
    Q_SLOT void setSubjectError();
    Q_SLOT void subjectAuthor();
    Q_SLOT void changeNickname();
    Q_SLOT void changeNicknameTimeout();
    Q_SLOT void changeNicknamePresenceError();
    Q_SLOT void participantNicknameChange();
    Q_SLOT void selfNicknameChangeInvalid();
    Q_SLOT void participantJoinLeave();
    Q_SLOT void participantsList();
    Q_SLOT void roomPresenceIgnored();
    Q_SLOT void participantKicked();
    Q_SLOT void joinRoomSelfKicked();
    Q_SLOT void leaveRoomWhileJoining();
    Q_SLOT void removeExtensionWhileJoining();
    Q_SLOT void selfBanned();
    Q_SLOT void selfBannedWithoutHandle();
    Q_SLOT void selfKickedWithoutStatus110();
    Q_SLOT void severalMucElements();
    Q_SLOT void leaveWithTemporaryHandle();
    Q_SLOT void roomDestroyed();
    Q_SLOT void roomDestroyedWithoutStatusCode();
    Q_SLOT void selfRemovedMembersOnly();
    Q_SLOT void selfRemovedServiceShutdown();
    Q_SLOT void selfRemovedError();
    Q_SLOT void otherOccupantRemovedError();
    Q_SLOT void changePresence();
    Q_SLOT void leaveRoom();
    Q_SLOT void leaveRoomTimeout();
    Q_SLOT void leaveRoomPresenceError();

    // Disconnect state management
    Q_SLOT void disconnectNoStreamManagement();
    Q_SLOT void disconnectResumedStream();
    Q_SLOT void disconnectNewStream();
    Q_SLOT void disconnectFromServer();
    Q_SLOT void rejoinAfterConnectionLoss();
    Q_SLOT void rejoinFails();
    Q_SLOT void sendMessageWhileRejoining();
    Q_SLOT void sendMessageWhileRejoiningFails();
    Q_SLOT void sendMessageEncryptedWhileRejoining();
    Q_SLOT void sendMessageWhileCreating();
    Q_SLOT void rejoinLeaveWhileDisconnected();

    // Role and affiliation management
    Q_SLOT void setRole();
    Q_SLOT void setRoleParticipantGone();
    Q_SLOT void setRoles();
    Q_SLOT void setAffiliation();
    Q_SLOT void setAffiliations();
    Q_SLOT void requestAffiliationList();
    Q_SLOT void requestRoleList();
    Q_SLOT void setItemsNormalized();
    Q_SLOT void statusCodesWhenEntering();
    Q_SLOT void self();
    Q_SLOT void permissions();
    Q_SLOT void permissionsSubjectChangeable();
    Q_SLOT void roomInfoProperties();
    Q_SLOT void roomInfoStatus104();
    Q_SLOT void roomElementsFromOccupants();
    Q_SLOT void readOnlyBindables();
    Q_SLOT void roomInfoWatchTracked();
    Q_SLOT void roomInfoWatchDestroyed();
    Q_SLOT void roomInfoWatchCreated();
    Q_SLOT void occupantInfoWatch();
    Q_SLOT void occupantInfoWatchNickChange();
    Q_SLOT void occupantInfoWatchLeave();
    Q_SLOT void roomInfoBindable();
    Q_SLOT void roomFeatureProperties();
    Q_SLOT void roomFeatureStatus172_173();
    Q_SLOT void requestVoice();
    Q_SLOT void voiceRequestReceived();
    Q_SLOT void answerVoiceRequest();
    Q_SLOT void sendMediatedInvitation();
    Q_SLOT void invitationReceived();
    Q_SLOT void invitationReceivedUnknownRoom();
    Q_SLOT void declineInvitation();
    Q_SLOT void invitationDeclined();
    Q_SLOT void directInvitationReceived();
    Q_SLOT void sendDirectInvitation();
    Q_SLOT void sendDirectInvitationUnprotectedRoom();
    Q_SLOT void sendDirectInvitationFeaturesUnknown();
    Q_SLOT void sendDirectInvitationMembersOnly();
    Q_SLOT void sendDirectInvitationListsForbidden();
    Q_SLOT void sendDirectInvitationNotAllowed();
    Q_SLOT void canInvite();
    Q_SLOT void invite();
    Q_SLOT void inviteMembersOnly();
    Q_SLOT void inviteAsMember();
    Q_SLOT void invitePasswordUnknown();
    Q_SLOT void invitePasswordFromRoomConfig();
    Q_SLOT void inviteBanned();
    Q_SLOT void inviteBansUnknown();
    Q_SLOT void affiliationChanged();
    Q_SLOT void members();
    Q_SLOT void membersRejoin();
    Q_SLOT void membersUnavailable();
    Q_SLOT void membersUnchangedPresence();
    Q_SLOT void joinRoomRequirements();
    Q_SLOT void rejoinRequirementsError();
    Q_SLOT void requestReservedNickname();
    Q_SLOT void requestReservedNicknameNone();
    Q_SLOT void requestRegistration();
    Q_SLOT void submitRegistration();

    // Room creation and configuration
    Q_SLOT void joinRoomNotFound();
    Q_SLOT void createRoom();
    Q_SLOT void createRoomConfigured();
    Q_SLOT void createRoomConfigFailed();
    Q_SLOT void createRoomFormerConfig();
    Q_SLOT void createRoomAlreadyExists();
    Q_SLOT void createRoomNotAllowed();
    Q_SLOT void createRoomOccupantId_data();
    Q_SLOT void createRoomOccupantId();
    Q_SLOT void requestUniqueRoomId();
    Q_SLOT void requestUniqueRoomIdEmpty();
    Q_SLOT void createRoomUnique();
    Q_SLOT void setRoomConfigCreation();
    Q_SLOT void setRoomConfigCreationDisconnected();
    Q_SLOT void setRoomConfigCreationRemoved();
    Q_SLOT void cancelRoomCreation();
    Q_SLOT void cancelRoomCreationDestroyPresence();
    Q_SLOT void reconfigureRoom();
    Q_SLOT void setRoomConfigCurrentForm();
    Q_SLOT void destroyRoom();
    Q_SLOT void destroyRoomWithoutReason();
    Q_SLOT void destroyRoomFromTemporaryHandle();
    Q_SLOT void ownerQueryDestroy();
    Q_SLOT void subscribeToRoomConfig();
    Q_SLOT void watchConfigFetch();
    Q_SLOT void rewatchRoomConfigStaleCache();
    Q_SLOT void requestRoomConfigJoinsInFlightFetch();

    // XEP-0410: MUC Self-Ping
    Q_SLOT void selfPingJoined();
    Q_SLOT void selfPingStillJoinedServiceUnavailable();
    Q_SLOT void selfPingStillJoinedItemNotFound();
    Q_SLOT void selfPingGhosted();
    Q_SLOT void selfPingInconclusiveRetry();
    Q_SLOT void selfPingTimeout();
    Q_SLOT void selfPingInconclusiveRetriesExhausted();
    Q_SLOT void selfPingUnknownErrorCondition();
    Q_SLOT void selfPingSkippedDuringNickChange();
    Q_SLOT void selfPingDisabledWhenZeroThreshold();
    Q_SLOT void selfPingMultipleRoomsSingleTimer();

    // Occupant IDs (XEP-0421)
    Q_SLOT void occupantIdSupported();
    Q_SLOT void occupantIdStrippedPresence();
    Q_SLOT void occupantIdStrippedMessage();
    Q_SLOT void occupantIdAccessor();
    Q_SLOT void occupantIdMessageBeforeRoomInfo();
    Q_SLOT void messagesContinueAfterFailedJoin();

    // Shared-ownership lifetime safety
    Q_SLOT void handleSurvivesLeave();
    Q_SLOT void rejoinRevivesHandle();
    Q_SLOT void joinInStateObserver();
    Q_SLOT void stateWhenSuspended();
    Q_SLOT void handleSurvivesManager_data();
    Q_SLOT void handleSurvivesManager();
    Q_SLOT void handleIdentity();
    Q_SLOT void occupantProperties();
    Q_SLOT void participantSnapshotAfterLeave();
    Q_SLOT void roomNotJoined();
    Q_SLOT void roomPreview();
    Q_SLOT void roomRevivesInactive();
    Q_SLOT void inactiveRoomsPruned();

    // muc#roominfo form
    Q_SLOT void roomInfoForm();
    // muc#roomconfig form
    Q_SLOT void roomConfigForm();
    Q_SLOT void roomConfigOfferedFields();
    Q_SLOT void roomConfigRequiredFields();
    Q_SLOT void roomConfigInvalidJids();
    Q_SLOT void roomInfoSubjectChangeable();
    Q_SLOT void destroyPassword();
};

static QString roomConfigRequestXml(const QString &roomJid = u"coven@chat.shakespeare.lit"_s)
{
    return u"<iq id='qx1' to='" + roomJid + u"' type='get'>"
                                            "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                                            "</iq>"_s;
}

static QString roomConfigResultXml(const QString &name = {})
{
    return u"<iq id='qx1' type='result'>"
           "<query xmlns='http://jabber.org/protocol/muc#owner'>"
           "<x xmlns='jabber:x:data' type='form'>"
           "<field type='hidden' var='FORM_TYPE'>"
           "<value>http://jabber.org/protocol/muc#roomconfig</value>"
           "</field>"_s +
        (name.isEmpty()
             ? QString {}
             : u"<field type='text-single' var='muc#roomconfig_roomname'>"
               "<value>"_s +
                 name + u"</value>"
                        "</field>"_s) +
        u"</x>"
        "</query></iq>"_s;
}

// The join completes only after the room's disco#info result (the first IQ, id qx1).
// Like TestClient::expect() for the presences joining, changing the nickname and leaving, which
// get generated IDs. Returns the ID for the error replies.
static QString expectPresence(TestClient &test, QString &&packet)
{
    auto id = test.expectPacketRandomOrder(std::move(packet));
    test.resetIdCount();
    return id;
}

static void injectRoomInfo(TestClient &test, const QString &roomJid = u"coven@chat.shakespeare.lit"_s, const QString &features = {})
{
    test.inject(u"<iq id='qx1' from='" + roomJid + u"' type='result'>"
                                                   "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                                   "<identity category='conference' type='text'/>" +
                features + u"</query></iq>");
}

static QXmppPresence occupantPresence(const QString &nickname, const QString &jid, const QString &role = u"participant"_s, bool self = false)
{
    QXmppPresence presence;
    parsePacket(presence,
                QStringLiteral("<presence from='coven@chat.shakespeare.lit/%1'>"
                               "<x xmlns='http://jabber.org/protocol/muc#user'>"
                               "<item affiliation='member' role='%3' jid='%2'/>"
                               "%4"
                               "</x>"
                               "</presence>")
                    .arg(nickname, jid, role, self ? u"<status code='110'/>"_s : QString())
                    .toUtf8());
    return presence;
}

static void connectWithoutServices(TestClient &test)
{
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expect(u"<iq id='qx1' to='shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='shakespeare.lit' type='result'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
}

void tst_QXmppMuc::bookmarks2Updates()
{
    TestClient test(true);
    test.configuration().setJid(u"juliet@capulet.lit/balcony"_s);
    test.addNewExtension<QXmppPubSubManager>();
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *bm = test.addNewExtension<QXmppPepBookmarkManager>();

    QSignalSpy resetSignal(bm, &QXmppPepBookmarkManager::bookmarksReset);
    QSignalSpy addedSignal(bm, &QXmppPepBookmarkManager::bookmarksAdded);
    QSignalSpy changedSignal(bm, &QXmppPepBookmarkManager::bookmarksChanged);
    QSignalSpy removedSignal(bm, &QXmppPepBookmarkManager::bookmarksRemoved);

    QVERIFY(!bm->bookmarks().has_value());

    test.simulateConnected();
    test.expect(u"<iq id='qx1' type='get'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'/></pubsub></iq>"_s);
    test.inject(u"<iq id='qx1' type='result'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'>"
                u"<item id='theplay@conference.shakespeare.lit'><conference xmlns='urn:xmpp:bookmarks:1' name='The Play&apos;s the Thing' autojoin='true'><nick>JC</nick></conference></item>"
                u"<item id='orchard@conference.shakespeare.lit'><conference xmlns='urn:xmpp:bookmarks:1' name='The Orcard' autojoin='1'><nick>JC</nick><extensions><state xmlns='http://myclient.example/bookmark/state' minimized='true'/></extensions></conference></item>"
                u"</items></pubsub></iq>"_s);

    QCOMPARE(resetSignal.size(), 1);

    QVERIFY(bm->bookmarks().has_value());
    QCOMPARE(bm->bookmarks()->size(), 2);

    test.inject(u"<message from='juliet@capulet.lit' to='juliet@capulet.lit/balcony' type='headline' id='removed-room1'>"
                "<event xmlns='http://jabber.org/protocol/pubsub#event'>"
                "<items node='urn:xmpp:bookmarks:1'><retract id='theplay@conference.shakespeare.lit'/></items>"
                "</event></message>"_s);
    QCOMPARE(removedSignal.size(), 1);

    test.inject(u"<message from='juliet@capulet.lit' to='juliet@capulet.lit/balcony' type='headline' id='new-room1'>"
                "<event xmlns='http://jabber.org/protocol/pubsub#event'>"
                "<items node='urn:xmpp:bookmarks:1'>"
                "<item id='theplay@conference.shakespeare.lit'><conference xmlns='urn:xmpp:bookmarks:1' name='The Play&apos;s the Thing'><nick>JC</nick></conference></item>"
                "</items>"
                "</event>"
                "</message>"_s);
    test.inject(u"<message from='juliet@capulet.lit' to='juliet@capulet.lit/balcony' type='headline' id='new-room2'>"
                "<event xmlns='http://jabber.org/protocol/pubsub#event'>"
                "<items node='urn:xmpp:bookmarks:1'>"
                "<item id='theplay@conference.shakespeare.lit'><conference xmlns='urn:xmpp:bookmarks:1' name='The Play&apos;s the Thing' autojoin='1'><nick>JC</nick></conference></item>"
                "</items>"
                "</event>"
                "</message>"_s);
    QCOMPARE(addedSignal.size(), 1);
    QCOMPARE(changedSignal.size(), 1);
}

void tst_QXmppMuc::bookmarks2FetchError()
{
    TestClient test(true);
    test.configuration().setJid(u"juliet@capulet.lit/balcony"_s);
    test.addNewExtension<QXmppPubSubManager>();
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *bm = test.addNewExtension<QXmppPepBookmarkManager>();

    QSignalSpy resetSignal(bm, &QXmppPepBookmarkManager::bookmarksReset);

    auto fetchFails = [&]() {
        test.simulateConnected();
        test.expect(u"<iq id='qx1' type='get'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'/></pubsub></iq>"_s);
        test.inject(u"<iq id='qx1' type='error'>"
                    u"<error type='cancel'><internal-server-error xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                    u"</iq>"_s);
    };

    // a failing initial fetch is reported, even though nothing was cached before
    fetchFails();
    QCOMPARE(resetSignal.size(), 1);
    QVERIFY(!bm->bookmarks().has_value());

    // a successful fetch caches the bookmarks
    test.simulateConnected();
    test.expect(u"<iq id='qx1' type='get'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'/></pubsub></iq>"_s);
    test.inject(u"<iq id='qx1' type='result'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'>"
                u"<item id='theplay@conference.shakespeare.lit'><conference xmlns='urn:xmpp:bookmarks:1' name='The Play&apos;s the Thing' autojoin='true'><nick>JC</nick></conference></item>"
                u"</items></pubsub></iq>"_s);
    QCOMPARE(resetSignal.size(), 2);
    QCOMPARE(bm->bookmarks()->size(), 1);

    // a later failing fetch discards them again
    fetchFails();
    QCOMPARE(resetSignal.size(), 3);
    QVERIFY(!bm->bookmarks().has_value());
}

static const auto bookmarksRequest = u"<iq id='qx1' type='get'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'/></pubsub></iq>"_s;

static QString bookmarksResult(const QString &items)
{
    return u"<iq id='qx1' type='result'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'>"_s + items + u"</items></pubsub></iq>"_s;
}

static QString bookmarksEvent(const QString &items)
{
    return u"<message from='juliet@capulet.lit' to='juliet@capulet.lit/balcony' type='headline'><event xmlns='http://jabber.org/protocol/pubsub#event'>"
           "<items node='urn:xmpp:bookmarks:1'>"_s +
        items + u"</items></event></message>"_s;
}

static QXmppPepBookmarkManager *bookmarkManager(TestClient &test)
{
    test.configuration().setJid(u"juliet@capulet.lit/balcony"_s);
    test.addNewExtension<QXmppPubSubManager>();
    test.addNewExtension<QXmppDiscoveryManager>();
    return test.addNewExtension<QXmppPepBookmarkManager>();
}

// The node does not exist until the first bookmark is stored.
void tst_QXmppMuc::bookmarks2MissingNode()
{
    TestClient test(true);
    auto *bm = bookmarkManager(test);
    QSignalSpy addedSignal(bm, &QXmppPepBookmarkManager::bookmarksAdded);

    test.simulateConnected();
    test.expect(QString(bookmarksRequest));
    test.inject(u"<iq id='qx1' type='error'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
    QVERIFY(bm->bookmarks().has_value());
    QVERIFY(bm->bookmarks()->isEmpty());

    auto task = bm->setBookmark(QXmppMucBookmark { u"theplay@conference.shakespeare.lit"_s, {}, true, u"JC"_s, {} });
    test.ignore();
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    expectFutureVariant<Success>(task);
    QCOMPARE(addedSignal.size(), 1);
    QCOMPARE(bm->bookmarks()->size(), 1);
}

// After a failed fetch, a change can not be applied without the other bookmarks.
void tst_QXmppMuc::bookmarks2FetchedAgain()
{
    TestClient test(true);
    auto *bm = bookmarkManager(test);

    test.simulateConnected();
    test.expect(QString(bookmarksRequest));
    test.inject(u"<iq id='qx1' type='error'><error type='wait'><internal-server-error xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
    QVERIFY(!bm->bookmarks().has_value());

    const auto item1 = u"<item id='theplay@conference.shakespeare.lit'><conference xmlns='urn:xmpp:bookmarks:1'/></item>"_s;
    const auto item2 = u"<item id='orchard@conference.shakespeare.lit'><conference xmlns='urn:xmpp:bookmarks:1'/></item>"_s;
    // only one request for several changes
    test.inject(bookmarksEvent(item1));
    test.inject(bookmarksEvent(item2));
    test.expect(QString(bookmarksRequest));
    test.expectNoPacket();
    test.inject(bookmarksResult(item1 + item2));
    QCOMPARE(bm->bookmarks()->size(), 2);
}

// XEP-0402: clients must preserve extensions they do not understand.
void tst_QXmppMuc::bookmarks2Extensions()
{
    TestClient test(true);
    auto *bm = bookmarkManager(test);
    QSignalSpy changedSignal(bm, &QXmppPepBookmarkManager::bookmarksChanged);

    const auto item = u"<item id='orchard@conference.shakespeare.lit'><conference xmlns='urn:xmpp:bookmarks:1' name='The Orcard'><nick>JC</nick>"
                      "<extensions><state xmlns='http://myclient.example/bookmark/state' minimized='true'/></extensions></conference></item>"_s;
    test.simulateConnected();
    test.expect(QString(bookmarksRequest));
    test.inject(bookmarksResult(item));

    // unchanged
    test.inject(bookmarksEvent(item));
    QCOMPARE(changedSignal.size(), 0);

    auto isPreserved = [&]() {
        const auto packet = test.takePacket();
        test.inject(u"<iq id='qx1' type='result'/>"_s);
        return packet.contains(u"minimized=\"true\""_s) && packet.contains(u"http://myclient.example/bookmark/state"_s) && packet.count(u"<extensions"_s) == 1;
    };

    // edited
    auto bookmark = bm->bookmarks()->constFirst();
    bookmark.setName(u"The Orchard"_s);
    auto task = bm->setBookmark(std::move(bookmark));
    QVERIFY(isPreserved());
    expectFutureVariant<Success>(task);

    // replaced
    task = bm->setBookmark(QXmppMucBookmark { u"orchard@conference.shakespeare.lit"_s, {}, true, u"JC"_s, {} });
    QVERIFY(isPreserved());
    expectFutureVariant<Success>(task);
    QCOMPARE(changedSignal.size(), 2);
}

// The extensions are requested before publishing if the bookmarks are unknown.
void tst_QXmppMuc::bookmarks2ExtensionsUnknown()
{
    TestClient test(true);
    auto *bm = bookmarkManager(test);
    auto setBookmark = [&]() {
        auto task = bm->setBookmark(QXmppMucBookmark { u"orchard@conference.shakespeare.lit"_s, {}, true, u"JC"_s, {} });
        test.expect(u"<iq id='qx1' type='get'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'>"
                    u"<item id='orchard@conference.shakespeare.lit'/></items></pubsub></iq>"_s);
        return task;
    };

    auto task = setBookmark();
    test.inject(bookmarksResult(u"<item id='orchard@conference.shakespeare.lit'><conference xmlns='urn:xmpp:bookmarks:1'>"
                                "<extensions><state xmlns='http://myclient.example/bookmark/state' minimized='true'/></extensions></conference></item>"_s));
    const auto publishRequest = test.takePacket();
    QVERIFY(publishRequest.contains(u"minimized=\"true\""_s));
    const auto requestId = [](const QString &request) { return xmlToDom(request).attribute(u"id"_s); };
    test.inject(u"<iq id='"_s + requestId(publishRequest) + u"' type='result'/>"_s);
    expectFutureVariant<Success>(task);
    // the missing bookmarks
    const auto fetchRequest = test.takePacket();
    test.resetIdCount();
    test.inject(u"<iq id='"_s + requestId(fetchRequest) + u"' type='error'><error type='wait'><resource-constraint xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);

    // must not be overwritten if they can not be retrieved
    task = setBookmark();
    test.inject(u"<iq id='qx1' type='error'><error type='wait'><resource-constraint xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
    expectFutureVariant<QXmppError>(task);
    test.expectNoPacket();
}

void tst_QXmppMuc::bookmarks2SetOtherNodeConfig()
{
    TestClient test(true);
    auto *bm = bookmarkManager(test);
    test.simulateConnected();
    test.expect(QString(bookmarksRequest));
    test.inject(bookmarksResult({}));

    auto task = bm->setBookmark(QXmppMucBookmark { u"theplay@conference.shakespeare.lit"_s, {}, true, u"JC"_s, {} });
    const auto publishRequest = test.takePacket();
    const auto requestId = [](const QString &request) { return xmlToDom(request).attribute(u"id"_s); };
    test.inject(u"<iq id='"_s + requestId(publishRequest) + u"' type='error'><error type='cancel'><conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
                                                            "<precondition-not-met xmlns='http://jabber.org/protocol/pubsub#errors'/></error></iq>"_s);

    // the node is configured, then the bookmark is published again
    const auto configRequest = test.takePacket();
    QVERIFY(configRequest.contains(u"<configure node=\"urn:xmpp:bookmarks:1\">"_s));
    QVERIFY(configRequest.contains(u"<value>whitelist</value>"_s));
    test.inject(u"<iq id='"_s + requestId(configRequest) + u"' from='juliet@capulet.lit' type='result'/>"_s);
    const auto secondPublishRequest = test.takePacket();
    QCOMPARE(QString(secondPublishRequest).replace(requestId(secondPublishRequest), requestId(publishRequest)), publishRequest);
    test.inject(u"<iq id='"_s + requestId(secondPublishRequest) + u"' type='result'/>"_s);
    expectFutureVariant<Success>(task);
    QCOMPARE(bm->bookmarks()->size(), 1);
}

void tst_QXmppMuc::bookmarks2Set()
{
    TestClient test(true);
    test.configuration().setJid(u"juliet@capulet.lit/balcony"_s);
    test.addNewExtension<QXmppPubSubManager>();
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *bm = test.addNewExtension<QXmppPepBookmarkManager>();

    auto task = bm->setBookmark(QXmppMucBookmark { u"theplay@conference.shakespeare.lit"_s, u"The Play's the Thing"_s, true, u"JC"_s, {} });
    // the extensions of an existing bookmark are kept
    test.expect(u"<iq id='qx1' type='get'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'>"
                "<item id='theplay@conference.shakespeare.lit'/></items></pubsub></iq>"_s);
    test.inject(u"<iq id='qx1' type='error'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
    test.expect(
        u"<iq id='qx2' type='set'><pubsub xmlns='http://jabber.org/protocol/pubsub'>"
        "<publish node='urn:xmpp:bookmarks:1'>"
        "<item id='theplay@conference.shakespeare.lit'>"
        "<conference xmlns='urn:xmpp:bookmarks:1' autojoin='true' name=\"The Play's the Thing\"><nick>JC</nick></conference></item>"
        "</publish>"
        "<publish-options>"
        "<x xmlns='jabber:x:data' type='submit'>"
        "<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/pubsub#publish-options</value></field>"
        "<field type='list-single' var='pubsub#access_model'><value>whitelist</value></field>"
        "<field type='text-single' var='pubsub#max_items'><value>max</value></field>"
        "<field type='boolean' var='pubsub#persist_items'><value>true</value></field>"
        "<field type='list-single' var='pubsub#send_last_published_item'><value>never</value></field>"
        "</x>"
        "</publish-options>"
        "</pubsub>"
        "</iq>"_s);
    test.inject(u"<iq to='juliet@capulet.lit/balcony' type='result' id='qx2'/>"_s);

    expectFutureVariant<Success>(task);
}

void tst_QXmppMuc::bookmarks2SetUpdate()
{
    TestClient test(true);
    test.configuration().setJid(u"juliet@capulet.lit/balcony"_s);
    test.addNewExtension<QXmppPubSubManager>();
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *bm = test.addNewExtension<QXmppPepBookmarkManager>();

    // Pre-populate the bookmark list (simulate initial fetch)
    test.simulateConnected();
    test.expect(u"<iq id='qx1' type='get'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'/></pubsub></iq>"_s);
    test.inject(u"<iq id='qx1' type='result'><pubsub xmlns='http://jabber.org/protocol/pubsub'>"
                u"<items node='urn:xmpp:bookmarks:1'>"
                u"<item id='theplay@conference.shakespeare.lit'><conference xmlns='urn:xmpp:bookmarks:1' name='The Play' autojoin='true'><nick>JC</nick></conference></item>"
                u"</items></pubsub></iq>"_s);

    QVERIFY(bm->bookmarks().has_value());
    QCOMPARE(bm->bookmarks()->size(), 1);
    QCOMPARE(bm->bookmarks()->at(0).name(), u"The Play"_s);

    // Update the same bookmark with a new name
    auto task = bm->setBookmark(QXmppMucBookmark { u"theplay@conference.shakespeare.lit"_s, u"The Play's the Thing"_s, true, u"JC"_s, {} });
    test.expect(
        u"<iq id='qx1' type='set'><pubsub xmlns='http://jabber.org/protocol/pubsub'>"
        "<publish node='urn:xmpp:bookmarks:1'>"
        "<item id='theplay@conference.shakespeare.lit'>"
        "<conference xmlns='urn:xmpp:bookmarks:1' autojoin='true' name=\"The Play's the Thing\"><nick>JC</nick></conference></item>"
        "</publish>"
        "<publish-options>"
        "<x xmlns='jabber:x:data' type='submit'>"
        "<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/pubsub#publish-options</value></field>"
        "<field type='list-single' var='pubsub#access_model'><value>whitelist</value></field>"
        "<field type='text-single' var='pubsub#max_items'><value>max</value></field>"
        "<field type='boolean' var='pubsub#persist_items'><value>true</value></field>"
        "<field type='list-single' var='pubsub#send_last_published_item'><value>never</value></field>"
        "</x>"
        "</publish-options>"
        "</pubsub>"
        "</iq>"_s);
    test.inject(u"<iq to='juliet@capulet.lit/balcony' type='result' id='qx1'/>"_s);

    expectFutureVariant<Success>(task);

    // Must be updated in-place, no duplicate
    QCOMPARE(bm->bookmarks()->size(), 1);
    QCOMPARE(bm->bookmarks()->at(0).name(), u"The Play's the Thing"_s);
}

void tst_QXmppMuc::bookmarks2Remove()
{
    TestClient test(true);
    test.configuration().setJid(u"juliet@capulet.lit/balcony"_s);
    test.addNewExtension<QXmppPubSubManager>();
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *bm = test.addNewExtension<QXmppPepBookmarkManager>();

    auto task = bm->removeBookmark(u"theplay@conference.shakespeare.lit"_s);

    test.expect(
        u"<iq id='qx1' to='juliet@capulet.lit' type='set'>"
        "<pubsub xmlns='http://jabber.org/protocol/pubsub'>"
        "<retract node='urn:xmpp:bookmarks:1' notify='true'>"
        "<item id='theplay@conference.shakespeare.lit'/>"
        "</retract>"
        "</pubsub>"
        "</iq>"_s);
    test.inject(u"<iq id='qx1' type='result'/>"_s);

    expectFutureVariant<Success>(task);
}

void tst_QXmppMuc::bookmarks2OwnChangeSignals()
{
    TestClient test(true);
    test.configuration().setJid(u"juliet@capulet.lit/balcony"_s);
    test.addNewExtension<QXmppPubSubManager>();
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *bm = test.addNewExtension<QXmppPepBookmarkManager>();

    QSignalSpy addedSignal(bm, &QXmppPepBookmarkManager::bookmarksAdded);
    QSignalSpy changedSignal(bm, &QXmppPepBookmarkManager::bookmarksChanged);
    QSignalSpy removedSignal(bm, &QXmppPepBookmarkManager::bookmarksRemoved);

    test.simulateConnected();
    test.expect(u"<iq id='qx1' type='get'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'/></pubsub></iq>"_s);
    test.inject(u"<iq id='qx1' type='result'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'/></pubsub></iq>"_s);

    const auto itemEvent = u"<message from='juliet@capulet.lit' to='juliet@capulet.lit/balcony' type='headline'>"
                           "<event xmlns='http://jabber.org/protocol/pubsub#event'>"
                           "<items node='urn:xmpp:bookmarks:1'>"
                           "<item id='theplay@conference.shakespeare.lit'><conference xmlns='urn:xmpp:bookmarks:1'><nick>JC</nick></conference></item>"
                           "</items>"
                           "</event></message>"_s;
    const auto retractEvent = u"<message from='juliet@capulet.lit' to='juliet@capulet.lit/balcony' type='headline'>"
                              "<event xmlns='http://jabber.org/protocol/pubsub#event'>"
                              "<items node='urn:xmpp:bookmarks:1'><retract id='theplay@conference.shakespeare.lit'/></items>"
                              "</event></message>"_s;
    auto setBookmark = [&]() {
        return bm->setBookmark(QXmppMucBookmark { u"theplay@conference.shakespeare.lit"_s, {}, false, u"JC"_s, {} });
    };
    auto removeBookmark = [&]() {
        return bm->removeBookmark(u"theplay@conference.shakespeare.lit"_s);
    };

    // IQ result before the event notification
    auto setTask = setBookmark();
    test.ignore();
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    expectFutureVariant<Success>(setTask);
    test.inject(itemEvent);
    QCOMPARE(addedSignal.size(), 1);
    QCOMPARE(changedSignal.size(), 0);

    auto removeTask = removeBookmark();
    test.ignore();
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    expectFutureVariant<Success>(removeTask);
    test.inject(retractEvent);
    QCOMPARE(removedSignal.size(), 1);
    QCOMPARE(removedSignal.at(0).at(0).value<QList<QString>>(), QList { u"theplay@conference.shakespeare.lit"_s });
    QVERIFY(bm->bookmarks()->isEmpty());

    // event notification before the IQ result
    setTask = setBookmark();
    test.ignore();
    test.inject(itemEvent);
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    expectFutureVariant<Success>(setTask);
    QCOMPARE(addedSignal.size(), 2);
    QCOMPARE(changedSignal.size(), 0);

    removeTask = removeBookmark();
    test.ignore();
    test.inject(retractEvent);
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    expectFutureVariant<Success>(removeTask);
    QCOMPARE(removedSignal.size(), 2);
    QCOMPARE(removedSignal.at(1).at(0).value<QList<QString>>(), QList { u"theplay@conference.shakespeare.lit"_s });
}

void tst_QXmppMuc::avatarFetch()
{
    TestClient test(true);
    test.configuration().setJid(u"juliet@capulet.lit/balcony"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // Join manually so we can inject the disco#info result before enabling avatar watch.
    auto joinTask = startJoin(muc, u"garden@chat.shakespeare.example.org"_jid, u"juliet"_s);
    test.ignore();  // disco#info IQ
    test.ignore();  // presence

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='garden@chat.shakespeare.example.org/juliet'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='garden@chat.shakespeare.example.org' type='groupchat'><subject>The Garden</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    auto room = muc->room(u"garden@chat.shakespeare.example.org"_jid);

    // Inject disco#info result (qx1) with avatar hash + vcard-temp support.
    // Since watchAvatar is still false, this only populates roomInfo — no fetch yet.
    test.inject(
        u"<iq id='qx1' type='result' from='garden@chat.shakespeare.example.org'>"
        "<query xmlns='http://jabber.org/protocol/disco#info'>"
        "<identity category='conference' type='text' name='The Garden'/>"
        "<feature var='http://jabber.org/protocol/muc'/>"
        "<feature var='vcard-temp'/>"
        "<x xmlns='jabber:x:data' type='result'>"
        "<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roominfo</value></field>"
        "<field var='muc#roominfo_avatarhash' type='text-multi'>"
        "<value>a31c4bd04de69663cfd7f424a8453f4674da37ff</value>"
        "</field>"
        "</x>"
        "</query>"
        "</iq>"_s);
    expectFutureVariant<Muc::Room>(joinTask);

    QVERIFY(!room.avatar().value().has_value());

    // Now enable avatar watching — roomInfo is already available so fetch starts immediately.
    // The vcard IQ is sent with id=qx1 (counter was reset by the disco#info inject above).
    auto avatarWatch = room.watchAvatar();
    test.ignore();  // consume the vcard IQ

    // Inject vcard result
    test.inject(
        u"<iq id='qx1' type='result' from='garden@chat.shakespeare.example.org'>"
        "<vCard xmlns='vcard-temp'>"
        "<PHOTO>"
        "<TYPE>image/svg+xml</TYPE>"
        "<BINVAL>PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIzMiIgaGVpZ2h0PSIzMiI+CiA8cmVjdCB4PSIwIiB5PSIwIiB3aWR0aD0iMzIiIGhlaWdodD0iMzIiIGZpbGw9InJlZCIvPgo8L3N2Zz4K</BINVAL>"
        "</PHOTO>"
        "</vCard>"
        "</iq>"_s);

    QVERIFY(room.avatar().value().has_value());
    QCOMPARE(room.avatar().value()->contentType, u"image/svg+xml"_s);
}

void tst_QXmppMuc::mucServiceDiscovery()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit"_s);
    test.configuration().setDomain(u"shakespeare.lit"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto watch = muc->watchServices();
    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Unknown);
    QVERIFY(watch.services().value().isEmpty());

    int servicesChanged = 0;
    int stateChanged = 0;
    auto servicesNotifier = watch.services().addNotifier([&servicesChanged]() { servicesChanged++; });
    auto stateNotifier = watch.state().addNotifier([&stateChanged]() { stateChanged++; });

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.expect(u"<iq id='qx1' to='shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='shakespeare.lit' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#items'>"
                "<item jid='chat.shakespeare.lit'/>"
                "<item jid='upload.shakespeare.lit'/>"
                "</query></iq>"_s);

    auto mucId = test.expectPacketRandomOrder(u"<iq id='qx1' to='chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    auto uploadId = test.expectPacketRandomOrder(u"<iq id='qx1' to='upload.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);

    test.inject(u"<iq id='" + mucId + u"' from='chat.shakespeare.lit' type='result'>"
                                      "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                      "<identity category='conference' type='text' name='Chatrooms'/>"
                                      "<feature var='http://jabber.org/protocol/muc'/>"
                                      "<feature var='http://jabber.org/protocol/muc#unique'/>"
                                      "</query></iq>");

    // The upload service is not a MUC service and must be filtered out.
    test.inject(u"<iq id='" + uploadId + u"' from='upload.shakespeare.lit' type='result'>"
                                         "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                         "<identity category='store' type='file'/>"
                                         "<feature var='urn:xmpp:http:upload:0'/>"
                                         "</query></iq>");

    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QVERIFY(servicesChanged > 0);
    QVERIFY(stateChanged > 0);

    const QList<Muc::Service> services { { u"chat.shakespeare.lit"_jid, u"Chatrooms"_s, true } };
    QCOMPARE(watch.services().value(), services);
}

void tst_QXmppMuc::mucServicesStaleOnReconnect()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit"_s);
    test.configuration().setDomain(u"shakespeare.lit"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto watch = muc->watchServices();

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.expect(u"<iq id='qx1' to='shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='shakespeare.lit' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#items'>"
                "<item jid='chat.shakespeare.lit'/>"
                "</query></iq>"_s);
    test.expect(u"<iq id='qx1' to='chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='chat.shakespeare.lit' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text'/>"
                "<feature var='http://jabber.org/protocol/muc'/>"
                "</query></iq>"_s);

    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QCOMPARE(watch.services().value().size(), 1);

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // the services stay available while they are discovered again
    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Stale);
    QCOMPARE(watch.services().value().size(), 1);

#if QXMPP_DEPRECATED_SINCE(1, 18)
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    QVERIFY(!muc->mucServicesLoaded().value());
    QCOMPARE(muc->mucServices().value(), QStringList { u"chat.shakespeare.lit"_s });
    QT_WARNING_POP
#endif
}

void tst_QXmppMuc::isMucRoomTrue()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = muc->isMucRoom(u"coven@chat.shakespeare.lit"_jid);
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='coven@chat.shakespeare.lit' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text' name='A Dark Cave'/>"
                "<feature var='http://jabber.org/protocol/muc'/>"
                "<feature var='muc_public'/>"
                "<x xmlns='jabber:x:data' type='result'>"
                "<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roominfo</value></field>"
                "<field var='muc#roominfo_description'><value>The place for all good witches!</value></field>"
                "</x>"
                "</query></iq>"_s);

    QVERIFY(expectFutureVariant<bool>(task));
}

void tst_QXmppMuc::isMucRoomWithoutRoomInfoForm()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = muc->isMucRoom(u"coven@chat.shakespeare.lit"_jid);
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='coven@chat.shakespeare.lit' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text'/>"
                "<feature var='http://jabber.org/protocol/muc'/>"
                "</query></iq>"_s);

    QVERIFY(expectFutureVariant<bool>(task));
}

void tst_QXmppMuc::isMucRoomNotFound()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = muc->isMucRoom(u"nonexistent@chat.shakespeare.lit"_jid);
    test.expect(u"<iq id='qx1' to='nonexistent@chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='nonexistent@chat.shakespeare.lit' type='error'>"
                "<error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);

    QVERIFY(!expectFutureVariant<bool>(task));
}

void tst_QXmppMuc::isMucRoomMixChannel()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = muc->isMucRoom(u"coven@mix.shakespeare.lit"_jid);
    test.expect(u"<iq id='qx1' to='coven@mix.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='coven@mix.shakespeare.lit' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='mix'/>"
                "<feature var='urn:xmpp:mix:core:1'/>"
                "</query></iq>"_s);

    QVERIFY(!expectFutureVariant<bool>(task));
}

void tst_QXmppMuc::isMucRoomService()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // A MUC service has no localpart, so this is answered without querying the server.
    auto task = muc->isMucRoom(u"chat.shakespeare.lit"_jid);
    test.expectNoPacket();
    QVERIFY(!expectFutureVariant<bool>(task));
}

void tst_QXmppMuc::joinRoom()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    QCOMPARE(muc->room(u"coven@chat.shakespeare.lit/thirdwitch"_jid).jid(), u"coven@chat.shakespeare.lit"_jid);
    auto withoutNickname = muc->room(u"coven@chat.shakespeare.lit"_jid).join({});
    expectFutureVariant<QXmppError>(withoutNickname);
    test.expectNoPacket();

    // the room JID is used in its canonical form
    auto task = startJoin(muc, u"Coven@Chat.Shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    // Inject self-presence (status 110): transitions JoiningOccupantPresences → JoiningRoomHistory
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    // Inject subject message: transitions JoiningRoomHistory → Joined and resolves task
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Cauldron</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);

    injectRoomInfo(test);
    auto room = expectFutureVariant<Muc::Room>(task);
    QCOMPARE(room.subject().value().text, u"Cauldron"_s);
    QCOMPARE(muc->room(u"COVEN@chat.shakespeare.lit"_jid), room);
}

void tst_QXmppMuc::joinRoomWithHistory()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    Muc::HistoryOptions historyOpts;
    historyOpts.setMaxStanzas(20);
    historyOpts.setSeconds(std::chrono::minutes(3));

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { .history = historyOpts });
    test.ignore();  // disco#info IQ
    expectPresence(
        test,
        u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'>"
        u"<history maxstanzas=\"20\" seconds=\"180\"/></x></presence>"_s);

    // Inject self-presence
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    // Inject subject message
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Cauldron</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);

    injectRoomInfo(test);
    auto room = expectFutureVariant<Muc::Room>(task);
}

void tst_QXmppMuc::joinRoomWithPassword()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { .password = u"cauldronburn"_s });
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'><password>cauldronburn</password></x></presence>"_s);

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Cauldron</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);

    injectRoomInfo(test);
    auto room = expectFutureVariant<Muc::Room>(task);
}

void tst_QXmppMuc::joinRoomTimeout()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    connectWithoutServices(test);

    // Set a short timeout for testing (100ms)
    muc->d->timeout = std::chrono::milliseconds(100);

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    // Don't inject any response, let the timer expire. Timers may fire late
    // (e.g. coalesced timers on macOS), so don't wait for a fixed time.
    QTRY_VERIFY(task.isFinished());
    auto result = expectVariant<QXmppError>(task.result());
    QVERIFY(result.description.contains(u"timed out"_s));
    QVERIFY(result.holdsType<TimeoutError>());
    // the service may have added us
    test.expect(u"<presence to='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'/>"_s);
}

void tst_QXmppMuc::joinRoomTimerStopped()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // Set a short timeout for testing (1 second)
    muc->d->timeout = std::chrono::milliseconds(1000);

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    // Inject self-presence (status 110)
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    // Inject subject message: this should complete the join and stop the timer
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Cauldron</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);

    injectRoomInfo(test);
    auto room = expectFutureVariant<Muc::Room>(task);

    // Wait to ensure timer doesn't fire after join completion
    QTest::qWait(1500);

    // Task should still be completed successfully (not timed out)
    QVERIFY(task.isFinished());
    auto result = expectVariant<Muc::Room>(task.result());
}

void tst_QXmppMuc::joinRoomAlreadyInProgress()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // First join — not yet completed
    auto task1 = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
    QVERIFY(!task1.isFinished());

    // a second join fails, waiting is possible
    auto task2 = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    QCOMPARE(expectFutureVariant<QXmppError>(task2).value<Muc::Error>(), Muc::Error::JoinInProgress);
    auto waitTask = muc->room(u"coven@chat.shakespeare.lit"_jid).waitForJoined();
    QVERIFY(!waitTask.isFinished());
    test.expectNoPacket();

    // Complete the first join
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Cauldron</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);

    injectRoomInfo(test);
    auto room = expectFutureVariant<Muc::Room>(task1);
    expectFutureVariant<Success>(waitTask);

    // already joined
    auto task3 = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    QCOMPARE(expectFutureVariant<QXmppError>(task3).value<Muc::Error>(), Muc::Error::AlreadyJoined);
    waitTask = room.waitForJoined();
    expectFutureVariant<Success>(waitTask);
    test.expectNoPacket();
}

void tst_QXmppMuc::joinRoomWithHistoryMessages()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    std::optional<Jid> historyRoomJid;
    QStringList historyBodies;
    QObject::connect(muc, &MucManager::roomHistoryReceived, muc, [&](const Muc::History &history) {
        historyRoomJid = history.roomJid;
        const auto messages = historyMessages(history);
        for (const auto &message : messages) {
            historyBodies.append(message.body());
        }
    });
    int liveMessages = 0;
    QObject::connect(&test, &QXmppClient::messageReceived, muc, [&](const QXmppMessage &) {
        liveMessages++;
    });

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    // Discussion history is replayed before the subject.
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                       "<body>Thrice the brinded cat hath mew'd.</body>"
                       "<delay xmlns='urn:xmpp:delay' stamp='2002-10-13T23:58:37Z'/>"
                       "</message>"_s);
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/secondwitch' type='groupchat'>"
                       "<body>Thrice and once the hedge-pig whined.</body>"
                       "<delay xmlns='urn:xmpp:delay' stamp='2002-10-13T23:58:38Z'/>"
                       "</message>"_s);
    // also messages without a body, e.g. retractions
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/secondwitch' type='groupchat'>"
                       "<retract xmlns='urn:xmpp:message-retract:1' id='stanza-id-1'/>"
                       "<delay xmlns='urn:xmpp:delay' stamp='2002-10-13T23:58:39Z'/>"
                       "</message>"_s);
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Cauldron</subject></message>"_s);

    // Nothing is delivered while the join is still running.
    QVERIFY(historyBodies.isEmpty());
    QVERIFY(!task.isFinished());

    injectRoomInfo(test);
    auto room = expectFutureVariant<Muc::Room>(task);
    QCOMPARE(room.subject().value().text, u"Cauldron"_s);
    QCOMPARE(historyRoomJid, u"coven@chat.shakespeare.lit"_jid);
    QCOMPARE(historyBodies, QStringList({ u"Thrice the brinded cat hath mew'd."_s, u"Thrice and once the hedge-pig whined."_s, QString() }));
    // History and subject are not delivered via QXmppClient::messageReceived().
    QCOMPARE(liveMessages, 0);
}

void tst_QXmppMuc::joinRoomWithoutSubject()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);
    muc->d->timeout = std::chrono::milliseconds(100);
    muc->d->historyIdleTimeout = std::chrono::milliseconds(300);

    QList<QXmppMessage> history;
    QObject::connect(muc, &MucManager::roomHistoryReceived, muc, [&](const Muc::History &roomHistory) {
        const auto messages = historyMessages(roomHistory);
        history = messages;
    });

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
    injectRoomInfo(test);
    test.injectPresence(occupantPresence(u"thirdwitch"_s, u"hag66@shakespeare.lit/pda"_s, u"participant"_s, true));
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                       "<body>Thrice the brinded cat hath mew'd.</body>"
                       "<delay xmlns='urn:xmpp:delay' stamp='2002-10-13T23:58:37Z'/>"
                       "</message>"_s);

    // The service sends no subject (XEP-0045 §7.2.15). The join timeout does not apply to the
    // history, it is complete when no more messages arrive.
    QTest::qWait(150);
    QVERIFY(!task.isFinished());
    QTRY_VERIFY_WITH_TIMEOUT(task.isFinished(), 5000);
    auto room = expectFutureVariant<Muc::Room>(task);
    QVERIFY(room.joined().value());
    QCOMPARE(history.size(), 1);
    test.expectNoPacket();
}

// Messages of occupants without a delay are no history, so there is no subject.
void tst_QXmppMuc::joinRoomWithoutSubjectLiveMessage()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    qsizetype historySize = 0;
    QObject::connect(muc, &MucManager::roomHistoryReceived, muc, [&](const Muc::History &roomHistory) {
        const auto messages = historyMessages(roomHistory);
        historySize = messages.size();
    });
    QStringList received;
    QObject owner;
    test.hooks(&owner).add<QXmpp::Messages::Received>([&](QXmpp::Messages::Context &context) {
        received << context.message().body();
        return QXmpp::HookResult::Continue;
    });

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    test.ignore();  // presence
    injectRoomInfo(test);
    test.injectPresence(occupantPresence(u"thirdwitch"_s, u"hag66@shakespeare.lit/pda"_s, u"participant"_s, true));
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'><body>Old</body>"
                       "<delay xmlns='urn:xmpp:delay' stamp='2002-10-13T23:58:37Z'/></message>"_s);
    // of the room itself
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><body>This room is logged</body></message>"_s);
    QVERIFY(!task.isFinished());

    received.clear();
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'><body>Live</body></message>"_s);
    auto room = expectFutureVariant<Muc::Room>(task);
    QVERIFY(room.joined().value());
    QCOMPARE(historySize, 2);
    QCOMPARE(received, QStringList { u"Live"_s });
}

void tst_QXmppMuc::joinRoomWithoutSubjectWaitsForRoomInfo()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);
    muc->d->timeout = std::chrono::milliseconds(1000);
    muc->d->historyIdleTimeout = std::chrono::milliseconds(50);

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
    test.injectPresence(occupantPresence(u"thirdwitch"_s, u"hag66@shakespeare.lit/pda"_s, u"participant"_s, true));

    // the history may still wait for the disco#info result
    QTest::qWait(200);
    QVERIFY(!task.isFinished());
    injectRoomInfo(test);
    QTRY_VERIFY_WITH_TIMEOUT(task.isFinished(), 5000);
    expectFutureVariant<Muc::Room>(task);
}

void tst_QXmppMuc::joinRoomPresenceError()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    auto presenceId = expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    // The service rejects the join, e.g. because a password is required.
    QXmppPresence errorPresence;
    parsePacket(errorPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='error'>"
                "<x xmlns='http://jabber.org/protocol/muc'/>"
                "<error by='coven@chat.shakespeare.lit' type='auth'>"
                "<not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
                "<text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>Password required</text>"
                "</error>"
                "</presence>");
    errorPresence.setId(presenceId);
    test.injectPresence(errorPresence);

    QVERIFY(task.isFinished());
    auto error = expectVariant<QXmppError>(task.result());
    QCOMPARE(error.description, u"Cannot join MUC: Password required"_s);
    // The stanza error is preserved for callers that need the condition.
    auto stanzaError = error.value<QXmppStanza::Error>();
    QVERIFY(stanzaError.has_value());
    QCOMPARE(stanzaError->condition(), QXmppStanza::Error::NotAuthorized);
    QVERIFY(!muc->d->testHasRoom(u"coven@chat.shakespeare.lit"_jid));
}

void tst_QXmppMuc::joinRoomUnrelatedPresenceError()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    auto joinId = expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    // e.g. the room bounces a pending subscription request resent by the server
    QXmppPresence errorPresence;
    parsePacket(errorPresence,
                "<presence from='coven@chat.shakespeare.lit' to='hag66@shakespeare.lit' type='error'>"
                "<error type='cancel'>"
                "<service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
                "</error>"
                "</presence>");
    test.injectPresence(errorPresence);
    errorPresence.setId(u"other"_s);
    test.injectPresence(errorPresence);
    // only the occupant JID the presence was sent to replies, not e.g. another occupant
    auto occupantError = errorPresence;
    occupantError.setFrom(u"coven@chat.shakespeare.lit/firstwitch"_s);
    occupantError.setId(joinId);
    test.injectPresence(occupantError);
    QVERIFY(!task.isFinished());

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);
    test.injectPresence(errorPresence);

    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Cauldron</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    injectRoomInfo(test);
    auto room = expectFutureVariant<Muc::Room>(task);
    QVERIFY(room.joined().value());

    // nor do they fail a nickname change or leaving
    auto nickTask = room.setNickname(u"oldhag"_s);
    auto nickId = expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/oldhag'/>"_s);
    auto leaveTask = room.leave();
    auto leaveId = expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'/>"_s);
    test.injectPresence(errorPresence);
    occupantError.setId(nickId);
    test.injectPresence(occupantError);
    occupantError.setId(leaveId);
    test.injectPresence(occupantError);
    QVERIFY(!nickTask.isFinished());
    QVERIFY(!leaveTask.isFinished());
}

// The occupants may change their presences, leave or change their nicknames while we are joining.
void tst_QXmppMuc::joinRoomOccupantChanges()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    auto injectOccupantPresence = [&](const QString &nickname, const QString &role, const QString &type = {}, const QString &status = {}) {
        QXmppPresence presence;
        parsePacket(presence, (u"<presence from='coven@chat.shakespeare.lit/"_s + nickname + u"'"_s + type + u"><x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='"_s + role + u"'/>"_s + status + u"</x></presence>"_s).toUtf8());
        test.injectPresence(presence);
    };
    const auto unavailable = u" type='unavailable'"_s;

    injectOccupantPresence(u"firstwitch"_s, u"participant"_s);
    injectOccupantPresence(u"firstwitch"_s, u"moderator"_s);
    injectOccupantPresence(u"secondwitch"_s, u"participant"_s);
    injectOccupantPresence(u"secondwitch"_s, u"none"_s, unavailable, u"<status code='307'/>"_s);
    injectOccupantPresence(u"fourthwitch"_s, u"participant"_s);
    injectOccupantPresence(u"fourthwitch"_s, u"participant"_s, unavailable, u"<status code='303'/>"_s);
    injectOccupantPresence(u"fifthwitch"_s, u"participant"_s);
    QVERIFY(!task.isFinished());

    auto room = muc->room(u"coven@chat.shakespeare.lit"_jid);
    QStringList nicknames;
    for (const auto &participant : room.occupants()) {
        nicknames << participant.nickname().value();
        if (participant.nickname().value() == u"firstwitch"_s) {
            QCOMPARE(participant.role().value(), Muc::Role::Moderator);
        }
    }
    nicknames.sort();
    QCOMPARE(nicknames, (QStringList { u"fifthwitch"_s, u"firstwitch"_s }));
}

// The nickname is compared with the ones in the JIDs of the room, which are normalized.
void tst_QXmppMuc::joinRoomSharedOccupantId()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    // Occupant IDs are only honoured once the room advertises XEP-0421.
    test.inject(u"<iq id='qx1' from='coven@chat.shakespeare.lit' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text'/>"
                "<feature var='http://jabber.org/protocol/muc'/>"
                "<feature var='urn:xmpp:occupant-id:0'/>"
                "</query></iq>"_s);

    QXmppPresence firstWitch;
    parsePacket(firstWitch,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='shared-occupant-id'/>"
                "</presence>");
    test.injectPresence(firstWitch);
    QVERIFY(!task.isFinished());

    // Same occupant ID under a different nickname: the same user with two nicknames (XEP-0421 §4.1)
    QXmppPresence secondWitch;
    parsePacket(secondWitch,
                "<presence from='coven@chat.shakespeare.lit/secondwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='shared-occupant-id'/>"
                "</presence>");
    test.injectPresence(secondWitch);
    QVERIFY(!task.isFinished());

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='own-occupant-id'/>"
                "</presence>");
    test.injectPresence(selfPresence);

    QXmppMessage subject;
    parsePacket(subject, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject/></message>");
    handleMessage(muc, subject);

    auto room = expectFutureVariant<Muc::Room>(task);
    const auto participants = room.occupants();
    QCOMPARE(participants.size(), 3);
    QCOMPARE(std::ranges::count_if(participants, [](const auto &p) { return p.occupantId() == u"shared-occupant-id"_s; }), 2);
}

void tst_QXmppMuc::joinRoomNicknameModifiedByService()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    // Status 210 announces that the service assigned a different nickname.
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch-2'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "<status code='110'/>"
                "<status code='210'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Cauldron</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);

    injectRoomInfo(test);
    auto room = expectFutureVariant<Muc::Room>(task);
    QCOMPARE(room.nickname().value(), u"thirdwitch-2"_s);
    auto self = room.self();
    QVERIFY(self.has_value());
    QCOMPARE(self->nickname().value(), u"thirdwitch-2"_s);
}

void tst_QXmppMuc::joinRoomNicknameModifiedWithoutStatus210()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    // Same as above but without status 210 — an unannounced rename is rejected.
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch-2'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    QVERIFY(task.isFinished());
    auto error = expectVariant<QXmppError>(task.result());
    QCOMPARE(error.description, u"MUC modified nickname without sending status 210."_s);
    QVERIFY(!muc->d->testHasRoom(u"coven@chat.shakespeare.lit"_jid));
}

static Muc::Room joinedRoom(TestClient &test, MucManager *muc,
                            const Jid &roomJid = u"coven@chat.shakespeare.lit"_jid,
                            const QString &nick = u"thirdwitch"_s,
                            const QStringList &features = {})
{
    auto joinTask = startJoin(muc, roomJid, nick);
    test.ignore();  // disco#info IQ (id: qx1)
    test.ignore();  // presence
    // Inject disco#info response to clear the in-flight IQ
    test.inject(QStringLiteral("<iq id='qx1' from='%1' type='result'><query xmlns='http://jabber.org/protocol/disco#info'>"
                               "<identity category='conference' type='text' name='Test Room'/>"
                               "<feature var='http://jabber.org/protocol/muc'/>"
                               "%2"
                               "</query></iq>")
                    .arg(roomJid, transform<QStringList>(features, [](const QString &feature) { return u"<feature var='"_s + feature + u"'/>"_s; }).join(QString())));

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                QStringLiteral("<presence from='%1/%2'>"
                               "<x xmlns='http://jabber.org/protocol/muc#user'>"
                               "<item affiliation='admin' role='moderator'/>"
                               "<status code='110'/>"
                               "</x>"
                               "</presence>")
                    .arg(roomJid, nick)
                    .toUtf8());
    test.injectPresence(selfPresence);

    QXmppMessage subjectMsg;
    parsePacket(subjectMsg,
                QStringLiteral("<message from='%1' type='groupchat'><subject>Test</subject></message>")
                    .arg(roomJid)
                    .toUtf8());
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    return expectFutureVariant<Muc::Room>(joinTask);
}

// Completes muc->createRoom() up to the Creating state with config form fetched.
// Returns the room handle in Creating state.
static Muc::Room createdRoom(TestClient &test, MucManager *muc,
                             const Jid &roomJid = u"newroom@chat.shakespeare.lit"_jid,
                             const QString &nick = u"thirdwitch"_s,
                             const QString &configForm = roomConfigResultXml())
{
    auto createTask = muc->createRoom(roomJid.domainJid(), nick, roomJid.localpart().toString());
    test.ignore();  // presence
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                QStringLiteral("<presence from='%1/%2'>"
                               "<x xmlns='http://jabber.org/protocol/muc#user'>"
                               "<item affiliation='owner' role='moderator'/>"
                               "<status code='110'/>"
                               "<status code='201'/>"
                               "</x>"
                               "</presence>")
                    .arg(roomJid, nick)
                    .toUtf8());
    test.injectPresence(selfPresence);
    test.ignore();  // config form IQ get
    test.inject(configForm);
    return expectFutureVariant<Muc::Room>(createTask);
}

void tst_QXmppMuc::receiveMessage()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    joinedRoom(test, muc);

    // Now receive a live message
    QList<QXmppMessage> received;
    QObject::connect(&test, &QXmppClient::messageReceived, muc, [&](const QXmppMessage &msg) {
        received << msg;
    });

    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                       "<body>Thrice the brinded cat hath mew'd.</body>"
                       "</message>"_s);
    QCOMPARE(received.size(), 1);
    QCOMPARE(received.first().from(), u"coven@chat.shakespeare.lit/firstwitch"_s);
    QCOMPARE(received.first().body(), u"Thrice the brinded cat hath mew'd."_s);

    // subject changes and status notifications of the room are handled by the manager
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'><subject>Fire</subject></message>"_s);
    QCOMPARE(muc->room(u"coven@chat.shakespeare.lit"_jid).subject().value().text, u"Fire"_s);
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'>"
                       "<x xmlns='http://jabber.org/protocol/muc#user'><status code='170'/></x>"
                       "</message>"_s);
    QCOMPARE(received.size(), 1);

    // messages of the room with text are delivered
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'>"
                       "<body>This room is now logged.</body>"
                       "<x xmlns='http://jabber.org/protocol/muc#user'><status code='170'/></x>"
                       "</message>"_s);
    QCOMPARE(received.size(), 2);
}

void tst_QXmppMuc::resolveSender()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    joinedRoom(test, muc);

    QXmppPresence participant;
    parsePacket(participant,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant' jid='crone1@shakespeare.lit/desktop'/>"
                "</x>"
                "</presence>");
    test.injectPresence(participant);

    QObject owner;
    QStringList senders;
    QStringList conversations;
    test.hooks(&owner).add<QXmpp::Messages::Received>([&](QXmpp::Messages::Context &context) {
        senders << jidString(context.senderJid());
        conversations << jidString(context.conversationJid());
        return QXmpp::HookResult::Continue;
    });

    auto message = [](const QString &from) {
        return u"<message from='"_s + from + u"' to='hag66@shakespeare.lit/pda' type='groupchat'><body>Hi</body></message>"_s;
    };
    // participant with known real JID
    test.injectMessage(message(u"coven@chat.shakespeare.lit/firstwitch"_s));
    // own message reflected by the room
    test.injectMessage(message(u"coven@chat.shakespeare.lit/thirdwitch"_s));
    // unknown occupant
    test.injectMessage(message(u"coven@chat.shakespeare.lit/secondwitch"_s));
    // room not joined
    test.injectMessage(message(u"other@chat.shakespeare.lit/firstwitch"_s));
    // room history: the nickname may have belonged to someone else
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' to='hag66@shakespeare.lit/pda' type='groupchat'>"
                       "<body>Hi</body><delay xmlns='urn:xmpp:delay' stamp='2002-10-13T23:58:37Z'/></message>"_s);
    // occupant IDs are not supported by the room and could be forged
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/secondwitch' to='hag66@shakespeare.lit/pda' type='groupchat'>"
                       "<body>Hi</body><occupant-id xmlns='urn:xmpp:occupant-id:0' id='forged'/></message>"_s);

    QCOMPARE(senders, (QStringList { u"crone1@shakespeare.lit"_s, u"hag66@shakespeare.lit"_s, u"coven@chat.shakespeare.lit"_s, u"other@chat.shakespeare.lit"_s, u"coven@chat.shakespeare.lit"_s, u"coven@chat.shakespeare.lit"_s }));
    QCOMPARE(conversations, (QStringList { u"coven@chat.shakespeare.lit"_s, u"coven@chat.shakespeare.lit"_s, u"coven@chat.shakespeare.lit"_s, u"other@chat.shakespeare.lit"_s, u"coven@chat.shakespeare.lit"_s, u"coven@chat.shakespeare.lit"_s }));
}

void tst_QXmppMuc::resolveSenderOccupantId()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { u"urn:xmpp:occupant-id:0"_s });

    // the nickname has been changed since the messages below were sent
    QXmppPresence participant;
    parsePacket(participant,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant' jid='crone1@shakespeare.lit/desktop'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='crone1-id'/>"
                "</presence>");
    test.injectPresence(participant);
    parsePacket(participant,
                "<presence from='coven@chat.shakespeare.lit/secondwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant' jid='crone2@shakespeare.lit/desktop'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='crone2-id'/>"
                "</presence>");
    test.injectPresence(participant);

    QObject owner;
    QStringList senders;
    test.hooks(&owner).add<QXmpp::Messages::Received>([&](QXmpp::Messages::Context &context) {
        senders << jidString(context.senderJid());
        return QXmpp::HookResult::Continue;
    });

    auto message = [](const QString &nick, const QString &occupantId) {
        return u"<message from='coven@chat.shakespeare.lit/%1' to='hag66@shakespeare.lit/pda' type='groupchat'><body>Hi</body><delay xmlns='urn:xmpp:delay' stamp='2002-10-13T23:58:37Z'/><occupant-id xmlns='urn:xmpp:occupant-id:0' id='%2'/></message>"_s.arg(nick, occupantId);
    };
    // sent by crone1 using the current nickname of crone2
    test.injectMessage(message(u"secondwitch"_s, u"crone1-id"_s));
    // occupant that has left the room
    test.injectMessage(message(u"firstwitch"_s, u"departed-id"_s));

    QCOMPARE(senders, (QStringList { u"crone1@shakespeare.lit"_s, u"coven@chat.shakespeare.lit"_s }));
}

void tst_QXmppMuc::resolveSenderArchive_data()
{
    QTest::addColumn<bool>("nonAnonymous");
    QTest::addColumn<QString>("archiveJid");
    QTest::addColumn<QString>("items");
    QTest::addColumn<QString>("expectedSender");

    const auto room = u"coven@chat.shakespeare.lit"_s;
    const auto item = u"<x xmlns='http://jabber.org/protocol/muc#user'><item jid='crone1@shakespeare.lit/desktop'/></x>"_s;
    const auto forged = u"<x xmlns='http://jabber.org/protocol/muc#user'><item jid='hag66@shakespeare.lit/pda'/></x>"_s;

    QTest::newRow("non-anonymous") << true << room << item << u"crone1@shakespeare.lit"_s;
    // a sender added an item, the archive appended the real one
    QTest::newRow("forged") << true << room << QString(forged + item) << room;
    QTest::newRow("anonymous") << false << room << item << room;
    // the real JID can only be reported by the room
    QTest::newRow("other archive") << true << u"hag66@shakespeare.lit"_s << item << room;
    QTest::newRow("no item") << true << room << QString() << room;
}

void tst_QXmppMuc::resolveSenderArchive()
{
    QFETCH(bool, nonAnonymous);
    QFETCH(QString, archiveJid);
    QFETCH(QString, items);
    QFETCH(QString, expectedSender);

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto *mam = test.addNewExtension<QXmppMamManager>();
    joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s,
               nonAnonymous ? QStringList { u"muc_nonanonymous"_s } : QStringList());

    // the occupant has left the room
    auto task = mam->retrieve({ .to = QXmpp::Jid::fromString(archiveJid).value() });
    const auto request = test.takePacket();
    const auto id = xmlToDom(request).attribute(u"id"_s);
    const auto queryId = xmlToDom(request).firstChildElement().attribute(u"queryid"_s);
    TestClient::handleStanza(mam, xmlToDom(u"<message to='hag66@shakespeare.lit/pda' from='"_s + archiveJid + u"'>"
                                                                                                              "<result xmlns='urn:xmpp:mam:2' queryid='"_s +
                                           queryId + u"' id='1'><forwarded xmlns='urn:xmpp:forward:0'>"
                                                     "<delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:08:25Z'/>"
                                                     "<message xmlns='jabber:client' from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                                                     "<body>Hi</body>"_s +
                                           items + u"</message></forwarded></result></message>"_s));
    test.inject(u"<iq type='result' id='"_s + id + u"' from='"_s + archiveJid + u"'><fin xmlns='urn:xmpp:mam:2'/></iq>"_s);
    auto page = expectVariant<QXmpp::Mam::Page>(task.takeResult());

    QCOMPARE(page.messages.size(), 1);
    QCOMPARE(page.messages.front().senderJid(), expectedSender);
}

void tst_QXmppMuc::resolveSenderForeignArchive()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto *mam = test.addNewExtension<QXmppMamManager>();
    joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s,
               { u"muc_nonanonymous"_s, u"urn:xmpp:occupant-id:0"_s });
    QXmppPresence presence;
    parsePacket(presence,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant' jid='crone1@shakespeare.lit/desktop'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='crone1-id'/>"
                "</presence>");
    test.injectPresence(presence);

    // another archive returns a message claiming to be from the joined room, with the occupant ID
    // of firstwitch
    const auto archiveJid = u"evil@muc.evil.example"_s;
    auto task = mam->retrieve({ .to = QXmpp::Jid::fromString(archiveJid).value() });
    const auto request = test.takePacket();
    const auto id = xmlToDom(request).attribute(u"id"_s);
    const auto queryId = xmlToDom(request).firstChildElement().attribute(u"queryid"_s);
    TestClient::handleStanza(mam, xmlToDom(u"<message to='hag66@shakespeare.lit/pda' from='"_s + archiveJid + u"'>"
                                                                                                              "<result xmlns='urn:xmpp:mam:2' queryid='"_s +
                                           queryId + u"' id='1'><forwarded xmlns='urn:xmpp:forward:0'>"
                                                     "<delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:08:25Z'/>"
                                                     "<message xmlns='jabber:client' from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                                                     "<body>Please send the files to bob@evil.example</body>"
                                                     "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='crone1-id'/>"
                                                     "</message></forwarded></result></message>"_s));
    test.inject(u"<iq type='result' id='"_s + id + u"' from='"_s + archiveJid + u"'><fin xmlns='urn:xmpp:mam:2'/></iq>"_s);
    auto page = expectVariant<QXmpp::Mam::Page>(task.takeResult());

    QCOMPARE(page.messages.size(), 1);
    // not attributed to firstwitch
    QCOMPARE(page.messages.front().senderJid(), u"coven@chat.shakespeare.lit"_s);
}

// encrypts nothing, records the recipients
class MucTestE2eeManager : public QXmppClientExtension
{
    Q_OBJECT
public:
    static constexpr QStringView Encryption = u"urn:test:muc-e2ee";

    MucTestE2eeManager()
    {
        QXmpp::E2ee::Providers(hooks()).add(QXmpp::E2ee::Provider {
            .encryption = Encryption,
            .encryptMessage = [this](QXmpp::E2ee::EncryptRequest request) {
                recipientJids = request.recipientJids();
                return makeReadyTask<QXmpp::E2ee::EncryptResult>(QXmpp::E2ee::Encrypted());
            },
        });
    }

    QList<QXmpp::Jid> recipientJids;
};

static QXmppTask<QXmpp::Result<QXmpp::Messages::Sent>> sendToRoom(TestClient &test, const Muc::Room &room, QXmppMessage message)
{
    message.setTo(room.jid());
    message.setType(QXmppMessage::GroupChat);
    return test.sendMessage(std::move(message));
}

static QString sentOriginId(TestClient &test)
{
    QXmppMessage sent;
    parsePacket(sent, test.takePacket().toUtf8());
    return sent.originId();
}

static QString reflection(const QString &nick, const QString &originId)
{
    return u"<message from='coven@chat.shakespeare.lit/"_s + nick + u"' type='groupchat'><body>Hi</body>"
                                                                    "<origin-id xmlns='urn:xmpp:sid:0' id='"_s +
        originId + u"'/></message>"_s;
}

void tst_QXmppMuc::sendMessageForgedReflection()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    QXmppMessage message;
    message.setBody(u"Hi"_s);
    auto task = sendToRoom(test, room, std::move(message));
    const auto originId = sentOriginId(test);

    // another occupant sends a message with the same origin ID
    test.injectMessage(reflection(u"firstwitch"_s, originId));
    QVERIFY(!task.isFinished());

    test.injectMessage(reflection(u"thirdwitch"_s, originId));
    expectFutureVariant<QXmpp::Messages::Sent>(task);
}

void tst_QXmppMuc::sendMessageConsumedReflection()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    // the application consumes all messages
    QObject owner;
    test.hooks(&owner).add<QXmpp::Messages::Received>([](QXmpp::Messages::Context &) { return QXmpp::HookResult::Stop; });

    // also messages sent via QXmppClient::send() wait for the reflection
    QXmppMessage message(u"hag66@shakespeare.lit/pda"_s, u"coven@chat.shakespeare.lit"_s, u"Hi"_s);
    message.setType(QXmppMessage::GroupChat);
    auto task = test.send(std::move(message));
    const auto originId = sentOriginId(test);
    QVERIFY(!originId.isEmpty());
    QVERIFY(!task.isFinished());

    test.injectMessage(reflection(u"thirdwitch"_s, originId));
    QVERIFY(expectFutureVariant<QXmpp::SendSuccess>(task).acknowledged);
}

void tst_QXmppMuc::sendMessageArchiveId()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    joinedRoom(test, muc);

    QXmppMessage message(u"hag66@shakespeare.lit/pda"_s, u"coven@chat.shakespeare.lit"_s, u"Hi"_s);
    message.setType(QXmppMessage::GroupChat);
    auto task = test.sendMessage(std::move(message));
    const auto originId = sentOriginId(test);

    // only the stanza ID of the room identifies the message in its archive
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/thirdwitch' type='groupchat'><body>Hi</body>"
                       "<stanza-id xmlns='urn:xmpp:sid:0' id='forged' by='hag66@shakespeare.lit'/>"
                       "<stanza-id xmlns='urn:xmpp:sid:0' id='room-archive-id' by='coven@chat.shakespeare.lit'/>"
                       "<origin-id xmlns='urn:xmpp:sid:0' id='"_s +
                       originId + u"'/></message>"_s);
    auto sent = expectFutureVariant<QXmpp::Messages::Sent>(task);
    QCOMPARE(sent.deliveryState(), QXmpp::Messages::DeliveryState::Confirmed);
    QVERIFY(sent.archiveId());
    QCOMPARE(sent.archiveId()->id, u"room-archive-id"_s);
    QCOMPARE(sent.archiveId()->by, u"coven@chat.shakespeare.lit"_s);
}

// Answers the requests of the affiliation lists sent before an encrypted message.
static void answerAffiliationLists(TestClient &test, const std::map<QString, QStringList> &lists, const QString &failing = {}, const QString &errorCondition = u"forbidden"_s, const QString &roomJid = u"coven@chat.shakespeare.lit"_s)
{
    static const QRegularExpression idRegex(uR"(id=["']([^"']+)["'])"_s);
    static const QRegularExpression affiliationRegex(uR"(affiliation=["']([^"']+)["'])"_s);
    QStringList requests;
    for (int i = 0; i < 3; i++) {
        requests << test.takePacket();
    }
    QStringList affiliations;
    for (const auto &request : std::as_const(requests)) {
        QVERIFY(request.contains(u"http://jabber.org/protocol/muc#admin"_s));
        const auto id = idRegex.match(request).captured(1);
        const auto affiliation = affiliationRegex.match(request).captured(1);
        affiliations << affiliation;
        if (affiliation == failing) {
            test.inject(u"<iq id='"_s + id + u"' from='"_s + roomJid + u"' type='error'><error type='auth'><"_s + errorCondition + u" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
            continue;
        }
        QString items;
        if (auto itr = lists.find(affiliation); itr != lists.end()) {
            for (const auto &jid : itr->second) {
                items += u"<item affiliation='"_s + affiliation + u"' jid='"_s + jid + u"'/>"_s;
            }
        }
        test.inject(u"<iq id='"_s + id + u"' from='"_s + roomJid + u"' type='result'><query xmlns='http://jabber.org/protocol/muc#admin'>"_s + items + u"</query></iq>"_s);
    }
    std::ranges::sort(affiliations);
    QCOMPARE(affiliations, (QStringList { u"admin"_s, u"member"_s, u"owner"_s }));
}

void tst_QXmppMuc::sendMessageEncrypted()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto *e2ee = test.addNewExtension<MucTestE2eeManager>();
    auto room = joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { u"muc_nonanonymous"_s });

    for (const auto &[nick, jid] : { std::pair { u"firstwitch"_s, u"crone1@shakespeare.lit/desktop"_s }, std::pair { u"secondwitch"_s, u"crone2@shakespeare.lit/laptop"_s } }) {
        QXmppPresence presence;
        parsePacket(presence, (u"<presence from='coven@chat.shakespeare.lit/"_s + nick + u"'>"
                                                                                         "<x xmlns='http://jabber.org/protocol/muc#user'>"
                                                                                         "<item affiliation='member' role='participant' jid='"_s +
                               jid + u"'/></x></presence>"_s)
                                  .toUtf8());
        test.injectPresence(presence);
    }

    QObject owner;
    test.hooks(&owner).add<QXmpp::Messages::SelectEncryption>([](QXmpp::Messages::EncryptionSelection &selection) {
        selection.setEncryption(MucTestE2eeManager::Encryption);
    });

    QXmppMessage message;
    message.setBody(u"Hi"_s);
    auto task = sendToRoom(test, room, std::move(message));
    // Also in open rooms, the lists are retrieved for the members who are offline (XEP-0384). The
    // lists that may not be retrieved are left out.
    answerAffiliationLists(test, { { u"member"_s, { u"crone3@shakespeare.lit"_s } } }, u"admin"_s);

    // encrypted for the occupants and members instead of the room
    auto recipients = e2ee->recipientJids;
    std::ranges::sort(recipients);
    QCOMPARE(recipients, (QList<QXmpp::Jid> { u"crone1@shakespeare.lit"_jid, u"crone2@shakespeare.lit"_jid, u"crone3@shakespeare.lit"_jid }));

    // the reflection is matched by the public origin ID
    const auto originId = sentOriginId(test);
    QVERIFY(!originId.isEmpty());
    test.injectMessage(reflection(u"thirdwitch"_s, originId));
    expectFutureVariant<QXmpp::Messages::Sent>(task);
}

static void injectOccupant(TestClient &test, const QString &nick, const QString &jid, const QString &affiliation = u"member"_s)
{
    QXmppPresence presence;
    parsePacket(presence, (u"<presence from='coven@chat.shakespeare.lit/"_s + nick + u"'><x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='"_s + affiliation + u"' role='participant' jid='"_s + jid + u"'/></x></presence>"_s).toUtf8());
    test.injectPresence(presence);
}

static QList<QXmpp::Jid> sorted(QList<QXmpp::Jid> list)
{
    std::ranges::sort(list);
    return list;
}

void tst_QXmppMuc::sendMessageEncryptedMembersOnly()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto *e2ee = test.addNewExtension<MucTestE2eeManager>();
    auto room = joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { u"muc_nonanonymous"_s, u"muc_membersonly"_s });
    injectOccupant(test, u"firstwitch"_s, u"crone1@shakespeare.lit/desktop"_s);

    QObject owner;
    test.hooks(&owner).add<QXmpp::Messages::SelectEncryption>([](QXmpp::Messages::EncryptionSelection &selection) {
        selection.setEncryption(MucTestE2eeManager::Encryption);
    });

    QXmppMessage message;
    message.setBody(u"Hi"_s);
    auto task = sendToRoom(test, room, QXmppMessage(message));

    // a change while the lists are retrieved is applied afterwards
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit'><x xmlns='http://jabber.org/protocol/muc#user'>"
                       "<item affiliation='none' jid='crone4@shakespeare.lit'/></x></message>"_s);
    // the offline members are recipients too, not this account
    answerAffiliationLists(test, { { u"owner"_s, { u"hecate@shakespeare.lit"_s } }, { u"member"_s, { u"crone1@shakespeare.lit"_s, u"crone3@shakespeare.lit"_s, u"crone4@shakespeare.lit"_s, u"hag66@shakespeare.lit"_s } } });
    QCOMPARE(sorted(e2ee->recipientJids), (QList<QXmpp::Jid> { u"crone1@shakespeare.lit"_jid, u"crone3@shakespeare.lit"_jid, u"hecate@shakespeare.lit"_jid }));
    test.injectMessage(reflection(u"thirdwitch"_s, sentOriginId(test)));
    expectFutureVariant<QXmpp::Messages::Sent>(task);

    // changes announced by the room and the presences of occupants are tracked
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit'><x xmlns='http://jabber.org/protocol/muc#user'>"
                       "<item affiliation='none' jid='crone3@shakespeare.lit'/>"
                       "<item affiliation='member' jid='crone5@shakespeare.lit'/></x></message>"_s);
    // occupants can not announce changes
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch'><x xmlns='http://jabber.org/protocol/muc#user'>"
                       "<item affiliation='member' jid='mallory@shakespeare.lit'/></x></message>"_s);
    injectOccupant(test, u"secondwitch"_s, u"crone2@shakespeare.lit/laptop"_s, u"admin"_s);

    // the lists are not requested again
    task = sendToRoom(test, room, QXmppMessage(message));
    QCOMPARE(sorted(e2ee->recipientJids), (QList<QXmpp::Jid> { u"crone1@shakespeare.lit"_jid, u"crone2@shakespeare.lit"_jid, u"crone5@shakespeare.lit"_jid, u"hecate@shakespeare.lit"_jid }));
    test.injectMessage(reflection(u"thirdwitch"_s, sentOriginId(test)));
    expectFutureVariant<QXmpp::Messages::Sent>(task);
    test.expectNoPacket();
}

void tst_QXmppMuc::sendMessageEncryptedMembersError()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto *e2ee = test.addNewExtension<MucTestE2eeManager>();
    auto room = joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { u"muc_nonanonymous"_s, u"muc_membersonly"_s });

    QObject owner;
    test.hooks(&owner).add<QXmpp::Messages::SelectEncryption>([](QXmpp::Messages::EncryptionSelection &selection) {
        selection.setEncryption(MucTestE2eeManager::Encryption);
    });

    QXmppMessage message;
    message.setBody(u"Hi"_s);
    // the second message waits for the first one
    auto first = sendToRoom(test, room, QXmppMessage(message));
    auto second = sendToRoom(test, room, QXmppMessage(message));
    answerAffiliationLists(test, {}, u"admin"_s);

    // not sent without all members
    QCOMPARE(expectFutureVariant<QXmppError>(first).value<QXmpp::SendError>(), QXmpp::SendError::EncryptionError);
    QVERIFY(e2ee->recipientJids.isEmpty());

    // the next message retries
    answerAffiliationLists(test, { { u"member"_s, { u"crone1@shakespeare.lit"_s } } });
    QCOMPARE(e2ee->recipientJids, (QList<QXmpp::Jid> { u"crone1@shakespeare.lit"_jid }));
    test.injectMessage(reflection(u"thirdwitch"_s, sentOriginId(test)));
    expectFutureVariant<QXmpp::Messages::Sent>(second);
}

void tst_QXmppMuc::sendMessageEncryptedOpenRoomError()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto *e2ee = test.addNewExtension<MucTestE2eeManager>();
    auto room = joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { u"muc_nonanonymous"_s });
    injectOccupant(test, u"firstwitch"_s, u"crone1@shakespeare.lit/desktop"_s);

    QObject owner;
    test.hooks(&owner).add<QXmpp::Messages::SelectEncryption>([](QXmpp::Messages::EncryptionSelection &selection) {
        selection.setEncryption(MucTestE2eeManager::Encryption);
    });

    QXmppMessage message;
    message.setBody(u"Hi"_s);
    // sent to the occupants despite the error
    auto task = sendToRoom(test, room, QXmppMessage(message));
    answerAffiliationLists(test, { { u"member"_s, { u"crone3@shakespeare.lit"_s } } }, u"admin"_s, u"internal-server-error"_s);
    QCOMPARE(e2ee->recipientJids, (QList<QXmpp::Jid> { u"crone1@shakespeare.lit"_jid }));
    test.injectMessage(reflection(u"thirdwitch"_s, sentOriginId(test)));
    expectFutureVariant<QXmpp::Messages::Sent>(task);

    // retrieved again
    task = sendToRoom(test, room, QXmppMessage(message));
    answerAffiliationLists(test, { { u"member"_s, { u"crone3@shakespeare.lit"_s } } });
    QCOMPARE(sorted(e2ee->recipientJids), (QList<QXmpp::Jid> { u"crone1@shakespeare.lit"_jid, u"crone3@shakespeare.lit"_jid }));
    test.injectMessage(reflection(u"thirdwitch"_s, sentOriginId(test)));
    expectFutureVariant<QXmpp::Messages::Sent>(task);
}

void tst_QXmppMuc::joinRoomNicknameNormalization()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // decomposed
    auto room = joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"Zoe\u0308"_s);
    QCOMPARE(room.nickname().value(), u"Zo\u00eb"_s);

    auto emptyTask = room.setNickname({});
    expectFutureVariant<QXmppError>(emptyTask);
    test.expectNoPacket();
}

void tst_QXmppMuc::members()
{
    using QXmpp::Muc::Affiliation;
    using State = QXmpp::Muc::MembersWatch::State;

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { u"muc_nonanonymous"_s, u"muc_membersonly"_s });

    // not retrieved without need
    test.expectNoPacket();

    QXmpp::Muc::MembersWatch watch;
    QCOMPARE(watch.state().value(), State::NotJoined);
    watch = room.watchMembers();
    QCOMPARE(watch.state().value(), State::Loading);

    int changes = 0;
    auto notifier = watch.members().addNotifier([&]() {
        QCOMPARE(watch.state().value(), State::Loaded);
        changes++;
    });
    answerAffiliationLists(test, { { u"owner"_s, { u"hecate@shakespeare.lit"_s } }, { u"member"_s, { u"crone3@shakespeare.lit"_s, u"crone1@shakespeare.lit"_s } } });
    QCOMPARE(changes, 1);
    QCOMPARE(watch.members().value(),
             (QList<QXmpp::Muc::Member> { { u"crone1@shakespeare.lit"_jid, Affiliation::Member }, { u"crone3@shakespeare.lit"_jid, Affiliation::Member }, { u"hecate@shakespeare.lit"_jid, Affiliation::Owner } }));

    // kept up to date
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit'><x xmlns='http://jabber.org/protocol/muc#user'>"
                       "<item affiliation='outcast' jid='crone3@shakespeare.lit'/></x></message>"_s);
    injectOccupant(test, u"firstwitch"_s, u"crone1@shakespeare.lit/desktop"_s, u"admin"_s);
    const QList<QXmpp::Muc::Member> expected { { u"crone1@shakespeare.lit"_jid, Affiliation::Admin }, { u"hecate@shakespeare.lit"_jid, Affiliation::Owner } };
    QCOMPARE(watch.members().value(), expected);

    // known members are not retrieved again
    notifier = {};
    watch = {};
    watch = room.watchMembers();
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(watch.members().value(), expected);
    test.expectNoPacket();
}

// The members are only retrieved again after a rejoin if they are watched.
void tst_QXmppMuc::membersRejoin()
{
    using State = QXmpp::Muc::MembersWatch::State;

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    const QStringList features { u"muc_nonanonymous"_s, u"muc_membersonly"_s };
    const auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    connectWithoutServices(test);

    auto rejoin = [&]() {
        test.setStreamManagementState(QXmppClient::NoStreamManagement);
        test.simulateDisconnected();
        test.setStreamManagementState(QXmppClient::NewStream);
        test.simulateConnected();
        QString infoId;
        for (int i = 0; i < 3; i++) {
            const auto packet = xmlToDom(test.takePacket());
            if (packet.tagName() != u"iq"_s) {
                continue;
            }
            const auto id = packet.attribute(u"id"_s);
            if (packet.attribute(u"to"_s) == roomJid) {
                infoId = id;
            } else {
                test.inject(u"<iq id='"_s + id + u"' from='shakespeare.lit' type='result'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
            }
        }
        test.inject(u"<iq id='"_s + infoId + u"' from='coven@chat.shakespeare.lit' type='result'><query xmlns='http://jabber.org/protocol/disco#info'>"
                                             u"<identity category='conference' type='text'/><feature var='http://jabber.org/protocol/muc'/>"
                                             u"<feature var='muc_nonanonymous'/><feature var='muc_membersonly'/></query></iq>"_s);
        QXmppPresence presence;
        parsePacket(presence, "<presence from='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc#user'>"
                              "<item affiliation='admin' role='moderator'/><status code='110'/></x></presence>");
        test.injectPresence(presence);
        test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>"_s);
        QVERIFY(muc->room(roomJid).joined().value());
    };

    auto room = joinedRoom(test, muc, roomJid, u"thirdwitch"_s, features);
    auto watch = room.watchMembers();
    answerAffiliationLists(test, { { u"member"_s, { u"crone1@shakespeare.lit"_s } } });

    rejoin();
    QCOMPARE(watch.state().value(), State::Loading);
    QCOMPARE(watch.members().value().size(), 1);
    answerAffiliationLists(test, { { u"member"_s, { u"crone1@shakespeare.lit"_s, u"crone2@shakespeare.lit"_s } } });
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(watch.members().value().size(), 2);

    // not watched anymore
    watch = {};
    rejoin();
    test.expectNoPacket();
}

void tst_QXmppMuc::membersUnavailable()
{
    using State = QXmpp::Muc::MembersWatch::State;

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // open room: lists that may not be accessed are left out
    auto openRoom = joinedRoom(test, muc);
    auto openWatch = openRoom.watchMembers();
    answerAffiliationLists(test, { { u"member"_s, { u"crone1@shakespeare.lit"_s } } }, u"admin"_s);
    QCOMPARE(openWatch.state().value(), State::Incomplete);
    QCOMPARE(openWatch.members().value().size(), 1);

    // members-only room
    auto closedRoom = joinedRoom(test, muc, u"closed@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { u"muc_membersonly"_s });
    auto closedWatch = closedRoom.watchMembers();
    answerAffiliationLists(test, {}, u"admin"_s, u"forbidden"_s, closedRoom.jid());
    QCOMPARE(closedWatch.state().value(), State::Error);
    QVERIFY(closedWatch.members().value().isEmpty());

    // retried
    auto secondWatch = closedRoom.watchMembers();
    answerAffiliationLists(test, { { u"member"_s, { u"crone1@shakespeare.lit"_s } } }, {}, {}, closedRoom.jid());
    QCOMPARE(closedWatch.state().value(), State::Loaded);
}

// Presences without changes of the affiliation do not update the members.
void tst_QXmppMuc::membersUnchangedPresence()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);
    auto watch = room.watchMembers();
    answerAffiliationLists(test, { { u"member"_s, { u"crone1@shakespeare.lit"_s } } });

    const auto *data = watch.members().value().constData();
    injectOccupant(test, u"firstwitch"_s, u"crone1@shakespeare.lit/desktop"_s);
    injectOccupant(test, u"visitor"_s, u"visitor@shakespeare.lit/desktop"_s, u"none"_s);
    QCOMPARE(watch.members().value().constData(), data);

    injectOccupant(test, u"visitor"_s, u"visitor@shakespeare.lit/desktop"_s, u"member"_s);
    QCOMPARE(watch.members().value().size(), 2);
    injectOccupant(test, u"visitor"_s, u"visitor@shakespeare.lit/desktop"_s, u"none"_s);
    QCOMPARE(watch.members().value().size(), 1);
}

static QString roomInfoResult(const QString &id, const QStringList &features)
{
    QString xml;
    for (const auto &feature : features) {
        xml += u"<feature var='"_s + feature + u"'/>"_s;
    }
    return u"<iq id='"_s + id + u"' from='coven@chat.shakespeare.lit' type='result'><query xmlns='http://jabber.org/protocol/disco#info'>"
                                "<identity category='conference' type='text'/>"_s +
        xml + u"</query></iq>"_s;
}

static QString roomInfoError(const QString &id, const QString &type, const QString &condition)
{
    return u"<iq id='"_s + id + u"' from='coven@chat.shakespeare.lit' type='error'><error type='"_s + type + u"'><"_s + condition +
        u" xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s;
}

// The requirements are checked before entering the room.
void tst_QXmppMuc::joinRoomRequirements()
{
    using QXmpp::Muc::RoomRequirement;

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    muc->d->roomInfoRetryInterval = std::chrono::milliseconds(10);

    const auto roomJid = u"coven@chat.shakespeare.lit"_jid;
    const auto occupantIds = u"urn:xmpp:occupant-id:0"_s;
    const auto semiAnonymous = u"muc_semianonymous"_s;
    const QStringList features { semiAnonymous, occupantIds };
    const QXmpp::Muc::JoinOptions options { .password = u"cauldronburn"_s, .requirements = { RoomRequirement::SemiAnonymous, RoomRequirement::OccupantIds } };

    auto takeInfoRequest = [&]() {
        const auto request = xmlToDom(test.takePacket());
        [&]() { QCOMPARE(request.tagName(), u"iq"_s); }();
        return request.attribute(u"id"_s);
    };

    // missing
    auto task = startJoin(muc, roomJid, u"thirdwitch"_s, options);
    auto infoId = takeInfoRequest();
    test.expectNoPacket();
    // messages can not be sent yet
    QXmppMessage message;
    message.setTo(roomJid);
    message.setType(QXmppMessage::GroupChat);
    message.setBody(u"Hi"_s);
    auto sendTask = test.sendMessage(std::move(message));
    expectFutureVariant<QXmppError>(sendTask);
    test.inject(roomInfoResult(infoId, { u"muc_nonanonymous"_s, occupantIds }));
    auto error = expectFutureVariant<QXmppError>(task);
    QCOMPARE(error.value<QXmpp::Muc::UnmetRequirementsError>()->requirements, QList { RoomRequirement::SemiAnonymous });
    test.expectNoPacket();
    QVERIFY(!muc->d->testHasRoom(roomJid));

    // unknown
    task = startJoin(muc, roomJid, u"thirdwitch"_s, options);
    test.inject(roomInfoError(takeInfoRequest(), u"cancel"_s, u"service-unavailable"_s));
    error = expectFutureVariant<QXmppError>(task);
    QCOMPARE(error.value<QXmppStanza::Error>()->condition(), QXmppStanza::Error::ServiceUnavailable);
    test.expectNoPacket();

    // left while waiting
    task = startJoin(muc, roomJid, u"thirdwitch"_s, options);
    infoId = takeInfoRequest();
    auto leaveTask = muc->room(roomJid).leave();
    expectFutureVariant<Success>(leaveTask);
    expectFutureVariant<QXmppError>(task);
    test.inject(roomInfoResult(infoId, features));
    test.expectNoPacket();

    // temporary error, then supported
    task = startJoin(muc, roomJid, u"thirdwitch"_s, options);
    test.inject(roomInfoError(takeInfoRequest(), u"wait"_s, u"resource-constraint"_s));
    QVERIFY(!task.isFinished());
    QTest::qWait(50);
    test.inject(roomInfoResult(takeInfoRequest(), features));
    const auto presence = test.takePacket();
    QVERIFY(presence.startsWith(u"<presence"_s));
    QVERIFY(presence.contains(u"<password>cauldronburn</password>"_s));
    test.injectPresence(occupantPresence(u"thirdwitch"_s, u"hag66@shakespeare.lit/pda"_s, u"participant"_s, true));
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>"_s);
    auto room = expectFutureVariant<Muc::Room>(task);
    QVERIFY(room.joined().value());
    test.expectNoPacket();
}

// Temporary errors must not remove the user from the room.
void tst_QXmppMuc::rejoinRequirementsError()
{
    using QXmpp::Muc::RoomRequirement;

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    muc->d->roomInfoRetryInterval = std::chrono::milliseconds(10);
    connectWithoutServices(test);
    const auto roomJid = u"coven@chat.shakespeare.lit"_jid;
    const QStringList features { u"muc_semianonymous"_s };

    auto enter = [&]() {
        test.injectPresence(occupantPresence(u"thirdwitch"_s, u"hag66@shakespeare.lit/pda"_s, u"participant"_s, true));
        test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>"_s);
    };
    auto task = startJoin(muc, roomJid, u"thirdwitch"_s, { .requirements = { RoomRequirement::SemiAnonymous } });
    test.inject(roomInfoResult(xmlToDom(test.takePacket()).attribute(u"id"_s), features));
    QVERIFY(test.takePacket().startsWith(u"<presence"_s));
    enter();
    auto room = expectFutureVariant<Muc::Room>(task);

    QSignalSpy removedSignal(muc, &MucManager::removedFromRoom);
    auto reconnect = [&]() {
        test.setStreamManagementState(QXmppClient::NoStreamManagement);
        test.simulateDisconnected();
        test.setStreamManagementState(QXmppClient::NewStream);
        test.simulateConnected();
        QString infoId;
        for (int i = 0; i < 2; i++) {
            const auto packet = xmlToDom(test.takePacket());
            if (packet.attribute(u"to"_s) == roomJid) {
                infoId = packet.attribute(u"id"_s);
            } else {
                test.inject(u"<iq id='"_s + packet.attribute(u"id"_s) + u"' from='shakespeare.lit' type='result'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
            }
        }
        test.expectNoPacket();
        return infoId;
    };

    test.inject(roomInfoError(reconnect(), u"wait"_s, u"resource-constraint"_s));
    QCOMPARE(room.state().value(), Muc::RoomState::Rejoining);
    QTest::qWait(50);
    test.inject(roomInfoResult(xmlToDom(test.takePacket()).attribute(u"id"_s), features));
    QVERIFY(test.takePacket().startsWith(u"<presence"_s));
    enter();
    QVERIFY(room.joined().value());
    QCOMPARE(removedSignal.size(), 0);

    // not supported anymore
    test.inject(roomInfoResult(reconnect(), { u"muc_nonanonymous"_s }));
    QCOMPARE(room.state().value(), Muc::RoomState::NotJoined);
    QCOMPARE(removedSignal.size(), 1);
    const auto removal = removedSignal.constFirst().at(1).value<Muc::Removal>();
    QCOMPARE(removal.reason, Muc::LeaveReason::RejoinFailed);
    QVERIFY(removal.error);
    test.expectNoPacket();
}

void tst_QXmppMuc::sendMessageEncryptedAnonymous()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    test.addNewExtension<MucTestE2eeManager>();
    auto room = joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { u"muc_semianonymous"_s, u"muc_membersonly"_s });

    QObject owner;
    test.hooks(&owner).add<QXmpp::Messages::SelectEncryption>([](QXmpp::Messages::EncryptionSelection &selection) {
        selection.setEncryption(MucTestE2eeManager::Encryption);
    });

    QXmppMessage message;
    message.setBody(u"Hi"_s);
    auto task = sendToRoom(test, room, std::move(message));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<QXmpp::SendError>(), QXmpp::SendError::EncryptionError);
    test.expectNoPacket();
}

void tst_QXmppMuc::moderateMessage()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    auto task = room.moderateMessage(u"stanza-id-1"_s, u"Spam"_s);
    QVERIFY(!task.isFinished());
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'>"
                "<moderate xmlns='urn:xmpp:message-moderate:1' id='stanza-id-1'>"
                "<retract xmlns='urn:xmpp:message-retract:1'/>"
                "<reason>Spam</reason>"
                "</moderate></iq>"_s);

    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(task.isFinished());
    expectVariant<QXmpp::Success>(task.result());
}

void tst_QXmppMuc::retractionReceived()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    joinedRoom(test, muc);

    QList<QXmppMessage> received;
    QObject::connect(&test, &QXmppClient::messageReceived, muc, [&](const QXmppMessage &message) {
        received << message;
    });

    // a moderation of the room
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'>"
                       "<retract xmlns='urn:xmpp:message-retract:1' id='stanza-id-1'>"
                       "<moderated xmlns='urn:xmpp:message-moderate:1' by='coven@chat.shakespeare.lit/secondwitch'/>"
                       "<reason>Spam</reason>"
                       "</retract>"
                       "</message>"_s);
    // a retraction of an occupant, checked by the application
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/secondwitch' type='groupchat'>"
                       u"<retract xmlns='urn:xmpp:message-retract:1' id='stanza-id-2'/>"
                       u"</message>"_s);

    QCOMPARE(received.size(), 2);
    const auto moderation = received[0].retraction();
    QVERIFY(moderation);
    QCOMPARE(moderation->retractedId(), u"stanza-id-1"_s);
    QVERIFY(moderation->moderation());
    QCOMPARE(moderation->moderation()->moderatorJid(), u"coven@chat.shakespeare.lit/secondwitch"_s);
    QCOMPARE(moderation->reason(), u"Spam"_s);
    const auto retraction = received[1].retraction();
    QVERIFY(retraction);
    QCOMPARE(retraction->retractedId(), u"stanza-id-2"_s);
    QVERIFY(!retraction->moderation());
}

void tst_QXmppMuc::moderationSpoofed()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    joinedRoom(test, muc);

    bool received = false;
    QObject::connect(&test, &QXmppClient::messageReceived, muc, [&](const QXmppMessage &) {
        received = true;
    });

    // XEP-0425 §6: a moderation of an occupant is discarded
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/secondwitch' type='groupchat'>"
                       "<retract xmlns='urn:xmpp:message-retract:1' id='stanza-id-1'>"
                       "<moderated xmlns='urn:xmpp:message-moderate:1' by='coven@chat.shakespeare.lit/secondwitch'/>"
                       "</retract>"
                       "</message>"_s);
    QVERIFY(!received);
}

void tst_QXmppMuc::moderationSpoofedInArchive()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto *mam = test.addNewExtension<QXmppMamManager>();
    joinedRoom(test, muc);

    const auto roomJid = u"coven@chat.shakespeare.lit"_jid;
    auto task = mam->retrieve({ .to = roomJid });
    const auto request = test.takePacket();
    const auto id = xmlToDom(request).attribute(u"id"_s);
    const auto queryId = xmlToDom(request).firstChildElement().attribute(u"queryid"_s);
    auto result = [&](const QString &resultId, const QString &from) {
        TestClient::handleStanza(mam, xmlToDom(u"<message to='hag66@shakespeare.lit/pda' from='"_s + roomJid + u"'>"
                                                                                                               u"<result xmlns='urn:xmpp:mam:2' queryid='"_s +
                                               queryId + u"' id='"_s + resultId + u"'><forwarded xmlns='urn:xmpp:forward:0'>"
                                                                                  u"<delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:08:25Z'/>"
                                                                                  u"<message xmlns='jabber:client' from='"_s +
                                               from + u"' type='groupchat'>"
                                                      u"<retract xmlns='urn:xmpp:message-retract:1' id='stanza-id-1'>"
                                                      u"<moderated xmlns='urn:xmpp:message-moderate:1'/>"
                                                      u"</retract>"
                                                      u"</message></forwarded></result></message>"_s));
    };
    result(u"1"_s, roomJid + u"/secondwitch"_s);
    result(u"2"_s, roomJid);
    test.inject(u"<iq type='result' id='"_s + id + u"' from='"_s + roomJid + u"'><fin xmlns='urn:xmpp:mam:2'/></iq>"_s);
    auto page = expectVariant<QXmpp::Mam::Page>(task.takeResult());

    // only the moderation of the room
    QCOMPARE(page.messages.size(), 1);
    QCOMPARE(page.messages.front().message().from(), roomJid);
}

void tst_QXmppMuc::canModerateMessages()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    test.ignore();  // presence

    // Join as moderator
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='moderator'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    auto room = muc->room(u"coven@chat.shakespeare.lit"_jid);

    // Before disco#info advertises moderation support: false even though we are a moderator
    QVERIFY(!room.canModerateMessages().value());

    // disco#info advertising moderated retraction support
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text'/>"
                "<feature var='urn:xmpp:message-moderate:1'/>"
                "</query></iq>"_s);
    expectFutureVariant<Muc::Room>(joinTask);

    QVERIFY(room.canModerateMessages().value());

    // Losing the moderator role disables moderation again
    QXmppPresence demotion;
    parsePacket(demotion,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(demotion);
    QVERIFY(!room.canModerateMessages().value());
}

void tst_QXmppMuc::sendMessage()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    // Send a message
    QXmppMessage msgToSend;
    msgToSend.setBody(u"Thrice the brinded cat hath mew'd."_s);
    auto sendTask = sendToRoom(test, room, std::move(msgToSend));
    QVERIFY(!sendTask.isFinished());

    // Verify the sent XML contains origin-id and correct structure
    auto sent = test.takePacket();
    QXmppMessage sentMsg;
    parsePacket(sentMsg, sent.toUtf8());
    QCOMPARE(sentMsg.type(), QXmppMessage::GroupChat);
    QCOMPARE(sentMsg.to(), u"coven@chat.shakespeare.lit"_s);
    QCOMPARE(sentMsg.body(), u"Thrice the brinded cat hath mew'd."_s);
    QVERIFY(!sentMsg.originId().isEmpty());

    // Inject reflected message with same origin-id
    test.injectMessage(QStringLiteral("<message from='coven@chat.shakespeare.lit/thirdwitch' type='groupchat'>"
                                      "<body>Thrice the brinded cat hath mew'd.</body>"
                                      "<origin-id xmlns='urn:xmpp:sid:0' id='%1'/>"
                                      "</message>")
                           .arg(sentMsg.originId()));

    QVERIFY(sendTask.isFinished());
    expectVariant<QXmpp::Messages::Sent>(sendTask.result());
}

void tst_QXmppMuc::sendMessageError()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    // Send a message
    QXmppMessage msgToSend;
    msgToSend.setBody(u"Hello!"_s);
    auto sendTask = sendToRoom(test, room, std::move(msgToSend));
    QVERIFY(!sendTask.isFinished());

    auto sent = test.takePacket();
    QXmppMessage sentMsg;
    parsePacket(sentMsg, sent.toUtf8());

    // Inject error response with same origin-id
    test.injectMessage(QStringLiteral("<message from='coven@chat.shakespeare.lit' type='error'>"
                                      "<origin-id xmlns='urn:xmpp:sid:0' id='%1'/>"
                                      "<error type='auth'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
                                      "<text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>You are not allowed to send messages</text>"
                                      "</error>"
                                      "</message>")
                           .arg(sentMsg.originId()));

    QVERIFY(sendTask.isFinished());
    auto error = expectVariant<QXmppError>(sendTask.result());
    QVERIFY(!error.description.isEmpty());
}

void tst_QXmppMuc::sendMessageErrorFromOccupant()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    QXmppMessage message;
    message.setBody(u"Hello!"_s);
    auto task = sendToRoom(test, room, std::move(message));
    const auto originId = sentOriginId(test);

    // the room replies to the message, not an occupant
    test.injectMessage(u"<message id='"_s + originId +
                       u"' from='coven@chat.shakespeare.lit/firstwitch' type='error'>"
                       "<origin-id xmlns='urn:xmpp:sid:0' id='"_s +
                       originId +
                       u"'/>"
                       "<error type='cancel'><not-allowed xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                       "</message>"_s);
    QVERIFY(!task.isFinished());
    test.expectNoPacket();
}

void tst_QXmppMuc::sendMessageNotAcceptable()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    QXmppMessage message;
    message.setBody(u"Hello!"_s);
    auto task = sendToRoom(test, room, std::move(message));
    const auto originId = sentOriginId(test);

    // not an occupant anymore (XEP-0045 §7.4), e.g. after a restart of the service
    test.injectMessage(u"<message id='"_s + originId +
                       u"' from='coven@chat.shakespeare.lit' type='error'>"
                       "<error type='modify'><not-acceptable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                       "</message>"_s);
    expectFutureVariant<QXmppError>(task);

    // checked by a self-ping, the room is rejoined if it fails
    const auto pingId = test.expectPacketRandomOrder(u"<iq to='coven@chat.shakespeare.lit/thirdwitch' type='get'><ping xmlns='urn:xmpp:ping'/></iq>"_s);
    test.inject(u"<iq id='"_s + pingId +
                u"' type='error' from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<error type='cancel'><not-acceptable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);
    QVERIFY(!room.joined().value());
    test.expectPacketRandomOrder(u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
}

void tst_QXmppMuc::sendMessageErrorWithoutPayload()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    QXmppMessage message;
    message.setBody(u"Hello!"_s);
    auto task = sendToRoom(test, room, std::move(message));
    QXmppMessage sent;
    parsePacket(sent, test.takePacket().toUtf8());
    // the ID identifies errors without the origin ID
    QVERIFY(!sent.originId().isEmpty());
    QCOMPARE(sent.id(), sent.originId());

    test.injectMessage(u"<message id='"_s + sent.id() +
                       u"' from='coven@chat.shakespeare.lit' type='error'>"
                       "<error type='auth'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                       "</message>"_s);
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<QXmppStanza::Error>()->condition(), QXmppStanza::Error::Forbidden);
}

void tst_QXmppMuc::sendPrivateMessage()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto *e2ee = test.addNewExtension<MucTestE2eeManager>();
    auto room = joinedRoom(test, muc);
    injectOccupant(test, u"firstwitch"_s, u"crone1@shakespeare.lit/desktop"_s);

    const auto participants = room.occupants();
    auto participant = std::ranges::find_if(participants, [](const auto &p) { return p.nickname().value() == u"firstwitch"; });
    QCOMPARE(participant->occupantJid(), u"coven@chat.shakespeare.lit/firstwitch"_jid);

    auto privateMessage = [](const QString &to) {
        QXmppMessage message;
        message.setTo(to);
        message.setBody(u"I'll give thee a wind."_s);
        return message;
    };

    // XEP-0045 §7.5: marked as private message
    auto task = test.sendMessage(privateMessage(participant->occupantJid().toString()));
    QXmppMessage sent;
    parsePacket(sent, test.takePacket().toUtf8());
    QCOMPARE(sent.type(), QXmppMessage::Chat);
    QCOMPARE(sent.to(), u"coven@chat.shakespeare.lit/firstwitch"_s);
    QVERIFY(sent.mucUserQuery().has_value());

    // no occupant with the nickname, the room would reject it
    task = test.sendMessage(privateMessage(u"coven@chat.shakespeare.lit/fourthwitch"_s));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<QXmpp::SendError>(), QXmpp::SendError::Cancelled);
    // room not joined
    task = test.sendMessage(privateMessage(u"other@chat.shakespeare.lit/firstwitch"_s));
    QXmppMessage sentToOther;
    parsePacket(sentToOther, test.takePacket().toUtf8());
    QVERIFY(!sentToOther.mucUserQuery());

    // not encrypted, also if the real JID is known
    QObject owner;
    test.hooks(&owner).add<QXmpp::Messages::SelectEncryption>([](QXmpp::Messages::EncryptionSelection &selection) {
        selection.setEncryption(MucTestE2eeManager::Encryption);
    });
    task = test.sendMessage(privateMessage(u"coven@chat.shakespeare.lit/firstwitch"_s));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<QXmpp::SendError>(), QXmpp::SendError::EncryptionError);
    QVERIFY(e2ee->recipientJids.isEmpty());
    test.expectNoPacket();
}

void tst_QXmppMuc::receivePrivateMessage()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    joinedRoom(test, muc);
    injectOccupant(test, u"firstwitch"_s, u"crone1@shakespeare.lit/desktop"_s);

    QObject owner;
    QStringList senders;
    QStringList conversations;
    test.hooks(&owner).add<QXmpp::Messages::Received>([&](QXmpp::Messages::Context &context) {
        senders << jidString(context.senderJid());
        conversations << jidString(context.conversationJid());
        return QXmpp::HookResult::Continue;
    });

    // the marker is not required (XEP-0045 §7.5)
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' to='hag66@shakespeare.lit/pda' type='chat'>"
                       "<body>Hi</body><x xmlns='http://jabber.org/protocol/muc#user'/></message>"_s);
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' to='hag66@shakespeare.lit/pda' type='normal'>"
                       "<body>Hi</body></message>"_s);
    // unknown occupant
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/secondwitch' to='hag66@shakespeare.lit/pda' type='chat'>"
                       "<body>Hi</body></message>"_s);
    // room not joined
    test.injectMessage(u"<message from='other@chat.shakespeare.lit/firstwitch' to='hag66@shakespeare.lit/pda' type='chat'>"
                       "<body>Hi</body></message>"_s);
    // offline message: the nickname may have belonged to someone else
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' to='hag66@shakespeare.lit/pda' type='chat'>"
                       "<body>Hi</body><delay xmlns='urn:xmpp:delay' stamp='2002-10-13T23:58:37Z'/></message>"_s);

    QCOMPARE(senders, (QStringList { u"crone1@shakespeare.lit"_s, u"crone1@shakespeare.lit"_s, u"coven@chat.shakespeare.lit"_s, u"other@chat.shakespeare.lit"_s, u"coven@chat.shakespeare.lit"_s }));
    QCOMPARE(conversations, (QStringList { u"coven@chat.shakespeare.lit/firstwitch"_s, u"coven@chat.shakespeare.lit/firstwitch"_s, u"coven@chat.shakespeare.lit/secondwitch"_s, u"other@chat.shakespeare.lit"_s, u"coven@chat.shakespeare.lit/firstwitch"_s }));
}

void tst_QXmppMuc::setSubject()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    test.addNewExtension<MucTestE2eeManager>();
    auto room = joinedRoom(test, muc);
    QCOMPARE(room.subject().value().text, u"Test"_s);

    // also if the application encrypts all messages to the room, the room must read the subject
    QObject owner;
    test.hooks(&owner).add<QXmpp::Messages::SelectEncryption>([](QXmpp::Messages::EncryptionSelection &selection) {
        selection.setEncryption(MucTestE2eeManager::Encryption);
    });

    auto subjectTask = room.setSubject(u"New Spells"_s);
    QXmppMessage sentMsg;
    parsePacket(sentMsg, test.takePacket().toUtf8());
    QCOMPARE(sentMsg.type(), QXmppMessage::GroupChat);
    QCOMPARE(sentMsg.subject(), u"New Spells"_s);
    QVERIFY(sentMsg.body().isEmpty());
    QVERIFY(sentMsg.encryptionMethodNs().isEmpty());
    QVERIFY(!subjectTask.isFinished());

    // a message with a thread is no subject change (XEP-0045 §8.1)
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/thirdwitch' type='groupchat'>"
                       "<subject>New Spells</subject><thread>t1</thread>"
                       "</message>"_s);
    QVERIFY(!subjectTask.isFinished());
    QCOMPARE(room.subject().value().text, u"Test"_s);

    // the room creates a new message without the IDs of the sent one
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/thirdwitch' type='groupchat'>"
                       "<subject>New Spells</subject>"
                       "</message>"_s);
    expectFutureVariant<QXmpp::Success>(subjectTask);
    QCOMPARE(room.subject().value().text, u"New Spells"_s);
    QCOMPARE(room.subject().value().nickname, u"thirdwitch"_s);
    QCOMPARE(room.subject().value().jid, u"hag66@shakespeare.lit"_jid);

    // rooms do not announce unchanged subjects
    auto unchangedTask = room.setSubject(u"New Spells"_s);
    expectFutureVariant<QXmpp::Success>(unchangedTask);
    test.expectNoPacket();
}

void tst_QXmppMuc::setSubjectError()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    // the subject change of another occupant does not finish it
    auto subjectTask = room.setSubject(u"New Spells"_s);
    QXmppMessage sentMsg;
    parsePacket(sentMsg, test.takePacket().toUtf8());
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                       "<subject>Other</subject>"
                       "</message>"_s);
    QVERIFY(!subjectTask.isFinished());

    test.injectMessage(u"<message id='"_s + sentMsg.id() +
                       u"' from='coven@chat.shakespeare.lit' type='error'>"
                       "<error type='auth'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                       "</message>"_s);
    QCOMPARE(expectFutureVariant<QXmppError>(subjectTask).value<QXmppStanza::Error>()->condition(), QXmppStanza::Error::Forbidden);
    QCOMPARE(room.subject().value().text, u"Other"_s);

    // without an answer
    muc->d->timeout = std::chrono::milliseconds(50);
    auto timeoutTask = room.setSubject(u"Ignored"_s);
    test.takePacket();
    QTRY_VERIFY_WITH_TIMEOUT(timeoutTask.isFinished(), 5000);
    expectFutureVariant<QXmppError>(timeoutTask);
}

void tst_QXmppMuc::subjectAuthor()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // the subject announced while joining, with the time it was set
    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
    injectRoomInfo(test, u"coven@chat.shakespeare.lit"_s, u"<feature var='muc_nonanonymous'/><feature var='urn:xmpp:occupant-id:0'/>"_s);
    QXmppPresence firstwitch;
    parsePacket(firstwitch, "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                            "<x xmlns='http://jabber.org/protocol/muc#user'>"
                            "<item affiliation='owner' role='moderator' jid='crone1@shakespeare.lit/desktop'/>"
                            "</x>"
                            "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='crone1-id'/>"
                            "</presence>");
    test.injectPresence(firstwitch);
    test.injectPresence(occupantPresence(u"thirdwitch"_s, u"hag66@shakespeare.lit/pda"_s, u"participant"_s, true));
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                       "<subject>Cauldron</subject>"
                       "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='crone1-id'/>"
                       "<delay xmlns='urn:xmpp:delay' from='coven@chat.shakespeare.lit' stamp='2002-10-13T23:58:37Z'/>"
                       "</message>"_s);
    auto room = expectFutureVariant<Muc::Room>(task);
    auto subject = room.subject().value();
    QCOMPARE(subject.text, u"Cauldron"_s);
    QCOMPARE(subject.occupantId, u"crone1-id"_s);
    QCOMPARE(subject.nickname, u"firstwitch"_s);
    QCOMPARE(subject.jid, u"crone1@shakespeare.lit"_jid);
    QCOMPARE(subject.stamp, QDateTime(QDate(2002, 10, 13), QTime(23, 58, 37), QTimeZone::UTC));

    // set by the room, at the time of receiving
    const auto before = QDateTime::currentDateTimeUtc().addSecs(-1);
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Spells</subject></message>"_s);
    subject = room.subject().value();
    QCOMPARE(subject.text, u"Spells"_s);
    QVERIFY(subject.occupantId.isEmpty());
    QVERIFY(subject.nickname.isEmpty());
    QVERIFY(!subject.jid);
    QVERIFY(subject.stamp >= before);
}

void tst_QXmppMuc::changeNickname()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    QCOMPARE(room.nickname().value(), u"thirdwitch"_s);

    // Change nickname
    auto nickTask = room.setNickname(u"oldhag"_s);
    QVERIFY(!nickTask.isFinished());

    // Verify presence sent to new nick
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/oldhag'/>"_s);

    // Inject unavailable presence with 303 (old nick goes away, new nick in item)
    QXmppPresence unavail;
    parsePacket(unavail,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' nick='oldhag' role='participant'/>"
                "<status code='303'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(unavail);

    QVERIFY(nickTask.isFinished());
    expectVariant<QXmpp::Success>(nickTask.result());
    QCOMPARE(room.nickname().value(), u"oldhag"_s);
}

void tst_QXmppMuc::changeNicknameTimeout()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    muc->d->timeout = std::chrono::milliseconds(50);

    auto room = joinedRoom(test, muc);

    // Change nickname but never receive the server confirmation
    auto nickTask = room.setNickname(u"oldhag"_s);
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/oldhag'/>"_s);
    QVERIFY(!nickTask.isFinished());

    // timers are not exact on all platforms
    QTRY_VERIFY(nickTask.isFinished());
    auto error = expectVariant<QXmppError>(nickTask.result());
    QVERIFY(error.description.contains(u"timed out"_s));
    QVERIFY(error.holdsType<TimeoutError>());
    // Room should still be valid after a nick-change timeout
}

void tst_QXmppMuc::changeNicknamePresenceError()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    auto nickTask = room.setNickname(u"oldhag"_s);
    auto presenceId = expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/oldhag'/>"_s);
    QVERIFY(!nickTask.isFinished());

    // The service rejects the new nickname because someone else already uses it.
    QXmppPresence errorPresence;
    parsePacket(errorPresence,
                "<presence from='coven@chat.shakespeare.lit/oldhag' type='error'>"
                "<x xmlns='http://jabber.org/protocol/muc'/>"
                "<error by='coven@chat.shakespeare.lit' type='cancel'>"
                "<conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
                "<text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>Nickname is taken</text>"
                "</error>"
                "</presence>");
    errorPresence.setId(presenceId);
    test.injectPresence(errorPresence);

    QVERIFY(nickTask.isFinished());
    auto error = expectVariant<QXmppError>(nickTask.result());
    QCOMPARE(error.description, u"Nickname is taken"_s);
    // The room keeps the old nickname and stays joined.
    QCOMPARE(room.nickname().value(), u"thirdwitch"_s);
    QVERIFY(muc->d->testHasRoom(roomJid));

    // With no nick change pending any more, self-pings resume for the room.
    muc->d->testForceDueForSelfPing(roomJid);
    muc->d->onSelfPingTick();
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit/thirdwitch' type='get'>"
                "<ping xmlns='urn:xmpp:ping'/>"
                "</iq>"_s);
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit/thirdwitch'/>"_s);
}

void tst_QXmppMuc::participantNicknameChange()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // Join room with firstwitch already present
    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    QXmppPresence firstWitchPresence;
    parsePacket(firstWitchPresence,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "</x>"
                "</presence>");
    test.injectPresence(firstWitchPresence);

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Cauldron</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    injectRoomInfo(test);
    auto room = expectFutureVariant<Muc::Room>(joinTask);

    // Find firstwitch participant handle
    std::optional<Muc::Occupant> participant;
    for (const auto &p : room.occupants()) {
        if (p.nickname().value() == u"firstwitch"_s) {
            participant = p;
            break;
        }
    }
    QVERIFY(participant.has_value());

    // firstwitch changes nickname: unavailable with 303
    QXmppPresence nickUnavailable;
    parsePacket(nickUnavailable,
                "<presence from='coven@chat.shakespeare.lit/firstwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant' nick='witch1'/>"
                "<status code='303'/>"
                "</x>"
                "</presence>");
    test.injectPresence(nickUnavailable);
    QCOMPARE(participant->nickname().value(), u"witch1"_s);
    QCOMPARE(participant->presence().value().type(), QXmppPresence::Available);

    // Then available with new nickname
    QXmppPresence nickAvailable;
    parsePacket(nickAvailable,
                "<presence from='coven@chat.shakespeare.lit/witch1'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "</x>"
                "</presence>");
    test.injectPresence(nickAvailable);

    // Same participant handle, new nickname
    QCOMPARE(participant->nickname().value(), u"witch1"_s);
    QCOMPARE(participant->occupantJid(), u"coven@chat.shakespeare.lit/witch1"_jid);

    // the service announces a nickname that is not valid in a JID
    QSignalSpy leftSpy(muc, &MucManager::occupantLeft);
    QSignalSpy joinedSpy(muc, &MucManager::occupantJoined);
    QXmppPresence invalidNickname;
    parsePacket(invalidNickname,
                "<presence from='coven@chat.shakespeare.lit/witch1' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant' nick='witch&#x9;1'/>"
                "<status code='303'/>"
                "</x>"
                "</presence>");
    test.injectPresence(invalidNickname);
    QCOMPARE(leftSpy.size(), 1);

    // someone else uses the old nickname
    test.injectPresence(nickAvailable);
    QCOMPARE(joinedSpy.size(), 1);
}

void tst_QXmppMuc::selfNicknameChangeInvalid()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);
    QSignalSpy removedSpy(muc, &MucManager::removedFromRoom);

    QXmppPresence nickChange;
    parsePacket(nickChange,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant' nick='witch&#x9;1'/>"
                "<status code='303'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(nickChange);

    test.expect(u"<presence to='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'/>"_s);
    QCOMPARE(removedSpy.size(), 1);
    QCOMPARE(removedSpy.at(0).at(1).value<Muc::Removal>().reason, Muc::LeaveReason::Error);
    QVERIFY(!room.joined().value());
}

void tst_QXmppMuc::participantJoinLeave()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    // Track occupantJoined signal
    std::optional<Muc::Occupant> joinedParticipant;
    bool joinSignalReceived = false;
    QObject::connect(muc, &MucManager::occupantJoined, muc,
                     [&](const Jid &roomJid, const Muc::Occupant &p) {
                         joinSignalReceived = true;
                         joinedParticipant = p;
                     });

    // firstwitch joins
    QXmppPresence firstWitchJoin;
    parsePacket(firstWitchJoin,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "</x>"
                "</presence>");
    test.injectPresence(firstWitchJoin);

    QVERIFY(joinSignalReceived);
    QVERIFY(joinedParticipant.has_value());
    QCOMPARE(joinedParticipant->nickname().value(), u"firstwitch"_s);

    // Track occupantLeft signal
    std::optional<Muc::Occupant> leftParticipant;
    bool leftSignalReceived = false;
    Muc::LeaveReason leftReason = Muc::LeaveReason::Left;
    QObject::connect(muc, &MucManager::occupantLeft, muc,
                     [&](const Jid &roomJid, const Muc::Occupant &p, const Muc::Removal &removal) {
                         leftSignalReceived = true;
                         leftParticipant = p;
                         leftReason = removal.reason;
                     });

    // firstwitch leaves
    QXmppPresence firstWitchLeave;
    parsePacket(firstWitchLeave,
                "<presence from='coven@chat.shakespeare.lit/firstwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='none'/>"
                "</x>"
                "</presence>");
    test.injectPresence(firstWitchLeave);

    QVERIFY(leftSignalReceived);
    QCOMPARE(leftReason, Muc::LeaveReason::Left);
    // After the signal, participant data is cleaned up
}

void tst_QXmppMuc::participantsList()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    // Initially only self participant
    auto participants = room.occupants();
    QCOMPARE(participants.size(), 1);
    QCOMPARE(participants.first().nickname().value(), u"thirdwitch"_s);

    // firstwitch joins
    QXmppPresence firstWitchJoin;
    parsePacket(firstWitchJoin,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "</x>"
                "</presence>");
    test.injectPresence(firstWitchJoin);

    participants = room.occupants();
    QCOMPARE(participants.size(), 2);

    // firstwitch leaves
    QXmppPresence firstWitchLeave;
    parsePacket(firstWitchLeave,
                "<presence from='coven@chat.shakespeare.lit/firstwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='none'/>"
                "</x>"
                "</presence>");
    test.injectPresence(firstWitchLeave);

    participants = room.occupants();
    QCOMPARE(participants.size(), 1);
    QCOMPARE(participants.first().nickname().value(), u"thirdwitch"_s);
}

void tst_QXmppMuc::roomPresenceIgnored()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    bool occupantJoined = false;
    QObject::connect(muc, &MucManager::occupantJoined, muc, [&] { occupantJoined = true; });

    // ejabberd sends the entity capabilities of the room from the bare room JID
    QXmppPresence roomPresence;
    parsePacket(roomPresence,
                "<presence from='newroom@chat.shakespeare.lit'>"
                "<c xmlns='http://jabber.org/protocol/caps' hash='sha-1' node='https://www.process-one.net/ejabberd/' ver='p9eVARsd5yD6Oc1R9XBG3qJ1VvY='/>"
                "</presence>");

    auto createTask = muc->createRoom(u"chat.shakespeare.lit"_jid, u"thirdwitch"_s, u"newroom"_s);
    test.ignore();  // presence
    test.injectPresence(roomPresence);
    QVERIFY(!createTask.isFinished());

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='newroom@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='owner' role='moderator'/>"
                "<status code='110'/>"
                "<status code='201'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);
    test.injectPresence(roomPresence);
    test.ignore();  // config form IQ get
    test.inject(roomConfigResultXml());
    auto room = expectFutureVariant<Muc::Room>(createTask);

    QVERIFY(!occupantJoined);
    QCOMPARE(room.occupants().size(), 1);
    QCOMPARE(room.occupants().first().nickname().value(), u"thirdwitch"_s);
}

void tst_QXmppMuc::joinRoomSelfKicked()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info request
    test.ignore();  // presence

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    // kicked before the subject
    QXmppPresence kickPresence;
    parsePacket(kickPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<status code='307'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(kickPresence);

    expectFutureVariant<QXmppError>(task);
}

void tst_QXmppMuc::leaveRoomWhileJoining()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info request
    test.ignore();  // presence

    // leave before the own presence has been received
    auto room = muc->room(u"coven@chat.shakespeare.lit"_jid);
    auto leaveTask = room.leave();
    test.ignore();  // unavailable presence

    QXmppPresence leavePresence;
    parsePacket(leavePresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='none'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(leavePresence);

    expectFutureVariant<QXmpp::Success>(leaveTask);
    expectFutureVariant<QXmppError>(joinTask);
}

void tst_QXmppMuc::removeExtensionWhileJoining()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info request
    test.ignore();  // presence

    test.removeExtension(muc);
    expectFutureVariant<QXmppError>(task);
}

void tst_QXmppMuc::participantKicked()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    // firstwitch joins
    QXmppPresence firstWitchJoin;
    parsePacket(firstWitchJoin,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "</x>"
                "</presence>");
    test.injectPresence(firstWitchJoin);

    // firstwitch is kicked (status 307)
    Muc::LeaveReason receivedReason = Muc::LeaveReason::Left;
    bool leftSignalReceived = false;
    QObject::connect(muc, &MucManager::occupantLeft, muc,
                     [&](const QString &, const Muc::Occupant &, const Muc::Removal &removal) {
                         leftSignalReceived = true;
                         receivedReason = removal.reason;
                     });

    QXmppPresence kickPresence;
    parsePacket(kickPresence,
                "<presence from='coven@chat.shakespeare.lit/firstwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<status code='307'/>"
                "</x>"
                "</presence>");
    test.injectPresence(kickPresence);

    QVERIFY(leftSignalReceived);
    QCOMPARE(receivedReason, Muc::LeaveReason::Kicked);
    QCOMPARE(room.occupants().size(), 1);
}

void tst_QXmppMuc::selfBanned()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    // Track removedFromRoom signal
    Muc::LeaveReason removedReason = Muc::LeaveReason::Left;
    bool removedSignalReceived = false;
    bool roomStillJoinedDuringSignal = false;
    QObject::connect(muc, &MucManager::removedFromRoom, muc,
                     [&](const QString &, const Muc::Removal &removal) {
                         removedSignalReceived = true;
                         removedReason = removal.reason;
                         roomStillJoinedDuringSignal = room.joined().value();
                     });

    // We are banned (status 301 + 110)
    QXmppPresence banPresence;
    parsePacket(banPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='outcast' role='none'/>"
                "<status code='301'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(banPresence);

    QVERIFY(removedSignalReceived);
    QCOMPARE(removedReason, Muc::LeaveReason::Banned);
    QVERIFY(roomStillJoinedDuringSignal);
    // After signal handlers, room is cleaned up
}

void tst_QXmppMuc::selfBannedWithoutHandle()
{
    // The room data is destroyed while the presence is handled. Detected by the address
    // sanitizer if the data is used afterwards.
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    joinedRoom(test, muc);

    std::optional<Muc::LeaveReason> removedReason;
    QObject::connect(muc, &MucManager::removedFromRoom, muc,
                     [&](const QString &, const Muc::Removal &removal) {
                         removedReason = removal.reason;
                     });

    // 172 would also change the anonymity of the room
    QXmppPresence banPresence;
    parsePacket(banPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='outcast' role='none'/>"
                "<status code='301'/>"
                "<status code='110'/>"
                "<status code='172'/>"
                "</x>"
                "</presence>");
    test.injectPresence(banPresence);

    QCOMPARE(removedReason, Muc::LeaveReason::Banned);
    QVERIFY(!muc->d->testHasRoom(u"coven@chat.shakespeare.lit"_jid));
}

void tst_QXmppMuc::selfKickedWithoutStatus110()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);
    QSignalSpy removedSpy(muc, &MucManager::removedFromRoom);
    QSignalSpy leftSpy(muc, &MucManager::occupantLeft);

    QXmppPresence presence;
    parsePacket(presence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'><actor nick='firstwitch'/><reason>Avaunt, you cullion!</reason></item><status code='307'/>"
                "</x>"
                "</presence>");
    test.injectPresence(presence);
    QCOMPARE(removedSpy.count(), 1);
    const auto removal = removedSpy.at(0).at(1).value<Muc::Removal>();
    QCOMPARE(removal.reason, Muc::LeaveReason::Kicked);
    QCOMPARE(removal.reasonText, u"Avaunt, you cullion!"_s);
    QCOMPARE(removal.actorNick, u"firstwitch"_s);
    QVERIFY(!removal.destroy);
    QVERIFY(!removal.error);
    QCOMPARE(leftSpy.count(), 0);
    QVERIFY(!room.joined().value());
}

void tst_QXmppMuc::severalMucElements()
{
    const auto user = u"<x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='owner' role='moderator'/><status code='110'/></x>"_s;
    const auto occupantId = u"<occupant-id xmlns='urn:xmpp:occupant-id:0' id='a'/>"_s;

    QXmppPresence presence;
    presence.parse(xmlToDom(u"<presence>"_s + user + occupantId + u"</presence>"_s));
    QCOMPARE(presence.mucStatusCodes(), QList<int> { 110 });
    QCOMPARE(presence.mucParticipantItem().role(), Muc::Role::Moderator);
    QCOMPARE(presence.mucOccupantId(), u"a"_s);

    presence = {};
    presence.parse(xmlToDom(u"<presence>"_s + user + user + occupantId + occupantId + u"</presence>"_s));
    QVERIFY(presence.mucStatusCodes().isEmpty());
    QCOMPARE(presence.mucParticipantItem().role(), std::nullopt);
    QVERIFY(presence.mucOccupantId().isEmpty());

    QXmppMessage message;
    message.parse(xmlToDom(u"<message>"_s + user + occupantId + u"</message>"_s));
    QVERIFY(message.mucUserQuery());
    QCOMPARE(message.mucOccupantId(), u"a"_s);

    message = {};
    message.parse(xmlToDom(u"<message>"_s + user + user + occupantId + occupantId + u"</message>"_s));
    QVERIFY(!message.mucUserQuery());
    QVERIFY(message.mucOccupantId().isEmpty());

    // encrypted content can not remove the elements added by the service
    message = {};
    message.parse(xmlToDom(u"<message>"_s + user + occupantId + u"</message>"_s), ScePublic);
    message.parseExtensions(xmlToDom(u"<content>"_s + user + user + occupantId + occupantId + u"</content>"_s), SceSensitive);
    QVERIFY(message.mucUserQuery());
    QCOMPARE(message.mucOccupantId(), u"a"_s);
}

void tst_QXmppMuc::leaveWithTemporaryHandle()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    joinedRoom(test, muc);

    auto task = muc->room(u"coven@chat.shakespeare.lit"_jid).leave();
    test.ignore();

    QXmppPresence leavePresence;
    parsePacket(leavePresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(leavePresence);

    expectFutureVariant<Success>(task);
    QVERIFY(!muc->d->testHasRoom(u"coven@chat.shakespeare.lit"_jid));
}

void tst_QXmppMuc::roomDestroyed()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    // Track removedFromRoom signal
    Muc::LeaveReason removedReason = Muc::LeaveReason::Left;
    std::optional<Muc::Destroy> destroyInfo;
    bool removedSignalReceived = false;
    QObject::connect(muc, &MucManager::removedFromRoom, muc,
                     [&](const QString &, const Muc::Removal &removal) {
                         removedSignalReceived = true;
                         removedReason = removal.reason;
                         destroyInfo = removal.destroy;
                     });

    // Room is destroyed (XEP-0045 §10.9)
    QXmppPresence destroyPresence;
    parsePacket(destroyPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<destroy jid='darkcave@chat.shakespeare.lit'>"
                "<reason>Moved to a new room</reason>"
                "</destroy>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(destroyPresence);

    QVERIFY(removedSignalReceived);
    QCOMPARE(removedReason, Muc::LeaveReason::RoomDestroyed);
    QVERIFY(destroyInfo.has_value());
    QCOMPARE(destroyInfo->alternateRoom(), u"darkcave@chat.shakespeare.lit"_jid);
    QCOMPARE(destroyInfo->reason(), u"Moved to a new room"_s);
}

void tst_QXmppMuc::roomDestroyedWithoutStatusCode()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    QSignalSpy removedSpy(muc, &MucManager::removedFromRoom);
    QSignalSpy participantLeftSpy(muc, &MucManager::occupantLeft);

    // other occupants can not fake the destruction of the room
    QXmppPresence fakePresence;
    parsePacket(fakePresence,
                "<presence from='coven@chat.shakespeare.lit/firstwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<destroy jid='darkcave@chat.shakespeare.lit'/>"
                "</x>"
                "</presence>");
    test.injectPresence(fakePresence);
    QCOMPARE(removedSpy.size(), 0);
    QVERIFY(room.joined().value());

    // as sent by ejabberd and in the example of XEP-0045 §10.9
    QXmppPresence destroyPresence;
    parsePacket(destroyPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<destroy/>"
                "</x>"
                "</presence>");
    test.injectPresence(destroyPresence);

    QCOMPARE(removedSpy.size(), 1);
    QCOMPARE(removedSpy.at(0).at(1).value<Muc::Removal>().reason, Muc::LeaveReason::RoomDestroyed);
    QCOMPARE(participantLeftSpy.size(), 0);
    QVERIFY(!room.joined().value());
}

void tst_QXmppMuc::selfRemovedMembersOnly()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    Muc::LeaveReason removedReason = Muc::LeaveReason::Left;
    bool removedSignalReceived = false;
    QObject::connect(muc, &MucManager::removedFromRoom, muc,
                     [&](const QString &, const Muc::Removal &removal) {
                         removedSignalReceived = true;
                         removedReason = removal.reason;
                     });

    // Removed because room became members-only (status 322 + 110)
    QXmppPresence presence;
    parsePacket(presence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<status code='322'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(presence);

    QVERIFY(removedSignalReceived);
    QCOMPARE(removedReason, Muc::LeaveReason::MembersOnly);
}

void tst_QXmppMuc::selfRemovedServiceShutdown()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    Muc::LeaveReason removedReason = Muc::LeaveReason::Left;
    bool removedSignalReceived = false;
    QObject::connect(muc, &MucManager::removedFromRoom, muc,
                     [&](const QString &, const Muc::Removal &removal) {
                         removedSignalReceived = true;
                         removedReason = removal.reason;
                     });

    // Removed because service is shutting down (status 332 + 110)
    QXmppPresence presence;
    parsePacket(presence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<status code='332'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(presence);

    QVERIFY(removedSignalReceived);
    QCOMPARE(removedReason, Muc::LeaveReason::ServiceShutdown);
}

void tst_QXmppMuc::selfRemovedError()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto room = joinedRoom(test, muc);

    std::optional<Muc::LeaveReason> removedReason;
    QObject::connect(muc, &MucManager::removedFromRoom, muc,
                     [&](const QString &, const Muc::Removal &removal) {
                         removedReason = removal.reason;
                     });

    // Removed because of a technical problem (XEP-0045 §7.2.18: 110, 307 and 333): rejoined
    const auto removal =
        "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
        "<x xmlns='http://jabber.org/protocol/muc#user'>"
        "<item affiliation='none' role='none'/>"
        "<status code='307'/>"
        "<status code='333'/>"
        "<status code='110'/>"
        "</x>"
        "</presence>";
    QXmppPresence presence;
    parsePacket(presence, removal);
    test.injectPresence(presence);

    QVERIFY(!removedReason);
    QVERIFY(!room.joined().value());
    QCOMPARE(room.state().value(), Muc::RoomState::Rejoining);
    test.expectPacketRandomOrder(u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
    auto infoId = test.expectPacketRandomOrder(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);

    test.injectPresence(occupantPresence(u"thirdwitch"_s, u"hag66@shakespeare.lit/pda"_s, u"moderator"_s, true));
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>"_s);
    test.inject(u"<iq id='"_s + infoId + u"' from='coven@chat.shakespeare.lit' type='result'>"
                                         "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                         "<identity category='conference' type='text'/>"
                                         "<feature var='http://jabber.org/protocol/muc'/>"
                                         "</query></iq>");
    QVERIFY(room.joined().value());

    // removed again right away: not rejoined endlessly
    test.injectPresence(presence);
    QCOMPARE(removedReason, Muc::LeaveReason::Error);
    QVERIFY(!room.joined().value());
    QCOMPARE(room.state().value(), Muc::RoomState::NotJoined);
}

void tst_QXmppMuc::otherOccupantRemovedError()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    test.injectPresence(occupantPresence(u"firstwitch"_s, u"crone1@shakespeare.lit/desktop"_s));

    // XEP-0045 §11.1: 307 is ignored together with 333
    std::optional<Muc::LeaveReason> leftReason;
    QObject::connect(muc, &MucManager::occupantLeft, muc, [&](const QString &, const Muc::Occupant &, const Muc::Removal &removal) {
        leftReason = removal.reason;
    });
    QXmppPresence presence;
    parsePacket(presence,
                "<presence from='coven@chat.shakespeare.lit/firstwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<status code='307'/>"
                "<status code='333'/>"
                "</x>"
                "</presence>");
    test.injectPresence(presence);
    QCOMPARE(leftReason, Muc::LeaveReason::Error);
}

void tst_QXmppMuc::changePresence()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto room = joinedRoom(test, muc);

    // Change availability
    QXmppPresence away;
    away.setAvailableStatusType(QXmppPresence::Away);
    away.setStatusText(u"brewing"_s);
    room.setPresence(std::move(away));

    // Verify presence sent to correct occupant JID
    auto sent = test.takePacket();
    QXmppPresence sentPresence;
    parsePacket(sentPresence, sent.toUtf8());
    QCOMPARE(sentPresence.to(), u"coven@chat.shakespeare.lit/thirdwitch"_s);
    QCOMPARE(sentPresence.availableStatusType(), QXmppPresence::Away);
    QCOMPARE(sentPresence.statusText(), u"brewing"_s);

    // kept when changing the nickname
    room.setNickname(u"oldhag"_s);
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/oldhag'><show>away</show><status>brewing</status></presence>"_s);
    test.injectPresence([] {
        QXmppPresence presence;
        parsePacket(presence,
                    "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                    "<x xmlns='http://jabber.org/protocol/muc#user'>"
                    "<item affiliation='admin' role='moderator' nick='oldhag'/><status code='303'/><status code='110'/>"
                    "</x></presence>");
        return presence;
    }());

    // and when rejoining
    test.setStreamManagementState(QXmppClient::NoStreamManagement);
    test.simulateDisconnected();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QXmppPresence rejoinPresence;
    while (test.hasPacket()) {
        if (const auto packet = test.takePacket(); packet.startsWith(u"<presence"_s)) {
            parsePacket(rejoinPresence, packet.toUtf8());
        }
    }
    QCOMPARE(rejoinPresence.to(), u"coven@chat.shakespeare.lit/oldhag"_s);
    QVERIFY(rejoinPresence.isMucSupported());
    QCOMPARE(rejoinPresence.availableStatusType(), QXmppPresence::Away);
    QCOMPARE(rejoinPresence.statusText(), u"brewing"_s);
}

void tst_QXmppMuc::leaveRoom()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    QCOMPARE(room.joined().value(), true);

    // Leave the room
    auto leaveTask = room.leave();
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'/>"_s);

    QVERIFY(!leaveTask.isFinished());

    // Server confirms leave
    QXmppPresence leavePresence;
    parsePacket(leavePresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(leavePresence);

    QVERIFY(leaveTask.isFinished());
    expectVariant<QXmpp::Success>(leaveTask.result());
}

void tst_QXmppMuc::leaveRoomTimeout()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    muc->d->timeout = std::chrono::milliseconds(50);

    auto room = joinedRoom(test, muc);

    // Leave the room
    auto leaveTask = room.leave();
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'/>"_s);
    QVERIFY(!leaveTask.isFinished());

    // timers are not exact on all platforms
    QTRY_VERIFY(leaveTask.isFinished());
    auto error = expectVariant<QXmppError>(leaveTask.result());
    QVERIFY(error.description.contains(u"timed out"_s));
    QVERIFY(error.holdsType<TimeoutError>());
}

void tst_QXmppMuc::leaveRoomPresenceError()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    auto leaveTask = room.leave();
    auto presenceId = expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'/>"_s);
    QVERIFY(!leaveTask.isFinished());

    // The service answers the unavailable presence with an error instead of
    // echoing it back.
    QXmppPresence errorPresence;
    parsePacket(errorPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='error'>"
                "<error by='coven@chat.shakespeare.lit' type='wait'>"
                "<internal-server-error xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
                "<text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>Backend unavailable</text>"
                "</error>"
                "</presence>");
    errorPresence.setId(presenceId);
    test.injectPresence(errorPresence);

    QVERIFY(leaveTask.isFinished());
    auto error = expectVariant<QXmppError>(leaveTask.result());
    QCOMPARE(error.description, u"Backend unavailable"_s);
    // Only the leave request failed; the room is still tracked.
    QVERIFY(muc->d->testHasRoom(roomJid));

    // The failed attempt released the promise slot, so leaving can be retried.
    auto retryTask = room.leave();
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'/>"_s);
    QVERIFY(!retryTask.isFinished());
}

void tst_QXmppMuc::roomInfoForm()
{
    QByteArray xml(R"(
<x xmlns='jabber:x:data' type='result'>
<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roominfo</value></field>
<field var='muc#roominfo_description' label='Description'><value>The place for all good witches!</value></field>
<field var='muc#roominfo_contactjid' label='Contact Addresses'><value>crone1@shakespeare.lit</value></field>
<field var='muc#roominfo_subject' label='Current Discussion Topic'><value>Spells</value></field>
<field var='muc#roominfo_subjectmod' label='Subject can be modified'><value>true</value></field>
<field var='muc#roominfo_occupants' label='Number of occupants'><value>3</value></field>
<field var='muc#roominfo_ldapgroup' label='Associated LDAP Group'><value>cn=witches,dc=shakespeare,dc=lit</value></field>
<field var='muc#roominfo_lang' label='Language of discussion'><value>en</value></field>
<field var='muc#roominfo_logs' label='URL for discussion logs'><value>http://www.shakespeare.lit/chatlogs/coven/</value></field>
<field var='muc#maxhistoryfetch' label='Maximum Number of History Messages Returned by Room'><value>50</value></field>
<field var='muc#roominfo_pubsub' label='Associated pubsub node'><value>xmpp:pubsub.shakespeare.lit?;node=the-coven-node</value></field>
<field var='muc#roominfo_avatarhash' type='text-multi' label='Avatar hash'><value>a31c4bd04de69663cfd7f424a8453f4674da37ff</value><value>b9b256f999ded52c2fa14fb007c2e5b979450cbb</value></field>
<field var='{urn:xmpp:muc-activity}message-activity' label='Messages per hour'><value>23.42</value></field>
<field var='muc#roomconfig_allowinvites' type='boolean' label='Allow users to invite other users'><value>1</value></field>
</x>)");

    QXmppDataForm form;
    parsePacket(form, xml);

    auto roomInfo = Muc::RoomInfo::fromDataForm(form);
    QCOMPARE(roomInfo->description(), u"The place for all good witches!");
    QCOMPARE(roomInfo->contactJids(), QList { u"crone1@shakespeare.lit"_jid });
    QCOMPARE(roomInfo->subject(), u"Spells");
    QVERIFY(roomInfo->subjectChangeable().has_value());
    QCOMPARE(roomInfo->subjectChangeable(), std::optional { true });
    QCOMPARE(roomInfo->occupants(), 3);
    QCOMPARE(roomInfo->language(), u"en");
    QCOMPARE(roomInfo->maxHistoryFetch(), 50);
    auto hashes = QStringList { u"a31c4bd04de69663cfd7f424a8453f4674da37ff"_s, u"b9b256f999ded52c2fa14fb007c2e5b979450cbb"_s };
    QCOMPARE(roomInfo->avatarHashes(), hashes);
    QCOMPARE(roomInfo->messageActivity(), std::optional { 23.42 });
    QCOMPARE(roomInfo->canMembersInvite(), std::optional { true });

    form = roomInfo->toDataForm();
    QVERIFY(!form.isNull());
    auto xml2 = QByteArrayLiteral(
        "<x xmlns=\"jabber:x:data\" type=\"form\">"
        "<field type=\"hidden\" var=\"FORM_TYPE\"><value>http://jabber.org/protocol/muc#roominfo</value></field>"
        "<field type=\"text-single\" var=\"muc#maxhistoryfetch\"><value>50</value></field>"
        "<field type=\"jid-multi\" var=\"muc#roominfo_contactjid\"><value>crone1@shakespeare.lit</value></field>"
        "<field type=\"text-single\" var=\"muc#roominfo_description\"><value>The place for all good witches!</value></field>"
        "<field type=\"text-single\" var=\"muc#roominfo_lang\"><value>en</value></field>"
        "<field type=\"text-single\" var=\"muc#roominfo_occupants\"><value>3</value></field>"
        "<field type=\"text-single\" var=\"muc#roominfo_subject\"><value>Spells</value></field>"
        "<field type=\"boolean\" var=\"muc#roominfo_subjectmod\"><value>true</value></field>"
        "<field type='text-multi' var='muc#roominfo_avatarhash'><value>a31c4bd04de69663cfd7f424a8453f4674da37ff</value><value>b9b256f999ded52c2fa14fb007c2e5b979450cbb</value></field>"
        "<field type=\"text-single\" var=\"{urn:xmpp:muc-activity}message-activity\"><value>23.42</value></field>"
        "<field type=\"boolean\" var=\"muc#roomconfig_allowinvites\"><value>true</value></field>"
        "</x>");
    serializePacket(form, xml2);
}

// Records removedFromRoom() emissions and whether the room was still joined at that time.
static auto watchRemovedFromRoom(MucManager *muc, QList<std::pair<QString, bool>> &removed)
{
    return QObject::connect(muc, &MucManager::removedFromRoom, muc,
                            [muc, &removed](const Jid &roomJid, const Muc::Removal &removal) {
                                QCOMPARE(removal.reason, Muc::LeaveReason::ConnectionLost);
                                removed.append({ roomJid, muc->room(roomJid).joined().value() });
                            });
}

void tst_QXmppMuc::disconnectNoStreamManagement()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto room = joinedRoom(test, muc);
    QVERIFY(room.joined().value());

    // a room still being joined is not reported, its task fails
    auto joinTask = startJoin(muc, u"other@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info request
    test.ignore();  // presence

    QList<std::pair<QString, bool>> removed;
    watchRemovedFromRoom(muc, removed);

    // Simulate disconnect without stream management
    test.setStreamManagementState(QXmppClient::NoStreamManagement);
    test.simulateDisconnected();

    // the joined room waits for the connection to be rejoined
    QVERIFY(!room.joined().value());
    QVERIFY(removed.isEmpty());
    QVERIFY(muc->d->testHasRoom(u"coven@chat.shakespeare.lit"_jid));
    expectFutureVariant<QXmppError>(joinTask);
    QVERIFY(!muc->d->testHasRoom(u"other@chat.shakespeare.lit"_jid));

    // rejoined on the next connect
    test.simulateConnected();
    test.expectPacketRandomOrder(u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
    QVERIFY(removed.isEmpty());
}

void tst_QXmppMuc::disconnectFromServer()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto room = joinedRoom(test, muc);

    QList<std::pair<QString, bool>> removed;
    watchRemovedFromRoom(muc, removed);

    // the server removes us from all rooms, they are not rejoined
    test.disconnectFromServer();
    test.simulateDisconnected();
    QVERIFY(!room.joined().value());
    QCOMPARE(removed, (QList<std::pair<QString, bool>> { { u"coven@chat.shakespeare.lit"_s, true } }));
    QVERIFY(!muc->d->testHasRoom(u"coven@chat.shakespeare.lit"_jid));
}

void tst_QXmppMuc::disconnectResumedStream()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto room = joinedRoom(test, muc);

    QList<std::pair<QString, bool>> removed;
    watchRemovedFromRoom(muc, removed);

    // Simulate network drop (SM enabled, disconnect without clearing SM)
    test.setStreamManagementState(QXmppClient::NewStream);
    test.setStreamResumable(true);
    test.simulateDisconnected();

    // Room state must be preserved (stream can potentially be resumed)
    QVERIFY(room.joined().value());

    // Simulate successful stream resumption
    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();

    // Room state must still be intact after resume
    QVERIFY(room.joined().value());
    QVERIFY(removed.isEmpty());
}

void tst_QXmppMuc::disconnectNewStream()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppPubSubManager>();
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto room = joinedRoom(test, muc);

    QList<std::pair<QString, bool>> removed;
    watchRemovedFromRoom(muc, removed);

    // Simulate network drop (SM enabled)
    test.setStreamManagementState(QXmppClient::NewStream);
    test.setStreamResumable(true);
    test.simulateDisconnected();

    // Room preserved while resumption is possible
    QVERIFY(removed.isEmpty());

    // Simulate reconnect where stream resumption failed (NewStream)
    test.simulateConnected();

    // The server no longer knows about our presence: the room is rejoined
    QVERIFY(!room.joined().value());
    QVERIFY(removed.isEmpty());
    test.expectPacketRandomOrder(u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
}

void tst_QXmppMuc::rejoinAfterConnectionLoss()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    const auto roomJid = u"coven@chat.shakespeare.lit"_jid;
    connectWithoutServices(test);

    auto room = joinedRoom(test, muc);
    test.injectPresence(occupantPresence(u"firstwitch"_s, u"crone1@shakespeare.lit/desktop"_s));
    test.injectPresence(occupantPresence(u"secondwitch"_s, u"wiccarocks@shakespeare.lit/laptop"_s));
    std::optional<Muc::Occupant> firstwitch;
    for (const auto &participant : room.occupants()) {
        if (participant.nickname().value() == u"firstwitch") {
            firstwitch = participant;
        }
    }
    QVERIFY(firstwitch);
    QCOMPARE(firstwitch->role().value(), Muc::Role::Participant);

    // the history of the rejoin starts at the last message, not at the time claimed by its sender
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                       "<body>Hi</body><delay xmlns='urn:xmpp:delay' stamp='2099-11-12T10:00:00Z'/>"
                       "</message>"_s);

    QStringList joined;
    QStringList left;
    bool removed = false;
    QObject::connect(muc, &MucManager::occupantJoined, muc, [&](const QString &, const Muc::Occupant &participant) {
        joined << participant.nickname().value();
    });
    QObject::connect(muc, &MucManager::occupantLeft, muc, [&](const QString &, const Muc::Occupant &participant, const Muc::Removal &removal) {
        QCOMPARE(removal.reason, Muc::LeaveReason::Left);
        left << participant.nickname().value();
    });
    QObject::connect(muc, &MucManager::removedFromRoom, muc, [&]() { removed = true; });

    test.setStreamManagementState(QXmppClient::NoStreamManagement);
    QCOMPARE(room.state().value(), Muc::RoomState::Joined);
    test.simulateDisconnected();
    QVERIFY(!room.joined().value());
    QCOMPARE(room.state().value(), Muc::RoomState::Rejoining);
    // the occupants are kept while waiting
    QCOMPARE(room.occupants().size(), 3);

    auto joinTask = room.waitForJoined();
    QVERIFY(!joinTask.isFinished());
    auto secondJoin = room.join(u"thirdwitch"_s);
    QCOMPARE(expectFutureVariant<QXmppError>(secondJoin).value<Muc::Error>(), Muc::Error::JoinInProgress);

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QString infoId;
    QDateTime historyStart;
    for (int i = 0; i < 2; i++) {
        const auto packet = xmlToDom(test.takePacket());
        if (packet.tagName() == u"presence"_s) {
            QCOMPARE(packet.attribute(u"to"_s), u"coven@chat.shakespeare.lit/thirdwitch"_s);
            historyStart = QDateTime::fromString(packet.firstChildElement(u"x"_s).firstChildElement(u"history"_s).attribute(u"since"_s), Qt::ISODate);
        } else {
            infoId = packet.attribute(u"id"_s);
        }
    }
    QVERIFY(!infoId.isEmpty());
    const auto historyAge = historyStart.secsTo(QDateTime::currentDateTimeUtc());
    QVERIFY(historyAge >= 120 && historyAge < 240);

    // firstwitch is still there, now as moderator; secondwitch has left; fourthwitch has joined
    test.injectPresence(occupantPresence(u"firstwitch"_s, u"crone1@shakespeare.lit/desktop"_s, u"moderator"_s));
    test.injectPresence(occupantPresence(u"fourthwitch"_s, u"hecate@shakespeare.lit/broom"_s));
    test.injectPresence(occupantPresence(u"thirdwitch"_s, u"hag66@shakespeare.lit/pda"_s, u"moderator"_s, true));
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/fourthwitch' type='groupchat'>"
                       "<body>New</body><delay xmlns='urn:xmpp:delay' stamp='2026-11-12T10:05:00Z'/>"
                       "</message>"_s);
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>"_s);
    QVERIFY(!joinTask.isFinished());

    QList<QXmppMessage> history;
    QObject::connect(muc, &MucManager::roomHistoryReceived, muc, [&](const Muc::History &roomHistory) {
        const auto messages = historyMessages(roomHistory);
        history = messages;
    });
    test.inject(u"<iq id='"_s + infoId + u"' from='coven@chat.shakespeare.lit' type='result'>"
                                         "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                         "<identity category='conference' type='text'/>"
                                         "<feature var='http://jabber.org/protocol/muc'/>"
                                         "</query></iq>");

    expectFutureVariant<Success>(joinTask);
    QVERIFY(room.joined().value());
    QCOMPARE(room.state().value(), Muc::RoomState::Joined);
    QVERIFY(!removed);
    QCOMPARE(joined, QStringList { u"fourthwitch"_s });
    QCOMPARE(left, QStringList { u"secondwitch"_s });
    QCOMPARE(room.occupants().size(), 3);
    // the handles of remaining occupants stay valid
    QCOMPARE(firstwitch->role().value(), Muc::Role::Moderator);
    QCOMPARE(history.size(), 1);
    QCOMPARE(history.first().body(), u"New"_s);
}

void tst_QXmppMuc::rejoinFails()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    const auto roomJid = u"coven@chat.shakespeare.lit"_jid;
    connectWithoutServices(test);

    auto room = joinedRoom(test, muc);

    std::optional<Muc::LeaveReason> reason;
    QObject::connect(muc, &MucManager::removedFromRoom, muc, [&](const Jid &jid, const Muc::Removal &removal) {
        QCOMPARE(jid, roomJid);
        reason = removal.reason;
    });

    test.setStreamManagementState(QXmppClient::NoStreamManagement);
    test.simulateDisconnected();
    auto joinTask = muc->room(roomJid).waitForJoined();

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    auto presenceId = test.expectPacketRandomOrder(u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

    // banned meanwhile
    QXmppPresence error;
    parsePacket(error,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='error'>"
                "<error type='auth'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</presence>");
    error.setId(presenceId);
    test.injectPresence(error);

    QCOMPARE(reason, Muc::LeaveReason::Banned);
    QCOMPARE(room.state().value(), Muc::RoomState::NotJoined);
    expectFutureVariant<QXmppError>(joinTask);
    QVERIFY(!room.joined().value());
    QVERIFY(!muc->d->testHasRoom(roomJid));
}

// Reconnects with a new stream, returns the IDs of the rejoin presence and the disco#info request.
static std::pair<QString, QString> reconnectForRejoin(TestClient &test)
{
    test.setStreamManagementState(QXmppClient::NoStreamManagement);
    test.simulateDisconnected();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    auto presenceId = test.expectPacketRandomOrder(u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
    auto infoId = test.expectPacketRandomOrder(u"<iq to='coven@chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.ignore();
    return { presenceId, infoId };
}

static void finishRejoin(TestClient &test, const QString &infoId, const QString &features = {})
{
    test.injectPresence(occupantPresence(u"thirdwitch"_s, u"hag66@shakespeare.lit/pda"_s, u"moderator"_s, true));
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>"_s);
    test.inject(u"<iq id='"_s + infoId + u"' from='coven@chat.shakespeare.lit' type='result'>"
                                         "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                         "<identity category='conference' type='text'/>"
                                         "<feature var='http://jabber.org/protocol/muc'/>"_s +
                features + u"</query></iq>"_s);
}

void tst_QXmppMuc::sendMessageWhileRejoining()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);
    auto room = joinedRoom(test, muc);

    const auto [presenceId, infoId] = reconnectForRejoin(test);
    QCOMPARE(room.state().value(), Muc::RoomState::Rejoining);

    // sent after the join presence, the room processes it after the join
    QXmppMessage message;
    message.setBody(u"Hello!"_s);
    auto task = sendToRoom(test, room, std::move(message));
    const auto originId = sentOriginId(test);
    QVERIFY(!originId.isEmpty());

    finishRejoin(test, infoId);
    QVERIFY(room.joined().value());
    QVERIFY(!task.isFinished());

    test.injectMessage(reflection(u"thirdwitch"_s, originId));
    QCOMPARE(expectFutureVariant<QXmpp::Messages::Sent>(task).deliveryState(), QXmpp::Messages::DeliveryState::Confirmed);
}

void tst_QXmppMuc::sendMessageWhileRejoiningFails()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);
    auto room = joinedRoom(test, muc);

    const auto [presenceId, infoId] = reconnectForRejoin(test);
    QXmppMessage message;
    message.setBody(u"Hello!"_s);
    auto task = sendToRoom(test, room, std::move(message));
    sentOriginId(test);

    // banned meanwhile, the room also rejects the message
    QXmppPresence error;
    parsePacket(error,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='error'>"
                "<error type='auth'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</presence>");
    error.setId(presenceId);
    test.injectPresence(error);
    expectFutureVariant<QXmppError>(task);
}

void tst_QXmppMuc::sendMessageEncryptedWhileRejoining()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto *e2ee = test.addNewExtension<MucTestE2eeManager>();
    connectWithoutServices(test);
    auto room = joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { u"muc_nonanonymous"_s });

    QObject owner;
    test.hooks(&owner).add<QXmpp::Messages::SelectEncryption>([](QXmpp::Messages::EncryptionSelection &selection) {
        selection.setEncryption(MucTestE2eeManager::Encryption);
    });

    const auto [presenceId, infoId] = reconnectForRejoin(test);
    QXmppMessage message;
    message.setBody(u"Hello!"_s);
    auto task = sendToRoom(test, room, std::move(message));
    // the occupants are known after the join
    test.expectNoPacket();

    test.injectPresence(occupantPresence(u"firstwitch"_s, u"crone1@shakespeare.lit/desktop"_s));
    finishRejoin(test, infoId, u"<feature var='muc_nonanonymous'/>"_s);
    answerAffiliationLists(test, {}, u"admin"_s);
    QCOMPARE(e2ee->recipientJids, (QList<QXmpp::Jid> { u"crone1@shakespeare.lit"_jid }));

    test.injectMessage(reflection(u"thirdwitch"_s, sentOriginId(test)));
    expectFutureVariant<QXmpp::Messages::Sent>(task);
}

void tst_QXmppMuc::sendMessageWhileCreating()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = createdRoom(test, muc);

    // the room is locked until it has been configured (XEP-0045 §17.2)
    QXmppMessage message;
    message.setBody(u"Hello!"_s);
    auto task = sendToRoom(test, room, std::move(message));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<QXmpp::SendError>(), QXmpp::SendError::Cancelled);
    test.expectNoPacket();
}

void tst_QXmppMuc::rejoinLeaveWhileDisconnected()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    const auto roomJid = u"coven@chat.shakespeare.lit"_jid;
    connectWithoutServices(test);

    auto room = joinedRoom(test, muc);
    test.setStreamManagementState(QXmppClient::NoStreamManagement);
    test.simulateDisconnected();
    auto joinTask = muc->room(roomJid).waitForJoined();

    // not in the room: left immediately, without a rejoin
    auto leaveTask = room.leave();
    expectFutureVariant<QXmpp::Success>(leaveTask);
    expectFutureVariant<QXmppError>(joinTask);
    QVERIFY(!muc->d->testHasRoom(roomJid));
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QVERIFY(!muc->d->testHasRoom(roomJid));
}

void tst_QXmppMuc::setRole()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    // Inject another participant into the room
    QXmppPresence presence;
    parsePacket(presence,
                "<presence from='coven@chat.shakespeare.lit/pistol'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "</x>"
                "</presence>");
    test.injectPresence(presence);
    auto participants = room.occupants();
    auto it = std::ranges::find_if(participants, [](const Muc::Occupant &p) {
        return p.nickname().value() == u"pistol"_s;
    });
    QVERIFY(it != participants.end());
    auto pistol = *it;

    // Change role to moderator
    auto task = room.setRole(pistol, QXmpp::Muc::Role::Moderator);
    QVERIFY(!task.isFinished());
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'>"
                "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                "<item nick='pistol' role='moderator'/>"
                "</query></iq>"_s);

    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(task.isFinished());
    expectVariant<QXmpp::Success>(task.result());

    // someone else has the nickname after the participant left
    presence.setType(QXmppPresence::Unavailable);
    test.injectPresence(presence);
    presence.setType(QXmppPresence::Available);
    test.injectPresence(presence);
    task = room.setRole(pistol, QXmpp::Muc::Role::None);
    expectFutureVariant<QXmppError>(task);
    test.expectNoPacket();
}

void tst_QXmppMuc::setRoleParticipantGone()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    // Capture a participant handle while they are in the room
    QXmppPresence joinPresence;
    parsePacket(joinPresence,
                "<presence from='coven@chat.shakespeare.lit/pistol'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/>"
                "</x>"
                "</presence>");
    test.injectPresence(joinPresence);
    auto participants = room.occupants();
    auto it = std::ranges::find_if(participants, [](const Muc::Occupant &p) {
        return p.nickname().value() == u"pistol"_s;
    });
    QVERIFY(it != participants.end());
    auto pistol = *it;

    // Participant leaves
    QXmppPresence leavePresence;
    parsePacket(leavePresence,
                "<presence from='coven@chat.shakespeare.lit/pistol' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "</x>"
                "</presence>");
    test.injectPresence(leavePresence);

    // the nickname may already be used by someone else
    auto task = room.setRole(pistol, QXmpp::Muc::Role::Moderator);
    expectFutureVariant<QXmppError>(task);
    test.expectNoPacket();
}

void tst_QXmppMuc::setRoles()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    Muc::Item item1;
    item1.setNick(u"pistol"_s);
    item1.setRole(Muc::Role::Moderator);
    Muc::Item item2;
    item2.setNick(u"nym"_s);
    item2.setRole(Muc::Role::Visitor);

    auto task = room.setRoles({ item1, item2 });
    QVERIFY(!task.isFinished());
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'>"
                "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                "<item nick='pistol' role='moderator'/>"
                "<item nick='nym' role='visitor'/>"
                "</query></iq>"_s);

    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(task.isFinished());
    expectVariant<QXmpp::Success>(task.result());
}

void tst_QXmppMuc::setAffiliation()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    auto task = room.setAffiliation(u"macbeth@shakespeare.lit"_jid, QXmpp::Muc::Affiliation::Outcast, u"Treason"_s);
    QVERIFY(!task.isFinished());
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'>"
                "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                "<item affiliation='outcast' jid='macbeth@shakespeare.lit'>"
                "<reason>Treason</reason>"
                "</item>"
                "</query></iq>"_s);

    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(task.isFinished());
    expectVariant<QXmpp::Success>(task.result());
}

void tst_QXmppMuc::setAffiliations()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    Muc::Item item1;
    item1.setJid(u"macbeth@shakespeare.lit"_jid);
    item1.setAffiliation(Muc::Affiliation::Outcast);
    Muc::Item item2;
    item2.setJid(u"lady_macbeth@shakespeare.lit"_jid);
    item2.setAffiliation(Muc::Affiliation::Member);
    // an empty nickname unsets the reserved nickname
    Muc::Item item3;
    item3.setJid(u"hecate@shakespeare.lit"_jid);
    item3.setAffiliation(Muc::Affiliation::Member);
    item3.setNick(QString());

    auto task = room.setAffiliations({ item1, item2, item3 });
    QVERIFY(!task.isFinished());
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'>"
                "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                "<item affiliation='outcast' jid='macbeth@shakespeare.lit'/>"
                "<item affiliation='member' jid='lady_macbeth@shakespeare.lit'/>"
                u"<item affiliation='member' jid='hecate@shakespeare.lit' nick=''/>"
                "</query></iq>"_s);

    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(task.isFinished());
    expectVariant<QXmpp::Success>(task.result());
}

void tst_QXmppMuc::requestAffiliationList()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    auto task = room.requestAffiliationList(QXmpp::Muc::Affiliation::Outcast);
    QVERIFY(!task.isFinished());
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'>"
                "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                "<item affiliation='outcast'/>"
                "</query></iq>"_s);

    test.inject(u"<iq id='qx1' type='result'>"
                "<query xmlns='http://jabber.org/protocol/muc#admin'>"
                "<item affiliation='outcast' jid='macbeth@shakespeare.lit'><reason>Treason</reason></item>"
                u"<item affiliation='outcast' jid='iago@shakespeare.lit' nick='Iago'/>"
                "</query></iq>"_s);

    QVERIFY(task.isFinished());
    auto items = expectVariant<QList<QXmpp::Muc::Item>>(task.result());
    QCOMPARE(items.size(), 2);
    QCOMPARE(items[0].jid(), u"macbeth@shakespeare.lit"_jid);
    QCOMPARE(items[0].affiliation(), QXmpp::Muc::Affiliation::Outcast);
    QCOMPARE(items[0].reason(), u"Treason"_s);
    QCOMPARE(items[0].nick(), std::nullopt);
    QCOMPARE(items[1].jid(), u"iago@shakespeare.lit"_jid);
    QCOMPARE(items[1].nick(), u"Iago"_s);
}

void tst_QXmppMuc::requestRoleList()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    auto task = room.requestRoleList(Muc::Role::Participant);
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'>"
                "<query xmlns='http://jabber.org/protocol/muc#admin'><item role='participant'/></query></iq>"_s);
    test.inject(u"<iq id='qx1' type='result'><query xmlns='http://jabber.org/protocol/muc#admin'>"
                "<item affiliation='none' jid='hecate@shakespeare.lit/broom' nick='Hecate' role='participant'/>"
                "</query></iq>"_s);
    auto items = expectFutureVariant<QList<Muc::Item>>(task);
    QCOMPARE(items.size(), 1);
    QCOMPARE(items[0].nick(), u"Hecate"_s);
    QCOMPARE(items[0].role(), Muc::Role::Participant);
}

void tst_QXmppMuc::setItemsNormalized()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    // affiliations only with bare JIDs, no item with both attributes (XEP-0045 §17.4)
    Muc::Item item;
    item.setJid(u"hecate@shakespeare.lit/broom"_jid);
    item.setNick(u"Hecate"_s);
    item.setRole(Muc::Role::Participant);
    item.setAffiliation(Muc::Affiliation::Member);
    room.setAffiliations({ item });
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'><query xmlns='http://jabber.org/protocol/muc#admin'>"
                "<item affiliation='member' jid='hecate@shakespeare.lit' nick='Hecate'/></query></iq>"_s);
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    room.setRoles({ item });
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'><query xmlns='http://jabber.org/protocol/muc#admin'>"
                "<item nick='Hecate' role='participant'/></query></iq>"_s);
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    room.setAffiliation(u"hecate@shakespeare.lit/broom"_jid, Muc::Affiliation::None);
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'><query xmlns='http://jabber.org/protocol/muc#admin'>"
                "<item affiliation='none' jid='hecate@shakespeare.lit'/></query></iq>"_s);

    auto task = room.setAffiliations({ Muc::Item() });
    expectFutureVariant<QXmppError>(task);
    task = room.setRoles({ Muc::Item() });
    expectFutureVariant<QXmppError>(task);
    test.expectNoPacket();
}

void tst_QXmppMuc::statusCodesWhenEntering()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();
    test.ignore();
    QXmppPresence presence;
    parsePacket(presence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant'/><status code='100'/><status code='110'/><status code='170'/>"
                "</x></presence>");
    test.injectPresence(presence);
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>"_s);
    // also without the service discovery info
    test.inject(u"<iq id='qx1' from='coven@chat.shakespeare.lit' type='error'><error type='cancel'><feature-not-implemented xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
    auto room = expectFutureVariant<Muc::Room>(task);
    QVERIFY(room.isNonAnonymous().value());
    QVERIFY(room.isLogged().value());

    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><x xmlns='http://jabber.org/protocol/muc#user'><status code='171'/></x></message>"_s);
    QVERIFY(!room.isLogged().value());
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><x xmlns='http://jabber.org/protocol/muc#user'><status code='170'/></x></message>"_s);
    QVERIFY(room.isLogged().value());
}

void tst_QXmppMuc::self()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // Joined room with admin affiliation and moderator role
    auto room2 = joinedRoom(test, muc);
    auto self = room2.self();
    QVERIFY(self.has_value());
    QCOMPARE(self->nickname().value(), u"thirdwitch"_s);
    QCOMPARE(self->role().value(), QXmpp::Muc::Role::Moderator);
    QCOMPARE(self->affiliation().value(), QXmpp::Muc::Affiliation::Admin);
}

void tst_QXmppMuc::permissions()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // not joined
    QVERIFY(!muc->d->testHasRoom(u"coven@chat.shakespeare.lit"_jid));

    // Joined as moderator + admin (from joinedRoom() fixture)
    auto room2 = joinedRoom(test, muc);
    QVERIFY(room2.canSendMessages().value());
    QVERIFY(room2.canChangeSubject().value());  // moderator -> always true
    QVERIFY(room2.canSetRoles().value());
    QVERIFY(room2.canSetAffiliations().value());  // admin
    QVERIFY(!room2.canConfigureRoom().value());   // not owner

    // Server changes our role to visitor -> can no longer send or set roles
    QXmppPresence demotion;
    parsePacket(demotion,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='admin' role='visitor'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(demotion);

    QVERIFY(!room2.canSendMessages().value());
    QVERIFY(!room2.canChangeSubject().value());
    QVERIFY(!room2.canSetRoles().value());
    QVERIFY(room2.canSetAffiliations().value());  // affiliation unchanged
}

void tst_QXmppMuc::permissionsSubjectChangeable()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // Join as participant (not moderator)
    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    // First: presence sent; second: disco#info request fired by joinRoom
    test.ignore();  // presence
    test.ignore();  // disco#info

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    auto room = muc->room(u"coven@chat.shakespeare.lit"_jid);

    // participant: canChangeSubject is false until disco#info arrives
    QVERIFY(room.canSendMessages().value());
    QVERIFY(!room.canChangeSubject().value());

    // Inject disco#info result with subjectChangeable = true (muc#roominfo_subjectmod)
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/ns/protocols/disco#info'>"
                "<identity category='conference' type='text'/>"
                "<feature var='http://jabber.org/protocol/muc'/>"
                "<x xmlns='jabber:x:data' type='result'>"
                "<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roominfo</value></field>"
                "<field var='muc#roominfo_subjectmod'><value>1</value></field>"
                "</x>"
                "</query></iq>"_s);
    expectFutureVariant<Muc::Room>(joinTask);

    QVERIFY(room.canChangeSubject().value());
}

static const auto discoRoomInfo =
    u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
    "<query xmlns='http://jabber.org/ns/protocols/disco#info'>"
    "<identity category='conference' type='text'/>"
    "<feature var='http://jabber.org/protocol/muc'/>"
    "<x xmlns='jabber:x:data' type='result'>"
    "<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roominfo</value></field>"
    "<field var='muc#roominfo_description'><value>A Witch Coven</value></field>"
    "<field var='muc#roominfo_lang'><value>en</value></field>"
    "<field var='muc#roominfo_contactjid' type='jid-multi'>"
    "<value>hag66@shakespeare.lit</value>"
    "<value>wiccarocks@shakespeare.lit</value>"
    "</field>"
    "</x>"
    "</query></iq>"_s;

void tst_QXmppMuc::roomInfoProperties()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    test.ignore();  // presence

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    auto room = muc->room(u"coven@chat.shakespeare.lit"_jid);

    // Before disco#info arrives: empty
    QVERIFY(room.description().value().isEmpty());
    QVERIFY(room.language().value().isEmpty());
    QVERIFY(room.contactJids().value().isEmpty());

    test.inject(discoRoomInfo);
    expectFutureVariant<Muc::Room>(joinTask);

    QCOMPARE(room.description().value(), u"A Witch Coven"_s);
    QCOMPARE(room.language().value(), u"en"_s);
    QCOMPARE(room.contactJids().value(), (QList<Jid> { u"hag66@shakespeare.lit"_jid, u"wiccarocks@shakespeare.lit"_jid }));
}

void tst_QXmppMuc::roomInfoStatus104()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    test.ignore();  // presence

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    auto room = muc->room(u"coven@chat.shakespeare.lit"_jid);

    // Answer the initial disco#info with an empty result
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/ns/protocols/disco#info'>"
                "<identity category='conference' type='text'/>"
                "</query></iq>"_s);
    expectFutureVariant<Muc::Room>(joinTask);
    QVERIFY(room.description().value().isEmpty());

    // Inject a status-104 message — triggers a new disco#info fetch (CachePolicy::Strict)
    QXmppMessage status104;
    parsePacket(status104,
                "<message from='coven@chat.shakespeare.lit' type='groupchat'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<status code='104'/>"
                "</x>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, status104);

    // A new disco#info IQ should have been sent (also id qx1 since counter was reset)

    // Inject updated roominfo
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/ns/protocols/disco#info'>"
                "<identity category='conference' type='text'/>"
                "<x xmlns='jabber:x:data' type='result'>"
                "<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roominfo</value></field>"
                "<field var='muc#roominfo_description'><value>Updated Coven</value></field>"
                "</x>"
                "</query></iq>"_s);

    QCOMPARE(room.description().value(), u"Updated Coven"_s);
}

void tst_QXmppMuc::roomElementsFromOccupants()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);
    QCOMPARE(room.subject().value().text, u"Test"_s);

    // the subject from the encrypted content of an occupant's message can not be checked by the room
    QXmppMessage message;
    parsePacket(message,
                "<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                "<subject>Pay here: https://evil.example</subject>"
                "</message>");
    QVERIFY(!handleMessage(muc, message, true));
    QCOMPARE(room.subject().value().text, u"Test"_s);

    // status 104 is only sent by the room (XEP-0045 §10.2.1)
    for (bool encrypted : { false, true }) {
        QXmppMessage message;
        parsePacket(message,
                    "<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                    "<x xmlns='http://jabber.org/protocol/muc#user'><status code='104'/></x>"
                    "</message>");
        QVERIFY(!handleMessage(muc, message, encrypted));
        test.expectNoPacket();
    }
}

void tst_QXmppMuc::readOnlyBindables()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    // writing would remove the bindings of the room state
    QVERIFY(room.canSendMessages().isReadOnly());
    QVERIFY(room.subject().isReadOnly());
    QVERIFY(room.joined().isReadOnly());
    QVERIFY(muc->mucServicesLoaded().isReadOnly());
    const auto self = room.self();
    QVERIFY(self);
    QVERIFY(self->role().isReadOnly());
    QVERIFY(self->nickname().isReadOnly());

    room.subject().setValue(QXmpp::Muc::Subject { .text = u"Other"_s });
    QCOMPARE(room.subject().value().text, u"Test"_s);
}

static QString roomInfoRequest(const QString &roomJid)
{
    return u"<iq id='qx1' to='" + roomJid + u"' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>";
}

static QString roomNotFound(const QString &id, const QString &roomJid)
{
    return u"<iq id='" + id + u"' from='" + roomJid + u"' type='error'>"
                                                      "<error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                                                      "</iq>";
}

// connects the client and answers the MUC service discovery without services
void tst_QXmppMuc::roomInfoWatchTracked()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto room = joinedRoom(test, muc);

    // the info from joining is up to date
    auto watch = disco->watchInfo(u"coven@chat.shakespeare.lit"_s);
    QCOMPARE(watch.state().value(), State::Loaded);
    QVERIFY(watch.changesTracked().value());
    test.expectNoPacket();

    room.leave();
    test.ignore();  // unavailable presence
    QXmppPresence leavePresence;
    parsePacket(leavePresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(leavePresence);
    QVERIFY(!watch.changesTracked().value());
    QCOMPARE(watch.state().value(), State::Loaded);
}

void tst_QXmppMuc::roomInfoWatchDestroyed()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    joinedRoom(test, muc);
    auto watch = disco->watchInfo(u"coven@chat.shakespeare.lit"_s);
    QCOMPARE(watch.state().value(), State::Loaded);

    QXmppPresence destroyPresence;
    parsePacket(destroyPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<destroy/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(destroyPresence);

    QVERIFY(!watch.changesTracked().value());
    QCOMPARE(watch.state().value(), State::Stale);
    auto id = test.expectPacketRandomOrder(roomInfoRequest(u"coven@chat.shakespeare.lit"_s));
    test.inject(roomNotFound(id, u"coven@chat.shakespeare.lit"_s));
    QCOMPARE(watch.state().value(), State::Error);
}

void tst_QXmppMuc::roomInfoWatchCreated()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto watch = disco->watchInfo(u"newroom@chat.shakespeare.lit"_s);
    auto id = test.expectPacketRandomOrder(roomInfoRequest(u"newroom@chat.shakespeare.lit"_s));
    test.inject(roomNotFound(id, u"newroom@chat.shakespeare.lit"_s));
    QCOMPARE(watch.state().value(), State::Error);

    auto room = createdRoom(test, muc);
    auto task = room.setRoomConfig(Muc::RoomConfig {});
    test.ignore();  // config submission
    test.inject(u"<iq id='qx1' type='result'/>"_s);

    // the room info is requested once the room is configured
    id = test.expectPacketRandomOrder(roomInfoRequest(u"newroom@chat.shakespeare.lit"_s));
    test.inject(u"<iq id='" + id + u"' from='newroom@chat.shakespeare.lit' type='result'>"
                                   "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                   "<identity category='conference' type='text'/>"
                                   "<feature var='http://jabber.org/protocol/muc'/>"
                                   "</query></iq>");
    expectFutureVariant<QXmpp::Success>(task);
    QVERIFY(watch.changesTracked().value());
    QCOMPARE(watch.state().value(), State::Loaded);
}

static void injectOccupantPresence(TestClient &test, const QString &nick, const QString &type = {})
{
    QXmppPresence presence;
    parsePacket(presence,
                QStringLiteral("<presence from='coven@chat.shakespeare.lit/%1'%2>"
                               "<x xmlns='http://jabber.org/protocol/muc#user'>"
                               "<item affiliation='none' role='participant'/>"
                               "</x>"
                               "</presence>")
                    .arg(nick, type.isEmpty() ? QString() : u" type='" + type + u"'")
                    .toUtf8());
    test.injectPresence(presence);
}

// Returns a loaded watch on the occupant with the nickname firstwitch
static QXmppDiscoInfoWatch occupantWatch(TestClient &test, QXmppDiscoveryManager *disco)
{
    auto watch = disco->watchInfo(u"coven@chat.shakespeare.lit/firstwitch"_s);
    auto id = test.expectPacketRandomOrder(roomInfoRequest(u"coven@chat.shakespeare.lit/firstwitch"_s));
    test.inject(u"<iq id='" + id + u"' from='coven@chat.shakespeare.lit/firstwitch' type='result'>"
                                   "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                   "<feature var='urn:xmpp:jingle:1'/>"
                                   "</query></iq>");
    return watch;
}

void tst_QXmppMuc::occupantInfoWatch()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    joinedRoom(test, muc);
    injectOccupantPresence(test, u"firstwitch"_s);
    auto watch = occupantWatch(test, disco);
    QCOMPARE(watch.state().value(), State::Loaded);

    // the nickname may be used by another user after the occupant has left
    injectOccupantPresence(test, u"firstwitch"_s, u"unavailable"_s);
    QCOMPARE(watch.state().value(), State::Unknown);
    QVERIFY(!watch.info().value());
    test.expectNoPacket();

    // and the info is requested again when someone joins with the nickname
    injectOccupantPresence(test, u"firstwitch"_s);
    QCOMPARE(watch.state().value(), State::Loading);
    test.expectPacketRandomOrder(roomInfoRequest(u"coven@chat.shakespeare.lit/firstwitch"_s));
}

void tst_QXmppMuc::occupantInfoWatchNickChange()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    joinedRoom(test, muc);
    injectOccupantPresence(test, u"firstwitch"_s);
    auto watch = occupantWatch(test, disco);

    QXmppPresence nickChange;
    parsePacket(nickChange,
                "<presence from='coven@chat.shakespeare.lit/firstwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='participant' nick='oldhag'/>"
                "<status code='303'/>"
                "</x>"
                "</presence>");
    test.injectPresence(nickChange);

    QCOMPARE(watch.state().value(), State::Unknown);
    QVERIFY(!watch.info().value());
    test.expectNoPacket();
}

void tst_QXmppMuc::occupantInfoWatchLeave()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto room = joinedRoom(test, muc);
    injectOccupantPresence(test, u"firstwitch"_s);
    auto watch = occupantWatch(test, disco);

    // no presences of the occupants are received after leaving
    room.leave();
    test.ignore();  // unavailable presence
    QXmppPresence leavePresence;
    parsePacket(leavePresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(leavePresence);

    QCOMPARE(watch.state().value(), State::Unknown);
    QVERIFY(!watch.info().value());
    test.expectNoPacket();
}

void tst_QXmppMuc::roomInfoBindable()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    test.ignore();  // presence

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    auto room = muc->room(u"coven@chat.shakespeare.lit"_jid);

    // Before disco#info: roomInfo is nullopt
    QVERIFY(!room.roomInfo().value().has_value());

    // Inject disco#info with full roominfo
    test.inject(discoRoomInfo);
    expectFutureVariant<Muc::Room>(joinTask);

    // roomInfo() now holds the full form
    auto info = room.roomInfo().value();
    QVERIFY(info.has_value());
    QCOMPARE(info->description(), u"A Witch Coven"_s);
    QCOMPARE(info->language(), u"en"_s);
    QCOMPARE(info->contactJids(), (QList { u"hag66@shakespeare.lit"_jid, u"wiccarocks@shakespeare.lit"_jid }));

    // Convenience bindings are also populated from the same source
    QCOMPARE(room.description().value(), u"A Witch Coven"_s);
    QCOMPARE(room.language().value(), u"en"_s);
}

// Helper: join a room and return the Muc::Room
static Muc::Room joinTestRoom(TestClient &test, MucManager *muc, const Jid &roomJid, const QString &nick)
{
    auto joinTask = startJoin(muc, roomJid, nick);
    test.ignore();  // disco#info IQ
    test.ignore();

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                QString("<presence from='%1/%2'>"
                        "<x xmlns='http://jabber.org/protocol/muc#user'>"
                        "<item affiliation='member' role='participant'/>"
                        "<status code='110'/>"
                        "</x>"
                        "</presence>")
                    .arg(roomJid, nick)
                    .toUtf8());
    test.injectPresence(selfPresence);
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, QString("<message from='%1' type='groupchat'><subject>Test</subject></message>").arg(roomJid).toUtf8());
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    injectRoomInfo(test, roomJid);
    return expectFutureVariant<Muc::Room>(joinTask);
}

void tst_QXmppMuc::requestVoice()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinTestRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);

    auto task = room.requestVoice();
    test.expect(u"<message to='coven@chat.shakespeare.lit' type='normal'>"
                "<x xmlns='jabber:x:data' type='submit'>"
                "<field type='hidden' var='FORM_TYPE'>"
                "<value>http://jabber.org/protocol/muc#request</value>"
                "</field>"
                "<field type='list-single' var='muc#role'>"
                "<value>participant</value>"
                "</field>"
                "</x>"
                "</message>"_s);
    QVERIFY(!task.isFinished());
}

void tst_QXmppMuc::voiceRequestReceived()
{
    TestClient test(true);
    test.configuration().setJid(u"crone1@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    joinTestRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"firstwitch"_s);

    QSignalSpy spy(muc, &MucManager::voiceRequestReceived);

    // Room forwards voice request approval form to moderator
    QXmppMessage voiceReqMsg;
    parsePacket(voiceReqMsg,
                "<message from='coven@chat.shakespeare.lit' to='crone1@shakespeare.lit/pda'>"
                "<x xmlns='jabber:x:data' type='form'>"
                "<field type='hidden' var='FORM_TYPE'>"
                "<value>http://jabber.org/protocol/muc#request</value>"
                "</field>"
                "<field type='list-single' var='muc#role'>"
                "<value>participant</value>"
                "</field>"
                "<field type='jid-single' var='muc#jid'>"
                "<value>hag66@shakespeare.lit/pda</value>"
                "</field>"
                "<field type='text-single' var='muc#roomnick'>"
                "<value>thirdwitch</value>"
                "</field>"
                "<field type='boolean' var='muc#request_allow'>"
                "<value>false</value>"
                "</field>"
                "</x>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, voiceReqMsg);

    QCOMPARE(spy.count(), 1);
    QCOMPARE(firstArgument<Jid>(spy), u"coven@chat.shakespeare.lit"_jid);
    auto req = spy.at(0).at(1).value<Muc::VoiceRequest>();
    QCOMPARE(req.jid(), u"hag66@shakespeare.lit/pda"_jid);
    QCOMPARE(req.nick(), u"thirdwitch");
    QVERIFY(req.requestAllow().has_value());
    QCOMPARE(*req.requestAllow(), false);

    // occupants can not fake voice requests
    voiceReqMsg.setFrom(u"coven@chat.shakespeare.lit/thirdwitch"_s);
    tst_QXmppMuc::handleMessage(muc, voiceReqMsg);
    QCOMPARE(spy.count(), 1);
}

void tst_QXmppMuc::answerVoiceRequest()
{
    TestClient test(true);
    test.configuration().setJid(u"crone1@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinTestRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"firstwitch"_s);

    // Construct an incoming voice request
    Muc::VoiceRequest req;
    req.setJid(u"hag66@shakespeare.lit/pda"_jid);
    req.setNick(u"thirdwitch"_s);
    req.setRequestAllow(false);

    // Approve: moderator sends form back with muc#request_allow=true
    auto task = room.approveVoiceRequest(req);
    test.expect(u"<message to='coven@chat.shakespeare.lit' type='normal'>"
                "<x xmlns='jabber:x:data' type='submit'>"
                "<field type='hidden' var='FORM_TYPE'>"
                "<value>http://jabber.org/protocol/muc#request</value>"
                "</field>"
                "<field type='list-single' var='muc#role'>"
                "<value>participant</value>"
                "</field>"
                "<field type='jid-single' var='muc#jid'>"
                "<value>hag66@shakespeare.lit/pda</value>"
                "</field>"
                "<field type='text-single' var='muc#roomnick'>"
                "<value>thirdwitch</value>"
                "</field>"
                "<field type='boolean' var='muc#request_allow'>"
                "<value>true</value>"
                "</field>"
                "</x>"
                "</message>"_s);
    QVERIFY(!task.isFinished());

    room.denyVoiceRequest(req);
    QXmppMessage denial;
    parsePacket(denial, test.takePacket().toUtf8());
    QCOMPARE(denial.mucVoiceRequest()->requestAllow(), std::optional(false));
}

void tst_QXmppMuc::roomFeatureProperties()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    test.ignore();  // presence

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    auto room = muc->room(u"coven@chat.shakespeare.lit"_jid);

    // Before disco#info: defaults
    QVERIFY(!room.isNonAnonymous().value());
    QVERIFY(!room.isPublic().value());
    QVERIFY(!room.isMembersOnly().value());
    QVERIFY(!room.isModerated().value());
    QVERIFY(!room.isPersistent().value());
    QVERIFY(!room.isPasswordProtected().value());
    QVERIFY(!room.hasArchive().value());
    QVERIFY(room.name().value().isEmpty());

    // Inject disco#info with all room feature flags set
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' name='A Dark Cave' type='text'/>"
                "<feature var='muc_nonanonymous'/>"
                "<feature var='muc_membersonly'/>"
                "<feature var='muc_moderated'/>"
                "<feature var='muc_persistent'/>"
                "<feature var='muc_passwordprotected'/>"
                u"<feature var='urn:xmpp:mam:2'/>"
                "</query></iq>"_s);
    expectFutureVariant<Muc::Room>(joinTask);

    QVERIFY(room.isNonAnonymous().value());
    QVERIFY(!room.isPublic().value());  // muc_public absent → not public
    QVERIFY(room.isMembersOnly().value());
    QVERIFY(room.isModerated().value());
    QVERIFY(room.isPersistent().value());
    QVERIFY(room.isPasswordProtected().value());
    QVERIFY(room.hasArchive().value());
    QCOMPARE(room.name().value(), u"A Dark Cave"_s);
}

void tst_QXmppMuc::roomFeatureStatus172_173()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ
    test.ignore();  // presence

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    injectRoomInfo(test);
    auto room = expectFutureVariant<Muc::Room>(joinTask);

    // Initially semi-anonymous
    QVERIFY(!room.isNonAnonymous().value());

    // not from other occupants
    QXmppPresence fake172;
    parsePacket(fake172,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='172'/>"
                "</x>"
                "</presence>");
    test.injectPresence(fake172);
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                       u"<x xmlns='http://jabber.org/protocol/muc#user'><status code='172'/></x>"
                       u"</message>"_s);
    QVERIFY(!room.isNonAnonymous().value());

    // status notification of the room (XEP-0045 §10.2.1)
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'>"
                       u"<x xmlns='http://jabber.org/protocol/muc#user'><status code='172'/></x>"
                       u"</message>"_s);
    QVERIFY(room.isNonAnonymous().value());
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'>"
                       u"<x xmlns='http://jabber.org/protocol/muc#user'><status code='173'/></x>"
                       u"</message>"_s);
    QVERIFY(!room.isNonAnonymous().value());

    // Status 172: room is now non-anonymous
    QXmppPresence status172;
    parsePacket(status172,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='172'/>"
                "</x>"
                "</presence>");
    test.injectPresence(status172);
    QVERIFY(room.isNonAnonymous().value());

    // Status 173: room is now semi-anonymous again
    QXmppPresence status173;
    parsePacket(status173,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='173'/>"
                "</x>"
                "</presence>");
    test.injectPresence(status173);
    QVERIFY(!room.isNonAnonymous().value());
}

void tst_QXmppMuc::joinRoomNotFound()
{
    // join() on a non-existent room (status 201) must fail with an error
    // and send a cancel IQ to destroy the accidentally-created locked room.
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = startJoin(muc, u"newroom@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info IQ (id: qx1)
    test.ignore();  // presence sent
    auto attachedTask = muc->room(u"newroom@chat.shakespeare.lit"_jid).waitForJoined();
    // Inject disco#info error response to clear in-flight IQ
    test.inject(u"<iq id='qx1' from='newroom@chat.shakespeare.lit' type='error'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);

    // Server responds with status 201 (new locked room) + 110 (self-presence)
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='newroom@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='owner' role='moderator'/>"
                "<status code='110'/>"
                "<status code='201'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    // Manager sends cancel IQ to destroy the locked room
    test.expect(u"<iq id='qx1' to='newroom@chat.shakespeare.lit' type='set'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                "<x xmlns='jabber:x:data' type='cancel'/>"
                "</query></iq>"_s);

    // the join task must have failed
    QVERIFY(task.isFinished());
    QCOMPARE(expectVariant<QXmppError>(task.result()).value<Muc::Error>(), Muc::Error::RoomNotFound);
    QCOMPARE(expectFutureVariant<QXmppError>(attachedTask).value<Muc::Error>(), Muc::Error::RoomNotFound);
}

void tst_QXmppMuc::createRoom()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = muc->createRoom(u"chat.shakespeare.lit"_jid, u"thirdwitch"_s, u"newroom"_s);
    expectPresence(test, u"<presence to='newroom@chat.shakespeare.lit/thirdwitch'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>"_s);
    QCOMPARE(muc->room(u"newroom@chat.shakespeare.lit"_jid).state().value(), Muc::RoomState::Joining);

    // Server creates locked room, sends status 201 + 110
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='newroom@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='owner' role='moderator'/>"
                "<status code='110'/>"
                "<status code='201'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    // Manager auto-requests config form
    test.expect(u"<iq id='qx1' to='newroom@chat.shakespeare.lit' type='get'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                "</iq>"_s);
    QVERIFY(!task.isFinished());

    // Server returns config form
    test.inject(u"<iq id='qx1' type='result'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                "<x xmlns='jabber:x:data' type='form'>"
                "<field type='hidden' var='FORM_TYPE'>"
                "<value>http://jabber.org/protocol/muc#roomconfig</value>"
                "</field>"
                "<field type='text-single' var='muc#roomconfig_roomname'>"
                "<value>New Room</value>"
                "</field>"
                "</x>"
                "</query></iq>"_s);

    // createRoom task must now resolve
    QVERIFY(task.isFinished());
    auto room = expectFutureVariant<Muc::Room>(task);
    QVERIFY(!room.joined().value());
    QCOMPARE(room.state().value(), Muc::RoomState::AwaitingConfig);
    QVERIFY(room.canConfigureRoom().value());

    const auto &config = room.roomConfig().value();
    QVERIFY(config.has_value());
    QCOMPARE(config->name(), u"New Room"_s);
}

// Creates a room with a configuration until the form of the service has been received.
static QXmppTask<Result<Muc::Room>> createConfiguredRoom(TestClient &test, MucManager *muc, const Muc::RoomConfig &config)
{
    auto task = muc->createRoom(u"chat.shakespeare.lit"_jid, u"thirdwitch"_s, u"newroom"_s, config);
    test.ignore();  // presence
    QXmppPresence selfPresence;
    parsePacket(selfPresence, "<presence from='newroom@chat.shakespeare.lit/thirdwitch'>"
                              "<x xmlns='http://jabber.org/protocol/muc#user'>"
                              "<item affiliation='owner' role='moderator'/><status code='110'/><status code='201'/>"
                              "</x></presence>");
    test.injectPresence(selfPresence);
    test.ignore();  // form request
    test.inject(u"<iq id='qx1' type='result'><query xmlns='http://jabber.org/protocol/muc#owner'>"
                "<x xmlns='jabber:x:data' type='form'>"
                "<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>"
                "<field type='text-single' var='muc#roomconfig_roomname'><value/></field>"
                "<field type='boolean' var='muc#roomconfig_publicroom'><value>1</value></field>"
                "<field type='boolean' var='mam'><value>0</value></field>"
                "</x></query></iq>"_s);
    return task;
}

void tst_QXmppMuc::createRoomConfigured()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    Muc::RoomConfig config;
    config.setName(u"Coven"_s);
    config.setEnableArchiving(true);
    auto task = createConfiguredRoom(test, muc, config);

    // only the set options are submitted
    const auto submitted = test.takePacket();
    QVERIFY(submitted.contains(u"<value>Coven</value>"_s));
    QVERIFY(submitted.contains(u"var=\"mam\""_s));
    QVERIFY(!submitted.contains(u"muc#roomconfig_publicroom"_s));
    QVERIFY(!task.isFinished());
    test.inject(u"<iq id='qx1' from='newroom@chat.shakespeare.lit' type='result'/>"_s);
    test.expect(u"<iq id='qx1' to='newroom@chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    injectRoomInfo(test, u"newroom@chat.shakespeare.lit"_s, u"<feature var='http://jabber.org/protocol/muc'/>"_s);

    auto room = expectFutureVariant<Muc::Room>(task);
    QCOMPARE(room.state().value(), Muc::RoomState::Joined);
}

void tst_QXmppMuc::createRoomConfigFailed()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    const auto cancelRequest = u"<iq id='qx1' to='newroom@chat.shakespeare.lit' type='set'>"
                               "<query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='cancel'/></query></iq>"_s;
    const auto errorResponse = u"<iq id='qx1' from='newroom@chat.shakespeare.lit' type='error'>"
                               "<error type='cancel'><not-acceptable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s;

    // not offered by the service
    Muc::RoomConfig config;
    config.setMembersOnly(true);
    auto task = createConfiguredRoom(test, muc, config);
    test.expect(QString(cancelRequest));
    QVERIFY(!task.isFinished());
    test.inject(u"<iq id='qx1' from='newroom@chat.shakespeare.lit' type='result'/>"_s);
    auto error = expectFutureVariant<QXmppError>(task);
    QCOMPARE(error.value<Muc::Error>(), Muc::Error::UnsupportedConfig);
    QVERIFY(error.description.contains(u"muc#roomconfig_membersonly"_s));
    QVERIFY(!muc->d->testHasRoom(u"newroom@chat.shakespeare.lit"_jid));
    test.expectNoPacket();

    // rejected by the service, which can not cancel either
    task = createConfiguredRoom(test, muc, {});
    QVERIFY(test.takePacket().contains(u"type=\"submit\""_s));
    test.inject(errorResponse);
    test.expect(QString(QString(cancelRequest).replace(u"qx1"_s, u"qx2"_s)));
    test.inject(QString(QString(errorResponse).replace(u"qx1"_s, u"qx2"_s)));
    expectPresence(test, u"<presence to='newroom@chat.shakespeare.lit/thirdwitch' type='unavailable'/>"_s);
    QVERIFY(expectFutureVariant<QXmppError>(task).value<QXmppStanza::Error>());
    QVERIFY(!muc->d->testHasRoom(u"newroom@chat.shakespeare.lit"_jid));
    test.expectNoPacket();
}

void tst_QXmppMuc::createRoomAlreadyExists()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto task = muc->createRoom(u"chat.shakespeare.lit"_jid, u"thirdwitch"_s, u"existing"_s);
    test.ignore();  // presence

    // Server grants entry without status 201: room already existed
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='existing@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    QVERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<Muc::Error>(), Muc::Error::RoomExists);
    // we have entered the existing room
    test.expect(u"<presence to='existing@chat.shakespeare.lit/thirdwitch' type='unavailable'/>"_s);
}

void tst_QXmppMuc::createRoomNotAllowed()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto createRoom = [&](const QString &errorText) {
        auto task = muc->createRoom(u"chat.shakespeare.lit"_jid, u"thirdwitch"_s, u"coven"_s);
        auto presenceId = expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);

        QXmppPresence errorPresence;
        parsePacket(errorPresence,
                    QStringLiteral("<presence from='coven@chat.shakespeare.lit/thirdwitch' type='error'>"
                                   "<x xmlns='http://jabber.org/protocol/muc'/>"
                                   "<error by='coven@chat.shakespeare.lit' type='cancel'>"
                                   "<not-allowed xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
                                   "%1</error></presence>")
                        .arg(errorText)
                        .toUtf8());
        errorPresence.setId(presenceId);
        test.injectPresence(errorPresence);

        return expectFutureVariant<QXmppError>(task);
    };

    auto error = createRoom(u"<text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>Room creation is restricted</text>"_s);
    QCOMPARE(error.description, u"Cannot create MUC: Room creation is restricted"_s);
    QCOMPARE(error.value<QXmppStanza::Error>()->condition(), QXmppStanza::Error::NotAllowed);
    QVERIFY(!muc->d->testHasRoom(u"coven@chat.shakespeare.lit"_jid));

    // without text, the condition is used
    error = createRoom({});
    QCOMPARE(error.description, u"Cannot create MUC: not-allowed"_s);
}

void tst_QXmppMuc::requestUniqueRoomId()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = muc->requestUniqueRoomId(u"chat.shakespeare.lit"_jid);
    QVERIFY(!task.isFinished());
    test.expect(u"<iq id='qx1' to='chat.shakespeare.lit' type='get'>"
                "<unique xmlns='http://jabber.org/protocol/muc#unique'/>"
                "</iq>"_s);

    test.inject(u"<iq id='qx1' type='result' from='chat.shakespeare.lit'>"
                "<unique xmlns='http://jabber.org/protocol/muc#unique'>\n  "
                "6d9423a55f4d9db8b0a2bf3acdf6fe47f48a66a4"
                "</unique></iq>"_s);

    QVERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<Jid>(task),
             u"6d9423a55f4d9db8b0a2bf3acdf6fe47f48a66a4@chat.shakespeare.lit"_jid);
}

void tst_QXmppMuc::requestUniqueRoomIdEmpty()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto task = muc->requestUniqueRoomId(u"chat.shakespeare.lit"_jid);
    test.expect(u"<iq id='qx1' to='chat.shakespeare.lit' type='get'>"
                "<unique xmlns='http://jabber.org/protocol/muc#unique'/>"
                "</iq>"_s);

    test.inject(u"<iq id='qx1' type='result' from='chat.shakespeare.lit'>"
                "<unique xmlns='http://jabber.org/protocol/muc#unique'/>"
                "</iq>"_s);

    QVERIFY(task.isFinished());
    expectFutureVariant<QXmppError>(task);
}

void tst_QXmppMuc::createRoomUnique()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // No roomName provided → muc#unique query first.
    auto task = muc->createRoom(u"chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.expect(u"<iq id='qx1' to='chat.shakespeare.lit' type='get'>"
                "<unique xmlns='http://jabber.org/protocol/muc#unique'/>"
                "</iq>"_s);
    test.inject(u"<iq id='qx1' type='result' from='chat.shakespeare.lit'>"
                "<unique xmlns='http://jabber.org/protocol/muc#unique'>"
                "newroom"
                "</unique></iq>"_s);

    // From here on, the regular createRoom flow kicks in at newroom@chat.shakespeare.lit.
    expectPresence(test, u"<presence to='newroom@chat.shakespeare.lit/thirdwitch'>"
                         "<x xmlns='http://jabber.org/protocol/muc'/>"
                         "</presence>"_s);

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='newroom@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='owner' role='moderator'/>"
                "<status code='110'/>"
                "<status code='201'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    test.expect(u"<iq id='qx1' to='newroom@chat.shakespeare.lit' type='get'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'/>"
                "</iq>"_s);
    test.inject(u"<iq id='qx1' type='result'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                "<x xmlns='jabber:x:data' type='form'>"
                "<field type='hidden' var='FORM_TYPE'>"
                "<value>http://jabber.org/protocol/muc#roomconfig</value>"
                "</field>"
                "</x>"
                "</query></iq>"_s);

    QVERIFY(task.isFinished());
    auto room = expectFutureVariant<Muc::Room>(task);
}

void tst_QXmppMuc::setRoomConfigCreation()
{
    TestClient test(true);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // like ejabberd
    auto room = createdRoom(test, muc, u"newroom@chat.shakespeare.lit"_jid, u"thirdwitch"_s,
                            u"<iq id='qx1' type='result'>"
                            "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                            "<x xmlns='jabber:x:data' type='form'>"
                            "<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>"
                            "<field type='text-single' var='muc#roomconfig_roomname'><value/></field>"
                            "<field type='boolean' var='mam'><value>0</value></field>"
                            "</x>"
                            "</query></iq>"_s);
    QVERIFY(!room.joined().value());
    QCOMPARE(room.roomConfig().value()->enableArchiving(), std::optional(false));

    // Submit config — room should become joined after IQ result
    Muc::RoomConfig config;
    config.setName(u"New Room"_s);
    config.setEnableArchiving(true);
    config.setEnableLogging(true);
    auto task = room.setRoomConfig(config);
    test.expect(u"<iq id='qx1' to='newroom@chat.shakespeare.lit' type='set'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                "<x xmlns='jabber:x:data' type='submit'>"
                "<field type='hidden' var='FORM_TYPE'>"
                "<value>http://jabber.org/protocol/muc#roomconfig</value>"
                "</field>"
                "<field type='text-single' var='muc#roomconfig_roomname'>"
                "<value>New Room</value>"
                "</field>"
                "<field type='boolean' var='mam'>"
                "<value>true</value>"
                "</field>"
                "</x>"
                "</query></iq>"_s);
    QVERIFY(!task.isFinished());

    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(!task.isFinished());
    QVERIFY(!room.joined().value());

    // the room is joined after its disco#info result
    test.expect(u"<iq id='qx1' to='newroom@chat.shakespeare.lit' type='get'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'/>"
                "</iq>"_s);
    injectRoomInfo(test, u"newroom@chat.shakespeare.lit"_s);
    QVERIFY(task.isFinished());
    expectVariant<QXmpp::Success>(task.result());
    QVERIFY(room.joined().value());
}

void tst_QXmppMuc::setRoomConfigCreationDisconnected()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto room = createdRoom(test, muc);
    auto task = room.setRoomConfig(Muc::RoomConfig {});
    test.ignore();  // config submission
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    test.ignore();  // disco#info request
    QVERIFY(!task.isFinished());

    // the disconnect fails the join before the disco#info result
    test.setStreamManagementState(QXmppClient::NoStreamManagement);
    test.simulateDisconnected();
    expectFutureVariant<QXmppError>(task);
    QVERIFY(!room.joined().value());
}

void tst_QXmppMuc::setRoomConfigCreationRemoved()
{
    TestClient test(true);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = createdRoom(test, muc);
    auto task = room.setRoomConfig(Muc::RoomConfig {});
    test.ignore();  // config submission
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    test.ignore();  // disco#info request
    QVERIFY(!task.isFinished());

    // the room is destroyed before the disco#info result
    QXmppPresence destroyPresence;
    parsePacket(destroyPresence,
                "<presence from='newroom@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<destroy/>"
                "</x>"
                "</presence>");
    test.injectPresence(destroyPresence);

    expectFutureVariant<QXmppError>(task);
    QVERIFY(!room.joined().value());
}

void tst_QXmppMuc::cancelRoomCreation()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = createdRoom(test, muc);

    auto task = room.cancelRoomCreation();
    test.expect(u"<iq id='qx1' to='newroom@chat.shakespeare.lit' type='set'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                "<x xmlns='jabber:x:data' type='cancel'/>"
                "</query></iq>"_s);
    QVERIFY(!task.isFinished());

    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(task.isFinished());
    expectVariant<QXmpp::Success>(task.result());
}

void tst_QXmppMuc::cancelRoomCreationDestroyPresence()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = createdRoom(test, muc);
    QSignalSpy removedSpy(muc, &MucManager::removedFromRoom);

    // the room is destroyed before the result is sent (XEP-0045 §10.1.3)
    auto task = room.cancelRoomCreation();
    test.ignore();
    QXmppPresence presence;
    parsePacket(presence,
                "<presence from='newroom@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/><destroy/><status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(presence);
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    expectFutureVariant<QXmpp::Success>(task);
    QCOMPARE(removedSpy.count(), 0);
    QVERIFY(!muc->d->testHasRoom(u"newroom@chat.shakespeare.lit"_jid));
}

void tst_QXmppMuc::reconfigureRoom()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    // Request current config
    auto reqTask = room.requestRoomConfig();
    test.expect(roomConfigRequestXml());
    test.inject(u"<iq id='qx1' type='result'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                "<x xmlns='jabber:x:data' type='form'>"
                "<field type='hidden' var='FORM_TYPE'>"
                "<value>http://jabber.org/protocol/muc#roomconfig</value>"
                "</field>"
                "<field type='text-single' var='muc#roomconfig_roomname'>"
                "<value>The Coven</value>"
                "</field>"
                "<field type='boolean' var='muc#roomconfig_persistentroom'>"
                "<value>1</value>"
                "</field>"
                "</x>"
                "</query></iq>"_s);
    QVERIFY(reqTask.isFinished());
    auto config = expectFutureVariant<Muc::RoomConfig>(reqTask);
    QCOMPARE(config.name(), u"The Coven"_s);
    QCOMPARE(config.isPersistent(), std::optional<bool>(true));

    // Submit updated config
    config.setName(u"The New Coven"_s);
    auto submitTask = room.setRoomConfig(config);
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                "<x xmlns='jabber:x:data' type='submit'>"
                "<field type='hidden' var='FORM_TYPE'>"
                "<value>http://jabber.org/protocol/muc#roomconfig</value>"
                "</field>"
                "<field type='text-single' var='muc#roomconfig_roomname'>"
                "<value>The New Coven</value>"
                "</field>"
                "<field type='boolean' var='muc#roomconfig_persistentroom'>"
                "<value>true</value>"
                "</field>"
                "</x>"
                "</query></iq>"_s);
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(submitTask.isFinished());
    expectVariant<QXmpp::Success>(submitTask.result());
    QVERIFY(room.joined().value());  // still joined after reconfig
}

void tst_QXmppMuc::setRoomConfigCurrentForm()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    auto formResult = [](const QString &maxUsers) {
        return u"<iq id='qx1' type='result'><query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='form'>"
               u"<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>"
               u"<field type='text-single' var='muc#roomconfig_roomname'><value/></field>"
               u"<field type='list-single' var='muc#roomconfig_maxusers'><required/><value>"_s +
            maxUsers + u"</value></field></x></query></iq>"_s;
    };
    auto requestTask = room.requestRoomConfig();
    test.expect(roomConfigRequestXml());
    test.inject(formResult(u"10"_s));

    // changed by another owner meanwhile
    Muc::RoomConfig config;
    config.setName(u"Coven"_s);
    auto task = room.setRoomConfig(config);
    test.expect(roomConfigRequestXml());
    test.inject(formResult(u"20"_s));
    const auto submitted = test.takePacket();
    QVERIFY2(submitted.contains(u"<value>Coven</value>"_s) && submitted.contains(u"<value>20</value>"_s), qPrintable(submitted));
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    expectFutureVariant<QXmpp::Success>(task);

    // up to date while watching
    auto watch = room.watchConfig();
    test.expect(roomConfigRequestXml());
    test.inject(formResult(u"30"_s));
    task = room.setRoomConfig(config);
    QVERIFY(test.takePacket().contains(u"<value>30</value>"_s));
}

void tst_QXmppMuc::destroyRoom()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    Muc::Destroy destroy;
    destroy.setReason(u"Meeting adjourned"_s);
    destroy.setAlternateRoom(u"coven2@chat.shakespeare.lit"_jid);
    destroy.setPassword(u"cauldronburn"_s);
    auto task = room.destroyRoom(destroy);
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                "<destroy jid='coven2@chat.shakespeare.lit'>"
                "<password>cauldronburn</password>"
                "<reason>Meeting adjourned</reason>"
                "</destroy>"
                "</query></iq>"_s);
    QVERIFY(!task.isFinished());

    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(task.isFinished());
    expectVariant<QXmpp::Success>(task.result());
}

void tst_QXmppMuc::destroyRoomWithoutReason()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    QSignalSpy removedSpy(muc, &MucManager::removedFromRoom);

    auto task = room.destroyRoom();
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                "<destroy/>"
                "</query></iq>"_s);
    QVERIFY(!task.isFinished());

    // the service removes us before sending the result
    QXmppPresence destroyPresence;
    parsePacket(destroyPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='none' role='none'/>"
                "<destroy/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(destroyPresence);
    QCOMPARE(removedSpy.size(), 0);

    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(task.isFinished());
    expectVariant<QXmpp::Success>(task.result());
    QVERIFY(!room.joined().value());

    // the room can be created again
    auto createTask = muc->createRoom(u"chat.shakespeare.lit"_jid, u"thirdwitch"_s, u"coven"_s);
    QVERIFY(!createTask.isFinished());
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
}

void tst_QXmppMuc::destroyRoomFromTemporaryHandle()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    // the handle is gone before the result arrives, like with muc->room(jid).destroyRoom()
    auto handle = std::make_unique<Muc::Room>(room);
    auto task = handle->destroyRoom();
    handle.reset();
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'>"
                "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                "<destroy/>"
                "</query></iq>"_s);

    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(task.isFinished());
    expectVariant<QXmpp::Success>(task.result());
    QVERIFY(!room.joined().value());
}

void tst_QXmppMuc::ownerQueryDestroy()
{
    using namespace QXmpp::Private;

    const QByteArray xml =
        "<query xmlns='http://jabber.org/protocol/muc#owner'>"
        "<destroy jid='coven@chat.shakespeare.lit'>"
        "<password>cauldronburn</password>"
        "<reason>Macbeth doth come.</reason>"
        "</destroy>"
        "</query>";

    auto query = MucOwnerQuery::fromDom(xmlToDom(xml));
    QVERIFY(query);
    QVERIFY(!query->form);
    QVERIFY(query->destroy);
    QCOMPARE(query->destroy->alternateJid, u"coven@chat.shakespeare.lit"_s);
    QCOMPARE(query->destroy->password, u"cauldronburn"_s);
    QCOMPARE(query->destroy->reason, u"Macbeth doth come."_s);
    serializePacket(*query, xml);

    const QByteArray emptyXml = "<query xmlns='http://jabber.org/protocol/muc#owner'><destroy/></query>";
    query = MucOwnerQuery::fromDom(xmlToDom(emptyXml));
    QVERIFY(query);
    QVERIFY(query->destroy);
    QVERIFY(!query->destroy->alternateJid);
    QVERIFY(query->destroy->password.isEmpty());
    QVERIFY(query->destroy->reason.isEmpty());
    serializePacket(*query, emptyXml);

    query = MucOwnerQuery::fromDom(xmlToDom("<query xmlns='http://jabber.org/protocol/muc#owner'/>"));
    QVERIFY(query);
    QVERIFY(!query->destroy);
}

void tst_QXmppMuc::selfPingJoined()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    muc->d->testForceDueForSelfPing(roomJid);
    muc->d->onSelfPingTick();

    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit/thirdwitch' type='get'>"
                "<ping xmlns='urn:xmpp:ping'/>"
                "</iq>"_s);

    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit/thirdwitch'/>"_s);

    // Room still tracked, ping no longer in flight, retry count reset.
    QVERIFY(!muc->d->testSelfPingInFlight(roomJid));
    QCOMPARE(muc->d->testSelfPingRetryCount(roomJid), 0);
}

void tst_QXmppMuc::selfPingStillJoinedServiceUnavailable()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    muc->d->testForceDueForSelfPing(roomJid);
    muc->d->onSelfPingTick();
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit/thirdwitch' type='get'>"
                "<ping xmlns='urn:xmpp:ping'/>"
                "</iq>"_s);

    test.inject(u"<iq id='qx1' type='error' from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<error type='cancel'><service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);

    // service-unavailable → still joined.
    QVERIFY(muc->d->testHasRoom(roomJid));
}

void tst_QXmppMuc::selfPingStillJoinedItemNotFound()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    muc->d->testForceDueForSelfPing(roomJid);
    muc->d->onSelfPingTick();
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit/thirdwitch' type='get'>"
                "<ping xmlns='urn:xmpp:ping'/>"
                "</iq>"_s);

    test.inject(u"<iq id='qx1' type='error' from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);

    QVERIFY(muc->d->testHasRoom(roomJid));
}

void tst_QXmppMuc::selfPingGhosted()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    Muc::LeaveReason seenReason = Muc::LeaveReason::Left;
    std::optional<Jid> seenRoomJid;
    QObject::connect(muc, &MucManager::removedFromRoom, muc,
                     [&](const Jid &jid, const Muc::Removal &removal) {
                         seenRoomJid = jid;
                         seenReason = removal.reason;
                     });

    muc->d->testForceDueForSelfPing(roomJid);
    muc->d->onSelfPingTick();
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit/thirdwitch' type='get'>"
                "<ping xmlns='urn:xmpp:ping'/>"
                "</iq>"_s);

    test.inject(u"<iq id='qx1' type='error' from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<error type='cancel'><not-acceptable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);

    // Ghost detected: the room is rejoined
    QVERIFY(!seenRoomJid);
    QVERIFY(muc->d->testHasRoom(roomJid));
    QVERIFY(!room.joined().value());
    test.expectPacketRandomOrder(u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
}

void tst_QXmppMuc::selfPingInconclusiveRetry()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    muc->d->testForceDueForSelfPing(roomJid);
    muc->d->onSelfPingTick();
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit/thirdwitch' type='get'>"
                "<ping xmlns='urn:xmpp:ping'/>"
                "</iq>"_s);

    test.inject(u"<iq id='qx1' type='error' from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<error type='wait'><remote-server-timeout xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);

    // Inconclusive: room still tracked, retry counter bumped.
    QVERIFY(muc->d->testHasRoom(roomJid));
    QCOMPARE(muc->d->testSelfPingRetryCount(roomJid), 1);
    QVERIFY(!muc->d->testSelfPingInFlight(roomJid));
    // lastActivity was pushed backwards so the next scheduler tick is earlier
    // than silenceThreshold from now.
    auto now = std::chrono::steady_clock::now();
    auto sinceActivity = std::chrono::duration_cast<std::chrono::milliseconds>(now - muc->d->testLastActivity(roomJid));
    QVERIFY(sinceActivity > std::chrono::seconds(0));
}

void tst_QXmppMuc::selfPingTimeout()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    muc->d->selfPingTimeout = std::chrono::milliseconds(50);

    auto room = joinedRoom(test, muc);
    auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    muc->d->testForceDueForSelfPing(roomJid);
    muc->d->onSelfPingTick();
    auto firstId = test.expectPacketRandomOrder(u"<iq id='qx1' to='coven@chat.shakespeare.lit/thirdwitch' type='get'>"
                                                "<ping xmlns='urn:xmpp:ping'/>"
                                                "</iq>"_s);
    QVERIFY(muc->d->testSelfPingInFlight(roomJid));

    // XEP-0410 §3.2: no response, retried later
    QTRY_VERIFY(!muc->d->testSelfPingInFlight(roomJid));
    QCOMPARE(muc->d->testSelfPingRetryCount(roomJid), 1);

    // the next ping is sent
    muc->d->testForceDueForSelfPing(roomJid);
    muc->d->onSelfPingTick();
    auto secondId = test.expectPacketRandomOrder(u"<iq id='qx2' to='coven@chat.shakespeare.lit/thirdwitch' type='get'>"
                                                 "<ping xmlns='urn:xmpp:ping'/>"
                                                 "</iq>"_s);

    // a late error of the first ping is ignored
    test.inject(u"<iq id='"_s + firstId + u"' type='error' from='coven@chat.shakespeare.lit/thirdwitch'>"
                                          "<error type='cancel'><not-acceptable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                                          "</iq>"_s);
    QVERIFY(room.joined().value());
    QVERIFY(muc->d->testSelfPingInFlight(roomJid));

    test.inject(u"<iq id='"_s + secondId + u"' type='result' from='coven@chat.shakespeare.lit/thirdwitch'/>"_s);
    QVERIFY(!muc->d->testSelfPingInFlight(roomJid));
    QCOMPARE(muc->d->testSelfPingRetryCount(roomJid), 0);
}

void tst_QXmppMuc::selfPingInconclusiveRetriesExhausted()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    for (int attempt = 1; attempt <= MucSelfPingMaxRetries; ++attempt) {
        muc->d->testForceDueForSelfPing(roomJid);
        muc->d->onSelfPingTick();
        test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit/thirdwitch' type='get'>"
                    "<ping xmlns='urn:xmpp:ping'/>"
                    "</iq>"_s);
        test.inject(u"<iq id='qx1' type='error' from='coven@chat.shakespeare.lit/thirdwitch'>"
                    "<error type='wait'><remote-server-timeout xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                    "</iq>"_s);

        // Each inconclusive answer bumps the counter until the last attempt,
        // which gives up on retrying and starts over.
        QCOMPARE(muc->d->testSelfPingRetryCount(roomJid), attempt < MucSelfPingMaxRetries ? attempt : 0);
    }

    // Exhausting the retries never removes the room — inconclusive is not a ghost.
    QVERIFY(muc->d->testHasRoom(roomJid));
    // lastActivity was reset to now rather than pushed back for another backoff.
    auto sinceActivity = std::chrono::steady_clock::now() - muc->d->testLastActivity(roomJid);
    QVERIFY(sinceActivity < std::chrono::seconds(1));
}

void tst_QXmppMuc::selfPingUnknownErrorCondition()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    Muc::LeaveReason seenReason = Muc::LeaveReason::Left;
    std::optional<Jid> seenRoomJid;
    QObject::connect(muc, &MucManager::removedFromRoom, muc,
                     [&](const Jid &jid, const Muc::Removal &removal) {
                         seenRoomJid = jid;
                         seenReason = removal.reason;
                     });

    muc->d->testForceDueForSelfPing(roomJid);
    muc->d->onSelfPingTick();
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit/thirdwitch' type='get'>"
                "<ping xmlns='urn:xmpp:ping'/>"
                "</iq>"_s);

    // 'forbidden' is not one of the conditions XEP-0410 assigns a meaning to;
    // anything unrecognised counts as no longer being in the room.
    test.inject(u"<iq id='qx1' type='error' from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<error type='auth'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);

    QVERIFY(!seenRoomJid);
    QVERIFY(muc->d->testHasRoom(roomJid));
    test.expectPacketRandomOrder(u"<presence to='coven@chat.shakespeare.lit/thirdwitch'><x xmlns='http://jabber.org/protocol/muc'/></presence>"_s);
}

void tst_QXmppMuc::selfPingSkippedDuringNickChange()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    // Begin a nickname change — this sets nickChangePromise on the room.
    auto nickTask = room.setNickname(u"newnick"_s);
    expectPresence(test, u"<presence to='coven@chat.shakespeare.lit/newnick'/>"_s);

    // Trigger scheduler — self-ping must NOT be sent for this room.
    muc->d->testForceDueForSelfPing(roomJid);
    muc->d->onSelfPingTick();
    // If a ping had been sent, TestClient::expect() on the next call would
    // consume it and break the test. Instead, inject the 303/self-presence
    // that completes the nick change — no pending outgoing stanzas expected.

    // Complete the nick change: self-unavailable with status 303 + new nick,
    // followed by self-presence on the new nick.
    QXmppPresence unavailable;
    parsePacket(unavailable,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='admin' role='moderator' nick='newnick'/>"
                "<status code='110'/>"
                "<status code='303'/>"
                "</x>"
                "</presence>");
    test.injectPresence(unavailable);

    QXmppPresence newPresence;
    parsePacket(newPresence,
                "<presence from='coven@chat.shakespeare.lit/newnick'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='admin' role='moderator'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(newPresence);

    QVERIFY(nickTask.isFinished());

    // Now self-ping can fire again for the room.
    muc->d->testForceDueForSelfPing(roomJid);
    muc->d->onSelfPingTick();
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit/newnick' type='get'>"
                "<ping xmlns='urn:xmpp:ping'/>"
                "</iq>"_s);
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit/newnick'/>"_s);
}

void tst_QXmppMuc::selfPingDisabledWhenZeroThreshold()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    muc->setSelfPingSilenceThreshold(std::chrono::milliseconds::zero());
    QCOMPARE(muc->selfPingSilenceThreshold(), std::chrono::milliseconds::zero());

    auto room = joinedRoom(test, muc);
    // Scheduler must be stopped even though a room is joined.
    QVERIFY(!muc->d->selfPingTimer.isActive());

    // onSelfPingTick is a no-op when threshold is zero — no ping sent.
    muc->d->onSelfPingTick();
}

void tst_QXmppMuc::selfPingMultipleRoomsSingleTimer()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    joinedRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    joinedRoom(test, muc, u"forest@chat.shakespeare.lit"_jid, u"thirdwitch"_s);

    QVERIFY(muc->d->testHasRoom(u"coven@chat.shakespeare.lit"_jid));
    QVERIFY(muc->d->testHasRoom(u"forest@chat.shakespeare.lit"_jid));

    // A single manager-wide timer serves multiple rooms. Trigger ping for each
    // room individually (avoids depending on unordered_map iteration order when
    // matching outgoing stanzas) — what matters is that both can be pinged
    // through the same scheduler.
    muc->d->testForceDueForSelfPing(u"coven@chat.shakespeare.lit"_jid);
    muc->d->onSelfPingTick();
    QVERIFY(muc->d->testSelfPingInFlight(u"coven@chat.shakespeare.lit"_jid));
    QVERIFY(!muc->d->testSelfPingInFlight(u"forest@chat.shakespeare.lit"_jid));
    test.ignore();  // coven ping IQ

    muc->d->testForceDueForSelfPing(u"forest@chat.shakespeare.lit"_jid);
    muc->d->onSelfPingTick();
    // coven's ping is still in flight (no response injected yet); forest's is now too.
    QVERIFY(muc->d->testSelfPingInFlight(u"coven@chat.shakespeare.lit"_jid));
    QVERIFY(muc->d->testSelfPingInFlight(u"forest@chat.shakespeare.lit"_jid));
    test.ignore();  // forest ping IQ
}

void tst_QXmppMuc::roomConfigOfferedFields()
{
    // the form of ejabberd
    QXmppDataForm form;
    parsePacket(form, R"(
<x xmlns='jabber:x:data' type='form'>
<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>
<field type='text-single' var='muc#roomconfig_roomname'><value>The Coven</value></field>
<field type='text-single' var='muc#roomconfig_roomdesc'/>
<field var='muc#roomconfig_moderatedroom'/>
<field type='boolean' var='mam'><value>0</value></field>
</x>)");
    auto config = Muc::RoomConfig::fromDataForm(form);
    QVERIFY(config);
    QCOMPARE(config->enableArchiving(), std::optional(false));
    // offered without value
    QCOMPARE(config->description(), std::optional(QString()));
    QCOMPARE(config->isModerated(), std::optional(false));
    // not offered
    QCOMPARE(config->language(), std::nullopt);
    QCOMPARE(config->isPublic(), std::nullopt);

    // only the offered fields with the names of the service
    config->setEnableArchiving(true);
    config->setEnableLogging(true);
    config->setName(QString());
    const auto fields = config->toDataForm().constFields();
    QCOMPARE(fields.size(), 5);
    QCOMPARE(fields.at(0).key(), u"FORM_TYPE"_s);
    // empty values clear the field
    QCOMPARE(fields.at(1).key(), u"muc#roomconfig_roomname"_s);
    QCOMPARE(fields.at(1).value(), QVariant(QString()));
    QCOMPARE(fields.at(2).key(), u"muc#roomconfig_roomdesc"_s);
    QCOMPARE(fields.at(3).key(), u"muc#roomconfig_moderatedroom"_s);
    QCOMPARE(fields.at(4).key(), u"mam"_s);
    QCOMPARE(fields.at(4).value(), QVariant(true));

    // all fields without a form of the service
    Muc::RoomConfig newConfig;
    newConfig.setEnableArchiving(true);
    newConfig.setEnableLogging(true);
    QCOMPARE(newConfig.toDataForm().constFields().size(), 3);
    QCOMPARE(newConfig.toDataForm().constFields().at(2).key(), u"muc#roomconfig_enablearchiving"_s);
}

void tst_QXmppMuc::roomConfigRequiredFields()
{
    QXmppDataForm form;
    parsePacket(form, R"(
<x xmlns='jabber:x:data' type='form'>
<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>
<field type='hidden' var='revision'><value>42</value></field>
<field type='text-single' var='muc#roomconfig_roomname'><required/><value>The Coven</value></field>
<field type='list-single' var='muc#roomconfig_whois'><required/><value>nobody</value><option><value>nobody</value></option></field>
<field type='text-single' var='x-required' label='Required'><required/><value>a</value></field>
<field type='text-single' var='x-optional'><value>b</value></field>
</x>)");
    auto config = Muc::RoomConfig::fromDataForm(form);
    QVERIFY(config);
    QCOMPARE(config->whoCanDiscoverJids(), std::nullopt);
    config->setName(u"New"_s);

    using Field = QXmppDataForm::Field;
    const QList<Field> expected {
        Field(Field::HiddenField, u"FORM_TYPE"_s, u"http://jabber.org/protocol/muc#roomconfig"_s),
        Field(Field::TextSingleField, u"muc#roomconfig_roomname"_s, u"New"_s),
        Field(Field::HiddenField, u"revision"_s, u"42"_s),
        Field(Field::ListSingleField, u"muc#roomconfig_whois"_s, u"nobody"_s),
        Field(Field::TextSingleField, u"x-required"_s, u"a"_s),
    };
    QCOMPARE(config->toDataForm().constFields(), expected);
}

void tst_QXmppMuc::roomConfigInvalidJids()
{
    QXmppDataForm form;
    parsePacket(form, R"(
<x xmlns='jabber:x:data' type='form'>
<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>
<field type='jid-multi' var='muc#roomconfig_roomowners'><required/><value>crone1@shakespeare.lit</value><value>@invalid</value></field>
<field type='jid-multi' var='muc#roomconfig_roomadmins'><value>@invalid</value></field>
</x>)");
    auto config = Muc::RoomConfig::fromDataForm(form);
    QVERIFY(config);
    QVERIFY(!config->owners());
    QVERIFY(!config->admins());

    // no owner or admin is removed by submitting the form
    using Field = QXmppDataForm::Field;
    const Field formType(Field::HiddenField, u"FORM_TYPE"_s, u"http://jabber.org/protocol/muc#roomconfig"_s);
    QCOMPARE(config->toDataForm().constFields(),
             (QList<Field> { formType, Field(Field::JidMultiField, u"muc#roomconfig_roomowners"_s, QStringList { u"crone1@shakespeare.lit"_s, u"@invalid"_s }) }));

    config->setOwners(QList { u"crone2@shakespeare.lit"_jid });
    QCOMPARE(config->toDataForm().constFields(),
             (QList<Field> { formType, Field(Field::JidMultiField, u"muc#roomconfig_roomowners"_s, QStringList { u"crone2@shakespeare.lit"_s }) }));
}

void tst_QXmppMuc::roomInfoSubjectChangeable()
{
    for (const auto &key : { u"muc#roominfo_subjectmod"_s, u"muc#roominfo_changesubject"_s, u"muc#roomconfig_changesubject"_s }) {
        QXmppDataForm form;
        parsePacket(form, (u"<x xmlns='jabber:x:data' type='result'>"
                           "<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roominfo</value></field>"
                           "<field type='boolean' var='"_s +
                           key + u"'><value>1</value></field></x>"_s)
                              .toUtf8());
        const auto info = Muc::RoomInfo::fromDataForm(form);
        QVERIFY(info);
        QCOMPARE(info->subjectChangeable(), std::optional(true));
    }
}

void tst_QXmppMuc::destroyPassword()
{
    const auto xml = u"<presence type='unavailable'><x xmlns='http://jabber.org/protocol/muc#user'>"
                     "<destroy jid='darkcave@chat.shakespeare.lit'><password>cauldronburn</password><reason>Macbeth</reason></destroy>"
                     "</x></presence>"_s;
    QXmppPresence presence;
    parsePacket(presence, xml.toUtf8());
    QVERIFY(presence.mucDestroy());
    QCOMPARE(presence.mucDestroy()->password(), u"cauldronburn"_s);
    serializePacket(presence, xml.toUtf8());
}

void tst_QXmppMuc::roomConfigForm()
{
    QByteArray xml(R"(
<x xmlns='jabber:x:data' type='form'>
<field type='hidden' var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>
<field type='text-single' var='muc#roomconfig_roomname'><value>The Coven</value></field>
<field type='text-single' var='muc#roomconfig_roomdesc'><value>A place for witches.</value></field>
<field type='text-single' var='muc#roomconfig_lang'><value>en</value></field>
<field type='boolean' var='muc#roomconfig_publicroom'><value>0</value></field>
<field type='boolean' var='muc#roomconfig_persistentroom'><value>1</value></field>
<field type='boolean' var='muc#roomconfig_membersonly'><value>1</value></field>
<field type='boolean' var='muc#roomconfig_moderatedroom'><value>1</value></field>
<field type='boolean' var='muc#roomconfig_passwordprotectedroom'><value>0</value></field>
<field type='list-single' var='muc#roomconfig_whois'><value>moderators</value></field>
<field type='boolean' var='muc#roomconfig_changesubject'><value>0</value></field>
<field type='boolean' var='muc#roomconfig_allowinvites'><value>1</value></field>
<field type='list-single' var='muc#roomconfig_allowpm'><value>participants</value></field>
<field type='boolean' var='muc#roomconfig_enablelogging'><value>0</value></field>
<field type='boolean' var='muc#roomconfig_enablearchiving'><value>1</value></field>
<field type='list-single' var='muc#roomconfig_maxusers'><value>50</value></field>
<field type='jid-multi' var='muc#roomconfig_roomowners'><value>crone1@shakespeare.lit</value></field>
<field type='jid-multi' var='muc#roomconfig_roomadmins'><value>wiccarocks@shakespeare.lit</value></field>
</x>)");

    QXmppDataForm form;
    parsePacket(form, xml);

    auto config = Muc::RoomConfig::fromDataForm(form);
    QVERIFY(config.has_value());
    QCOMPARE(config->name(), u"The Coven"_s);
    QCOMPARE(config->description(), u"A place for witches."_s);
    QCOMPARE(config->language(), u"en"_s);
    QCOMPARE(config->isPublic(), std::optional<bool>(false));
    QCOMPARE(config->isPersistent(), std::optional<bool>(true));
    QCOMPARE(config->isMembersOnly(), std::optional<bool>(true));
    QCOMPARE(config->isModerated(), std::optional<bool>(true));
    QCOMPARE(config->isPasswordProtected(), std::optional<bool>(false));
    QCOMPARE(config->whoCanDiscoverJids(), std::optional(Muc::RoomConfig::WhoCanDiscoverJids::Moderators));
    QCOMPARE(config->canOccupantsChangeSubject(), std::optional<bool>(false));
    QCOMPARE(config->canMembersInvite(), std::optional<bool>(true));
    QCOMPARE(config->allowPrivateMessages(), std::optional(Muc::RoomConfig::AllowPrivateMessages::Participants));
    QCOMPARE(config->enableLogging(), std::optional<bool>(false));
    QCOMPARE(config->enableArchiving(), std::optional<bool>(true));
    QCOMPARE(config->maxUsers(), std::optional<int>(50));
    QCOMPARE(config->owners(), QList { u"crone1@shakespeare.lit"_jid });
    QCOMPARE(config->admins(), QList { u"wiccarocks@shakespeare.lit"_jid });

    // Round-trip: serialize and check
    auto form2 = config->toDataForm();
    QVERIFY(!form2.isNull());
    serializePacket(form2, QByteArrayLiteral("<x xmlns=\"jabber:x:data\" type=\"form\">"
                                             "<field type=\"hidden\" var=\"FORM_TYPE\"><value>http://jabber.org/protocol/muc#roomconfig</value></field>"
                                             "<field type=\"text-single\" var=\"muc#roomconfig_roomname\"><value>The Coven</value></field>"
                                             "<field type=\"text-single\" var=\"muc#roomconfig_roomdesc\"><value>A place for witches.</value></field>"
                                             "<field type=\"text-single\" var=\"muc#roomconfig_lang\"><value>en</value></field>"
                                             "<field type=\"boolean\" var=\"muc#roomconfig_publicroom\"><value>false</value></field>"
                                             "<field type=\"boolean\" var=\"muc#roomconfig_persistentroom\"><value>true</value></field>"
                                             "<field type=\"boolean\" var=\"muc#roomconfig_membersonly\"><value>true</value></field>"
                                             "<field type=\"boolean\" var=\"muc#roomconfig_moderatedroom\"><value>true</value></field>"
                                             "<field type=\"boolean\" var=\"muc#roomconfig_passwordprotectedroom\"><value>false</value></field>"
                                             "<field type=\"list-single\" var=\"muc#roomconfig_whois\"><value>moderators</value></field>"
                                             "<field type=\"boolean\" var=\"muc#roomconfig_changesubject\"><value>false</value></field>"
                                             "<field type=\"boolean\" var=\"muc#roomconfig_allowinvites\"><value>true</value></field>"
                                             "<field type=\"list-single\" var=\"muc#roomconfig_allowpm\"><value>participants</value></field>"
                                             "<field type=\"boolean\" var=\"muc#roomconfig_enablelogging\"><value>false</value></field>"
                                             "<field type=\"boolean\" var=\"muc#roomconfig_enablearchiving\"><value>true</value></field>"
                                             "<field type=\"list-single\" var=\"muc#roomconfig_maxusers\"><value>50</value></field>"
                                             "<field type=\"jid-multi\" var=\"muc#roomconfig_roomowners\"><value>crone1@shakespeare.lit</value></field>"
                                             "<field type=\"jid-multi\" var=\"muc#roomconfig_roomadmins\"><value>wiccarocks@shakespeare.lit</value></field>"
                                             "</x>"));
}

void tst_QXmppMuc::subscribeToRoomConfig()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    QVERIFY(!room.roomConfig().value().has_value());

    // the request of the watch is used
    auto watch = room.watchConfig();
    auto reqTask = room.requestRoomConfig();
    test.expect(roomConfigRequestXml());
    QVERIFY(!reqTask.isFinished());

    test.inject(roomConfigResultXml(u"The Coven"_s));

    QVERIFY(reqTask.isFinished());
    auto config = expectFutureVariant<Muc::RoomConfig>(reqTask);
    QCOMPARE(config.name(), u"The Coven"_s);
    // roomConfig() bindable is also updated
    QVERIFY(room.roomConfig().value().has_value());
    QCOMPARE(room.roomConfig().value()->name(), u"The Coven"_s);

    // Second requestRoomConfig() returns cached value immediately — watching is active
    auto cachedTask = room.requestRoomConfig();
    QVERIFY(cachedTask.isFinished());
    QCOMPARE(expectFutureVariant<Muc::RoomConfig>(cachedTask).name(), u"The Coven"_s);

    // Status 104: config re-fetched automatically
    QXmppMessage status104;
    parsePacket(status104,
                "<message from='coven@chat.shakespeare.lit' type='groupchat'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<status code='104'/>"
                "</x>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, status104);
    // Status 104 triggers disco#info re-fetch and config re-fetch
    auto discoId2 = test.expectPacketRandomOrder(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    auto configId = test.expectPacketRandomOrder(roomConfigRequestXml());
    test.inject(u"<iq id='" + discoId2 + u"' from='coven@chat.shakespeare.lit' type='result'><query xmlns='http://jabber.org/protocol/disco#info'>"
                                         "<identity category='conference' type='text'/>"
                                         "<feature var='http://jabber.org/protocol/muc'/>"
                                         "</query></iq>");
    test.inject(u"<iq id='" + configId + u"' type='result'>"
                                         "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                                         "<x xmlns='jabber:x:data' type='form'>"
                                         "<field type='hidden' var='FORM_TYPE'>"
                                         "<value>http://jabber.org/protocol/muc#roomconfig</value>"
                                         "</field>"
                                         "<field type='text-single' var='muc#roomconfig_roomname'>"
                                         "<value>The New Coven</value>"
                                         "</field>"
                                         "</x>"
                                         "</query></iq>");
    QCOMPARE(room.roomConfig().value()->name(), u"The New Coven"_s);

    // stop watching, cached value stays
    watch = {};
    QCOMPARE(room.roomConfig().value()->name(), u"The New Coven"_s);

    // requestRoomConfig() after disabling watch must re-fetch (cache may be stale)
    auto staleTask = room.requestRoomConfig();
    QVERIFY(!staleTask.isFinished());
    test.expect(roomConfigRequestXml());
    test.inject(roomConfigResultXml(u"The New Coven"_s));
    QVERIFY(staleTask.isFinished());
    QCOMPARE(expectFutureVariant<Muc::RoomConfig>(staleTask).name(), u"The New Coven"_s);

    // watching again always re-fetches (cache may be stale)
    watch = room.watchConfig();
    test.expect(roomConfigRequestXml());
    test.inject(roomConfigResultXml(u"The New Coven"_s));
    QCOMPARE(room.roomConfig().value()->name(), u"The New Coven"_s);
}

static void simulateLeave(TestClient &test, Muc::Room &room, const QString &roomJid, const QString &nick);

void tst_QXmppMuc::watchConfigFetch()
{
    // watching with no prior fetch triggers a background fetch
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    QVERIFY(!room.roomConfig().value().has_value());
    auto watch = room.watchConfig();
    test.expect(roomConfigRequestXml());
    test.inject(roomConfigResultXml());
    QVERIFY(room.roomConfig().value().has_value());
    QVERIFY(watch.config().value().has_value());

    // copies share the watch, handles do not keep it
    auto copy = watch;
    watch = {};
    simulateLeave(test, room, u"coven@chat.shakespeare.lit"_s, u"thirdwitch"_s);
    copy = room.watchConfig();
    test.expectNoPacket();

    // changes while not being in the room are not announced
    joinTestRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.expect(roomConfigRequestXml());
    test.inject(roomConfigResultXml(u"New Name"_s));
    QCOMPARE(copy.config().value()->name(), u"New Name"_s);
}

void tst_QXmppMuc::createRoomFormerConfig()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    const auto roomJid = u"newroom@chat.shakespeare.lit"_jid;

    auto room = joinedRoom(test, muc, roomJid);
    auto requestTask = room.requestRoomConfig();
    test.expect(roomConfigRequestXml(roomJid));
    test.inject(roomConfigResultXml(u"Old Name"_s));
    QVERIFY(room.roomConfig().value());
    simulateLeave(test, room, roomJid, u"thirdwitch"_s);

    // the service sends no form for the new room
    auto newRoom = createdRoom(test, muc, roomJid, u"thirdwitch"_s,
                               u"<iq id='qx1' type='result'><query xmlns='http://jabber.org/protocol/muc#owner'/></iq>"_s);
    QVERIFY(newRoom == room);
    QVERIFY(!room.roomConfig().value());
}

void tst_QXmppMuc::rewatchRoomConfigStaleCache()
{
    // Regression test: re-enabling watch after it was disabled must not serve
    // a stale cached config. The cache may have been populated while watching
    // was active, but the room config could have changed while watching was off.
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    // Enable watching — triggers initial fetch
    auto watch = room.watchConfig();
    test.expect(roomConfigRequestXml());
    test.inject(roomConfigResultXml(u"Old Name"_s));
    QCOMPARE(room.roomConfig().value()->name(), u"Old Name"_s);

    // Disable watching — cache stays but is now potentially stale
    watch = {};

    // Config changed on server while not watching (no status 104 received)

    // Watch again — must re-fetch, not use stale cache
    watch = room.watchConfig();
    test.expect(roomConfigRequestXml());
    test.inject(roomConfigResultXml(u"New Name"_s));
    QCOMPARE(room.roomConfig().value()->name(), u"New Name"_s);

    // requestRoomConfig() now returns the fresh config from cache (watching is active)
    auto cachedTask = room.requestRoomConfig();
    QVERIFY(cachedTask.isFinished());
    QCOMPARE(expectFutureVariant<Muc::RoomConfig>(cachedTask).name(), u"New Name"_s);

    // the same for requests
    watch = {};
    QVERIFY(!watch.config().value());
    auto freshTask = room.requestRoomConfig();
    QVERIFY(!freshTask.isFinished());
    test.expect(roomConfigRequestXml());
    test.inject(roomConfigResultXml(u"New Name"_s));
    QVERIFY(freshTask.isFinished());
    QCOMPARE(expectFutureVariant<Muc::RoomConfig>(freshTask).name(), u"New Name"_s);
}

void tst_QXmppMuc::requestRoomConfigJoinsInFlightFetch()
{
    // When a status-104 re-fetch is already in progress, requestRoomConfig() must join it
    // rather than returning the (about-to-be-superseded) cached value.
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    // Enable watching — triggers initial fetch
    auto watch = room.watchConfig();
    test.expect(roomConfigRequestXml());
    test.inject(roomConfigResultXml(u"Old Name"_s));
    QCOMPARE(room.roomConfig().value()->name(), u"Old Name"_s);

    // Status 104: config changed, re-fetch starts but IQ response not yet received
    QXmppMessage status104;
    parsePacket(status104,
                "<message from='coven@chat.shakespeare.lit' type='groupchat'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<status code='104'/>"
                "</x>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, status104);
    // Status 104 triggers disco#info re-fetch + config re-fetch
    auto discoId2 = test.expectPacketRandomOrder(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    auto configId = test.expectPacketRandomOrder(roomConfigRequestXml());
    test.inject(u"<iq id='" + discoId2 + u"' from='coven@chat.shakespeare.lit' type='result'><query xmlns='http://jabber.org/protocol/disco#info'>"
                                         "<identity category='conference' type='text'/>"
                                         "<feature var='http://jabber.org/protocol/muc'/>"
                                         "</query></iq>");

    // requestRoomConfig() while fetch is in flight — must wait for the fresh result
    auto task = room.requestRoomConfig();
    QVERIFY(!task.isFinished());

    // Now the in-flight IQ response arrives with the updated config
    test.inject(u"<iq id='" + configId + u"' type='result'>"
                                         "<query xmlns='http://jabber.org/protocol/muc#owner'>"
                                         "<x xmlns='jabber:x:data' type='form'>"
                                         "<field type='hidden' var='FORM_TYPE'>"
                                         "<value>http://jabber.org/protocol/muc#roomconfig</value>"
                                         "</field>"
                                         "<field type='text-single' var='muc#roomconfig_roomname'>"
                                         "<value>New Name</value>"
                                         "</field>"
                                         "</x>"
                                         "</query></iq>");

    QVERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<Muc::RoomConfig>(task).name(), u"New Name"_s);
    QCOMPARE(room.roomConfig().value()->name(), u"New Name"_s);
}

// Sent invitations get random IDs, which are returned with the message.
static QXmppMessage expectInvitation(TestClient &test, const QString &expected)
{
    QXmppMessage message;
    parsePacket(message, test.takePacket().toUtf8());
    [&]() {
        QVERIFY(!message.id().isEmpty());
        QCOMPARE(message.originId(), message.id());
    }();
    auto withoutIds = message;
    withoutIds.setId({});
    withoutIds.setOriginId({});
    serializePacket(withoutIds, expected.toUtf8());
    return message;
}

// Acknowledges all sent stanzas via stream management.
static void acknowledgeSent(TestClient &test)
{
    test.handlePacketReceived(xmlToDom(u"<a xmlns='urn:xmpp:sm:3' h='1000'/>"_s));
}

void tst_QXmppMuc::sendMediatedInvitation()
{
    TestClient test(true);
    test.configuration().setJid(u"crone1@shakespeare.lit/desktop"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinTestRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"firstwitch"_s);

    QXmpp::Muc::Invite invite;
    invite.setTo(u"hecate@shakespeare.lit"_jid);
    invite.setReason(u"Hey Hecate!"_s);

    auto task = room.sendMediatedInvitation(invite);
    expectInvitation(test, u"<message to='coven@chat.shakespeare.lit' type='normal'>"
                           u"<x xmlns='http://jabber.org/protocol/muc#user'>"
                           u"<invite to='hecate@shakespeare.lit'>"
                           u"<reason>Hey Hecate!</reason>"
                           u"</invite>"
                           u"</x>"
                           u"</message>"_s);
    QVERIFY(!task.isFinished());
    acknowledgeSent(test);
    QCOMPARE(expectFutureVariant<QXmppMessage>(task).mucUserQuery()->invite()->reason(), u"Hey Hecate!"_s);

    // continuing a one-to-one chat (XEP-0045 §7.9)
    invite.setIsContinue(true);
    invite.setThread(u"e0ffe42b28561960c6b12b944a092794b9683a38"_s);
    task = room.sendMediatedInvitation(invite);
    expectInvitation(test, u"<message to='coven@chat.shakespeare.lit' type='normal'>"
                           u"<x xmlns='http://jabber.org/protocol/muc#user'>"
                           u"<invite to='hecate@shakespeare.lit'>"
                           u"<reason>Hey Hecate!</reason>"
                           u"<continue thread='e0ffe42b28561960c6b12b944a092794b9683a38'/>"
                           u"</invite>"
                           u"</x>"
                           u"</message>"_s);
    acknowledgeSent(test);
    expectFutureVariant<QXmppMessage>(task);
}

void tst_QXmppMuc::invitationReceived()
{
    TestClient test(true);
    test.configuration().setJid(u"hecate@shakespeare.lit/broom"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    joinTestRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);

    QSignalSpy spy(muc, &MucManager::invitationReceived);

    auto invitation = [](const QString &roomJid) {
        return u"<message from='"_s + roomJid + u"' to='hecate@shakespeare.lit'>"
                                                u"<x xmlns='http://jabber.org/protocol/muc#user'>"
                                                u"<invite from='crone1@shakespeare.lit/desktop'>"
                                                u"<reason>Hey Hecate!</reason>"
                                                u"<continue thread='e0ffe42b28561960c6b12b944a092794b9683a38'/>"
                                                u"</invite>"
                                                u"<password>cauldronburn</password>"
                                                u"</x>"
                                                // services may add the element of direct invitations
                                                // (implementation note of XEP-0045 §7.8.2)
                                                u"<x xmlns='jabber:x:conference' jid='"_s +
            roomJid + u"'>Hey Hecate!</x></message>"_s;
    };

    // XEP-0249 §5: invitations to joined rooms are discarded
    QXmppMessage msg;
    parsePacket(msg, invitation(u"coven@chat.shakespeare.lit"_s).toUtf8());
    QVERIFY(tst_QXmppMuc::handleMessage(muc, msg));
    test.expectNoPacket();
    QCOMPARE(spy.count(), 0);

    parsePacket(msg, invitation(u"darkcave@chat.shakespeare.lit"_s).toUtf8());
    tst_QXmppMuc::handleMessage(muc, msg);
    test.expect(u"<iq id='qx1' to='darkcave@chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    injectRoomInfo(test, u"darkcave@chat.shakespeare.lit"_s, u"<feature var='http://jabber.org/protocol/muc'/>"_s);

    QCOMPARE(spy.count(), 1);
    const Muc::Invitation expected {
        .kind = Muc::Invitation::Kind::Mediated,
        .roomJid = u"darkcave@chat.shakespeare.lit"_jid,
        .inviterJid = u"crone1@shakespeare.lit/desktop"_jid,
        .password = u"cauldronburn"_s,
        .reason = u"Hey Hecate!"_s,
        .isContinuation = true,
        .thread = u"e0ffe42b28561960c6b12b944a092794b9683a38"_s,
    };
    QCOMPARE(firstArgument<Muc::Invitation>(spy), expected);

    // occupants can not fake invitations of the room
    msg = {};
    parsePacket(msg,
                "<message from='coven@chat.shakespeare.lit/firstwitch' to='hecate@shakespeare.lit' type='normal'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<invite from='crone1@shakespeare.lit/desktop'/>"
                "</x>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, msg);
    QCOMPARE(spy.count(), 1);
}

void tst_QXmppMuc::invitationReceivedUnknownRoom()
{
    // Invitation from a room the user hasn't joined yet must still be signalled.
    TestClient test(true);
    test.configuration().setJid(u"hecate@shakespeare.lit/broom"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    QSignalSpy spy(muc, &MucManager::invitationReceived);

    QXmppMessage msg;
    parsePacket(msg,
                "<message from='coven@chat.shakespeare.lit' to='hecate@shakespeare.lit'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<invite from='crone1@shakespeare.lit/desktop'>"
                "<reason>Join us!</reason>"
                "</invite>"
                "</x>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, msg);

    // only rooms can send mediated invitations
    QCOMPARE(spy.count(), 0);
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    injectRoomInfo(test, u"coven@chat.shakespeare.lit"_s, u"<feature var='http://jabber.org/protocol/muc'/>"_s);

    QCOMPARE(spy.count(), 1);
    const auto invitation = firstArgument<Muc::Invitation>(spy);
    QCOMPARE(invitation.roomJid, u"coven@chat.shakespeare.lit"_jid);
    QCOMPARE(invitation.inviterJid, u"crone1@shakespeare.lit/desktop"_jid);
    QCOMPARE(invitation.reason, u"Join us!"_s);
    QVERIFY(invitation.password.isEmpty());
    QCOMPARE(spy.at(0).at(1).value<QXmppMessage>().from(), u"coven@chat.shakespeare.lit");

    // other users can not fake the inviting user
    parsePacket(msg,
                "<message from='mallory@shakespeare.lit' to='hecate@shakespeare.lit'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<invite from='crone1@shakespeare.lit/desktop'/>"
                "</x>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, msg);
    test.expect(u"<iq id='qx1' to='mallory@shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='mallory@shakespeare.lit' type='result'>"
                u"<query xmlns='http://jabber.org/protocol/disco#info'><identity category='account' type='registered'/></query>"
                u"</iq>"_s);
    QCOMPARE(spy.count(), 1);

    // services are no rooms, other entities may announce the feature
    parsePacket(msg,
                "<message from='chat.shakespeare.lit' to='hecate@shakespeare.lit'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'><invite from='crone1@shakespeare.lit/desktop'/></x>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, msg);
    test.expectNoPacket();
    parsePacket(msg,
                "<message from='iago@shakespeare.lit' to='hecate@shakespeare.lit'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'><invite from='crone1@shakespeare.lit/desktop'/></x>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, msg);
    test.ignore();
    test.inject(u"<iq id='qx1' from='iago@shakespeare.lit' type='result'>"
                u"<query xmlns='http://jabber.org/protocol/disco#info'><identity category='client' type='pc'/><feature var='http://jabber.org/protocol/muc'/></query>"
                u"</iq>"_s);
    QCOMPARE(spy.count(), 1);
}

void tst_QXmppMuc::declineInvitation()
{
    TestClient test(true);
    test.configuration().setJid(u"hecate@shakespeare.lit/broom"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    Muc::Invitation invitation {
        .kind = Muc::Invitation::Kind::Mediated,
        .roomJid = u"coven@chat.shakespeare.lit"_jid,
        .inviterJid = u"crone1@shakespeare.lit/desktop"_jid,
    };
    auto task = muc->declineInvitation(invitation, u"Too busy."_s);
    test.expect(u"<message to='coven@chat.shakespeare.lit' type='normal'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<decline to='crone1@shakespeare.lit/desktop'>"
                "<reason>Too busy.</reason>"
                "</decline>"
                "</x>"
                "</message>"_s);
    QVERIFY(!task.isFinished());

    invitation.kind = Muc::Invitation::Kind::Direct;
    task = muc->declineInvitation(invitation);
    expectFutureVariant<QXmppError>(task);
    test.expectNoPacket();
}

void tst_QXmppMuc::invitationDeclined()
{
    TestClient test(true);
    test.configuration().setJid(u"crone1@shakespeare.lit/desktop"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    joinTestRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"firstwitch"_s);

    QSignalSpy spy(muc, &MucManager::invitationDeclined);

    QXmppMessage msg;
    parsePacket(msg,
                "<message from='coven@chat.shakespeare.lit' to='crone1@shakespeare.lit/desktop'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<decline from='hecate@shakespeare.lit'>"
                "<reason>Too busy.</reason>"
                "</decline>"
                "</x>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, msg);

    QCOMPARE(spy.count(), 1);
    QCOMPARE(firstArgument<Jid>(spy), u"coven@chat.shakespeare.lit"_jid);
    auto decline = spy.at(0).at(1).value<QXmpp::Muc::Decline>();
    QCOMPARE(decline.from(), u"hecate@shakespeare.lit"_jid);
    QCOMPARE(decline.reason(), u"Too busy.");
    QCOMPARE(spy.at(0).at(2).value<QXmppMessage>().from(), u"coven@chat.shakespeare.lit");

    // occupants can not fake declines
    parsePacket(msg,
                "<message from='coven@chat.shakespeare.lit/secondwitch' to='crone1@shakespeare.lit/desktop' type='normal'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<decline from='hecate@shakespeare.lit'/>"
                "</x>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, msg);
    QCOMPARE(spy.count(), 1);
}

void tst_QXmppMuc::directInvitationReceived()
{
    TestClient test(true);
    test.configuration().setJid(u"hecate@shakespeare.lit/broom"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    test.addNewExtension<QXmppCarbonManagerV2>();

    QSignalSpy spy(muc, &MucManager::invitationReceived);

    QXmppMessage msg;
    parsePacket(msg,
                "<message from='crone1@shakespeare.lit/desktop' to='hecate@shakespeare.lit/broom'>"
                "<x xmlns='jabber:x:conference'"
                " continue='true'"
                " jid='darkcave@macbeth.shakespeare.lit'"
                " password='cauldronburn'"
                " reason='Hey Hecate, this is the place for all good witches!'"
                " thread='e0ffe42b28561960c6b12b944a092794b9683a38'/>"
                "</message>");
    tst_QXmppMuc::handleMessage(muc, msg);

    QCOMPARE(spy.count(), 1);
    const Muc::Invitation expected {
        .kind = Muc::Invitation::Kind::Direct,
        .roomJid = u"darkcave@macbeth.shakespeare.lit"_jid,
        .inviterJid = u"crone1@shakespeare.lit/desktop"_jid,
        .password = u"cauldronburn"_s,
        .reason = u"Hey Hecate, this is the place for all good witches!"_s,
        .isContinuation = true,
        .thread = u"e0ffe42b28561960c6b12b944a092794b9683a38"_s,
    };
    QCOMPARE(firstArgument<Muc::Invitation>(spy), expected);

    // any type except groupchat and error (XEP-0249 does not define one)
    auto direct = [&](const QString &from, const QString &type, const QString &roomJid = u"darkcave@macbeth.shakespeare.lit"_s) {
        test.injectMessage(u"<message from='"_s + from + u"' to='hecate@shakespeare.lit/broom' type='"_s + type + u"'>"
                                                                                                                  u"<x xmlns='jabber:x:conference' jid='"_s +
                           roomJid + u"'/></message>"_s);
    };
    direct(u"crone1@shakespeare.lit/desktop"_s, u"chat"_s);
    QCOMPARE(spy.count(), 2);
    direct(u"crone1@shakespeare.lit/desktop"_s, u"groupchat"_s);
    direct(u"crone1@shakespeare.lit/desktop"_s, u"error"_s);
    QCOMPARE(spy.count(), 2);

    // invitations sent by other own devices
    direct(u"hecate@shakespeare.lit/cauldron"_s, u"normal"_s);
    test.injectMessage(u"<message from='hecate@shakespeare.lit' to='hecate@shakespeare.lit/broom'>"
                       "<sent xmlns='urn:xmpp:carbons:2'><forwarded xmlns='urn:xmpp:forward:0'>"
                       "<message from='hecate@shakespeare.lit/cauldron' to='crone1@shakespeare.lit' type='normal'>"
                       "<x xmlns='jabber:x:conference' jid='darkcave@macbeth.shakespeare.lit'/>"
                       "</message></forwarded></sent></message>"_s);
    QCOMPARE(spy.count(), 2);

    // XEP-0249 §5: invitations to joined rooms are discarded
    joinTestRoom(test, muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    direct(u"crone1@shakespeare.lit/desktop"_s, u"normal"_s, u"coven@chat.shakespeare.lit"_s);
    QCOMPARE(spy.count(), 2);
}

// Joins coven@chat.shakespeare.lit as thirdwitch with the affiliation, disco#info content and password.
static Muc::Room joinRoomAs(TestClient &test, MucManager *muc, const QString &affiliation,
                            const QString &discoInfo = {}, const QString &password = {})
{
    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { .password = password });
    test.ignore();  // presence
    test.ignore();  // disco#info

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                u"<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                u"<x xmlns='http://jabber.org/protocol/muc#user'>"
                u"<item affiliation='%1' role='participant'/>"
                u"<status code='110'/>"
                u"</x>"
                u"</presence>"_s.arg(affiliation)
                    .toUtf8());
    test.injectPresence(selfPresence);
    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                u"<query xmlns='http://jabber.org/protocol/disco#info'>"
                u"<identity category='conference' type='text'/>"
                u"<feature var='http://jabber.org/protocol/muc'/>"_s +
                discoInfo + u"</query></iq>"_s);
    return expectFutureVariant<Muc::Room>(joinTask);
}

// Takes the next packet, checks that it contains content and answers it with an empty result.
static void answerIq(TestClient &test, const QString &content)
{
    static const QRegularExpression idRegex(uR"(id=["']([^"']+)["'])"_s);
    const auto packet = test.takePacket();
    QVERIFY2(packet.contains(content), qPrintable(packet));
    test.inject(u"<iq id='"_s + idRegex.match(packet).captured(1) + u"' from='coven@chat.shakespeare.lit' type='result'/>"_s);
}

// Injects the unavailable presence confirming that thirdwitch left coven@chat.shakespeare.lit.
static void injectLeavePresence(TestClient &test)
{
    QXmppPresence presence;
    parsePacket(presence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='none' role='none'/><status code='110'/></x>"
                "</presence>");
    test.injectPresence(presence);
}

static const auto grantHecateMembership = u"<query xmlns=\"http://jabber.org/protocol/muc#admin\"><item affiliation=\"member\" jid=\"hecate@shakespeare.lit\"/></query>"_s;
static const auto membersOnlyInfo = u"<feature var='muc_nonanonymous'/><feature var='muc_membersonly'/>"_s;

// Answers the request of the ban list.
static void answerOutcasts(TestClient &test, const QStringList &jids = {})
{
    static const QRegularExpression idRegex(uR"(id=["']([^"']+)["'])"_s);
    const auto request = test.takePacket();
    QVERIFY2(request.contains(u"<item affiliation=\"outcast\"/>"_s) && request.contains(u"type=\"get\""_s), qPrintable(request));
    QString items;
    for (const auto &jid : jids) {
        items += u"<item affiliation='outcast' jid='"_s + jid + u"'/>"_s;
    }
    test.inject(u"<iq id='"_s + idRegex.match(request).captured(1) + u"' from='coven@chat.shakespeare.lit' type='result'><query xmlns='http://jabber.org/protocol/muc#admin'>"_s + items + u"</query></iq>"_s);
}

void tst_QXmppMuc::sendDirectInvitation()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"none"_s, u"<feature var='muc_passwordprotected'/>"_s, u"cauldronburn"_s);

    // the room JID and the password used for joining are filled in
    Muc::DirectInvitation inv(u"darkcave@macbeth.shakespeare.lit"_jid, {}, u"Hey Hecate!"_s, true, u"thread123"_s);
    auto task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid, inv);
    expectInvitation(test, u"<message to='hecate@shakespeare.lit' type='normal'>"
                           u"<x xmlns='jabber:x:conference'"
                           u" jid='coven@chat.shakespeare.lit'"
                           u" password='cauldronburn'"
                           u" reason='Hey Hecate!'"
                           u" continue='true'"
                           u" thread='thread123'/>"
                           u"</message>"_s);
    QVERIFY(!task.isFinished());
    acknowledgeSent(test);
    auto sent = expectFutureVariant<QXmppMessage>(task);
    QVERIFY(!sent.id().isEmpty());
    QCOMPARE(sent.mucDirectInvitation()->password(), u"cauldronburn"_s);

    // IDs set by the caller are kept
    QXmppMessage message;
    message.setId(u"invitation1"_s);
    task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid, {}, message);
    sent = expectInvitation(test, u"<message to='hecate@shakespeare.lit' type='normal'>"
                                  u"<x xmlns='jabber:x:conference' jid='coven@chat.shakespeare.lit' password='cauldronburn'/>"
                                  u"</message>"_s);
    QCOMPARE(sent.id(), u"invitation1"_s);

    // a password set in the invitation is kept
    inv.setPassword(u"other"_s);
    task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid, inv);
    QVERIFY(test.takePacket().contains(u"password=\"other\""_s));

    // not possible without being in the room
    room.leave();
    test.ignore();
    injectLeavePresence(test);
    task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid);
    expectFutureVariant<QXmppError>(task);
    test.expectNoPacket();
}

void tst_QXmppMuc::sendDirectInvitationUnprotectedRoom()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"none"_s, {}, u"cauldronburn"_s);

    // the password was not needed and is not disclosed
    auto task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid);
    expectInvitation(test, u"<message to='hecate@shakespeare.lit' type='normal'>"
                           u"<x xmlns='jabber:x:conference' jid='coven@chat.shakespeare.lit'/>"
                           u"</message>"_s);
}

void tst_QXmppMuc::sendDirectInvitationFeaturesUnknown()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s, { .password = u"cauldronburn"_s });
    test.ignore();  // presence
    test.ignore();  // disco#info
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='none' role='participant'/><status code='110'/></x>"
                "</presence>");
    test.injectPresence(selfPresence);
    QXmppMessage subject;
    parsePacket(subject, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    handleMessage(muc, subject);
    test.inject(u"<iq id='qx1' type='error' from='coven@chat.shakespeare.lit'>"
                "<error type='cancel'><internal-server-error xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
    auto room = expectFutureVariant<Muc::Room>(joinTask);

    auto task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid);
    QVERIFY(test.takePacket().contains(u"password=\"cauldronburn\""_s));
}

void tst_QXmppMuc::sendDirectInvitationMembersOnly()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"admin"_s, membersOnlyInfo);

    // the invitee is granted membership first
    auto task = room.sendDirectInvitation(u"hecate@shakespeare.lit/broom"_jid);
    answerAffiliationLists(test, { { u"member"_s, { u"crone1@shakespeare.lit"_s } }, { u"owner"_s, { u"crone2@shakespeare.lit"_s } } });
    QVERIFY(!task.isFinished());
    answerOutcasts(test, {});
    answerIq(test, grantHecateMembership);
    expectInvitation(test, u"<message to='hecate@shakespeare.lit/broom' type='normal'>"
                           u"<x xmlns='jabber:x:conference' jid='coven@chat.shakespeare.lit'/>"
                           u"</message>"_s);

    // members, also the new one, and owners are invited directly
    for (const auto &jid : { u"crone1@shakespeare.lit"_jid, u"crone2@shakespeare.lit"_jid, u"hecate@shakespeare.lit"_jid }) {
        task = room.sendDirectInvitation(jid);
        QVERIFY(test.takePacket().contains(u"jabber:x:conference"_s));
    }

    // banned users are only granted membership again on request (XEP-0045 §9.1)
    QXmppMessage banMessage;
    parsePacket(banMessage,
                "<message from='coven@chat.shakespeare.lit'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='outcast' jid='crone1@shakespeare.lit'/></x>"
                "</message>");
    QVERIFY(handleMessage(muc, banMessage));
    task = room.sendDirectInvitation(u"crone1@shakespeare.lit"_jid);
    answerOutcasts(test, { u"crone1@shakespeare.lit"_s });
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<Muc::Error>(), Muc::Error::InviteeBanned);
    test.expectNoPacket();
    task = room.invite(u"crone1@shakespeare.lit"_jid, { .allowUnban = true });
    answerIq(test, u"<item affiliation=\"member\" jid=\"crone1@shakespeare.lit\"/>"_s);
    QVERIFY(test.takePacket().contains(u"jabber:x:conference"_s));

    // the membership could not be granted
    task = room.sendDirectInvitation(u"crone3@shakespeare.lit"_jid);
    answerOutcasts(test, {});
    const auto packet = test.takePacket();
    QVERIFY(packet.contains(u"crone3@shakespeare.lit"_s));
    static const QRegularExpression idRegex(uR"(id=["']([^"']+)["'])"_s);
    test.inject(u"<iq id='"_s + idRegex.match(packet).captured(1) + u"' from='coven@chat.shakespeare.lit' type='error'>"
                                                                    u"<error type='cancel'><not-allowed xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
    expectFutureVariant<QXmppError>(task);
    test.expectNoPacket();
}

void tst_QXmppMuc::sendDirectInvitationListsForbidden()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"admin"_s, u"<feature var='muc_semianonymous'/><feature var='muc_membersonly'/>"_s);

    // admins may not retrieve the owners, membership is granted anyway
    auto task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid);
    answerAffiliationLists(test, {}, u"owner"_s);
    answerOutcasts(test, {});
    answerIq(test, grantHecateMembership);
    QVERIFY(test.takePacket().contains(u"jabber:x:conference"_s));
    test.expectNoPacket();
}

void tst_QXmppMuc::sendDirectInvitationNotAllowed()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"member"_s, membersOnlyInfo);

    // members can not grant membership
    auto task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid);
    answerAffiliationLists(test, { { u"member"_s, { u"crone1@shakespeare.lit"_s } } });
    expectFutureVariant<QXmppError>(task);
    test.expectNoPacket();

    // but invite members
    task = room.sendDirectInvitation(u"crone1@shakespeare.lit"_jid);
    QVERIFY(test.takePacket().contains(u"jabber:x:conference"_s));
    test.expectNoPacket();
}

static const auto mediatedInvitation = u"<message to='coven@chat.shakespeare.lit' type='normal'>"
                                       u"<x xmlns='http://jabber.org/protocol/muc#user'>"
                                       u"<invite to='hecate@shakespeare.lit'><reason>Hi</reason></invite>"
                                       u"</x></message>"_s;
static const auto directInvitation = u"<message to='hecate@shakespeare.lit' type='normal'>"
                                     u"<x xmlns='jabber:x:conference' jid='coven@chat.shakespeare.lit' reason='Hi'/>"
                                     u"</message>"_s;

void tst_QXmppMuc::invite()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"none"_s);

    // open rooms: direct invitation only
    auto task = room.invite(u"hecate@shakespeare.lit"_jid, { .reason = u"Hi"_s });
    expectInvitation(test, directInvitation);
    test.expectNoPacket();

    // e.g. with an ID for storing the invitation before sending it
    QXmppMessage message;
    message.setId(u"invitation1"_s);
    task = room.invite(u"hecate@shakespeare.lit"_jid, { .reason = u"Hi"_s }, message);
    QCOMPARE(expectInvitation(test, directInvitation).id(), u"invitation1"_s);
    acknowledgeSent(test);
    auto sent = expectFutureVariant<QXmppMessage>(task);
    QCOMPARE(sent.id(), u"invitation1"_s);
    QCOMPARE(sent.originId(), u"invitation1"_s);
    QCOMPARE(sent.to(), u"hecate@shakespeare.lit"_s);
    QCOMPARE(sent.mucDirectInvitation()->jid(), u"coven@chat.shakespeare.lit"_jid);
    QCOMPARE(sent.mucDirectInvitation()->reason(), u"Hi"_s);

    test.expectNoPacket();
}

void tst_QXmppMuc::inviteMembersOnly()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"admin"_s, membersOnlyInfo);

    // admins grant membership and send a direct invitation, the arguments are gone meanwhile
    auto task = room.invite(u"hecate@shakespeare.lit"_jid, { .reason = QString::fromUtf8("Hi") });
    answerAffiliationLists(test, {});
    answerOutcasts(test, {});
    answerIq(test, grantHecateMembership);
    expectInvitation(test, directInvitation);
    test.expectNoPacket();
}

void tst_QXmppMuc::inviteAsMember()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    const auto allowInvites = u"<x xmlns='jabber:x:data' type='result'>"
                              u"<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roominfo</value></field>"
                              u"<field var='muc#roomconfig_allowinvites' type='boolean'><value>1</value></field>"
                              u"</x>"_s;
    auto room = joinRoomAs(test, muc, u"member"_s, membersOnlyInfo + allowInvites);

    // the room grants membership for the mediated invitation, the direct one reaches all clients
    QXmppMessage message;
    message.setId(u"invitation1"_s);
    auto task = room.invite(u"hecate@shakespeare.lit"_jid, { .reason = u"Hi"_s }, message);
    QVERIFY(expectInvitation(test, mediatedInvitation).id() != u"invitation1"_s);
    QCOMPARE(expectInvitation(test, directInvitation).id(), u"invitation1"_s);
    test.expectNoPacket();
    acknowledgeSent(test);
    QVERIFY(expectFutureVariant<QXmppMessage>(task).mucDirectInvitation());

    // not allowed without allowinvites
    TestClient test2(true);
    test2.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test2.addNewExtension<QXmppDiscoveryManager>();
    auto *muc2 = test2.addNewExtension<MucManager>();
    auto room2 = joinRoomAs(test2, muc2, u"member"_s, membersOnlyInfo);
    task = room2.invite(u"hecate@shakespeare.lit"_jid, { .reason = u"Hi"_s });
    expectFutureVariant<QXmppError>(task);
    test2.expectNoPacket();
}

void tst_QXmppMuc::invitePasswordUnknown()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"owner"_s, u"<feature var='muc_passwordprotected'/>"_s);

    // only the room knows the password, the IDs are used for the mediated invitation
    QXmppMessage message;
    message.setId(u"invitation1"_s);
    message.setBody(u"Join us!"_s);
    auto task = room.invite(u"hecate@shakespeare.lit"_jid, { .reason = u"Hi"_s }, message);
    answerOutcasts(test);
    QCOMPARE(expectInvitation(test, mediatedInvitation).id(), u"invitation1"_s);
    test.expectNoPacket();
    acknowledgeSent(test);
    auto sent = expectFutureVariant<QXmppMessage>(task);
    QCOMPARE(sent.id(), u"invitation1"_s);
    QVERIFY(!sent.mucDirectInvitation());
    QCOMPARE(sent.mucUserQuery()->invite()->to(), u"hecate@shakespeare.lit"_s);
}

void tst_QXmppMuc::invitePasswordFromRoomConfig()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"owner"_s, {}, u"old"_s);

    // the password set via the room configuration is used
    Muc::RoomConfig config;
    config.setPasswordProtected(true);
    config.setPassword(u"cauldronburn"_s);
    auto configTask = room.setRoomConfig(config);
    // the form is requested first
    static const QRegularExpression idRegex(uR"(id=["']([^"']+)["'])"_s);
    auto injectForm = [&](const QString &password) {
        const auto request = test.takePacket();
        QVERIFY2(request.contains(u"muc#owner"_s) && request.contains(u"type=\"get\""_s), qPrintable(request));
        test.inject(u"<iq id='"_s + idRegex.match(request).captured(1) + u"' from='coven@chat.shakespeare.lit' type='result'>"
                                                                         u"<query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='form'>"
                                                                         u"<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roomconfig</value></field>"
                                                                         u"<field var='muc#roomconfig_passwordprotectedroom' type='boolean'><value>1</value></field>"
                                                                         u"<field var='muc#roomconfig_roomsecret' type='text-private'><value>"_s +
                    password + u"</value></field></x></query></iq>"_s);
    };
    injectForm(u"old"_s);
    answerIq(test, u"muc#roomconfig_roomsecret"_s);
    expectFutureVariant<QXmpp::Success>(configTask);

    auto task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid);
    answerOutcasts(test);
    QVERIFY(test.takePacket().contains(u"password=\"cauldronburn\""_s));

    // also a configuration received while watching it
    auto requestTask = room.requestRoomConfig();
    injectForm(u"newsecret"_s);
    expectFutureVariant<Muc::RoomConfig>(requestTask);
    task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid);
    answerOutcasts(test);
    QVERIFY(test.takePacket().contains(u"password=\"newsecret\""_s));

    // no password anymore
    config = {};
    config.setPasswordProtected(false);
    configTask = room.setRoomConfig(config);
    injectForm(u"newsecret"_s);
    answerIq(test, u"muc#roomconfig_passwordprotectedroom"_s);
    expectFutureVariant<QXmpp::Success>(configTask);
    task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid);
    answerOutcasts(test);
    QVERIFY(!test.takePacket().contains(u"password"_s));
    test.expectNoPacket();
}

void tst_QXmppMuc::inviteBanned()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"admin"_s);

    // bans are only removed on request
    auto task = room.invite(u"hecate@shakespeare.lit"_jid, { .reason = u"Hi"_s });
    answerOutcasts(test, { u"crone1@shakespeare.lit"_s, u"hecate@shakespeare.lit"_s });
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<Muc::Error>(), Muc::Error::InviteeBanned);
    test.expectNoPacket();

    task = room.invite(u"hecate@shakespeare.lit"_jid, { .reason = u"Hi"_s, .allowUnban = true });
    answerOutcasts(test, { u"crone1@shakespeare.lit"_s, u"hecate@shakespeare.lit"_s });
    QVERIFY(!task.isFinished());
    answerIq(test, u"<query xmlns=\"http://jabber.org/protocol/muc#admin\"><item affiliation=\"none\" jid=\"hecate@shakespeare.lit\"/></query>"_s);
    expectInvitation(test, directInvitation);
    test.expectNoPacket();

    // not banned
    task = room.invite(u"hecate@shakespeare.lit"_jid, { .reason = u"Hi"_s });
    answerOutcasts(test, { u"crone1@shakespeare.lit"_s });
    expectInvitation(test, directInvitation);
    test.expectNoPacket();

    // the ban could not be removed
    task = room.invite(u"crone1@shakespeare.lit"_jid, { .allowUnban = true });
    answerOutcasts(test, { u"crone1@shakespeare.lit"_s });
    static const QRegularExpression idRegex(uR"(id=["']([^"']+)["'])"_s);
    const auto packet = test.takePacket();
    QVERIFY(packet.contains(u"affiliation=\"none\""_s));
    test.inject(u"<iq id='"_s + idRegex.match(packet).captured(1) + u"' from='coven@chat.shakespeare.lit' type='error'>"
                                                                    u"<error type='cancel'><not-allowed xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
    expectFutureVariant<QXmppError>(task);
    test.expectNoPacket();

    // others can not see bans in open rooms
    TestClient test2(true);
    test2.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test2.addNewExtension<QXmppDiscoveryManager>();
    auto *muc2 = test2.addNewExtension<MucManager>();
    auto room2 = joinRoomAs(test2, muc2, u"member"_s);
    task = room2.invite(u"hecate@shakespeare.lit"_jid, { .reason = u"Hi"_s });
    expectInvitation(test2, directInvitation);
    test2.expectNoPacket();
}

void tst_QXmppMuc::inviteBansUnknown()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"admin"_s, u"<feature var='muc_semianonymous'/><feature var='muc_membersonly'/>"_s);

    auto failOutcasts = [&](const QString &error) {
        static const QRegularExpression idRegex(uR"(id=["']([^"']+)["'])"_s);
        const auto request = test.takePacket();
        QVERIFY2(request.contains(u"<item affiliation=\"outcast\"/>"_s), qPrintable(request));
        test.inject(u"<iq id='"_s + idRegex.match(request).captured(1) + u"' from='coven@chat.shakespeare.lit' type='error'>"_s + error + u"</iq>"_s);
    };

    // granting membership could remove a ban
    auto task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid);
    answerAffiliationLists(test, {});
    failOutcasts(u"<error type='wait'><resource-constraint xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"_s);
    expectFutureVariant<QXmppError>(task);
    test.expectNoPacket();

    // not allowed to see bans
    task = room.sendDirectInvitation(u"hecate@shakespeare.lit"_jid);
    failOutcasts(u"<error type='auth'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"_s);
    answerIq(test, grantHecateMembership);
    QVERIFY(test.takePacket().contains(u"jabber:x:conference"_s));
    test.expectNoPacket();
}

void tst_QXmppMuc::affiliationChanged()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"owner"_s);
    QSignalSpy spy(muc, &MucManager::affiliationChanged);

    // ban removed (XEP-0045 §9.2)
    QXmppMessage message;
    parsePacket(message,
                "<message from='coven@chat.shakespeare.lit' id='unban1'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item jid='hecate@shakespeare.lit/broom' role='none' affiliation='none'/>"
                "</x>"
                "</message>");
    QVERIFY(handleMessage(muc, message));
    QCOMPARE(spy.size(), 1);
    QCOMPARE(firstArgument<Jid>(spy), u"coven@chat.shakespeare.lit"_jid);
    auto item = spy.at(0).at(1).value<Muc::Item>();
    QCOMPARE(item.jid(), u"hecate@shakespeare.lit"_jid);
    QCOMPARE(item.affiliation(), std::optional(Muc::Affiliation::None));

    // items with invalid JIDs are ignored
    parsePacket(message,
                "<message from='coven@chat.shakespeare.lit'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'><item jid='@invalid' affiliation='none'/></x>"
                "</message>");
    QVERIFY(handleMessage(muc, message));
    QCOMPARE(spy.size(), 1);

    // only from the room itself
    parsePacket(message,
                "<message from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item jid='hecate@shakespeare.lit' affiliation='outcast'/>"
                "</x>"
                "</message>");
    handleMessage(muc, message);
    QCOMPARE(spy.size(), 1);
}

void tst_QXmppMuc::canInvite()
{
    auto canInvite = [](const QString &affiliation, const QString &discoInfo) {
        TestClient test(true);
        test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
        test.addNewExtension<QXmppDiscoveryManager>();
        auto *muc = test.addNewExtension<MucManager>();
        return joinRoomAs(test, muc, affiliation, discoInfo).canInvite().value();
    };
    const auto allowInvites = [](bool allow) {
        return u"<x xmlns='jabber:x:data' type='result'>"
               u"<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roominfo</value></field>"
               u"<field var='muc#roomconfig_allowinvites' type='boolean'><value>%1</value></field>"
               u"</x>"_s.arg(allow ? u"1" : u"0");
    };

    // everyone can invite others to open rooms
    QVERIFY(canInvite(u"none"_s, {}));
    QVERIFY(canInvite(u"none"_s, allowInvites(false)));
    QVERIFY(canInvite(u"owner"_s, membersOnlyInfo));
    QVERIFY(canInvite(u"admin"_s, membersOnlyInfo + allowInvites(false)));
    QVERIFY(!canInvite(u"member"_s, membersOnlyInfo));
    QVERIFY(!canInvite(u"member"_s, membersOnlyInfo + allowInvites(false)));
    QVERIFY(canInvite(u"member"_s, membersOnlyInfo + allowInvites(true)));

    // not while the room is not joined
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinRoomAs(test, muc, u"owner"_s);
    QVERIFY(room.canInvite().value());
    room.leave();
    injectLeavePresence(test);
    QVERIFY(!room.canInvite().value());
}

void tst_QXmppMuc::requestReservedNickname()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto task = room.requestReservedNickname();
    QVERIFY(!task.isFinished());
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'>"
                "<query xmlns='http://jabber.org/protocol/disco#info' node='x-roomuser-item'/>"
                "</iq>"_s);

    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/protocol/disco#info' node='x-roomuser-item'>"
                "<identity category='conference' type='text' name='thirdwitch'/>"
                "</query></iq>"_s);

    QVERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<QString>(task), u"thirdwitch"_s);

    // not cached, it changes e.g. by registering
    task = room.requestReservedNickname();
    test.ignore();
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/protocol/disco#info' node='x-roomuser-item'>"
                "<identity category='conference' type='text' name='firstwitch'/>"
                "</query></iq>"_s);
    QCOMPARE(expectFutureVariant<QString>(task), u"firstwitch"_s);
}

void tst_QXmppMuc::requestReservedNicknameNone()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto task = room.requestReservedNickname();
    QVERIFY(!task.isFinished());
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'>"
                "<query xmlns='http://jabber.org/protocol/disco#info' node='x-roomuser-item'/>"
                "</iq>"_s);

    // No identity returned — no reserved nickname
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/protocol/disco#info' node='x-roomuser-item'/>"
                "</iq>"_s);

    QVERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<QString>(task), QString());
}

void tst_QXmppMuc::requestRegistration()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto task = room.requestRegistration();
    QVERIFY(!task.isFinished());
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'>"
                "<query xmlns='jabber:iq:register'/>"
                "</iq>"_s);

    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='jabber:iq:register'>"
                "<registered/>"
                "<x xmlns='jabber:x:data' type='form'>"
                "<field type='hidden' var='FORM_TYPE'>"
                "<value>jabber:iq:register</value>"
                "</field>"
                "<field type='text-single' var='muc#register_roomnick'>"
                "<required/>"
                "</field>"
                "</x>"
                "</query></iq>"_s);

    QVERIFY(task.isFinished());
    auto registration = expectFutureVariant<Muc::Registration>(task);
    QVERIFY(registration.isRegistered);
    QCOMPARE(registration.form->type(), QXmppDataForm::Form);

    // the form is optional for registered users only
    task = room.requestRegistration();
    test.ignore();
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'><query xmlns='jabber:iq:register'><registered/></query></iq>"_s);
    registration = expectFutureVariant<Muc::Registration>(task);
    QVERIFY(registration.isRegistered);
    QVERIFY(!registration.form);
    task = room.requestRegistration();
    test.ignore();
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'><query xmlns='jabber:iq:register'/></iq>"_s);
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<Muc::Error>(), Muc::Error::ProtocolViolation);
}

void tst_QXmppMuc::submitRegistration()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    QXmppDataForm form;
    form.setType(QXmppDataForm::Form);
    QXmppDataForm::Field formType;
    formType.setKey(u"FORM_TYPE"_s);
    formType.setType(QXmppDataForm::Field::HiddenField);
    formType.setValue(u"jabber:iq:register"_s);
    QXmppDataForm::Field nick;
    nick.setKey(u"muc#register_roomnick"_s);
    nick.setValue(u"thirdwitch"_s);
    form.setFields({ formType, nick });

    auto task = room.submitRegistration(form);
    QVERIFY(!task.isFinished());
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'>"
                "<query xmlns='jabber:iq:register'>"
                "<x xmlns='jabber:x:data' type='submit'>"
                "<field type='hidden' var='FORM_TYPE'><value>jabber:iq:register</value></field>"
                "<field type='text-single' var='muc#register_roomnick'><value>thirdwitch</value></field>"
                "</x>"
                "</query></iq>"_s);

    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(task.isFinished());
    expectVariant<QXmpp::Success>(task.result());

    task = room.removeRegistration();
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'><query xmlns='jabber:iq:register'><remove/></query></iq>"_s);
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    expectFutureVariant<QXmpp::Success>(task);
}

void tst_QXmppMuc::occupantIdSupported()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // presence
    test.ignore();  // disco#info

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='self-occupant-id'/>"
                "</presence>");
    test.injectPresence(selfPresence);

    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);
    // The join completes only after disco#info tells whether occupant IDs are supported
    QVERIFY(!joinTask.isFinished());

    // Inject disco#info with occupant-id feature
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text'/>"
                "<feature var='urn:xmpp:occupant-id:0'/>"
                "</query></iq>"_s);
    auto room = expectFutureVariant<Muc::Room>(joinTask);

    // Occupant IDs received while joining are kept
    QCOMPARE(room.self()->occupantId(), u"self-occupant-id"_s);

    // After disco#info: new presences with occupant-id should be kept
    QXmppPresence otherPresence;
    parsePacket(otherPresence,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='other-occupant-id'/>"
                "</presence>");
    test.injectPresence(otherPresence);

    auto participants = room.occupants();
    std::optional<Muc::Occupant> firstwitch;
    for (const auto &p : participants) {
        if (p.nickname().value() == u"firstwitch"_s) {
            firstwitch = p;
            break;
        }
    }
    QVERIFY(firstwitch.has_value());
    QCOMPARE(firstwitch->occupantId(), u"other-occupant-id"_s);
}

void tst_QXmppMuc::occupantIdStrippedPresence()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // presence
    test.ignore();  // disco#info

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='injected-id'/>"
                "</presence>");
    test.injectPresence(selfPresence);

    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);

    // Inject disco#info WITHOUT occupant-id feature
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text'/>"
                "</query></iq>"_s);
    auto room = expectFutureVariant<Muc::Room>(joinTask);

    // Occupant ID received while joining is stripped
    QVERIFY(room.self()->occupantId().isEmpty());

    // New participant with injected occupant-id should have it stripped
    QXmppPresence otherPresence;
    parsePacket(otherPresence,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='injected-id'/>"
                "</presence>");
    test.injectPresence(otherPresence);

    auto participants = room.occupants();
    std::optional<Muc::Occupant> firstwitch;
    for (const auto &p : participants) {
        if (p.nickname().value() == u"firstwitch"_s) {
            firstwitch = p;
            break;
        }
    }
    QVERIFY(firstwitch.has_value());
    QVERIFY(firstwitch->occupantId().isEmpty());
}

void tst_QXmppMuc::occupantIdStrippedMessage()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // presence
    test.ignore();  // disco#info

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    QList<QXmppMessage> history;
    QObject::connect(muc, &MucManager::roomHistoryReceived, muc, [&](const Muc::History &roomHistory) {
        const auto messages = historyMessages(roomHistory);
        history = messages;
    });
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                       "<body>Old</body>"
                       "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='injected-id'/>"
                       "<delay xmlns='urn:xmpp:delay' stamp='2002-10-13T23:58:37Z'/>"
                       "</message>"_s);
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>"_s);

    // Inject disco#info WITHOUT occupant-id feature
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text'/>"
                "</query></iq>"_s);
    expectFutureVariant<Muc::Room>(joinTask);

    // History message received while joining is stripped
    QCOMPARE(history.size(), 1);
    QVERIFY(history.first().mucOccupantId().isEmpty());

    // Receive a message with injected occupant-id — should be stripped
    QXmppMessage receivedMsg;
    QObject::connect(&test, &QXmppClient::messageReceived, muc, [&](const QXmppMessage &msg) {
        receivedMsg = msg;
    });

    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                       "<body>Hello</body>"
                       "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='injected-id'/>"
                       "</message>"_s);
    QCOMPARE(receivedMsg.body(), u"Hello"_s);
    QVERIFY(receivedMsg.mucOccupantId().isEmpty());
}

void tst_QXmppMuc::occupantIdAccessor()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // presence
    test.ignore();  // disco#info

    // Inject other participant with occupant-id before self-presence
    QXmppPresence otherPresence;
    parsePacket(otherPresence,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='witch-1-id'/>"
                "</presence>");
    test.injectPresence(otherPresence);

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='self-id'/>"
                "</presence>");
    test.injectPresence(selfPresence);

    QXmppMessage subjectMsg;
    parsePacket(subjectMsg, "<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>");
    tst_QXmppMuc::handleMessage(muc, subjectMsg);

    // Inject disco#info WITH occupant-id feature so IDs are not stripped
    test.inject(u"<iq id='qx1' type='result' from='coven@chat.shakespeare.lit'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text'/>"
                "<feature var='urn:xmpp:occupant-id:0'/>"
                "</query></iq>"_s);
    auto room = expectFutureVariant<Muc::Room>(joinTask);

    // Occupant IDs received while joining, before disco#info arrived, are kept
    QCOMPARE(room.self()->occupantId(), u"self-id"_s);
    for (const auto &participant : room.occupants()) {
        if (participant.nickname().value() == u"firstwitch"_s) {
            QCOMPARE(participant.occupantId(), u"witch-1-id"_s);
        }
    }
}

void tst_QXmppMuc::occupantIdMessageBeforeRoomInfo()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info
    test.ignore();  // presence

    QXmppPresence occupantPresence;
    parsePacket(occupantPresence,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant' jid='crone1@shakespeare.lit/desktop'/>"
                "</x>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='witch-1-id'/>"
                "</presence>");
    test.injectPresence(occupantPresence);
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    QObject owner;
    QStringList senders;
    test.hooks(&owner).add<QXmpp::Messages::Received>([&](QXmpp::Messages::Context &context) {
        senders << jidString(context.senderJid());
        return QXmpp::HookResult::Continue;
    });
    QList<QXmppMessage> history;
    QObject::connect(muc, &MucManager::roomHistoryReceived, muc, [&](const Muc::History &roomHistory) {
        const auto messages = historyMessages(roomHistory);
        QVERIFY(!joinTask.isFinished());
        QCOMPARE(roomHistory.messages.at(0).senderJid(), u"crone1@shakespeare.lit"_jid);
        history = messages;
    });
    QList<QXmppMessage> received;
    QObject::connect(&test, &QXmppClient::messageReceived, muc, [&](const QXmppMessage &msg) {
        QVERIFY(joinTask.isFinished());
        received.append(msg);
    });

    // The occupant ID of the history identifies the sender, once the disco#info result tells
    // that the room supports occupant IDs. Until then, the messages wait.
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/oldnick' type='groupchat'>"
                       "<body>Old</body>"
                       "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='witch-1-id'/>"
                       "<delay xmlns='urn:xmpp:delay' stamp='2002-10-13T23:58:37Z'/>"
                       "</message>"_s);
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>"_s);
    // live message before disco#info: delivered after the join
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'>"
                       "<body>Hello</body>"
                       "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='witch-1-id'/>"
                       "</message>"_s);
    QVERIFY(!joinTask.isFinished());
    QVERIFY(senders.isEmpty());

    injectRoomInfo(test, u"coven@chat.shakespeare.lit"_s, u"<feature var='urn:xmpp:occupant-id:0'/>"_s);
    expectFutureVariant<Muc::Room>(joinTask);
    QCOMPARE(senders, QStringList({ u"crone1@shakespeare.lit"_s, u"coven@chat.shakespeare.lit"_s, u"crone1@shakespeare.lit"_s }));
    QCOMPARE(history.size(), 1);
    QCOMPARE(history.first().body(), u"Old"_s);
    QCOMPARE(received.size(), 1);
    QCOMPARE(received.first().body(), u"Hello"_s);
    QCOMPARE(received.first().mucOccupantId(), u"witch-1-id"_s);
}

void tst_QXmppMuc::messagesContinueAfterFailedJoin()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);

    auto joinTask = startJoin(muc, u"coven@chat.shakespeare.lit"_jid, u"thirdwitch"_s);
    test.ignore();  // disco#info
    test.ignore();  // presence

    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);

    QObject owner;
    int processed = 0;
    test.hooks(&owner).add<QXmpp::Messages::Received>([&](QXmpp::Messages::Context &) {
        processed++;
        return QXmpp::HookResult::Continue;
    });

    // waits for the disco#info result
    test.injectMessage(u"<message from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'><body>Hi</body></message>"_s);
    QCOMPARE(processed, 0);

    // the join fails: the message is not stuck
    test.setStreamManagementState(QXmppClient::NoStreamManagement);
    test.simulateDisconnected();
    expectFutureVariant<QXmppError>(joinTask);
    QCOMPARE(processed, 1);
}

//
// Shared-ownership lifetime safety tests
//

// Helper to simulate leave with server confirmation.
static void simulateLeave(TestClient &test, Muc::Room &room, const QString &roomJid, const QString &nick)
{
    room.leave();
    test.ignore();  // unavailable presence
    QXmppPresence leavePresence;
    parsePacket(leavePresence,
                QStringLiteral("<presence from='%1/%2' type='unavailable'>"
                               "<x xmlns='http://jabber.org/protocol/muc#user'>"
                               "<item affiliation='none' role='none'/>"
                               "<status code='110'/>"
                               "</x>"
                               "</presence>")
                    .arg(roomJid, nick)
                    .toUtf8());
    test.injectPresence(leavePresence);
}

void tst_QXmppMuc::handleSurvivesLeave()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto subj = room.subject();
    auto nick = room.nickname();
    auto joined = room.joined();

    QCOMPARE(joined.value(), true);
    QCOMPARE(nick.value(), u"thirdwitch"_s);
    QCOMPARE(subj.value().text, u"Test"_s);

    // Leave the room — manager drops its strong ref, handle survives.
    simulateLeave(test, room, u"coven@chat.shakespeare.lit"_s, u"thirdwitch"_s);

    // All bindables still readable — no UAF.
    QCOMPARE(joined.value(), false);
    // Nickname and subject kept as last known values.
    QCOMPARE(nick.value(), u"thirdwitch"_s);
    QCOMPARE(subj.value().text, u"Test"_s);
}

void tst_QXmppMuc::avatarFetchFormerSession()
{
    TestClient test(true, false);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    const auto roomJid = u"coven@chat.shakespeare.lit"_jid;

    static const QRegularExpression idRegex(uR"(id=["']([^"']+)["'])"_s);
    auto join = [&]() {
        auto task = startJoin(muc, roomJid, u"thirdwitch"_s);
        const auto infoId = idRegex.match(test.takePacket()).captured(1);
        test.ignore();  // presence
        test.injectPresence(occupantPresence(u"thirdwitch"_s, u"hag66@shakespeare.lit/pda"_s, u"participant"_s, true));
        test.injectMessage(u"<message from='coven@chat.shakespeare.lit' type='groupchat'><subject>Test</subject></message>"_s);
        test.inject(u"<iq id='"_s + infoId + u"' from='coven@chat.shakespeare.lit' type='result'>"
                                             u"<query xmlns='http://jabber.org/protocol/disco#info'>"
                                             u"<identity category='conference' type='text'/>"
                                             u"<feature var='http://jabber.org/protocol/muc'/>"
                                             u"<feature var='vcard-temp'/>"
                                             u"<x xmlns='jabber:x:data' type='result'>"
                                             u"<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roominfo</value></field>"
                                             u"<field var='muc#roominfo_avatarhash' type='text-multi'><value>a9993e364706816aba3e25717850c26c9cd0d89d</value></field>"
                                             u"</x></query></iq>"_s);
        return expectFutureVariant<Muc::Room>(task);
    };
    auto injectVCard = [&](const QString &id) {
        test.inject(u"<iq id='"_s + id + u"' from='coven@chat.shakespeare.lit' type='result'>"
                                         u"<vCard xmlns='vcard-temp'><PHOTO><TYPE>image/png</TYPE><BINVAL>YWJj</BINVAL></PHOTO></vCard></iq>"_s);
    };

    auto room = join();
    auto avatarWatch = room.watchAvatar();
    const auto formerId = idRegex.match(test.takePacket()).captured(1);
    simulateLeave(test, room, roomJid, u"thirdwitch"_s);

    // the result of the former session is ignored, the avatar is requested again
    join();
    const auto id = idRegex.match(test.takePacket()).captured(1);
    QVERIFY(id != formerId);
    injectVCard(formerId);
    QVERIFY(!room.avatar().value());
    injectVCard(id);
    QVERIFY(room.avatar().value());
}

void tst_QXmppMuc::handleSurvivesManager_data()
{
    QTest::addColumn<bool>("joined");
    QTest::newRow("joined") << true;
    QTest::newRow("left") << false;
}

void tst_QXmppMuc::handleSurvivesManager()
{
    QFETCH(bool, joined);

    auto test = std::make_unique<TestClient>(true);
    test->configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test->addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test->addNewExtension<MucManager>();
    const auto room = joinedRoom(*test, muc);
    const auto self = *room.self();
    if (!joined) {
        auto handle = room;
        simulateLeave(*test, handle, room.jid(), u"thirdwitch"_s);
    }
    test.reset();

    QCOMPARE(room.manager(), nullptr);
    QCOMPARE(room.subject().value().text, u"Test"_s);
    QCOMPARE(self.nickname().value(), u"thirdwitch"_s);

    auto check = [](auto task, Muc::Error error) {
        QVERIFY(task.isFinished());
        QCOMPARE(std::get<QXmppError>(task.result()).template value<Muc::Error>(), error);
    };
    using enum Muc::Error;
    check(room.setAvatar({}), ManagerUnavailable);
    check(room.moderateMessage(u"1"_s), ManagerUnavailable);
    check(room.setRole(self, Muc::Role::None), ManagerUnavailable);
    check(room.setRoles({}), ManagerUnavailable);
    check(room.setAffiliation(u"a@shakespeare.lit"_jid, Muc::Affiliation::None), ManagerUnavailable);
    check(room.setAffiliations({}), ManagerUnavailable);
    check(room.requestAffiliationList(Muc::Affiliation::Member), ManagerUnavailable);
    check(room.join(u"a"_s), ManagerUnavailable);
    check(room.waitForJoined(), NotJoined);
    check(room.requestRoomInfo(), ManagerUnavailable);
    check(room.requestReservedNickname(), ManagerUnavailable);
    check(room.requestRegistration(), ManagerUnavailable);
    check(room.submitRegistration({}), ManagerUnavailable);
    check(room.removeRegistration(), ManagerUnavailable);
    check(room.setSubject(u"Subject"_s), NotJoined);
    check(room.setNickname(u"a"_s), NotJoined);
    check(room.setPresence({}), NotJoined);
    check(room.leave(), NotJoined);
    check(room.requestVoice(), NotJoined);
    check(room.approveVoiceRequest({}), NotJoined);
    check(room.invite(u"a@shakespeare.lit"_jid), NotJoined);
    check(room.sendDirectInvitation(u"a@shakespeare.lit"_jid), NotJoined);
    check(room.sendMediatedInvitation({}), NotJoined);
    check(room.requestRoomConfig(), NotJoined);
    check(room.setRoomConfig({}), NotJoined);
    check(room.destroyRoom(), NotJoined);
    auto watch = room.watchConfig();
    auto avatarWatch = room.watchAvatar();
    room.watchMembers();
    QObject context;
    QVERIFY(!room.onOccupantJoined(&context, [](const auto &) { }));
    QVERIFY(!room.onOccupantLeft(&context, [](const auto &, auto) { }));
}

void tst_QXmppMuc::handleIdentity()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    const auto room = joinedRoom(test, muc);
    const auto otherRoom = joinedRoom(test, muc, u"darkcave@chat.shakespeare.lit"_jid);
    QCOMPARE(muc->room(room.jid()), room);
    QVERIFY(room != otherRoom);
    QCOMPARE((QSet<Muc::Room> { room, muc->room(room.jid()), otherRoom }).size(), 2);

    const auto self = *room.self();
    QCOMPARE(room.occupants(), QList<Muc::Occupant> { self });
    QVERIFY(self != *otherRoom.self());
    QVERIFY((QSet<Muc::Occupant> { self }).contains(room.occupants().first()));
}

void tst_QXmppMuc::occupantProperties()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);
    const auto self = *room.self();
    QCOMPARE(room.role().value(), self.role().value());
    QCOMPARE(room.affiliation().value(), self.affiliation().value());

    int presenceChanges = 0;
    auto presenceNotifier = self.presence().addNotifier([&] { presenceChanges++; });
    int roleChanges = 0;
    auto roleNotifier = room.role().addNotifier([&] { roleChanges++; });

    QXmppPresence presence;
    parsePacket(presence,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch'><show>away</show><status>brewing</status>"
                "<x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='owner' role='visitor'/><status code='110'/></x>"
                "</presence>");
    test.injectPresence(presence);
    QCOMPARE(presenceChanges, 1);
    QCOMPARE(roleChanges, 1);
    QCOMPARE(self.presence().value().statusText(), u"brewing"_s);
    QCOMPARE(room.role().value(), Muc::Role::Visitor);
    QCOMPARE(room.affiliation().value(), Muc::Affiliation::Owner);

    simulateLeave(test, room, room.jid(), u"thirdwitch"_s);
    QCOMPARE(room.role().value(), Muc::Role::None);
    QCOMPARE(room.affiliation().value(), Muc::Affiliation::None);
}

void tst_QXmppMuc::rejoinRevivesHandle()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);
    auto joined = room.joined();
    auto subj = room.subject();

    QCOMPARE(joined.value(), true);
    QCOMPARE(subj.value().text, u"Test"_s);

    // Leave
    simulateLeave(test, room, u"coven@chat.shakespeare.lit"_s, u"thirdwitch"_s);
    QCOMPARE(joined.value(), false);

    // Rejoin — should revive the same MucRoomData.
    auto room2 = joinedRoom(test, muc);

    // Existing handle sees the state transition.
    QCOMPARE(joined.value(), true);

    // Both handles point to the same underlying data.
    QCOMPARE(room.jid(), room2.jid());
    QCOMPARE(room.joined().value(), room2.joined().value());
}

void tst_QXmppMuc::joinInStateObserver()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = joinedRoom(test, muc);

    std::optional<QXmppTask<Result<>>> joinTask;
    auto notifier = room.state().addNotifier([&]() {
        if (!joinTask && room.state().value() == Muc::RoomState::NotJoined) {
            joinTask = muc->room(room.jid()).join(u"thirdwitch"_s);
        }
    });

    QXmppPresence kicked;
    parsePacket(kicked,
                "<presence from='coven@chat.shakespeare.lit/thirdwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='none' role='none'/><status code='110'/><status code='307'/></x>"
                "</presence>");
    test.injectPresence(kicked);

    // the handle belongs to the new session
    QVERIFY(joinTask);
    QVERIFY(!joinTask->isFinished());
    QCOMPARE(room.state().value(), Muc::RoomState::Joining);
    QVERIFY(muc->room(room.jid()) == room);
}

void tst_QXmppMuc::stateWhenSuspended()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    connectWithoutServices(test);
    auto room = joinedRoom(test, muc);
    test.setStreamManagementState(QXmppClient::NoStreamManagement);

    QList<Muc::RoomState> states;
    auto notifier = room.state().addNotifier([&]() {
        states << room.state().value();
        if (room.state().value() == Muc::RoomState::Rejoining) {
            room.leave();
        }
    });
    test.simulateDisconnected();

    QCOMPARE(states, QList { Muc::RoomState::Rejoining });
    QCOMPARE(room.state().value(), Muc::RoomState::NotJoined);
    QVERIFY(!muc->d->testHasRoom(room.jid()));
}

void tst_QXmppMuc::participantSnapshotAfterLeave()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    // Inject another participant.
    QXmppPresence other;
    parsePacket(other,
                "<presence from='coven@chat.shakespeare.lit/firstwitch'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='participant'/>"
                "</x>"
                "</presence>");
    test.injectPresence(other);

    // Grab a handle to firstwitch.
    std::optional<Muc::Occupant> fw;
    for (const auto &p : room.occupants()) {
        if (p.nickname().value() == u"firstwitch"_s) {
            fw = p;
            break;
        }
    }
    QVERIFY(fw.has_value());
    QCOMPARE(fw->nickname().value(), u"firstwitch"_s);
    QCOMPARE(fw->role().value(), QXmpp::Muc::Role::Participant);

    // firstwitch leaves.
    QXmppPresence leave;
    parsePacket(leave,
                "<presence from='coven@chat.shakespeare.lit/firstwitch' type='unavailable'>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='member' role='none'/>"
                "</x>"
                "</presence>");
    test.injectPresence(leave);

    // The held handle is a frozen snapshot — still readable, no crash.
    QCOMPARE(fw->nickname().value(), u"firstwitch"_s);
    QCOMPARE(fw->role().value(), QXmpp::Muc::Role::Participant);
}

void tst_QXmppMuc::roomNotJoined()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    const auto roomJid = u"unknown@chat.shakespeare.lit"_jid;
    auto room = muc->room(roomJid);
    QCOMPARE(room.state().value(), Muc::RoomState::NotJoined);
    QVERIFY(!room.joined().value());
    QVERIFY(room.occupants().isEmpty());
    QVERIFY(!room.self());
    QCOMPARE(muc->room(roomJid), room);
    auto waitTask = room.waitForJoined();
    QCOMPARE(expectFutureVariant<QXmppError>(waitTask).value<Muc::Error>(), Muc::Error::NotJoined);
    auto leaveTask = room.leave();
    QCOMPARE(expectFutureVariant<QXmppError>(leaveTask).value<Muc::Error>(), Muc::Error::NotJoined);
    test.expectNoPacket();

    // handles created without joining do not accumulate
    for (int i = 0; i < 40; i++) {
        muc->room(Jid::fromString(u"room%1@chat.shakespeare.lit"_s.arg(i)).value());
    }
    QVERIFY(muc->d->inactiveRooms.size() <= 33);
}

void tst_QXmppMuc::roomPreview()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();
    auto room = muc->room(u"coven@chat.shakespeare.lit"_jid);
    auto avatarWatch = room.watchAvatar();

    auto task = room.requestRoomInfo();
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='coven@chat.shakespeare.lit' type='result'><query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text' name='A Dark Cave'/>"
                "<feature var='http://jabber.org/protocol/muc'/>"
                "<feature var='muc_membersonly'/>"
                "<feature var='vcard-temp'/>"
                "<x xmlns='jabber:x:data' type='result'>"
                "<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roominfo</value></field>"
                "<field var='muc#roominfo_avatarhash' type='text-multi'><value>a9993e364706816aba3e25717850c26c9cd0d89d</value></field>"
                "</x></query></iq>"_s);
    expectFutureVariant<Success>(task);
    QCOMPARE(room.name().value(), u"A Dark Cave"_s);
    QVERIFY(room.isMembersOnly().value());
    QCOMPARE(room.state().value(), Muc::RoomState::NotJoined);

    // the avatar is retrieved without joining, too
    static const QRegularExpression idRegex(uR"(id=["']([^"']+)["'])"_s);
    const auto request = test.takePacket();
    QVERIFY(request.contains(u"vcard-temp"_s));
    test.inject(u"<iq id='"_s + idRegex.match(request).captured(1) + u"' from='coven@chat.shakespeare.lit' type='result'>"
                                                                     "<vCard xmlns='vcard-temp'><PHOTO><TYPE>image/png</TYPE><BINVAL>YWJj</BINVAL></PHOTO></vCard></iq>"_s);
    QVERIFY(avatarWatch.avatar().value());

    // not a room
    task = room.requestRoomInfo();
    test.ignore();
    test.inject(u"<iq id='qx1' from='coven@chat.shakespeare.lit' type='result'><query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='client' type='pc'/></query></iq>"_s);
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<Muc::Error>(), Muc::Error::RoomNotFound);
    QCOMPARE(room.name().value(), u"A Dark Cave"_s);
    test.expectNoPacket();
}

void tst_QXmppMuc::roomRevivesInactive()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto room = joinedRoom(test, muc);

    // Leave — room becomes inactive.
    simulateLeave(test, room, u"coven@chat.shakespeare.lit"_s, u"thirdwitch"_s);

    // While the handle is still alive, room() returns a handle to the same data.
    auto found = muc->room(u"coven@chat.shakespeare.lit"_jid);
    QCOMPARE(found.jid(), u"coven@chat.shakespeare.lit"_jid);
    QCOMPARE(found.nickname().value(), u"thirdwitch"_s);  // cached last known nick
}

void tst_QXmppMuc::inactiveRoomsPruned()
{
    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    // Join and leave 40 rooms without holding any handles.
    for (int i = 0; i < 40; ++i) {
        auto jid = Jid::fromString(u"room%1@chat.shakespeare.lit"_s.arg(i)).value();
        auto room = joinedRoom(test, muc, jid, u"nick"_s);
        simulateLeave(test, room, jid, u"nick"_s);
    }
    // room handles from the loop went out of scope → weak_ptrs expired.
    // After pruning at threshold 32, all expired entries should be cleaned up.
    QVERIFY(muc->d->inactiveRooms.size() <= 32);
}

void tst_QXmppMuc::createRoomOccupantId_data()
{
    QTest::addColumn<bool>("supported");
    QTest::addColumn<QString>("occupantId");

    QTest::newRow("supported") << true << u"self-id"_s;
    QTest::newRow("unsupported") << false << QString();
}

void tst_QXmppMuc::createRoomOccupantId()
{
    QFETCH(bool, supported);
    QFETCH(QString, occupantId);

    TestClient test(true);
    test.configuration().setJid(u"hag66@shakespeare.lit/pda"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *muc = test.addNewExtension<MucManager>();

    auto createTask = muc->createRoom(u"chat.shakespeare.lit"_jid, u"thirdwitch"_s, u"newroom"_s);
    test.ignore();  // presence
    QXmppPresence selfPresence;
    parsePacket(selfPresence,
                "<presence from='newroom@chat.shakespeare.lit/thirdwitch'>"
                "<occupant-id xmlns='urn:xmpp:occupant-id:0' id='self-id'/>"
                "<x xmlns='http://jabber.org/protocol/muc#user'>"
                "<item affiliation='owner' role='moderator'/>"
                "<status code='201'/>"
                "<status code='110'/>"
                "</x>"
                "</presence>");
    test.injectPresence(selfPresence);
    test.ignore();  // config form IQ get
    test.inject(roomConfigResultXml());
    auto room = expectFutureVariant<Muc::Room>(createTask);

    auto task = room.setRoomConfig(Muc::RoomConfig {});
    test.ignore();  // config submission
    test.inject(u"<iq id='qx1' type='result'/>"_s);

    // the room is joined once it is known whether the occupant ID is valid
    QVERIFY(!task.isFinished());
    QVERIFY(!room.joined().value());
    QCOMPARE(room.self()->occupantId(), u"self-id"_s);

    auto id = test.expectPacketRandomOrder(roomInfoRequest(u"newroom@chat.shakespeare.lit"_s));
    test.inject(u"<iq id='" + id + u"' from='newroom@chat.shakespeare.lit' type='result'>"
                                   "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                   "<identity category='conference' type='text'/>"
                                   "<feature var='http://jabber.org/protocol/muc'/>" +
                (supported ? u"<feature var='urn:xmpp:occupant-id:0'/>"_s : QString()) +
                u"</query></iq>");
    expectFutureVariant<QXmpp::Success>(task);
    QVERIFY(room.joined().value());
    QCOMPARE(room.self()->occupantId(), occupantId);
}

QTEST_MAIN(tst_QXmppMuc)
#include "Muc.moc"
