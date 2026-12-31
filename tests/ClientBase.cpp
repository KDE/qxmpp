// SPDX-FileCopyrightText: 2019 Linus Jahn <lnj@kaidan.im>
// SPDX-FileCopyrightText: 2019 Melvin Keskin <melvo@olomono.de>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

// Combined test binary for the client and the managers it always sets up.
// Merging the client, service discovery and roster tests into one translation
// unit parses the shared Qt/QXmpp headers once instead of once per file. Each
// original test keeps its own namespace; main() runs them in turn.

#include "QXmppAsync_p.h"
#include "QXmppBitsOfBinaryContentId.h"
#include "QXmppBitsOfBinaryIq.h"
#include "QXmppClient.h"
#include "QXmppClient_p.h"
#include "QXmppColorGeneration.h"
#include "QXmppConfiguration.h"
#include "QXmppContactAddresses.h"
#include "QXmppCredentials.h"
#include "QXmppDataForm.h"
#include "QXmppDiscoveryIq.h"
#include "QXmppDiscoveryIq_p.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppDiscoveryManager_p.h"
#include "QXmppE2eeExtension.h"
#include "QXmppE2eeProvider.h"
#include "QXmppEncryptedFileSource.h"
#include "QXmppEntityCapsStorage.h"
#include "QXmppFallback.h"
#include "QXmppFileMetadata.h"
#include "QXmppFileSharingManager.h"
#include "QXmppHooks.h"
#include "QXmppHttpFileSource.h"
#include "QXmppIqHandling.h"
#include "QXmppIqStanza.h"
#include "QXmppLogger.h"
#include "QXmppMessage.h"
#include "QXmppMessageContext.h"
#include "QXmppMessageHandler.h"
#include "QXmppMessageReceiptManager.h"
#include "QXmppMessageRetraction.h"
#include "QXmppMessages.h"
#include "QXmppMovedManager.h"
#include "QXmppNetworkMonitor.h"
#include "QXmppOutgoingClient.h"
#include "QXmppOutgoingClient_p.h"
#include "QXmppPresence.h"
#include "QXmppPromise.h"
#include "QXmppPubSubManager.h"
#include "QXmppRegisterIq.h"
#include "QXmppRosterIq.h"
#include "QXmppRosterManager.h"
#include "QXmppRosterMemoryStorage.h"
#include "QXmppRosterStorage.h"
#include "QXmppSasl2UserAgent.h"
#include "QXmppSaslManager_p.h"
#include "QXmppSasl_p.h"
#include "QXmppSendStanzaParams.h"
#include "QXmppStreamFeatures.h"
#include "QXmppTask.h"
#include "QXmppThumbnail.h"
#include "QXmppTrustMessageElement.h"
#include "QXmppVCardManager.h"
#include "QXmppVersionIq.h"
#include "QXmppVersionManager.h"
#include "QXmppXmlElement.h"
#include "QXmppXmlRegistry.h"

#include "Algorithms.h"
#include "StringLiterals.h"
#include "TestClient.h"
#include "util.h"

#include <chrono>

#include <QCoreApplication>
#include <QDnsLookup>
#include <QMimeDatabase>
#include <QNetworkProxy>
#include <QObject>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QSslCertificate>
#include <QSslKey>
#include <QSslSocket>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTextStream>

namespace Client {

using namespace QXmpp::Private;

class tst_QXmppClient : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void testSendMessage();
    Q_SLOT void testIndexOfExtension();
    Q_SLOT void testExtensionInOtherClient();
    Q_SLOT void testE2eeExtension();
    Q_SLOT void testTaskDirect();
    Q_SLOT void testTaskStore();
    Q_SLOT void testTaskOptionalNullopt();
    Q_SLOT void testTaskThenChainSuspended();
    Q_SLOT void testPromiseMoveAssignment();
    Q_SLOT void testPromiseMoveAssignmentReleasesPrevious();
    Q_SLOT void testPromiseCopyAssignment();
    Q_SLOT void testChainIq();
    Q_SLOT void malformedAddresses();
    Q_SLOT void iqResponseFromWrongSender();
    Q_SLOT void colorGeneration();
#if QT_GUI_LIB
    Q_SLOT void colorGenerationQColor();
#endif

    // outgoing client
    Q_SLOT void chooseResource();
    Q_SLOT void csiManager();
    Q_SLOT void sasl2FastFallbackKeepsListener();
    Q_SLOT void sasl2ResumptionIgnoresStreamFeatures();

    Q_SLOT void credentialsSerialization();
    Q_SLOT void reconnectionDelays();
    Q_SLOT void keepAliveTimeoutKeepsResumption();
    Q_SLOT void failedResumption();
    Q_SLOT void resumptionWindow();
    Q_SLOT void reconnectionDelayWhileResumable();
    Q_SLOT void networkUnavailableClosesConnection();
    Q_SLOT void reconnectionDeferredWhileNetworkUnavailable();
    Q_SLOT void reconnectNow();
    Q_SLOT void checkConnection();
    Q_SLOT void pingOnlyWhenIdle();
    Q_SLOT void lowDelaySocket();
    Q_SLOT void reconnectAfterTemporaryStreamError();
    Q_SLOT void reconnectAfterServerClosedStream();
    Q_SLOT void noReconnectAfterPermanentStreamError();
    Q_SLOT void noReconnectAfterOwnDisconnect();
    Q_SLOT void disconnectDuringServerLookup();
    Q_SLOT void stateChangedOnlyOnChange();
    Q_SLOT void keepAliveTimeoutBackoff();
    Q_SLOT void noRetryAfterTlsFailure();
    Q_SLOT void networkLossEndsSession_data();
    Q_SLOT void networkLossEndsSession();
    Q_SLOT void sessionHooks();
};

void tst_QXmppClient::testSendMessage()
{
    auto client = std::make_unique<QXmppClient>();

    QXmppLogger logger;
    logger.setLoggingType(QXmppLogger::SignalLogging);
    client->setLogger(&logger);

    connect(&logger, &QXmppLogger::message, this, [](QXmppLogger::MessageType type, const QString &text) {
        QCOMPARE(type, QXmppLogger::MessageType::SentMessage);

        QXmppMessage msg;
        parsePacket(msg, text.toUtf8());

        QCOMPARE(msg.from(), QString());
        QCOMPARE(msg.to(), u"support@qxmpp.org"_s);
        QCOMPARE(msg.body(), u"implement XEP-* plz"_s);
    });

    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    client->sendMessage(u"support@qxmpp.org"_s, u"implement XEP-* plz"_s);
    QT_WARNING_POP

    // see handleMessageSent()

    client->setLogger(nullptr);
}

void tst_QXmppClient::testIndexOfExtension()
{
    auto client = std::make_unique<QXmppClient>();

    for (auto *ext : client->extensions()) {
        client->removeExtension(ext);
    }

    auto rosterManager = new QXmppRosterManager(client.get());
    auto vCardManager = new QXmppVCardManager;

    client->addExtension(rosterManager);
    client->addExtension(vCardManager);

    // This extension is not in the list.
    QCOMPARE(client->indexOfExtension<QXmppVersionManager>(), -1);

    // These extensions are in the list.
    QCOMPARE(client->indexOfExtension<QXmppRosterManager>(), 0);
    QCOMPARE(client->indexOfExtension<QXmppVCardManager>(), 1);
}

void tst_QXmppClient::testExtensionInOtherClient()
{
    QXmppClient client(QXmppClient::NoExtensions);
    QXmppClient otherClient(QXmppClient::NoExtensions);

    auto *extension = client.addNewExtension<QXmppVersionManager>();

    QTest::ignoreMessage(QtWarningMsg, "Cannot add extension, it has already been added to another client");
    QVERIFY(!otherClient.addExtension(extension));
    QCOMPARE(extension->parent(), &client);
    QVERIFY(client.extensions().contains(extension));
    QVERIFY(otherClient.extensions().isEmpty());
}

class EncryptionExtension : public QXmppE2eeExtension
{
public:
    bool messageCalled = false;
    bool iqCalled = false;
    QStringList iqs;

    QXmppTask<MessageEncryptResult> encryptMessage(QXmppMessage &&, const std::optional<QXmppSendStanzaParams> &) override
    {
        messageCalled = true;
        co_return QXmppError { "it's only a test", QXmpp::SendError::EncryptionError };
    }
    QXmppTask<MessageDecryptResult> decryptMessage(QXmppMessage &&) override
    {
        co_return QXmppError { "it's only a test", QXmpp::SendError::EncryptionError };
    }

    QXmppTask<IqEncryptResult> encryptIq(QXmppIq &&iq, const std::optional<QXmppSendStanzaParams> &) override
    {
        iqCalled = true;
        iqs << QString::fromUtf8(packetToXml(iq));
        co_return QXmppError { "it's only a test", QXmpp::SendError::EncryptionError };
    }

    QXmppTask<IqDecryptResult> decryptIq(const QDomElement &) override
    {
        co_return QXmppError { "it's only a test", QXmpp::SendError::EncryptionError };
    }

    bool isEncrypted(const QDomElement &) override { return false; };
    bool isEncrypted(const QXmppMessage &) override { return false; };
};

// tests the deprecated API
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
void tst_QXmppClient::testE2eeExtension()
{
    QXmppClient client;
    EncryptionExtension encrypter;
    client.setEncryptionExtension(&encrypter);

    auto result = client.sendSensitive(QXmppMessage("me@qxmpp.org", "somebody@qxmpp.org", "Hello"));
    QVERIFY(encrypter.messageCalled);
    QVERIFY(!encrypter.iqCalled);
    QCoreApplication::processEvents();
    expectFutureVariant<QXmppError>(result);

    encrypter.messageCalled = false;
    result = client.sendSensitive(QXmppPresence(QXmppPresence::Available));
    QVERIFY(!encrypter.messageCalled);
    QVERIFY(!encrypter.iqCalled);

    auto createRequest = []() {
        QXmppVersionIq iq;
        iq.setTo(u"component.qxmpp.org"_s);
        return iq;
    };

    client.sendSensitive(createRequest());
    QVERIFY(encrypter.iqCalled);
    encrypter.iqCalled = false;

    client.send(createRequest());
    QVERIFY(!encrypter.iqCalled);
    encrypter.iqCalled = false;

    client.sendIq(createRequest());
    QVERIFY(!encrypter.iqCalled);
    encrypter.iqCalled = false;

    client.sendSensitiveIq(createRequest());
    QVERIFY(encrypter.iqCalled);
    encrypter.iqCalled = false;
}
QT_WARNING_POP

void tst_QXmppClient::testTaskDirect()
{
    QXmppPromise<QXmppIq> p;
    QXmppRegisterIq iq;
    iq.setUsername("username");

    bool thenCalled = false;
    p.task().then(this, [&thenCalled](QXmppIq &&iq) {
        thenCalled = true;
        // casting not supported
        QVERIFY(!dynamic_cast<QXmppRegisterIq *>(&iq));
    });
    p.finish(std::move(iq));

    QVERIFY(thenCalled);
}

static QXmppTask<QXmppIq> generateRegisterIq()
{
    QXmppPromise<QXmppIq> p;
    QXmppRegisterIq iq;
    iq.setFrom("juliet");
    iq.setUsername("username");
    auto task = p.task();
    p.finish(std::move(iq));
    return task;
}

void tst_QXmppClient::testTaskStore()
{
    auto task = generateRegisterIq();

    bool thenCalled = false;
    task.then(this, [&thenCalled](QXmppIq &&iq) {
        thenCalled = true;

        QCOMPARE(iq.from(), u"juliet"_s);
        // casting not supported
        QVERIFY(!dynamic_cast<QXmppRegisterIq *>(&iq));
    });
    QVERIFY(thenCalled);

    QXmppPromise<QXmppIq> p;
    QXmppRegisterIq iq;
    iq.setUsername("username");
    p.finish(std::move(iq));

    QVERIFY(p.task().hasResult());
    QVERIFY(p.task().isFinished());

    thenCalled = false;
    p.task().then(this, [&thenCalled](QXmppIq &&iq) {
        thenCalled = true;
        // casting not supported
        QVERIFY(!dynamic_cast<QXmppRegisterIq *>(&iq));
    });
    QVERIFY(thenCalled);

    QVERIFY(p.task().isFinished());
    QVERIFY(!p.task().hasResult());
}

void tst_QXmppClient::testTaskOptionalNullopt()
{
    // Regression test: finishing a promise whose T is std::optional<X>
    // with std::nullopt must produce an engaged result holding an empty
    // inner optional, not disengage the internal storage. takeResult()
    // previously dereferenced an empty optional and crashed.
    QXmppPromise<std::optional<int>> p;
    auto task = p.task();
    p.finish(std::nullopt);

    QVERIFY(task.isFinished());
    QVERIFY(task.hasResult());
    QVERIFY(!task.takeResult().has_value());
}

void tst_QXmppClient::testTaskThenChainSuspended()
{
    // Regression test: QXmppTask::then() with a non-void-returning continuation
    // must co_return the continuation's value, so the chained task carries it
    // through. This also exercises the suspension path: the source task is not
    // yet finished when then() is called, so the then() coroutine actually
    // suspends and is resumed later by promise.finish().
    QXmppPromise<int> sourcePromise;
    auto sourceTask = sourcePromise.task();

    auto chainedTask = sourceTask.then(this, [](int &&value) -> QString {
        return QString::number(value * 2);
    });

    // The source has not been finished yet, so the chained task must still be
    // suspended on the inner co_await.
    QVERIFY(!chainedTask.isFinished());

    sourcePromise.finish(21);

    // After finishing the source, then() resumes, runs the continuation and
    // co_returns its result into the chained task.
    QVERIFY(chainedTask.isFinished());
    QVERIFY(chainedTask.hasResult());
    QCOMPARE(chainedTask.takeResult(), u"42"_s);
}

// containers move them instead of copying them
static_assert(std::is_nothrow_move_constructible_v<QXmppPromise<int>>);
static_assert(std::is_nothrow_move_assignable_v<QXmppPromise<int>>);
static_assert(std::is_nothrow_move_constructible_v<QXmppTask<int>>);

void tst_QXmppClient::testPromiseMoveAssignment()
{
    QXmppPromise<int> promise;
    std::optional<QXmppTask<int>> oldTask = promise.task();

    QXmppPromise<int> newPromise;
    auto task = newPromise.task();
    promise = std::move(newPromise);

    // the task of the previous promise must not detach the promise from its new task
    oldTask.reset();
    promise.finish(42);
    QVERIFY(task.isFinished());
    QCOMPARE(task.takeResult(), 42);
}

static QXmppTask<void> awaitTask(QXmppTask<int> task, bool &destroyed)
{
    auto guard = qScopeGuard([&] { destroyed = true; });
    co_await task;
}

void tst_QXmppClient::testPromiseMoveAssignmentReleasesPrevious()
{
    // the previous state is released right away, e.g. a waiting coroutine is cancelled
    bool destroyed = false;
    QXmppPromise<int> promise;
    auto coroutineTask = awaitTask(promise.task(), destroyed);
    QVERIFY(!destroyed);

    QXmppPromise<int> newPromise;
    promise = std::move(newPromise);
    QVERIFY(destroyed);
    QVERIFY(!coroutineTask.isFinished());
}

void tst_QXmppClient::testPromiseCopyAssignment()
{
    QXmppPromise<int> promise;
    std::optional<QXmppTask<int>> oldTask = promise.task();

    QXmppPromise<int> newPromise;
    auto task = newPromise.task();
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    promise = newPromise;
    QT_WARNING_POP

    // the task of the previous promise is detached from it
    oldTask.reset();
    promise.finish(42);
    QVERIFY(task.isFinished());
    QCOMPARE(task.takeResult(), 42);
}

using RosterResult = std::variant<QXmppRosterIq, QXmppError>;

static QXmppTask<RosterResult> parseIqResult(QXmppTask<QXmppClient::IqResult> &&sendTask, QObject *context)
{
    co_return parseIq<QXmppRosterIq>(co_await sendTask);
}

void tst_QXmppClient::testChainIq()
{
    QXmppPromise<QXmppClient::IqResult> iqP;
    auto task = iqP.task();

    auto parsingTask = parseIqResult(std::move(task), this);

    QVERIFY(!parsingTask.isFinished());

    iqP.finish(xmlToDom(
        "<iq id='qx1' from='user@example.org' type='result'>"
        "<query xmlns='jabber:iq:roster'>"
        "<item jid='romeo@example.org'/>"
        "<item jid='juliet@example.org'/>"
        "</query>"
        "</iq>"));

    QVERIFY(parsingTask.isFinished());
    auto result = parsingTask.result();
    QVERIFY(std::holds_alternative<QXmppRosterIq>(result));
    QCOMPARE(std::get<QXmppRosterIq>(result).items().size(), 2);
}

void tst_QXmppClient::malformedAddresses()
{
    TestClient client;
    QXmppVersionIq request;
    request.setTo(u"romeo@example.org/garden"_s);
    auto task = client.sendIq(std::move(request));
    client.expect(u"<iq id='qx1' to='romeo@example.org/garden' type='get'><query xmlns='jabber:iq:version'/></iq>"_s);

    // stanzas with malformed addresses are ignored
    client.injectFromNetwork(u"<iq xmlns='jabber:client' id='qx1' from='romeo@exa mple.org/garden' type='result'/>"_s);
    QVERIFY(!task.isFinished());
    client.injectFromNetwork(u"<iq xmlns='jabber:client' id='qx1' from='romeo@example.org/garden' to='juliet@' type='result'/>"_s);
    QVERIFY(!task.isFinished());

    // the sender is compared as JID
    client.injectFromNetwork(u"<iq xmlns='jabber:client' id='qx1' from='Romeo@Example.org/garden' type='result'/>"_s);
    QVERIFY(task.isFinished());
}

void tst_QXmppClient::iqResponseFromWrongSender()
{
    TestClient client;
    QSignalSpy iqReceivedSpy(&client, &QXmppClient::iqReceived);
    QXmppVersionIq request;
    request.setTo(u"romeo@example.org/garden"_s);
    auto task = client.sendIq(std::move(request));
    client.expect(u"<iq id='qx1' to='romeo@example.org/garden' type='get'><query xmlns='jabber:iq:version'/></iq>"_s);

    // dropped, also not processed like an unrequested IQ
    client.injectFromNetwork(u"<iq xmlns='jabber:client' id='qx1' from='mallory@example.org/res' type='result'><query xmlns='jabber:iq:version'><name>Fake</name></query></iq>"_s);
    QVERIFY(!task.isFinished());
    QCOMPARE(iqReceivedSpy.size(), 0);

    client.injectFromNetwork(u"<iq xmlns='jabber:client' id='qx1' from='romeo@example.org/garden' type='result'/>"_s);
    QVERIFY(task.isFinished());
}

void tst_QXmppClient::colorGeneration()
{
    QCOMPARE(QString::number(generateColorAngle(u"Romeo")), u"327.255");

    auto rgb = QXmppColorGeneration::generateRgb(u"Romeo");
    QCOMPARE(rgb.red, quint8(0.865 * 255));
    QCOMPARE(rgb.green, 0);
    QCOMPARE(rgb.blue, quint8(0.686 * 255));

    // the same hue with a custom saturation and lightness
    QCOMPARE(QXmppColorGeneration::generateRgb(u"Romeo", 100.0, 50.0).red, rgb.red);
    auto muted = QXmppColorGeneration::generateRgb(u"Romeo", 60.0, 40.0);
    QVERIFY(muted.red > muted.blue);
    QVERIFY(muted.blue > muted.green);
    QVERIFY(muted.red < rgb.red);
    auto grey = QXmppColorGeneration::generateRgb(u"Romeo", 0.0, 50.0);
    QCOMPARE(grey.red, grey.green);
    QCOMPARE(grey.green, grey.blue);
}

#if QT_GUI_LIB
void tst_QXmppClient::colorGenerationQColor()
{
    auto color = QXmppColorGeneration::generateColor(u"Romeo");
    QCOMPARE(color.red(), quint8(0.865 * 255));
}
#endif

void tst_QXmppClient::chooseResource()
{
    QXmppConfiguration config;

    // by default, a resource is generated from the default prefix "QXmpp"
    QCOMPARE(config.resource(), QString());
    QCOMPARE(config.resourcePrefix(), u"QXmpp"_s);
    auto generated = QXmpp::Private::chooseResource(config);
    QVERIFY(generated.startsWith(u"QXmpp."_s));
    QVERIFY(generated.size() > QString(u"QXmpp.").size());
    // a fresh resource is generated on each call
    QVERIFY(QXmpp::Private::chooseResource(config) != generated);

    // a custom prefix is used to generate the resource
    config.setResourcePrefix(u"phone"_s);
    QVERIFY(QXmpp::Private::chooseResource(config).startsWith(u"phone."_s));

    // an explicitly set resource takes precedence over the prefix
    config.setResource(u"laptop"_s);
    QCOMPARE(QXmpp::Private::chooseResource(config), u"laptop"_s);

    // without resource and prefix, the resource is left to the server
    config.setResource({});
    config.setResourcePrefix({});
    QCOMPARE(QXmpp::Private::chooseResource(config), QString());
}

void tst_QXmppClient::csiManager()
{
    TestClient client;
    auto &csi = client.stream()->csiManager();

    QCOMPARE(client.isActive(), true);
    QCOMPARE(csi.state(), CsiManager::Active);

    client.setActive(false);
    client.expectNoPacket();

    // enable CSI and authenticate client
    client.streamPrivate()->isAuthenticated = true;
    QXmppStreamFeatures features;
    features.setClientStateIndicationMode(QXmppStreamFeatures::Enabled);
    csi.onStreamFeatures(features);
    csi.onSessionOpened({});

    client.expect("<inactive xmlns='urn:xmpp:csi:0'/>");

    // we currently can't really test stream resumption because the socket is not actually
    // connected

    // bind2
    Bind2Request r;
    csi.onBind2Request(r, { "urn:xmpp:csi:0" });
    QCOMPARE(r.csiInactive, true);

    SessionBegin session {
        false,
        false,
        true,
    };
    csi.onSessionOpened(session);
    client.expectNoPacket();
}

// Regression test for the SASL2 + FAST listener-replacement bug.
//
// When a stored FAST token (XEP-0484) is rejected by the server, QXmppOutgoingClient retries
// SASL2 authentication with a password-based mechanism. The retry happens from inside the
// failed task's .then() continuation, which calls startSasl2Auth() recursively, which calls
// setListener<Sasl2Manager>() — installing a NEW Sasl2Manager into d->listener while the OLD
// Sasl2Manager's handleElement() call is still on the stack.
//
// Before the fix, handlePacketReceived() compared d->listener.index() before/after the call to
// decide whether to fall back to OutgoingClient as the active listener. Both old and new
// listeners were Sasl2Manager — same variant index — so the check failed to notice the
// replacement and overwrote the new Sasl2Manager with OutgoingClient. The next stanza (the
// SCRAM challenge) then landed on the wrong handler and produced
// "Unexpected element received while handling client session." A monotonic listener generation
// counter, captured before the call and re-checked after, fixes this.
void tst_QXmppClient::sasl2FastFallbackKeepsListener()
{
    TestClient client;
    auto &config = client.stream()->configuration();
    config.setUser(u"bowman"_s);
    config.setPassword(u"1234"_s);
    config.setDomain(u"example.org"_s);
    config.setDisabledSaslMechanisms({});
    // the test socket is not encrypted
    config.setStreamSecurityMode(QXmppConfiguration::TLSDisabled);
    config.setAllowInsecureAuthentication(true);
    config.setSasl2UserAgent(QXmppSasl2UserAgent {
        QUuid::fromString(u"d4565fa7-4d72-4749-b3d3-740edbf87770"_s),
        u"QXmpp"_s,
        u"HAL 9000"_s,
    });

    // Pre-populate a (stale) FAST token, as if from a previous session.
    config.credentialData().htToken = HtToken {
        SaslHtMechanism { IanaHashAlgorithm::Sha3_512, SaslHtMechanism::None },
        u"old-invalid-token"_s,
        QDateTime::fromString(u"2024-07-11T14:00:00Z"_s, Qt::ISODate),
    };

    Sasl2::StreamFeature sasl2Feature {
        { u"PLAIN"_s },
        {},
        FastFeature { { u"HT-SHA3-512-NONE"_s }, false },
        false,
    };

    // Kick off SASL2 auth. The first attempt picks the FAST HT mechanism.
    client.startSasl2Auth(sasl2Feature);

    QVERIFY(std::holds_alternative<Sasl2Manager>(client.streamPrivate()->listener));
    auto firstAuth = client.takePacket();
    QVERIFY(firstAuth.contains(u"mechanism=\"HT-SHA3-512-NONE\""_s));
    QVERIFY(firstAuth.contains(u"<fast xmlns=\"urn:xmpp:fast:0\"/>"_s));

    // Server rejects the token. This synchronously runs the failed task's .then() continuation,
    // which retries by calling startSasl2Auth() → setListener<Sasl2Manager>(). With the fix in
    // place, handlePacketReceived() must NOT overwrite the new Sasl2Manager with OutgoingClient.
    client.handlePacketReceived(xmlToDom(
        "<failure xmlns='urn:xmpp:sasl:2'>"
        "<not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>"
        "</failure>"));

    // Critical assertion: the listener is still a Sasl2Manager (the second one). Without the
    // generation-counter fix this would be QXmppOutgoingClient* and the next stanza would be
    // rejected as "Unexpected element received while handling client session."
    QVERIFY(std::holds_alternative<Sasl2Manager>(client.streamPrivate()->listener));

    // The retry should have sent a second <authenticate>, this time with PLAIN, no <fast/>,
    // and a fresh FAST token request.
    auto secondAuth = client.takePacket();
    QVERIFY(secondAuth.contains(u"mechanism=\"PLAIN\""_s));
    QVERIFY(!secondAuth.contains(u"<fast xmlns=\"urn:xmpp:fast:0\"/>"_s));
    QVERIFY(secondAuth.contains(u"<request-token xmlns=\"urn:xmpp:fast:0\" mechanism=\"HT-SHA3-512-NONE\"/>"_s));
    // Stale token must still be present — server may have been temporarily misconfigured.
    QVERIFY(config.credentialData().htToken.has_value());
    QCOMPARE(config.credentialData().htToken->secret, u"old-invalid-token"_s);

    // Server now accepts the password attempt and provides a fresh token. The same Sasl2Manager
    // instance handles this success element.
    client.handlePacketReceived(xmlToDom(
        "<success xmlns='urn:xmpp:sasl:2'>"
        "<authorization-identifier>bowman@example.org</authorization-identifier>"
        "<token xmlns='urn:xmpp:fast:0' token='new-valid-token' expiry='2024-08-01T14:00:00Z'/>"
        "</success>"));

    QVERIFY(client.streamPrivate()->isAuthenticated);
    QVERIFY(config.credentialData().htToken.has_value());
    QCOMPARE(config.credentialData().htToken->secret, u"new-valid-token"_s);
}

void tst_QXmppClient::sasl2ResumptionIgnoresStreamFeatures()
{
    TestClient client;
    auto &config = client.stream()->configuration();
    config.setUser(u"bowman"_s);
    config.setPassword(u"1234"_s);
    config.setDomain(u"example.org"_s);
    config.setDisabledSaslMechanisms({});
    // the test socket is not encrypted
    config.setStreamSecurityMode(QXmppConfiguration::TLSDisabled);
    config.setAllowInsecureAuthentication(true);

    // previous session, then a new connection
    auto &sm = client.stream()->c2sStreamManager();
    sm.requestEnable();
    client.expect(u"<enable xmlns=\"urn:xmpp:sm:3\" resume=\"true\"/>"_s);
    QCOMPARE(sm.handleElement(xmlToDom("<enabled xmlns='urn:xmpp:sm:3' id='sm-1' resume='true'/>")), Finished);
    sm.onStreamStart();

    client.startSasl2Auth(Sasl2::StreamFeature { { u"PLAIN"_s }, {}, {}, true });
    QVERIFY(client.takePacket().contains(u"<resume xmlns=\"urn:xmpp:sm:3\""_s));

    QSignalSpy connectedSpy(&client, &QXmppClient::connected);
    client.handlePacketReceived(xmlToDom(
        "<success xmlns='urn:xmpp:sasl:2'>"
        "<authorization-identifier>bowman@example.org/HAL</authorization-identifier>"
        "<resumed xmlns='urn:xmpp:sm:3' h='0' previd='sm-1'/>"
        "</success>"));
    QCOMPARE(connectedSpy.size(), 1);
    QCOMPARE(client.streamManagementState(), QXmppClient::ResumedStream);

    // servers may still send stream features, the session must not be opened again
    client.handlePacketReceived(xmlToDom("<stream:features xmlns:stream='http://etherx.jabber.org/streams'/>"));
    QCOMPARE(connectedSpy.size(), 1);
    QCOMPARE(client.streamManagementState(), QXmppClient::ResumedStream);
}

void tst_QXmppClient::credentialsSerialization()
{
    QByteArray xml =
        "<credentials xmlns=\"org.qxmpp.credentials\">"
        "<ht-token mechanism=\"HT-SHA3-384-UNIQ\" secret=\"t0k3n1234\" expiry=\"2024-09-21T18:00:00Z\"/>"
        "</credentials>";
    QXmlStreamReader r(xml);
    r.readNextStartElement();
    auto credentials = unwrap(QXmppCredentials::fromXml(r));

    QString output;
    QXmlStreamWriter w(&output);
    credentials.toXml(w);
    QCOMPARE(output, xml);
}

void tst_QXmppClient::reconnectionDelays()
{
    using namespace std::chrono_literals;

    QCOMPARE(reconnectionDelay(0, false), 10s);
    QCOMPARE(reconnectionDelay(1, false), 10s);
    QCOMPARE(reconnectionDelay(2, false), 15s);
    QCOMPARE(reconnectionDelay(3, false), 30s);
    QCOMPARE(reconnectionDelay(4, false), 60s);
    QCOMPARE(reconnectionDelay(100, false), 60s);

    QCOMPARE(reconnectionDelay(0, true), 2s);
    QCOMPARE(reconnectionDelay(1, true), 5s);
    QCOMPARE(reconnectionDelay(2, true), 10s);
    QCOMPARE(reconnectionDelay(3, true), 15s);
    QCOMPARE(reconnectionDelay(4, true), 30s);
    QCOMPARE(reconnectionDelay(100, true), 30s);
}

void tst_QXmppClient::keepAliveTimeoutKeepsResumption()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    auto *stream = client.stream();
    stream->xmppSocket().connectToHost({ ServerAddress::Tcp, u"127.0.0.1"_s, server.serverPort() });

    QVERIFY(server.waitForNewConnection(5000));
    auto *serverSocket = server.nextPendingConnection();
    QVERIFY(serverSocket);
    QTRY_VERIFY(stream->xmppSocket().isConnected());

    // stream header
    QTRY_VERIFY(serverSocket->bytesAvailable() > 0);
    serverSocket->readAll();

    std::optional<SessionEnd> sessionEnd;
    connect(stream, &QXmppOutgoingClient::disconnected, this, [&](const SessionEnd &end) {
        sessionEnd = end;
    });
    QSignalSpy errorSpy(&client, &QXmppClient::errorOccurred);

    client.setStreamResumable(true);
    client.simulateKeepAliveTimeout();

    QCOMPARE(errorSpy.size(), 1);
    QVERIFY(errorSpy.constFirst().constFirst().value<QXmppError>().holdsType<QXmpp::TimeoutError>());

    // the socket is closed without ending the stream, so the server keeps the session
    QVERIFY(!stream->xmppSocket().isConnected());
    QTRY_COMPARE(serverSocket->state(), QAbstractSocket::UnconnectedState);
    QVERIFY(!serverSocket->readAll().contains("</stream:stream>"));

    // and the client can still resume it
    QVERIFY(sessionEnd);
    QVERIFY(sessionEnd->smCanResume);
    QVERIFY(stream->c2sStreamManager().canResume());
}

static void enableStreamManagement(TestClient &client, const char *enabledXml)
{
    auto &sm = client.stream()->c2sStreamManager();
    sm.requestEnable();
    client.expect(u"<enable xmlns=\"urn:xmpp:sm:3\" resume=\"true\"/>"_s);
    QCOMPARE(sm.handleElement(xmlToDom(enabledXml)), Finished);
}

void tst_QXmppClient::failedResumption()
{
    using namespace std::chrono_literals;

    TestClient client;
    auto &sm = client.stream()->c2sStreamManager();
    enableStreamManagement(client, "<enabled xmlns='urn:xmpp:sm:3' id='sm-1' resume='true'/>");
    QVERIFY(sm.canResume());

    sm.requestResume();
    client.expect(u"<resume xmlns=\"urn:xmpp:sm:3\" h=\"0\" previd=\"sm-1\"/>"_s);
    QCOMPARE(sm.handleElement(xmlToDom("<failed xmlns='urn:xmpp:sm:3'/>")), Finished);

    // the session is gone on the server
    QVERIFY(!sm.canResume());
    QVERIFY(!sm.hasResumeAddress());
    QCOMPARE(sm.resumptionTimeRemaining(), 0ms);
}

void tst_QXmppClient::resumptionWindow()
{
    using namespace std::chrono_literals;

    TestClient client;
    auto &sm = client.stream()->c2sStreamManager();
    QCOMPARE(sm.resumptionTimeRemaining(), 0ms);

    // no resumption
    enableStreamManagement(client, "<enabled xmlns='urn:xmpp:sm:3' id='sm-1'/>");
    QCOMPARE(sm.resumptionTimeRemaining(), 0ms);

    // no max announced
    enableStreamManagement(client, "<enabled xmlns='urn:xmpp:sm:3' id='sm-2' resume='true'/>");
    QVERIFY(sm.resumptionTimeRemaining() > 290s);
    QVERIFY(sm.resumptionTimeRemaining() <= 300s);

    // announced max
    enableStreamManagement(client, "<enabled xmlns='urn:xmpp:sm:3' id='sm-3' resume='true' max='1'/>");
    QVERIFY(sm.resumptionTimeRemaining() > 0ms);
    QVERIFY(sm.resumptionTimeRemaining() <= 1s);

    // received data restarts the window
    QTest::qWait(500);
    QVERIFY(sm.resumptionTimeRemaining() < 600ms);
    client.streamPrivate()->listener = client.stream();
    client.handlePacketReceived(xmlToDom("<presence xmlns='jabber:client' from='juliet@capulet.lit/balcony'/>"));
    QVERIFY(sm.resumptionTimeRemaining() > 900ms);

    // window runs out
    QTRY_COMPARE(sm.resumptionTimeRemaining(), 0ms);
}

void tst_QXmppClient::reconnectionDelayWhileResumable()
{
    using namespace std::chrono_literals;

    // ±20 % jitter
    auto inRange = [](std::chrono::milliseconds delay, std::chrono::milliseconds expected) {
        return delay >= expected * 0.8 && delay <= expected * 1.2;
    };

    TestClient client;
    client.simulateSocketError();
    QVERIFY(inRange(client.reconnectionInterval(), 10s));

    TestClient resumableClient;
    enableStreamManagement(resumableClient, "<enabled xmlns='urn:xmpp:sm:3' id='sm-1' resume='true'/>");
    resumableClient.simulateSocketError();
    QVERIFY(inRange(resumableClient.reconnectionInterval(), 2s));
    resumableClient.simulateSocketError();
    QVERIFY(inRange(resumableClient.reconnectionInterval(), 5s));
}

// Lets the client connect to a local TCP server (no XMPP server behind it).
static void useLocalServer(TestClient &client, const QTcpServer &server)
{
    client.configuration().setHost(u"127.0.0.1"_s);
    client.configuration().setPort(server.serverPort());
    client.configuration().setStreamSecurityMode(QXmppConfiguration::TLSDisabled);
}

// Accepts the client's connection and reads the stream header.
static QTcpSocket *acceptConnection(QTcpServer &server)
{
    if (!QTest::qWaitFor([&] { return server.hasPendingConnections(); })) {
        return nullptr;
    }
    auto *socket = server.nextPendingConnection();
    if (!QTest::qWaitFor([&] { return socket->bytesAvailable() > 0; })) {
        return nullptr;
    }
    socket->readAll();
    return socket;
}

void tst_QXmppClient::networkUnavailableClosesConnection()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    useLocalServer(client, server);
    client.stream()->connectToHost();
    auto *serverSocket = acceptConnection(server);
    QVERIFY(serverSocket);
    QTRY_VERIFY(client.stream()->xmppSocket().isConnected());

    QSignalSpy disconnectedSpy(&client, &QXmppClient::disconnected);
    QSignalSpy errorSpy(&client, &QXmppClient::errorOccurred);

    client.setStreamResumable(true);
    client.setNetworkAvailable(false);
    QVERIFY(!client.isNetworkAvailable());

    // the connection is closed without ending the stream and without reporting an error
    QCOMPARE(client.state(), QXmppClient::DisconnectedState);
    QCOMPARE(disconnectedSpy.size(), 1);
    QCOMPARE(errorSpy.size(), 0);
    QVERIFY(client.stream()->c2sStreamManager().canResume());
    QTRY_COMPARE(serverSocket->state(), QAbstractSocket::UnconnectedState);
    QVERIFY(!serverSocket->readAll().contains("</stream:stream>"));

    // no reconnection attempts without network
    QVERIFY(!client.isReconnectionScheduled());
    QVERIFY(!server.hasPendingConnections());

    // reconnect as soon as the network is back
    client.setNetworkAvailable(true);
    QCOMPARE(client.state(), QXmppClient::ConnectingState);
    QVERIFY(acceptConnection(server));
}

void tst_QXmppClient::reconnectionDeferredWhileNetworkUnavailable()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    useLocalServer(client, server);
    client.setNetworkAvailable(false);

    // a connection error does not schedule a reconnection without network
    client.simulateSocketError();
    QVERIFY(!client.isReconnectionScheduled());
    QCOMPARE(client.state(), QXmppClient::DisconnectedState);

    // but it is done immediately once the network is back
    client.setNetworkAvailable(true);
    QCOMPARE(client.state(), QXmppClient::ConnectingState);
    QVERIFY(acceptConnection(server));

    // an explicit disconnect cancels the deferred reconnection
    client.disconnectFromServer();
    QTRY_COMPARE(client.state(), QXmppClient::DisconnectedState);
    client.setNetworkAvailable(false);
    client.simulateSocketError();
    client.disconnectFromServer();
    client.setNetworkAvailable(true);
    QCOMPARE(client.state(), QXmppClient::DisconnectedState);
}

void tst_QXmppClient::reconnectNow()
{
    using namespace std::chrono_literals;

    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    useLocalServer(client, server);

    // nothing to do if no reconnection is pending
    client.reconnectNow();
    QCOMPARE(client.state(), QXmppClient::DisconnectedState);

    for (int i = 0; i < 5; i++) {
        client.simulateSocketError();
    }
    QVERIFY(client.reconnectionInterval() > 40s);

    client.reconnectNow();
    QVERIFY(!client.isReconnectionScheduled());
    QCOMPARE(client.state(), QXmppClient::ConnectingState);
    QVERIFY(acceptConnection(server));

    // the backoff starts from the beginning
    client.simulateSocketError();
    QVERIFY(client.reconnectionInterval() <= 12s);

    // an explicit connect cancels a pending reconnection
    TestClient otherClient;
    useLocalServer(otherClient, server);
    otherClient.simulateSocketError();
    QVERIFY(otherClient.isReconnectionScheduled());
    otherClient.connectToServer(otherClient.configuration());
    QVERIFY(!otherClient.isReconnectionScheduled());
}

void tst_QXmppClient::checkConnection()
{
    using namespace std::chrono_literals;

    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    useLocalServer(client, server);
    client.stream()->connectToHost();
    auto *serverSocket = acceptConnection(server);
    QVERIFY(serverSocket);
    QTRY_VERIFY(client.stream()->xmppSocket().isConnected());
    client.streamPrivate()->sessionStarted = true;
    client.setStreamResumable(true);

    // a pending regular ping (20 s timeout by default) is not repeated, but times out sooner
    client.sendRegularPing();
    QCOMPARE(client.pingTimeout(), 20s);
    client.checkConnection();
    QCOMPARE(client.pingTimeout(), 5s);
    QTRY_VERIFY(serverSocket->bytesAvailable() > 0);
    QCOMPARE(serverSocket->readAll(), QByteArray("<r xmlns=\"urn:xmpp:sm:3\"/>"));

    // a response (any data) ends the ping
    client.handlePacketReceived(xmlToDom("<a xmlns='urn:xmpp:sm:3' h='0'/>"));
    QCOMPARE(client.pingTimeout(), 0ms);

    // an even shorter configured timeout is kept; a second check does not send another ping
    client.configuration().setKeepAliveTimeout(1);
    client.checkConnection();
    QCOMPARE(client.pingTimeout(), 1s);
    client.checkConnection();
    QTRY_VERIFY(serverSocket->bytesAvailable() > 0);
    QCOMPARE(serverSocket->readAll(), QByteArray("<r xmlns=\"urn:xmpp:sm:3\"/>"));

    // no response: the connection is closed for resumption and a reconnection is scheduled
    QTRY_COMPARE(serverSocket->state(), QAbstractSocket::UnconnectedState);
    QVERIFY(!serverSocket->readAll().contains("</stream:stream>"));
    QVERIFY(client.stream()->c2sStreamManager().canResume());
    QVERIFY(client.isReconnectionScheduled());
}

void tst_QXmppClient::lowDelaySocket()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    useLocalServer(client, server);
    client.stream()->connectToHost();
    QVERIFY(acceptConnection(server));
    QTRY_VERIFY(client.stream()->xmppSocket().isConnected());

    auto *socket = client.stream()->xmppSocket().internalSocket();
    // FreeBSD reports the raw flag bit instead of 1
    QVERIFY(socket->socketOption(QAbstractSocket::LowDelayOption).toInt() != 0);
}

void tst_QXmppClient::pingOnlyWhenIdle()
{
    using namespace std::chrono_literals;

    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    useLocalServer(client, server);
    client.stream()->connectToHost();
    auto *serverSocket = acceptConnection(server);
    QVERIFY(serverSocket);
    QTRY_VERIFY(client.stream()->xmppSocket().isConnected());
    client.streamPrivate()->sessionStarted = true;
    client.configuration().setKeepAliveInterval(1);

    // data was received recently: no ping, the check is postponed by the rest of the interval
    client.handlePacketReceived(xmlToDom("<a xmlns='urn:xmpp:sm:3' h='0'/>"));
    client.expirePingTimer();
    QCOMPARE(client.pingTimeout(), 0ms);
    QVERIFY(client.nextPingCheck() > 0ms);
    QVERIFY(client.nextPingCheck() <= 1s);

    // idle for a whole interval: a ping is sent
    QTRY_VERIFY(client.pingTimeout() > 0ms);
    QCOMPARE(client.pingTimeout(), 20s);
    QCOMPARE(client.nextPingCheck(), 1s);
    QTRY_VERIFY(serverSocket->bytesAvailable() > 0);

    // a pending ping from checkConnection() keeps its shorter timeout
    client.checkConnection();
    QCOMPARE(client.pingTimeout(), 5s);
    client.expirePingTimer();
    QCOMPARE(client.pingTimeout(), 5s);
}

// Connects the client to a local server that opens the stream, and returns the server's socket.
static QTcpSocket *openStream(TestClient &client, QTcpServer &server)
{
    useLocalServer(client, server);
    client.configuration().setJid(u"alice@example.org"_s);
    client.stream()->connectToHost();
    auto *serverSocket = acceptConnection(server);
    if (!serverSocket) {
        return nullptr;
    }
    serverSocket->write("<?xml version='1.0'?><stream:stream xmlns='jabber:client' "
                        "xmlns:stream='http://etherx.jabber.org/streams' from='example.org' "
                        "id='stream-1' version='1.0'>");
    if (!QTest::qWaitFor([&] { return client.stream()->xmppSocket().isStreamReceived(); })) {
        return nullptr;
    }
    client.streamPrivate()->sessionStarted = true;
    return serverSocket;
}

void tst_QXmppClient::reconnectAfterTemporaryStreamError()
{
    using namespace std::chrono_literals;

    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    auto *serverSocket = openStream(client, server);
    QVERIFY(serverSocket);
    client.setStreamResumable(true);

    serverSocket->write("<stream:error><system-shutdown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error></stream:stream>");
    QTRY_COMPARE(client.state(), QXmppClient::DisconnectedState);

    // the server ended the session, so the regular (not the resumption) backoff is used
    QVERIFY(client.isReconnectionScheduled());
    QVERIFY(!client.stream()->c2sStreamManager().canResume());
    QVERIFY(client.reconnectionInterval() >= 8s);
}

void tst_QXmppClient::reconnectAfterServerClosedStream()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    auto *serverSocket = openStream(client, server);
    QVERIFY(serverSocket);

    serverSocket->write("</stream:stream>");
    QTRY_COMPARE(client.state(), QXmppClient::DisconnectedState);
    QVERIFY(client.isReconnectionScheduled());
}

void tst_QXmppClient::noReconnectAfterPermanentStreamError()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    for (const auto *condition : { "conflict", "not-authorized", "host-unknown", "policy-violation" }) {
        TestClient client;
        auto *serverSocket = openStream(client, server);
        QVERIFY(serverSocket);

        serverSocket->write(QByteArray("<stream:error><") + condition + " xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error></stream:stream>");
        serverSocket->disconnectFromHost();
        QTRY_COMPARE(client.state(), QXmppClient::DisconnectedState);
        QVERIFY2(!client.isReconnectionScheduled(), condition);
    }
}

void tst_QXmppClient::noReconnectAfterOwnDisconnect()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    auto *serverSocket = openStream(client, server);
    QVERIFY(serverSocket);

    client.disconnectFromServer();
    serverSocket->write("</stream:stream>");
    serverSocket->disconnectFromHost();
    QTRY_COMPARE(client.state(), QXmppClient::DisconnectedState);
    QTest::qWait(50);
    QVERIFY(!client.isReconnectionScheduled());
}

void tst_QXmppClient::disconnectDuringServerLookup()
{
    QXmppClient client(QXmppClient::NoExtensions);
    QXmppConfiguration config;
    config.setJid(u"user@example.invalid"_s);
    config.setPassword(u"password"_s);

    client.connectToServer(config);
    QCOMPARE(client.state(), QXmppClient::ConnectingState);

    QSignalSpy stateChanged(&client, &QXmppClient::stateChanged);
    QSignalSpy errorOccurred(&client, &QXmppClient::errorOccurred);
    client.disconnectFromServer();
    QCOMPARE(client.state(), QXmppClient::DisconnectedState);
    QCOMPARE(stateChanged.size(), 1);

    // wait until the lookup of the client must have finished, too
    QDnsLookup lookup(QDnsLookup::SRV, u"_xmpp-client._tcp.example.invalid"_s);
    QSignalSpy lookupFinished(&lookup, &QDnsLookup::finished);
    lookup.lookup();
    QVERIFY(lookupFinished.wait(30000));
    QTest::qWait(200);

    QCOMPARE(client.state(), QXmppClient::DisconnectedState);
    QCOMPARE(stateChanged.size(), 1);
    QVERIFY(errorOccurred.isEmpty());
}

void tst_QXmppClient::stateChangedOnlyOnChange()
{
    QXmppClient client(QXmppClient::NoExtensions);
    QXmppConfiguration config;
    config.setJid(u"user@example.invalid"_s);
    config.setPassword(u"password"_s);
    config.setHost(u"127.0.0.1"_s);
    // reserved port without a server, so that the connection is refused
    config.setPort(1);
    config.setAutoReconnectionEnabled(false);

    QList<QXmppClient::State> states;
    connect(&client, &QXmppClient::stateChanged, &client, [&](auto state) { states.append(state); });

    client.connectToServer(config);
    QTRY_COMPARE(states, (QList { QXmppClient::ConnectingState, QXmppClient::DisconnectedState }));
}

void tst_QXmppClient::keepAliveTimeoutBackoff()
{
    using namespace std::chrono_literals;

    auto inRange = [](std::chrono::milliseconds delay, std::chrono::milliseconds expected) {
        return delay >= expected * 0.8 && delay <= expected * 1.2;
    };

    TestClient client;
    enableStreamManagement(client, "<enabled xmlns='urn:xmpp:sm:3' id='sm-1' resume='true'/>");

    // like other connection losses: jittered and backing off
    client.simulateKeepAliveTimeout();
    QVERIFY(inRange(client.reconnectionInterval(), 2s));
    client.simulateKeepAliveTimeout();
    QVERIFY(inRange(client.reconnectionInterval(), 5s));
}

// Self-signed certificate for example.org (valid until 2126), not trusted by the client.
// Test-only key pair generated for these tests, not a secret.
static constexpr QByteArrayView UntrustedCertificate =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBmzCCAUGgAwIBAgIUEa+5pX8B2W8gBEPghT6d5NHpgHMwCgYIKoZIzj0EAwIw\n"
    "FjEUMBIGA1UEAwwLZXhhbXBsZS5vcmcwIBcNMjYwOTI4MTYwMDQ2WhgPMjEyNjA5\n"
    "MDQxNjAwNDZaMBYxFDASBgNVBAMMC2V4YW1wbGUub3JnMFkwEwYHKoZIzj0CAQYI\n"
    "KoZIzj0DAQcDQgAEqVLKkZ0dO6UdwPBII2WW9Cg8BJyTZmY7p2k/vHqCTaV3mW5q\n"
    "UC+y2yOfTMNuDccYsMC2J9GoPJXLYzfbe+ByvqNrMGkwHQYDVR0OBBYEFP85tXLp\n"
    "DWl/pojVhrIae8CnMZ1CMB8GA1UdIwQYMBaAFP85tXLpDWl/pojVhrIae8CnMZ1C\n"
    "MA8GA1UdEwEB/wQFMAMBAf8wFgYDVR0RBA8wDYILZXhhbXBsZS5vcmcwCgYIKoZI\n"
    "zj0EAwIDSAAwRQIhAK9VxnJWJpwwHwfAcJcfx4dk5E5MI2YgZnmvPQ8fLq4IAiAE\n"
    "PCjW5cKRMutJBQ/WUB1DCXPPqnWTqjhi8TzbS9c48g==\n"
    "-----END CERTIFICATE-----\n";
static constexpr QByteArrayView UntrustedCertificateKey =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgVSDWElPwggpbyzhN\n"
    "3rKvyJZKivtQv/c1a+SXoIKIymahRANCAASpUsqRnR07pR3A8EgjZZb0KDwEnJNm\n"
    "ZjunaT+8eoJNpXeZbmpQL7LbI59Mw24NxxiwwLYn0ag8lctjN9t74HK+\n"
    "-----END PRIVATE KEY-----\n";

// Server that can upgrade its connections to TLS (STARTTLS) using UntrustedCertificate
class StarttlsServer : public QTcpServer
{
protected:
    void incomingConnection(qintptr socketDescriptor) override
    {
        auto *socket = new QSslSocket(this);
        socket->setSocketDescriptor(socketDescriptor);
        socket->setLocalCertificate(QSslCertificate(UntrustedCertificate.toByteArray()));
        socket->setPrivateKey(QSslKey(UntrustedCertificateKey.toByteArray(), QSsl::Ec));
        addPendingConnection(socket);
    }
};

void tst_QXmppClient::noRetryAfterTlsFailure()
{
    if (!QSslSocket::supportsSsl()) {
        QSKIP("TLS is not supported");
    }

    StarttlsServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    useLocalServer(client, server);
    client.configuration().setJid(u"alice@example.org"_s);
    client.configuration().setStreamSecurityMode(QXmppConfiguration::TLSRequired);
    QSignalSpy errorSpy(&client, &QXmppClient::errorOccurred);

    client.stream()->connectToHost();
    auto *serverSocket = qobject_cast<QSslSocket *>(acceptConnection(server));
    QVERIFY(serverSocket);
    serverSocket->write("<?xml version='1.0'?><stream:stream xmlns='jabber:client' "
                        "xmlns:stream='http://etherx.jabber.org/streams' from='example.org' "
                        "id='stream-1' version='1.0'>"
                        "<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>");
    QTRY_VERIFY(serverSocket->bytesAvailable() > 0);
    QVERIFY(serverSocket->readAll().contains("<starttls"));
    serverSocket->write("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
    serverSocket->startServerEncryption();

    // the certificate is not trusted
    QTRY_COMPARE(client.state(), QXmppClient::DisconnectedState);
    QCOMPARE(errorSpy.size(), 1);
    QCOMPARE(errorSpy.constFirst().constFirst().value<QXmppError>().value<QAbstractSocket::SocketError>(),
             QAbstractSocket::SslHandshakeFailedError);

    // retrying on a timer would fail the same way
    QVERIFY(!client.isReconnectionScheduled());

    // but events can trigger a retry, e.g. the user decided to trust the certificate
    client.reconnectNow();
    QCOMPARE(client.state(), QXmppClient::ConnectingState);
    QVERIFY(acceptConnection(server));
}

void tst_QXmppClient::networkLossEndsSession_data()
{
    QTest::addColumn<bool>("tls");
    QTest::newRow("plain") << false;
    QTest::newRow("tls") << true;
}

void tst_QXmppClient::networkLossEndsSession()
{
    QFETCH(bool, tls);
    if (tls && !QSslSocket::supportsSsl()) {
        QSKIP("TLS is not supported");
    }

    StarttlsServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    useLocalServer(client, server);
    client.configuration().setJid(u"alice@example.org"_s);
    if (tls) {
        client.configuration().setStreamSecurityMode(QXmppConfiguration::TLSRequired);
        client.configuration().setIgnoreSslErrors(true);
    }

    client.stream()->connectToHost();
    auto *serverSocket = qobject_cast<QSslSocket *>(acceptConnection(server));
    QVERIFY(serverSocket);
    serverSocket->write("<?xml version='1.0'?><stream:stream xmlns='jabber:client' "
                        "xmlns:stream='http://etherx.jabber.org/streams' from='example.org' "
                        "id='stream-1' version='1.0'>");
    if (tls) {
        serverSocket->write("<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>");
        QTRY_VERIFY(serverSocket->bytesAvailable() > 0);
        QVERIFY(serverSocket->readAll().contains("<starttls"));
        serverSocket->write("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
        serverSocket->startServerEncryption();
        QTRY_VERIFY(client.stream()->xmppSocket().internalSocket()->isEncrypted());
    } else {
        QTRY_VERIFY(client.stream()->xmppSocket().isStreamReceived());
    }
    client.streamPrivate()->sessionStarted = true;
    client.setStreamResumable(true);

    QSignalSpy disconnectedSpy(&client, &QXmppClient::disconnected);
    client.setNetworkAvailable(false);

    // the session must be closed, so that the next connection can open a new one
    QTRY_COMPARE(disconnectedSpy.size(), 1);
    QVERIFY(!client.streamPrivate()->sessionStarted);
    QCOMPARE(client.state(), QXmppClient::DisconnectedState);
}

void tst_QXmppClient::sessionHooks()
{
    TestClient client;
    QStringList events;
    client.hooks(&client).add<QXmpp::Connection::SessionStarted>([&] { events << u"started"_s; });
    client.hooks(&client).add<QXmpp::Connection::SessionEnded>([&] { events << u"ended"_s; });
    connect(&client, &QXmppClient::connected, &client, [&] { events << u"connected"_s; });
    connect(&client, &QXmppClient::disconnected, &client, [&] { events << u"disconnected"_s; });
    auto takeEvents = [&] { return std::exchange(events, {}); };

    // without stream management
    client.simulateConnected();
    QCOMPARE(takeEvents(), (QStringList { u"started"_s, u"connected"_s }));
    client.simulateDisconnected();
    QCOMPARE(takeEvents(), (QStringList { u"ended"_s, u"disconnected"_s }));

    // the session continues on resumed streams
    client.setStreamManagementState(QXmppClient::NewStream);
    client.simulateConnected();
    QCOMPARE(takeEvents(), (QStringList { u"started"_s, u"connected"_s }));
    client.setStreamResumable(true);
    client.simulateDisconnected();
    QCOMPARE(takeEvents(), (QStringList { u"disconnected"_s }));
    client.setStreamManagementState(QXmppClient::ResumedStream);
    client.simulateConnected();
    QCOMPARE(takeEvents(), (QStringList { u"connected"_s }));

    // failed resumption
    client.simulateDisconnected();
    QCOMPARE(takeEvents(), (QStringList { u"disconnected"_s }));
    client.setStreamManagementState(QXmppClient::NewStream);
    client.simulateConnected();
    QCOMPARE(takeEvents(), (QStringList { u"ended"_s, u"started"_s, u"connected"_s }));

    // disconnectFromServer() ends the session also while waiting for resumption
    client.simulateDisconnected();
    QCOMPARE(takeEvents(), (QStringList { u"disconnected"_s }));
    client.disconnectFromServer();
    QCOMPARE(takeEvents(), (QStringList { u"ended"_s }));
    client.disconnectFromServer();
    QVERIFY(events.isEmpty());
}

}  // namespace Client

// ============================================================

// The QNetworkInformation backend cannot be controlled from tests (and may be missing, e.g. in
// CI containers), so the handlers are called directly.
class tst_QXmppNetworkMonitor : public QObject
{
    Q_OBJECT
private:
    Q_SLOT void registration();
    Q_SLOT void reachability();
    Q_SLOT void internetLossReconnects();
    Q_SLOT void localServer();
    Q_SLOT void internetLossWithoutAutoReconnect();
    Q_SLOT void unregisterRestoresNetwork();
    Q_SLOT void transportMediumChanged();
    Q_SLOT void captivePortal();
};

void tst_QXmppNetworkMonitor::registration()
{
    // works with whatever backend is available (or none)
    TestClient client;
    auto *monitor = client.addNewExtension<QXmppNetworkMonitor>();
    QVERIFY(client.findExtension<QXmppNetworkMonitor>());
    if (!monitor->isActive()) {
        QVERIFY(client.isNetworkAvailable());
    }

    client.removeExtension(monitor);
    QVERIFY(client.isNetworkAvailable());
}

void tst_QXmppNetworkMonitor::reachability()
{
    using Reachability = QNetworkInformation::Reachability;

    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    Client::useLocalServer(client, server);
    auto *monitor = client.addNewExtension<QXmppNetworkMonitor>();
    monitor->setReachability(Reachability::Online);

    client.stream()->connectToHost();
    QVERIFY(Client::acceptConnection(server));
    QTRY_VERIFY(client.stream()->xmppSocket().isConnected());
    client.setStreamResumable(true);

    // without network, the connection is closed for resumption
    monitor->setReachability(Reachability::Disconnected);
    QVERIFY(!client.isNetworkAvailable());
    QCOMPARE(client.state(), QXmppClient::DisconnectedState);
    QVERIFY(client.stream()->c2sStreamManager().canResume());
    QVERIFY(!client.isReconnectionScheduled());

    // any other reachability counts as available (the server may be in the local network)
    monitor->setReachability(Reachability::Local);
    QVERIFY(client.isNetworkAvailable());
    QCOMPARE(client.state(), QXmppClient::ConnectingState);
    QVERIFY(Client::acceptConnection(server));

    // becoming fully online triggers a pending reconnection
    client.disconnectFromServer();
    QTRY_COMPARE(client.state(), QXmppClient::DisconnectedState);
    client.simulateSocketError();
    QVERIFY(client.isReconnectionScheduled());
    monitor->setReachability(Reachability::Online);
    QVERIFY(!client.isReconnectionScheduled());
    QCOMPARE(client.state(), QXmppClient::ConnectingState);
    QVERIFY(Client::acceptConnection(server));

    // staying online does not
    client.disconnectFromServer();
    QTRY_COMPARE(client.state(), QXmppClient::DisconnectedState);
    client.simulateSocketError();
    monitor->setReachability(Reachability::Online);
    QVERIFY(client.isReconnectionScheduled());
    QCOMPARE(client.state(), QXmppClient::DisconnectedState);
}

void tst_QXmppNetworkMonitor::internetLossReconnects()
{
    using Reachability = QNetworkInformation::Reachability;

    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    Client::useLocalServer(client, server);
    auto *monitor = client.addNewExtension<QXmppNetworkMonitor>();
    monitor->setReachability(Reachability::Online);

    client.stream()->connectToHost();
    auto *serverSocket = Client::acceptConnection(server);
    QVERIFY(serverSocket);
    QTRY_VERIFY(client.stream()->xmppSocket().isConnected());
    client.setStreamResumable(true);
    QSignalSpy disconnectedSpy(&client, &QXmppClient::disconnected);

    // e.g. Wi-Fi turned off, but a VPN interface is still up: the connection is closed for
    // resumption and the client reconnects right away, as the server may still be reachable
    monitor->setReachability(Reachability::Local);
    QVERIFY(client.isNetworkAvailable());
    QCOMPARE(disconnectedSpy.size(), 1);
    QVERIFY(client.stream()->c2sStreamManager().canResume());
    QCOMPARE(client.state(), QXmppClient::ConnectingState);
    QTRY_COMPARE(serverSocket->state(), QAbstractSocket::UnconnectedState);
    QVERIFY(!serverSocket->readAll().contains("</stream:stream>"));
    QVERIFY(Client::acceptConnection(server));
    QTRY_VERIFY(client.stream()->xmppSocket().isConnected());

    // if only the connectivity check fails, the connection may still work, so it is only checked
    using namespace std::chrono_literals;
    client.streamPrivate()->sessionStarted = true;
    monitor->setReachability(Reachability::Online);
    monitor->setReachability(Reachability::Site);
    QCOMPARE(disconnectedSpy.size(), 1);
    QVERIFY(client.stream()->xmppSocket().isConnected());
    QCOMPARE(client.pingTimeout(), 5s);
}

void tst_QXmppNetworkMonitor::localServer()
{
    using Reachability = QNetworkInformation::Reachability;

    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    client.setLoopbackIgnoresNetwork(true);
    Client::useLocalServer(client, server);
    auto *monitor = client.addNewExtension<QXmppNetworkMonitor>();
    monitor->setReachability(Reachability::Online);

    client.stream()->connectToHost();
    QVERIFY(Client::acceptConnection(server));
    QTRY_VERIFY(client.stream()->xmppSocket().isConnected());
    QSignalSpy disconnectedSpy(&client, &QXmppClient::disconnected);

    // a server on the local machine works without network, so the connection is kept
    monitor->setReachability(Reachability::Local);
    monitor->setReachability(Reachability::Disconnected);
    QVERIFY(!client.isNetworkAvailable());
    QVERIFY(client.stream()->xmppSocket().isConnected());
    QCOMPARE(disconnectedSpy.size(), 0);

    // and reconnections are not held back
    client.simulateSocketError();
    QVERIFY(client.isReconnectionScheduled());

    // also before the first connection, based on the configured host
    TestClient otherClient;
    otherClient.setLoopbackIgnoresNetwork(true);
    otherClient.configuration().setHost(u"localhost"_s);
    otherClient.configuration().setPort(server.serverPort());
    otherClient.setNetworkAvailable(false);
    otherClient.simulateSocketError();
    QVERIFY(otherClient.isReconnectionScheduled());

    // not with a proxy, which may be local while the server is not
    TestClient proxyClient;
    proxyClient.setLoopbackIgnoresNetwork(true);
    proxyClient.configuration().setHost(u"localhost"_s);
    proxyClient.configuration().setPort(server.serverPort());
    proxyClient.configuration().setNetworkProxy(QNetworkProxy(QNetworkProxy::Socks5Proxy, u"127.0.0.1"_s, 9050));
    proxyClient.setNetworkAvailable(false);
    proxyClient.simulateSocketError();
    QVERIFY(!proxyClient.isReconnectionScheduled());
}

void tst_QXmppNetworkMonitor::internetLossWithoutAutoReconnect()
{
    using namespace std::chrono_literals;
    using Reachability = QNetworkInformation::Reachability;

    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    Client::useLocalServer(client, server);
    client.configuration().setAutoReconnectionEnabled(false);
    auto *monitor = client.addNewExtension<QXmppNetworkMonitor>();
    monitor->setReachability(Reachability::Online);

    client.stream()->connectToHost();
    QVERIFY(Client::acceptConnection(server));
    QTRY_VERIFY(client.stream()->xmppSocket().isConnected());
    client.streamPrivate()->sessionStarted = true;

    // the connection would not come back, so it is only checked, as it may still work
    monitor->setReachability(Reachability::Local);
    QVERIFY(client.stream()->xmppSocket().isConnected());
    QCOMPARE(client.pingTimeout(), 5s);
}

void tst_QXmppNetworkMonitor::unregisterRestoresNetwork()
{
    TestClient client;
    auto *monitor = client.addNewExtension<QXmppNetworkMonitor>();
    monitor->setReachability(QNetworkInformation::Reachability::Disconnected);
    QVERIFY(!client.isNetworkAvailable());

    client.removeExtension(monitor);
    QVERIFY(client.isNetworkAvailable());
}

void tst_QXmppNetworkMonitor::transportMediumChanged()
{
    using namespace std::chrono_literals;

    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    Client::useLocalServer(client, server);
    auto *monitor = client.addNewExtension<QXmppNetworkMonitor>();
    monitor->setReachability(QNetworkInformation::Reachability::Online);

    client.stream()->connectToHost();
    QVERIFY(Client::acceptConnection(server));
    QTRY_VERIFY(client.stream()->xmppSocket().isConnected());
    client.streamPrivate()->sessionStarted = true;

    // the connection is checked with a ping
    QCOMPARE(client.pingTimeout(), 0ms);
    monitor->onTransportMediumChanged();
    QCOMPARE(client.pingTimeout(), 5s);
}

void tst_QXmppNetworkMonitor::captivePortal()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient client;
    Client::useLocalServer(client, server);
    auto *monitor = client.addNewExtension<QXmppNetworkMonitor>();
    monitor->setReachability(QNetworkInformation::Reachability::Online);
    monitor->setBehindCaptivePortal(true);

    client.simulateSocketError();
    QVERIFY(client.isReconnectionScheduled());

    // passing the captive portal triggers a pending reconnection
    monitor->setBehindCaptivePortal(false);
    QVERIFY(!client.isReconnectionScheduled());
    QCOMPARE(client.state(), QXmppClient::ConnectingState);
    QVERIFY(Client::acceptConnection(server));
}

// ============================================================

namespace Discovery {

using namespace QXmpp;

class tst_QXmppDiscoveryManager : public QObject
{
    Q_OBJECT
private:
    Q_SLOT void identityEnums();
    Q_SLOT void testInfo();
    Q_SLOT void legacyDiscoveryFeatures();
    Q_SLOT void testItems();
    Q_SLOT void testRequests();
    Q_SLOT void cachingItems();
    Q_SLOT void cachingInfo();

    Q_SLOT void watchServicesBasic();
    Q_SLOT void watchServicesWithType();
    Q_SLOT void watchServicesWithFeatures();
    Q_SLOT void watchServicesLifetime();
    Q_SLOT void watchServicesReconnect();
    Q_SLOT void watchServicesAfterDiscovery();
    Q_SLOT void watchServicesWatchAddedWhileConnected();
    Q_SLOT void watchServicesWatchAddedDuringDiscovery();
    Q_SLOT void watchServicesError();
    Q_SLOT void watchServicesConnectionLost();
    Q_SLOT void watchServicesRefresh();
    Q_SLOT void watchServicesRefreshAfterError();
    Q_SLOT void watchServicesRefreshWhileDisconnected();
    Q_SLOT void watchServicesStaleWithoutWatch();
    Q_SLOT void watchServicesOtherAccount();
    Q_SLOT void watchServicesResolve();
    Q_SLOT void watchServicesConverted();

    Q_SLOT void watchInfo();
    Q_SLOT void watchInfoShared();
    Q_SLOT void watchInfoStale();
    Q_SLOT void watchInfoError();
    Q_SLOT void watchInfoConnectionLost();
    Q_SLOT void watchInfoRefresh();
    Q_SLOT void watchInfoFromCache();
    Q_SLOT void watchInfoCached();
    Q_SLOT void watchInfoTracked();
    Q_SLOT void watchInfoTrackingEnds();
    Q_SLOT void watchInfoInvalidate();
    Q_SLOT void watchInfoReset();
    Q_SLOT void watchInfoPresence();
    Q_SLOT void watchInfoOutdatedResponses();
    Q_SLOT void watchInfoCaps();
    Q_SLOT void watchInfoCapsChanged();
    Q_SLOT void watchInfoCapsInvalid();
    Q_SLOT void watchInfoCapsUnknownHash();
    Q_SLOT void watchInfoCapsSameVer();
    Q_SLOT void watchInfoCapsSameVerInvalid();
    Q_SLOT void watchInfoAwaitPresence();
    Q_SLOT void watchInfoAwaitPresenceTimeout();
    Q_SLOT void entityCapsStorage();
    Q_SLOT void entityCapsStorageInvalid();
    Q_SLOT void infoCaps();
    Q_SLOT void watchAccountInfoAccountChange();
    Q_SLOT void watchInfoLifetime();
    Q_SLOT void watchInfoModifiedByNotifier();
    Q_SLOT void watchInfoDefault();
    Q_SLOT void watchFeature();
    Q_SLOT void watchFeatures();
    Q_SLOT void watchFeatureStale();
    Q_SLOT void watchFeatureError();
    Q_SLOT void watchFeatureLifetime();
    Q_SLOT void watchFeatureNamespace();
    Q_SLOT void watchFeatureDefault();
    Q_SLOT void resolveFeature();
    Q_SLOT void resolveFeatureError();
    Q_SLOT void resolveFeatureDefault();
    Q_SLOT void resolveFeatureManagerDestroyed();
    Q_SLOT void resolveFeatureContinuation();
};

QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
// External extension using the deprecated virtual functions.
class LegacyDiscoveryExtension : public QXmppClientExtension
{
public:
    QStringList discoveryFeatures() const override { return { u"urn:example:legacy"_s }; }
    QList<QXmppDiscoIdentity> discoveryIdentities() const override
    {
        return { QXmppDiscoIdentity(u"automation"_s, u"legacy"_s) };
    }
};
QT_WARNING_POP

void tst_QXmppDiscoveryManager::legacyDiscoveryFeatures()
{
    QCOMPARE(addedDiscoveryFeatures<LegacyDiscoveryExtension>(), QStringList { u"urn:example:legacy"_s });

    QXmppClient client(QXmppClient::NoExtensions);
    auto *disco = client.addNewExtension<QXmppDiscoveryManager>();
    client.addNewExtension<LegacyDiscoveryExtension>();
    const auto identities = disco->buildClientInfo().identities();
    QVERIFY(std::any_of(identities.begin(), identities.end(), [](const auto &identity) {
        return identity.category() == u"automation" && identity.type() == u"legacy";
    }));
}

void tst_QXmppDiscoveryManager::identityEnums()
{
    QXmppDiscoIdentity identity(Disco::Category::Client, Disco::Type::Pc, u"name"_s, u"en"_s);
    QCOMPARE(identity, QXmppDiscoIdentity(u"client"_s, u"pc"_s, u"name"_s, u"en"_s));

    identity.setCategory(Disco::Category::PubSub);
    identity.setType(Disco::Type::Pep);
    QCOMPARE(identity.category(), u"pubsub"_s);
    QCOMPARE(identity.type(), u"pep"_s);
}

void tst_QXmppDiscoveryManager::testInfo()
{
    TestClient test;
    auto *discoManager = test.addNewExtension<QXmppDiscoveryManager>();

    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    auto task = discoManager->requestDiscoInfo("user@example.org");
    QT_WARNING_POP

    test.expect("<iq id='qx2' to='user@example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>");
    test.inject<QString>(R"(
<iq id='qx2' from='user@example.org' type='result'>
    <query xmlns='http://jabber.org/protocol/disco#info'>
        <identity category='pubsub' type='service'/>
        <feature var='http://jabber.org/protocol/pubsub'/>
        <feature var='urn:xmpp:mix:core:1'/>
    </query>
</iq>)");

    const auto info = expectFutureVariant<QXmppDiscoveryIq>(task);

    const QStringList expFeatures = { "http://jabber.org/protocol/pubsub", "urn:xmpp:mix:core:1" };
    QCOMPARE(info.features(), expFeatures);
    QCOMPARE(info.identities().count(), 1);

    // new API (data is also cached when using the old API)
    auto task2 = discoManager->info("user@example.org");
    test.expectNoPacket();

    const auto info2 = expectFutureVariant<QXmppDiscoInfo>(task2);

    QCOMPARE(info2.features(), expFeatures);
    QCOMPARE(info2.identities().count(), 1);
}

void tst_QXmppDiscoveryManager::testItems()
{
    TestClient test;
    auto *discoManager = test.addNewExtension<QXmppDiscoveryManager>();

    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    auto task = discoManager->requestDiscoItems("user@example.org");
    QT_WARNING_POP
    test.expect("<iq id='qx1' to='user@example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>");
    test.inject<QString>(R"(
<iq type='result'
    from='user@example.org'
    id='qx1'>
  <query xmlns='http://jabber.org/protocol/disco#items'>
    <item jid='368866411b877c30064a5f62b917cffe@test.org'/>
    <item jid='3300659945416e274474e469a1f0154c@test.org'/>
    <item jid='4e30f35051b7b8b42abe083742187228@test.org'/>
    <item jid='ae890ac52d0df67ed7cfdf51b644e901@test.org'/>
  </query>
</iq>)");

    const auto items = expectFutureVariant<QList<QXmppDiscoItem>>(task);

    QCOMPARE(items.size(), 4);
    QCOMPARE(items.at(0).jid(), u"368866411b877c30064a5f62b917cffe@test.org"_s);
    QCOMPARE(items.at(1).jid(), u"3300659945416e274474e469a1f0154c@test.org"_s);
    QCOMPARE(items.at(2).jid(), u"4e30f35051b7b8b42abe083742187228@test.org"_s);
    QCOMPARE(items.at(3).jid(), u"ae890ac52d0df67ed7cfdf51b644e901@test.org"_s);
}

void tst_QXmppDiscoveryManager::testRequests()
{
    TestClient test;
    test.configuration().setJid("user@qxmpp.org/a");
    auto *discoManager = test.addNewExtension<QXmppDiscoveryManager>();
    // the default identity name is the application name, i.e. the name of the
    // test binary, and the type depends on the platform; set both explicitly
    // so this test does not depend on either
    discoManager->setIdentities({ QXmppDiscoIdentity(u"client"_s, u"pc"_s, u"tst_QXmppDiscoveryManager"_s) });

    TestClient::handleStanza(discoManager, xmlToDom(R"(
<iq type='get' from='romeo@montague.net/orchard' to='user@qxmpp.org/a' id='info1'>
  <query xmlns='http://jabber.org/protocol/disco#info'/>
</iq>)"));

    test.expect(
        "<iq id='info1' to='romeo@montague.net/orchard' type='result'>"
        "<query xmlns='http://jabber.org/protocol/disco#info'>"
        "<identity category='client' name='tst_QXmppDiscoveryManager' type='pc'/>"
        "<feature var='http://jabber.org/protocol/caps'/>"
        "<feature var='http://jabber.org/protocol/chatstates'/>"
        "<feature var='http://jabber.org/protocol/disco#info'/>"
        "<feature var='http://jabber.org/protocol/rsm'/>"
        "<feature var='http://jabber.org/protocol/xhtml-im'/>"
        "<feature var='jabber:x:conference'/>"
        "<feature var='jabber:x:data'/>"
        "<feature var='jabber:x:oob'/>"
        "<feature var='urn:xmpp:chat-markers:0'/>"
        "<feature var='urn:xmpp:eme:0'/>"
        "<feature var='urn:xmpp:fallback:0'/>"
        "<feature var='urn:xmpp:hints'/>"
        "<feature var='urn:xmpp:message-attaching:1'/>"
        "<feature var='urn:xmpp:message-correct:0'/>"
        "<feature var='urn:xmpp:reactions:0'/>"
        "<feature var='urn:xmpp:sid:0'/>"
        "<feature var='urn:xmpp:spoiler:0'/>"
        "</query>"
        "</iq>");
}

void tst_QXmppDiscoveryManager::cachingItems()
{
    TestClient test;
    auto *discoManager = test.addNewExtension<QXmppDiscoveryManager>();

    // multiple parallel equal requests only result in one real sent IQ request
    auto t1 = discoManager->items("user@example.org");
    auto t2 = discoManager->items("user@example.org");
    auto t3 = discoManager->items("user@example.org");

    test.expect("<iq id='qx1' to='user@example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>");
    test.inject<QString>(R"(
<iq type='result'
    from='user@example.org'
    id='qx1'>
  <query xmlns='http://jabber.org/protocol/disco#items'>
    <item jid='368866411b877c30064a5f62b917cffe@test.org'/>
    <item jid='3300659945416e274474e469a1f0154c@test.org'/>
    <item jid='4e30f35051b7b8b42abe083742187228@test.org'/>
    <item jid='ae890ac52d0df67ed7cfdf51b644e901@test.org'/>
  </query>
</iq>)");

    auto t4 = discoManager->items("user@example.org");
    test.expectNoPacket();

    const auto items1 = expectFutureVariant<QList<QXmppDiscoItem>>(t1);
    const auto items2 = expectFutureVariant<QList<QXmppDiscoItem>>(t2);
    const auto items3 = expectFutureVariant<QList<QXmppDiscoItem>>(t3);
    const auto items4 = expectFutureVariant<QList<QXmppDiscoItem>>(t4);

    for (const auto &items : { items1, items2, items3, items4 }) {
        QCOMPARE(items.size(), 4);
        QCOMPARE(items.at(0).jid(), u"368866411b877c30064a5f62b917cffe@test.org"_s);
        QCOMPARE(items.at(1).jid(), u"3300659945416e274474e469a1f0154c@test.org"_s);
        QCOMPARE(items.at(2).jid(), u"4e30f35051b7b8b42abe083742187228@test.org"_s);
        QCOMPARE(items.at(3).jid(), u"ae890ac52d0df67ed7cfdf51b644e901@test.org"_s);
    }
}

void tst_QXmppDiscoveryManager::cachingInfo()
{
    TestClient test;
    auto *discoManager = test.addNewExtension<QXmppDiscoveryManager>();

    // multiple parallel equal requests only result in one real sent IQ request
    auto t1 = discoManager->info("user@example.org");
    auto t2 = discoManager->info("user@example.org");
    auto t3 = discoManager->info("user@example.org");

    test.expect("<iq id='qx1' to='user@example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>");
    test.inject<QString>(R"(
<iq id='qx1' from='user@example.org' type='result'>
    <query xmlns='http://jabber.org/protocol/disco#info'>
        <identity category='pubsub' type='service'/>
        <feature var='http://jabber.org/protocol/pubsub'/>
        <feature var='urn:xmpp:mix:core:1'/>
    </query>
</iq>)");

    auto t4 = discoManager->info("user@example.org");
    test.expectNoPacket();

    const auto info1 = expectFutureVariant<QXmppDiscoInfo>(t1);
    const auto info2 = expectFutureVariant<QXmppDiscoInfo>(t2);
    const auto info3 = expectFutureVariant<QXmppDiscoInfo>(t3);
    const auto info4 = expectFutureVariant<QXmppDiscoInfo>(t4);

    for (const auto &info : { info1, info2, info3, info4 }) {
        QCOMPARE(info.identities().size(), 1);
        QCOMPARE(info.features().size(), 2);
        QCOMPARE(info.features().at(0), u"http://jabber.org/protocol/pubsub"_s);
        QCOMPARE(info.features().at(1), u"urn:xmpp:mix:core:1"_s);
    }
}

void tst_QXmppDiscoveryManager::watchServicesBasic()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto watch = disco->watchServices(Disco::Category::Store);
    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Unknown);
    QVERIFY(watch.services().value().isEmpty());

    // Simulate new connection
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // Expect items query on server domain
    test.expect(u"<iq id='qx1' to='example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='example.org' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#items'>"
                "<item jid='upload.example.org'/>"
                "<item jid='muc.example.org'/>"
                "</query></iq>"_s);

    // Expect info queries for each item
    auto uploadInfoId = test.expectPacketRandomOrder(u"<iq id='qx1' to='upload.example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    auto mucInfoId = test.expectPacketRandomOrder(u"<iq id='qx1' to='muc.example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);

    // Inject upload service info (matches Store category)
    test.inject(u"<iq id='" + uploadInfoId + u"' from='upload.example.org' type='result'>"
                                             "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                             "<identity category='store' type='file'/>"
                                             "<feature var='urn:xmpp:http:upload:0'/>"
                                             "</query></iq>");

    // Should have one result now, not yet loaded
    QCOMPARE(watch.services().value().size(), 1);
    QCOMPARE(watch.services().value().at(0).jid, u"upload.example.org"_s);
    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Loading);

    // Inject MUC service info (does NOT match Store category)
    test.inject(u"<iq id='" + mucInfoId + u"' from='muc.example.org' type='result'>"
                                          "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                          "<identity category='conference' type='text'/>"
                                          "<feature var='http://jabber.org/protocol/muc'/>"
                                          "</query></iq>");

    // Now loaded, still only the upload service
    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QCOMPARE(watch.services().value().size(), 1);
}

void tst_QXmppDiscoveryManager::watchServicesWithType()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto watch = disco->watchServices(Disco::Category::Conference, Disco::Type::Mix);

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.expect(u"<iq id='qx1' to='example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='example.org' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#items'>"
                "<item jid='mix.example.org'/>"
                "<item jid='muc.example.org'/>"
                "</query></iq>"_s);

    auto mixId = test.expectPacketRandomOrder(u"<iq id='qx1' to='mix.example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    auto mucId = test.expectPacketRandomOrder(u"<iq id='qx1' to='muc.example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);

    test.inject(u"<iq id='" + mixId + u"' from='mix.example.org' type='result'>"
                                      "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                      "<identity category='conference' type='mix'/>"
                                      "<feature var='urn:xmpp:mix:core:1'/>"
                                      "</query></iq>");

    test.inject(u"<iq id='" + mucId + u"' from='muc.example.org' type='result'>"
                                      "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                      "<identity category='conference' type='text'/>"
                                      "<feature var='http://jabber.org/protocol/muc'/>"
                                      "</query></iq>");

    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QCOMPARE(watch.services().value().size(), 1);
    QCOMPARE(watch.services().value().at(0).jid, u"mix.example.org"_s);
}

void tst_QXmppDiscoveryManager::watchServicesWithFeatures()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto watch = disco->watchServices(Disco::Category::Store, {}, { QXmpp::Namespace::HttpUpload0 });
    auto stringWatch = disco->watchServices(u"store"_s, u"file"_s, { u"urn:xmpp:http:upload:0"_s });
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    auto deprecatedWatch = disco->discoverServices(Disco::Category::Store, {}, { u"urn:xmpp:http:upload:0"_s });
    QT_WARNING_POP

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.expect(u"<iq id='qx1' to='example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='example.org' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#items'>"
                "<item jid='store1.example.org'/>"
                "<item jid='store2.example.org'/>"
                "</query></iq>"_s);

    auto id1 = test.expectPacketRandomOrder(u"<iq id='qx1' to='store1.example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    auto id2 = test.expectPacketRandomOrder(u"<iq id='qx1' to='store2.example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);

    // store1 has the required feature
    test.inject(u"<iq id='" + id1 + u"' from='store1.example.org' type='result'>"
                                    "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                    "<identity category='store' type='file'/>"
                                    "<feature var='urn:xmpp:http:upload:0'/>"
                                    "</query></iq>");

    // store2 is a store but lacks the required feature
    test.inject(u"<iq id='" + id2 + u"' from='store2.example.org' type='result'>"
                                    "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                    "<identity category='store' type='file'/>"
                                    "</query></iq>");

    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QCOMPARE(watch.services().value().size(), 1);
    QCOMPARE(watch.services().value().at(0).jid, u"store1.example.org"_s);
    QCOMPARE(stringWatch.services().value().size(), 1);
    QCOMPARE(stringWatch.services().value().at(0).jid, u"store1.example.org"_s);
    QCOMPARE(deprecatedWatch.services().value().size(), 1);
}

void tst_QXmppDiscoveryManager::watchServicesLifetime()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    {
        auto watch = disco->watchServices(Disco::Category::Store);
        // watch goes out of scope here
    }

    // Triggering discovery should not crash even though watch was dropped
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // The items query should still not be sent since there are no live watches
    test.expectNoPacket();
}

void tst_QXmppDiscoveryManager::watchServicesReconnect()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto watch = disco->watchServices(Disco::Category::Conference);

    // First connection
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.expect(u"<iq id='qx1' to='example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='example.org' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#items'>"
                "<item jid='muc.example.org'/>"
                "</query></iq>"_s);

    test.expect(u"<iq id='qx1' to='muc.example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='muc.example.org' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text'/>"
                "<feature var='http://jabber.org/protocol/muc'/>"
                "</query></iq>"_s);

    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QCOMPARE(watch.services().value().size(), 1);

    // Reconnect (new stream)
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // the services of the previous stream are kept until the new discovery has finished
    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Stale);
    QCOMPARE(watch.services().value().size(), 1);
    QCOMPARE(watch.services().value().at(0).jid, u"muc.example.org"_s);

    // New discovery
    test.expect(u"<iq id='qx1' to='example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='example.org' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#items'>"
                "<item jid='muc2.example.org'/>"
                "</query></iq>"_s);

    test.expect(u"<iq id='qx1' to='muc2.example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='muc2.example.org' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text'/>"
                "<feature var='http://jabber.org/protocol/muc'/>"
                "</query></iq>"_s);

    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QCOMPARE(watch.services().value().size(), 1);
    QCOMPARE(watch.services().value().at(0).jid, u"muc2.example.org"_s);
}

void tst_QXmppDiscoveryManager::watchServicesAfterDiscovery()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    // Register a first watch and complete discovery
    auto watch1 = disco->watchServices(Disco::Category::Store);

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.expect(u"<iq id='qx1' to='example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='example.org' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#items'>"
                "<item jid='upload.example.org'/>"
                "</query></iq>"_s);

    test.expect(u"<iq id='qx1' to='upload.example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='upload.example.org' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='store' type='file'/>"
                "<feature var='urn:xmpp:http:upload:0'/>"
                "</query></iq>"_s);

    QCOMPARE(watch1.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QCOMPARE(watch1.services().value().size(), 1);

    // Register a new watch for the same category — should be immediately populated
    auto watch2 = disco->watchServices(Disco::Category::Store);
    QCOMPARE(watch2.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QCOMPARE(watch2.services().value().size(), 1);
    QCOMPARE(watch2.services().value().at(0).jid, u"upload.example.org"_s);

    // Register a watch for a non-matching category — should be loaded but empty
    auto watch3 = disco->watchServices(Disco::Category::Conference);
    QCOMPARE(watch3.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QVERIFY(watch3.services().value().isEmpty());

    // No new IQ should be sent
    test.expectNoPacket();
}

void tst_QXmppDiscoveryManager::watchServicesWatchAddedWhileConnected()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    // Connect without any watch registered: discovery is skipped entirely.
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expectNoPacket();

    // A watch created afterwards must start discovery, not wait for the next reconnect.
    auto watch = disco->watchServices(Disco::Category::Conference);
    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Loading);

    test.expect(u"<iq id='qx1' to='example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='example.org' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#items'>"
                "<item jid='muc.example.org'/>"
                "</query></iq>"_s);

    test.expect(u"<iq id='qx1' to='muc.example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='qx1' from='muc.example.org' type='result'>"
                "<query xmlns='http://jabber.org/protocol/disco#info'>"
                "<identity category='conference' type='text'/>"
                "<feature var='http://jabber.org/protocol/muc'/>"
                "</query></iq>"_s);

    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QCOMPARE(watch.services().value().size(), 1);
    QCOMPARE(watch.services().value().at(0).jid, u"muc.example.org"_s);

    auto watch2 = disco->watchServices(Disco::Category::Conference);
    QCOMPARE(watch2.state().value(), QXmppDiscoInfoWatch::State::Loaded);
    QCOMPARE(watch2.services().value().size(), 1);
    test.expectNoPacket();
}

static QString servicesItemsRequest()
{
    return u"<iq id='qx1' to='example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s;
}

static QString servicesItemsResponse(const QStringList &jids)
{
    QString items;
    for (const auto &jid : jids) {
        items += u"<item jid='" + jid + u"'/>";
    }
    return u"<iq id='qx1' from='example.org' type='result'><query xmlns='http://jabber.org/protocol/disco#items'>" + items + u"</query></iq>";
}

static QString serviceInfoRequest(const QString &to)
{
    return u"<iq id='qx1' to='" + to + u"' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>";
}

static QString mucServiceInfoResponse(const QString &id, const QString &from)
{
    return u"<iq id='" + id + u"' from='" + from + u"' type='result'>"
                                                   "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                                   "<identity category='conference' type='text'/>"
                                                   "<feature var='http://jabber.org/protocol/muc'/>"
                                                   "</query></iq>";
}

static QStringList serviceJids(const QXmppDiscoServicesWatch &watch)
{
    return transform<QStringList>(watch.services().value(), &QXmppDiscoService::jid);
}

// discovers muc.example.org
static void discoverMucService(TestClient &test)
{
    test.expect(servicesItemsRequest());
    test.inject(servicesItemsResponse({ u"muc.example.org"_s }));
    test.expect(serviceInfoRequest(u"muc.example.org"_s));
    test.inject(mucServiceInfoResponse(u"qx1"_s, u"muc.example.org"_s));
}

void tst_QXmppDiscoveryManager::watchServicesWatchAddedDuringDiscovery()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto watch = disco->watchServices(Disco::Category::Conference);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.expect(servicesItemsRequest());
    test.inject(servicesItemsResponse({ u"muc.example.org"_s, u"muc2.example.org"_s }));
    auto mucId = test.expectPacketRandomOrder(serviceInfoRequest(u"muc.example.org"_s));
    auto muc2Id = test.expectPacketRandomOrder(serviceInfoRequest(u"muc2.example.org"_s));
    test.inject(mucServiceInfoResponse(mucId, u"muc.example.org"_s));

    // services found before the watch has been created are included
    auto watch2 = disco->watchServices(Disco::Category::Conference);
    QCOMPARE(watch2.state().value(), State::Loading);
    QCOMPARE(serviceJids(watch2), QStringList { u"muc.example.org"_s });
    test.expectNoPacket();

    test.inject(mucServiceInfoResponse(muc2Id, u"muc2.example.org"_s));
    QCOMPARE(watch2.state().value(), State::Loaded);
    QCOMPARE(serviceJids(watch2), (QStringList { u"muc.example.org"_s, u"muc2.example.org"_s }));
    QCOMPARE(serviceJids(watch), serviceJids(watch2));
}

void tst_QXmppDiscoveryManager::watchServicesError()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto watch = disco->watchServices(Disco::Category::Conference);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    discoverMucService(test);
    QCOMPARE(watch.state().value(), State::Loaded);

    // the stale services are dropped on errors
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Stale);
    test.expect(servicesItemsRequest());
    test.inject(u"<iq id='qx1' from='example.org' type='error'>"
                "<error type='cancel'><service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);
    QCOMPARE(watch.state().value(), State::Error);
    QVERIFY(watch.services().value().isEmpty());
#if QXMPP_DEPRECATED_SINCE(1, 18)
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    QVERIFY(watch.loaded().value());
    QT_WARNING_POP
#endif

    // not repeated in the same stream
    auto watch2 = disco->watchServices(Disco::Category::Conference);
    QCOMPARE(watch2.state().value(), State::Error);
    test.expectNoPacket();

    // but in the next one
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Loading);
    discoverMucService(test);
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(serviceJids(watch), QStringList { u"muc.example.org"_s });
}

void tst_QXmppDiscoveryManager::watchServicesConnectionLost()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto watch = disco->watchServices(Disco::Category::Conference);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expect(servicesItemsRequest());
    test.inject(servicesItemsResponse({ u"muc.example.org"_s }));
    test.expect(serviceInfoRequest(u"muc.example.org"_s));
    QCOMPARE(watch.state().value(), State::Loading);

    test.simulateDisconnected();
    QCOMPARE(watch.state().value(), State::Unknown);

    // late responses of the aborted discovery are ignored
    test.inject(mucServiceInfoResponse(u"qx1"_s, u"muc.example.org"_s));
    QCOMPARE(watch.state().value(), State::Unknown);
    QVERIFY(watch.services().value().isEmpty());

    // the discovery is repeated after resumption, the info is cached in this session
    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Loading);
    test.expect(servicesItemsRequest());
    test.inject(servicesItemsResponse({ u"muc.example.org"_s }));
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(serviceJids(watch), QStringList { u"muc.example.org"_s });

    // a completed discovery is not repeated after resumption
    test.simulateDisconnected();
    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Loaded);
    test.expectNoPacket();

    // a lost connection keeps the stale services
    test.simulateDisconnected();
    // the session of the resumed stream has not ended in the test client
    QXmppDiscoveryManagerPrivate::get(disco)->itemsCache.clear();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expect(servicesItemsRequest());
    QCOMPARE(watch.state().value(), State::Stale);
    test.simulateDisconnected();
    QCOMPARE(watch.state().value(), State::Stale);
    QCOMPARE(serviceJids(watch), QStringList { u"muc.example.org"_s });
}

void tst_QXmppDiscoveryManager::watchServicesRefresh()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto watch = disco->watchServices(Disco::Category::Conference);
    Disco::ServicesWatch<QString> convertedWatch(disco->watchServices(Disco::Category::Conference), &QXmppDiscoService::jid);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    discoverMucService(test);
    QCOMPARE(watch.state().value(), State::Loaded);

    // the cached items and info are not used and the services are kept until the end
    watch.refresh();
    QCOMPARE(watch.state().value(), State::Stale);
    QCOMPARE(convertedWatch.state().value(), State::Stale);
    test.expect(servicesItemsRequest());

    // a refresh during a discovery does not start another one
    convertedWatch.refresh();
    test.expectNoPacket();

    test.inject(servicesItemsResponse({ u"muc.example.org"_s, u"chat.example.org"_s }));
    auto id1 = test.expectPacketRandomOrder(serviceInfoRequest(u"muc.example.org"_s));
    auto id2 = test.expectPacketRandomOrder(serviceInfoRequest(u"chat.example.org"_s));
    test.inject(mucServiceInfoResponse(id1, u"muc.example.org"_s));
    QCOMPARE(watch.state().value(), State::Stale);
    QCOMPARE(serviceJids(watch), QStringList { u"muc.example.org"_s });

    test.inject(mucServiceInfoResponse(id2, u"chat.example.org"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(serviceJids(watch).size(), 2);
    QCOMPARE(convertedWatch.state().value(), State::Loaded);
    QCOMPARE(convertedWatch.services().value().size(), 2);
}

void tst_QXmppDiscoveryManager::watchServicesRefreshAfterError()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto watch = disco->watchServices(Disco::Category::Conference);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expect(servicesItemsRequest());
    test.inject(u"<iq id='qx1' from='example.org' type='error'>"
                "<error type='wait'><resource-constraint xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);
    QCOMPARE(watch.state().value(), State::Error);

    // the discovery is retried
    watch.refresh();
    QCOMPARE(watch.state().value(), State::Loading);
    discoverMucService(test);
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(serviceJids(watch), QStringList { u"muc.example.org"_s });

    // a watch without manager does nothing
    QXmppDiscoServicesWatch unconnectedWatch;
    unconnectedWatch.refresh();
    QCOMPARE(unconnectedWatch.state().value(), State::Unknown);
    test.expectNoPacket();
}

void tst_QXmppDiscoveryManager::watchServicesRefreshWhileDisconnected()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto watch = disco->watchServices(Disco::Category::Conference);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    discoverMucService(test);
    test.simulateDisconnected();

    // the discovery starts once the client is connected
    watch.refresh();
    QCOMPARE(watch.state().value(), State::Stale);
    test.expectNoPacket();

    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();
    test.expect(servicesItemsRequest());

    // the refresh is repeated if the connection is lost, the pending request is reused
    test.simulateDisconnected();
    QCOMPARE(watch.state().value(), State::Stale);
    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();
    test.expectNoPacket();
    test.inject(servicesItemsResponse({ u"muc.example.org"_s }));
    test.expect(serviceInfoRequest(u"muc.example.org"_s));
    QCOMPARE(watch.state().value(), State::Stale);
    test.inject(mucServiceInfoResponse(u"qx1"_s, u"muc.example.org"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(serviceJids(watch), QStringList { u"muc.example.org"_s });
}

void tst_QXmppDiscoveryManager::watchServicesStaleWithoutWatch()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    {
        auto watch = disco->watchServices(Disco::Category::Conference);
        test.setStreamManagementState(QXmppClient::NewStream);
        test.simulateConnected();
        discoverMucService(test);
    }

    // no discovery without watches
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expectNoPacket();

    // the services of the previous stream are used until they have been discovered again
    auto watch = disco->watchServices(Disco::Category::Conference);
    QCOMPARE(watch.state().value(), State::Stale);
    QCOMPARE(serviceJids(watch), QStringList { u"muc.example.org"_s });
    test.expect(servicesItemsRequest());
    test.inject(servicesItemsResponse({}));
    QCOMPARE(watch.state().value(), State::Loaded);
    QVERIFY(watch.services().value().isEmpty());
}

void tst_QXmppDiscoveryManager::watchServicesOtherAccount()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto watch = disco->watchServices(Disco::Category::Conference);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    discoverMucService(test);

    // services of another server are not shown as stale services
    test.configuration().setDomain(u"example.net"_s);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Loading);
    QVERIFY(watch.services().value().isEmpty());
    test.expect(u"<iq id='qx1' to='example.net' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
}

void tst_QXmppDiscoveryManager::watchServicesResolve()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    // not connected to a manager
    auto unconnected = QXmppDiscoServicesWatch().resolve();
    QVERIFY(unconnected.isFinished());
    QVERIFY(unconnected.result().isEmpty());

    // keeps the services discovered without other copies of the watch
    auto task = disco->watchServices(Disco::Category::Conference).resolve();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expect(servicesItemsRequest());
    test.inject(servicesItemsResponse({ u"muc.example.org"_s }));
    test.expect(serviceInfoRequest(u"muc.example.org"_s));
    QVERIFY(!task.isFinished());
    test.inject(mucServiceInfoResponse(u"qx1"_s, u"muc.example.org"_s));
    QVERIFY(task.isFinished());
    QCOMPARE(task.result().size(), 1);
    QCOMPARE(task.result().at(0).jid, u"muc.example.org"_s);

    // stale services are returned immediately
    auto watch = disco->watchServices(Disco::Category::Conference);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    auto staleTask = watch.resolve();
    QVERIFY(staleTask.isFinished());
    QCOMPARE(staleTask.result().size(), 1);
}

void tst_QXmppDiscoveryManager::watchServicesConverted()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    Disco::ServicesWatch<QString> watch(disco->watchServices(Disco::Category::Conference), [](const QXmppDiscoService &service) {
        return service.jid;
    });
    auto task = watch.resolve();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Loading);
    discoverMucService(test);

    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(watch.services().value(), QStringList { u"muc.example.org"_s });
    QVERIFY(task.isFinished());
    QCOMPARE(task.result(), QStringList { u"muc.example.org"_s });
    QCOMPARE(watch.discoServicesWatch().services().value().size(), 1);

    Disco::ServicesWatch<QString> unconnected;
    QCOMPARE(unconnected.state().value(), State::Unknown);
    QVERIFY(unconnected.services().value().isEmpty());
}

static QString infoRequest(const QString &to)
{
    return u"<iq id='qx1' to='" + to + u"' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>";
}

static QString infoResponse(const QString &from, const QString &feature)
{
    return u"<iq id='qx1' from='%1' type='result'>"
           "<query xmlns='http://jabber.org/protocol/disco#info'><feature var='%2'/></query>"
           "</iq>"_s.arg(from, feature);
}

static QStringList watchedFeatures(const QXmppDiscoInfoWatch &watch)
{
    const auto info = watch.info().value();
    return info ? info->features() : QStringList {};
}

void tst_QXmppDiscoveryManager::watchInfo()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    // nothing is requested while disconnected
    auto watch = disco->watchServerInfo();
    QCOMPARE(watch.state().value(), State::Unknown);
    QVERIFY(!watch.info().value());
    test.expectNoPacket();

    QList<State> states;
    auto notifier = watch.state().addNotifier([&] { states.append(watch.state().value()); });

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Loading);

    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:mam:2"_s));

    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(watchedFeatures(watch), QStringList { u"urn:xmpp:mam:2"_s });
    QCOMPARE(states, (QList { State::Loading, State::Loaded }));

    // a resumed stream keeps the information
    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();
    test.expectNoPacket();
    QCOMPARE(watch.state().value(), State::Loaded);
}

void tst_QXmppDiscoveryManager::watchInfoShared()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // watches on the same entity only cause one request
    auto watch1 = disco->watchServerInfo();
    auto watch2 = disco->watchServerInfo();
    auto watch3 = disco->watchInfo(u"example.org"_s);
    QCOMPARE(watch3.state().value(), State::Loading);

    test.expect(infoRequest(u"example.org"_s));
    test.expectNoPacket();
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:mam:2"_s));

    for (const auto &watch : { watch1, watch2, watch3 }) {
        QCOMPARE(watch.state().value(), State::Loaded);
        QCOMPARE(watchedFeatures(watch), QStringList { u"urn:xmpp:mam:2"_s });
    }

    // a new watch uses the existing information
    auto watch4 = disco->watchInfo(u"example.org"_s);
    QCOMPARE(watch4.state().value(), State::Loaded);
    test.expectNoPacket();

    // responses to direct requests update the watches
    disco->info(u"example.org"_s, {}, QXmppDiscoveryManager::CachePolicy::Strict);
    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:blocking"_s));
    QCOMPARE(watchedFeatures(watch4), QStringList { u"urn:xmpp:blocking"_s });
    QCOMPARE(watchedFeatures(watch1), QStringList { u"urn:xmpp:blocking"_s });

    // other nodes are watched independently
    auto nodeWatch = disco->watchInfo(u"example.org"_s, u"node"_s);
    QCOMPARE(nodeWatch.state().value(), State::Loading);
    test.expect(u"<iq id='qx1' to='example.org' type='get'><query xmlns='http://jabber.org/protocol/disco#info' node='node'/></iq>"_s);
}

void tst_QXmppDiscoveryManager::watchInfoStale()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto watch = disco->watchInfo(u"muc.example.org"_s);
    test.expect(infoRequest(u"muc.example.org"_s));
    test.inject(infoResponse(u"muc.example.org"_s, u"http://jabber.org/protocol/muc"_s));
    QCOMPARE(watch.state().value(), State::Loaded);

    QList<State> states;
    auto notifier = watch.state().addNotifier([&] { states.append(watch.state().value()); });

    // the old information stays available until the new response arrives
    test.simulateDisconnected();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    QCOMPARE(watch.state().value(), State::Stale);
    QCOMPARE(watchedFeatures(watch), QStringList { u"http://jabber.org/protocol/muc"_s });

    test.expect(infoRequest(u"muc.example.org"_s));
    test.inject(infoResponse(u"muc.example.org"_s, u"urn:xmpp:mix:core:1"_s));

    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(watchedFeatures(watch), QStringList { u"urn:xmpp:mix:core:1"_s });
    QCOMPARE(states, (QList { State::Stale, State::Loaded }));
}

void tst_QXmppDiscoveryManager::watchInfoError()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto watch = disco->watchInfo(u"room@muc.example.org"_s);
    test.expect(infoRequest(u"room@muc.example.org"_s));
    test.inject(u"<iq id='qx1' from='room@muc.example.org' type='error'>"
                "<error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);

    QCOMPARE(watch.state().value(), State::Error);
    QVERIFY(!watch.info().value());

    // the error is an answer and is kept on resumption
    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();
    test.expectNoPacket();

    // the entity is asked again on a new stream
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Loading);

    test.expect(infoRequest(u"room@muc.example.org"_s));
    test.inject(infoResponse(u"room@muc.example.org"_s, u"http://jabber.org/protocol/muc"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
}

void tst_QXmppDiscoveryManager::watchInfoConnectionLost()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto watch = disco->watchServerInfo();
    test.expect(infoRequest(u"example.org"_s));
    QCOMPARE(watch.state().value(), State::Loading);

    // a cancelled request is no answer from the entity
    test.simulateDisconnected();
    test.streamPrivate()->iqManager.cancelAll();
    QCOMPARE(watch.state().value(), State::Unknown);

    // the request is repeated after resumption
    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Loading);
    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:mam:2"_s));
    QCOMPARE(watch.state().value(), State::Loaded);

    // failed refreshes keep the stale information
    watch.refresh();
    test.expect(infoRequest(u"example.org"_s));
    test.streamPrivate()->iqManager.cancelAll();
    QCOMPARE(watch.state().value(), State::Stale);
    QCOMPARE(watchedFeatures(watch), QStringList { u"urn:xmpp:mam:2"_s });
}

void tst_QXmppDiscoveryManager::watchInfoRefresh()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto watch = disco->watchInfo(u"upload.example.org"_s);
    test.expect(infoRequest(u"upload.example.org"_s));
    test.inject(infoResponse(u"upload.example.org"_s, u"urn:xmpp:http:upload:0"_s));
    QCOMPARE(watch.state().value(), State::Loaded);

    watch.refresh();
    QCOMPARE(watch.state().value(), State::Stale);
    test.expect(infoRequest(u"upload.example.org"_s));
    test.inject(infoResponse(u"upload.example.org"_s, u"urn:xmpp:http:upload:1"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(watchedFeatures(watch), QStringList { u"urn:xmpp:http:upload:1"_s });

    // refreshing while disconnected marks the information as stale and requests it on resumption
    test.simulateDisconnected();
    watch.refresh();
    test.expectNoPacket();
    QCOMPARE(watch.state().value(), State::Stale);

    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();
    test.expect(infoRequest(u"upload.example.org"_s));
    test.inject(infoResponse(u"upload.example.org"_s, u"urn:xmpp:http:upload:1"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
}

void tst_QXmppDiscoveryManager::watchInfoFromCache()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setJid(u"alice@example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto fillCache = [&](const QString &jid) {
        disco->info(jid);
        test.expect(infoRequest(jid));
        test.inject(infoResponse(jid, u"muc_public"_s));
    };

    // cached info of untracked entities is shown as stale and requested again
    fillCache(u"room@muc.example.org"_s);
    auto watch = disco->watchInfo(u"room@muc.example.org"_s);
    QCOMPARE(watch.state().value(), State::Stale);
    QCOMPARE(watchedFeatures(watch), QStringList { u"muc_public"_s });
    test.expect(infoRequest(u"room@muc.example.org"_s));

    // further watches share the running request
    auto watch2 = disco->watchInfo(u"room@muc.example.org"_s);
    test.expectNoPacket();
    test.inject(infoResponse(u"room@muc.example.org"_s, u"muc_hidden"_s));
    QCOMPARE(watch2.state().value(), State::Loaded);
    QCOMPARE(watchedFeatures(watch2), QStringList { u"muc_hidden"_s });

    // cached info of tracked entities is up to date
    fillCache(u"tracked@muc.example.org"_s);
    DiscoInfoTracking::setTracked(&test, u"tracked@muc.example.org"_s, true);
    auto trackedWatch = disco->watchInfo(u"tracked@muc.example.org"_s);
    QCOMPARE(trackedWatch.state().value(), State::Loaded);
    test.expectNoPacket();

    // server and account info are only requested on new streams
    fillCache(u"example.org"_s);
    fillCache(u"alice@example.org"_s);
    auto serverWatch = disco->watchServerInfo();
    auto accountWatch = disco->watchAccountInfo();
    QCOMPARE(serverWatch.state().value(), State::Loaded);
    QCOMPARE(accountWatch.state().value(), State::Loaded);
    test.expectNoPacket();
}

void tst_QXmppDiscoveryManager::watchInfoCached()
{
    TestClient test;
    test.configuration().setJid(u"alice@example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto cachedInfo = [&](const QString &jid) {
        auto task = disco->info(jid);
        if (!task.isFinished()) {
            test.expect(infoRequest(jid));
            test.inject(infoResponse(jid, u"muc_public"_s));
            return false;
        }
        return true;
    };

    // the info of a watch is cached after the watch has been destroyed
    {
        auto watch = disco->watchInfo(u"room@muc.example.org"_s);
        test.expect(infoRequest(u"room@muc.example.org"_s));
        test.inject(infoResponse(u"room@muc.example.org"_s, u"muc_public"_s));
        QVERIFY(cachedInfo(u"room@muc.example.org"_s));
    }
    QVERIFY(cachedInfo(u"room@muc.example.org"_s));

    // invalidated info is not used anymore
    DiscoInfoTracking::invalidate(&test, u"room@muc.example.org"_s);
    QVERIFY(!cachedInfo(u"room@muc.example.org"_s));
    QVERIFY(cachedInfo(u"room@muc.example.org"_s));

    // stale info of a watch is not used
    auto watch = disco->watchInfo(u"other@muc.example.org"_s);
    test.expect(infoRequest(u"other@muc.example.org"_s));
    test.inject(infoResponse(u"other@muc.example.org"_s, u"muc_public"_s));
    watch.refresh();
    test.expect(infoRequest(u"other@muc.example.org"_s));
    disco->info(u"other@muc.example.org"_s);
    test.expectNoPacket();
    test.inject(infoResponse(u"other@muc.example.org"_s, u"muc_public"_s));
    QVERIFY(cachedInfo(u"other@muc.example.org"_s));

    // unwatched info is dropped on new streams
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expect(infoRequest(u"other@muc.example.org"_s));
    test.inject(infoResponse(u"other@muc.example.org"_s, u"muc_public"_s));
    QVERIFY(!cachedInfo(u"room@muc.example.org"_s));
    QVERIFY(cachedInfo(u"other@muc.example.org"_s));
}

void tst_QXmppDiscoveryManager::watchInfoTracked()
{
    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto watch = disco->watchInfo(u"room@muc.example.org"_s);
    test.expect(infoRequest(u"room@muc.example.org"_s));
    QVERIFY(!watch.changesTracked().value());

    DiscoInfoTracking::setTracked(&test, u"room@muc.example.org"_s, true);
    QVERIFY(watch.changesTracked().value());
    test.expectNoPacket();

    // only the entity itself is tracked
    auto nodeWatch = disco->watchInfo(u"room@muc.example.org"_s, u"node"_s);
    QVERIFY(!nodeWatch.changesTracked().value());
    auto otherWatch = disco->watchInfo(u"other@muc.example.org"_s);
    QVERIFY(!otherWatch.changesTracked().value());

    // new watches are tracked from the start
    watch = {};
    watch = disco->watchInfo(u"room@muc.example.org"_s);
    QVERIFY(watch.changesTracked().value());

    DiscoInfoTracking::setTracked(&test, u"room@muc.example.org"_s, false);
    QVERIFY(!watch.changesTracked().value());
}

void tst_QXmppDiscoveryManager::watchInfoTrackingEnds()
{
    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto watch = disco->watchInfo(u"room@muc.example.org"_s);
    test.expect(infoRequest(u"room@muc.example.org"_s));
    test.inject(infoResponse(u"room@muc.example.org"_s, u"muc_public"_s));
    DiscoInfoTracking::setTracked(&test, u"room@muc.example.org"_s, true);

    // tracking continues on stream resumption
    test.setStreamResumable(true);
    test.simulateDisconnected();
    QVERIFY(watch.changesTracked().value());
    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();
    QVERIFY(watch.changesTracked().value());

    // and ends with a new stream
    test.simulateDisconnected();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QVERIFY(!watch.changesTracked().value());
    test.expect(infoRequest(u"room@muc.example.org"_s));

    // without stream management it ends on disconnection
    DiscoInfoTracking::setTracked(&test, u"room@muc.example.org"_s, true);
    test.setStreamManagementState(QXmppClient::NoStreamManagement);
    test.setStreamResumable(false);
    test.simulateDisconnected();
    QVERIFY(!watch.changesTracked().value());
}

void tst_QXmppDiscoveryManager::watchInfoInvalidate()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto watch = disco->watchInfo(u"room@muc.example.org"_s);
    test.expect(infoRequest(u"room@muc.example.org"_s));
    test.inject(infoResponse(u"room@muc.example.org"_s, u"muc_public"_s));
    QCOMPARE(watch.state().value(), State::Loaded);

    DiscoInfoTracking::invalidate(&test, u"room@muc.example.org"_s);
    QCOMPARE(watch.state().value(), State::Stale);
    test.expect(infoRequest(u"room@muc.example.org"_s));
    test.inject(infoResponse(u"room@muc.example.org"_s, u"muc_hidden"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(watchedFeatures(watch), QStringList { u"muc_hidden"_s });

    // without a watch only the cache is cleared
    watch = {};
    DiscoInfoTracking::invalidate(&test, u"room@muc.example.org"_s);
    test.expectNoPacket();
    disco->info(u"room@muc.example.org"_s);
    test.expect(infoRequest(u"room@muc.example.org"_s));
}

void tst_QXmppDiscoveryManager::watchInfoReset()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto watch = disco->watchInfo(u"room@muc.example.org/nick"_s);
    test.expect(infoRequest(u"room@muc.example.org/nick"_s));
    test.inject(infoResponse(u"room@muc.example.org/nick"_s, u"urn:xmpp:jingle:1"_s));
    DiscoInfoTracking::setTracked(&test, u"room@muc.example.org/nick"_s, true);

    QList<State> states;
    auto notifier = watch.state().addNotifier([&] { states.append(watch.state().value()); });

    // the old info is not kept and the unavailable entity is not requested
    DiscoInfoTracking::reset(&test, u"room@muc.example.org/nick"_s);
    QCOMPARE(watch.state().value(), State::Unknown);
    QVERIFY(!watch.info().value());
    QVERIFY(!watch.changesTracked().value());
    QCOMPARE(states, QList { State::Unknown });
    test.expectNoPacket();

    // without a watch only the cache is cleared
    watch = {};
    DiscoInfoTracking::reset(&test, u"room@muc.example.org/nick"_s);
    test.expectNoPacket();
}

static QXmppPresence presence(const QString &from, QXmppPresence::Type type = QXmppPresence::Available)
{
    QXmppPresence presence(type);
    presence.setFrom(from);
    return presence;
}

// XEP-0115, example 1
static QXmppPresence capsPresence(const QString &from, const QString &hash = u"sha-1"_s, const QByteArray &ver = "QgayPKawpkPSDYmwT/WM94uAlu0=")
{
    auto p = presence(from);
    p.setCapabilityHash(hash);
    p.setCapabilityNode(u"http://code.google.com/p/exodus"_s);
    p.setCapabilityVer(QByteArray::fromBase64(ver));
    return p;
}

static QString capsRequest(const QString &to, const QString &ver = u"QgayPKawpkPSDYmwT/WM94uAlu0="_s)
{
    return u"<iq id='qx1' to='%1' type='get'>"
           "<query xmlns='http://jabber.org/protocol/disco#info' node='http://code.google.com/p/exodus#%2'/>"
           "</iq>"_s.arg(to, ver);
}

static QString capsResponse(const QString &from, const QString &extraFeature = {})
{
    return u"<iq id='qx1' from='%1' type='result'>"
           "<query xmlns='http://jabber.org/protocol/disco#info' node='http://code.google.com/p/exodus#QgayPKawpkPSDYmwT/WM94uAlu0='>"
           "<identity category='client' name='Exodus 0.9.1' type='pc'/>"
           "<feature var='http://jabber.org/protocol/caps'/>"
           "<feature var='http://jabber.org/protocol/disco#info'/>"
           "<feature var='http://jabber.org/protocol/disco#items'/>"
           "<feature var='http://jabber.org/protocol/muc'/>"
           "%2"
           "</query>"
           "</iq>"_s.arg(from, extraFeature.isEmpty() ? QString() : u"<feature var='" + extraFeature + u"'/>");
}

void tst_QXmppDiscoveryManager::watchInfoPresence()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto watch = disco->watchInfo(u"alice@example.org/phone"_s);
    test.expect(infoRequest(u"alice@example.org/phone"_s));
    test.inject(infoResponse(u"alice@example.org/phone"_s, u"urn:xmpp:jingle:1"_s));
    QCOMPARE(watch.state().value(), State::Loaded);

    // the JID may refer to another entity once it becomes available
    test.injectPresence(presence(u"alice@example.org/phone"_s));
    QCOMPARE(watch.state().value(), State::Loading);
    QVERIFY(!watch.info().value());
    QVERIFY(!watch.changesTracked().value());
    test.expect(infoRequest(u"alice@example.org/phone"_s));
    test.inject(infoResponse(u"alice@example.org/phone"_s, u"urn:xmpp:jingle:1"_s));
    QCOMPARE(watch.state().value(), State::Loaded);

    // further presences do not change anything
    test.injectPresence(presence(u"alice@example.org/phone"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    test.expectNoPacket();

    // the info is dropped when the entity becomes unavailable, it would only answer with an error
    test.injectPresence(presence(u"alice@example.org/phone"_s, QXmppPresence::Unavailable));
    QCOMPARE(watch.state().value(), State::Unknown);
    QVERIFY(!watch.info().value());
    test.expectNoPacket();

    // and requested again once it is available
    test.injectPresence(presence(u"alice@example.org/phone"_s));
    QCOMPARE(watch.state().value(), State::Loading);
    test.expect(infoRequest(u"alice@example.org/phone"_s));
    test.inject(infoResponse(u"alice@example.org/phone"_s, u"urn:xmpp:jingle:1"_s));
    QCOMPARE(watch.state().value(), State::Loaded);

    // errors of requests sent before the entity became unavailable are ignored
    watch.refresh();
    test.expect(infoRequest(u"alice@example.org/phone"_s));
    test.injectPresence(presence(u"alice@example.org/phone"_s, QXmppPresence::Unavailable));
    test.inject(u"<iq id='qx1' from='alice@example.org/phone' type='error'>"
                "<error type='cancel'><service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);
    QCOMPARE(watch.state().value(), State::Unknown);

    // presences of bare JIDs are ignored
    auto bareWatch = disco->watchInfo(u"alice@example.org"_s);
    test.expect(infoRequest(u"alice@example.org"_s));
    test.inject(infoResponse(u"alice@example.org"_s, u"urn:xmpp:mam:2"_s));
    test.injectPresence(presence(u"alice@example.org"_s, QXmppPresence::Unavailable));
    QCOMPARE(bareWatch.state().value(), State::Loaded);
    test.expectNoPacket();
}

static QString aliceInfoResponse(const QString &id, const QString &feature)
{
    return u"<iq id='%1' from='alice@example.org/phone' type='result'>"
           "<query xmlns='http://jabber.org/protocol/disco#info'><feature var='%2'/></query>"
           "</iq>"_s.arg(id, feature);
}

void tst_QXmppDiscoveryManager::watchInfoOutdatedResponses()
{
    using State = QXmppDiscoInfoWatch::State;
    const auto response = aliceInfoResponse;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // the JID may refer to another entity once it becomes available, so the running request is
    // not reused
    auto watch = disco->watchInfo(u"alice@example.org/phone"_s);
    auto oldId = test.expectPacketRandomOrder(infoRequest(u"alice@example.org/phone"_s));
    test.injectPresence(presence(u"alice@example.org/phone"_s));
    auto newId = test.expectPacketRandomOrder(infoRequest(u"alice@example.org/phone"_s));
    QVERIFY(oldId != newId);

    test.inject(response(oldId, u"urn:old"_s));
    QCOMPARE(watch.state().value(), State::Loading);
    QVERIFY(!watch.info().value());
    test.inject(response(newId, u"urn:new"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(watchedFeatures(watch), QStringList { u"urn:new"_s });

    // responses received after the entity has become unavailable are not stored
    watch.refresh();
    auto id = test.expectPacketRandomOrder(infoRequest(u"alice@example.org/phone"_s));
    test.injectPresence(presence(u"alice@example.org/phone"_s, QXmppPresence::Unavailable));
    test.inject(response(id, u"urn:old"_s));
    QCOMPARE(watch.state().value(), State::Unknown);
    QVERIFY(!watch.info().value());

    // the caller of info() still gets the response, but it is not cached
    watch = {};
    auto task = disco->info(u"alice@example.org/phone"_s);
    id = test.expectPacketRandomOrder(infoRequest(u"alice@example.org/phone"_s));
    test.injectPresence(presence(u"alice@example.org/phone"_s));
    test.inject(response(id, u"urn:old"_s));
    QVERIFY(task.isFinished());
    QVERIFY(expectFutureVariant<QXmppDiscoInfo>(task).features().contains(u"urn:old"_s));

    task = disco->info(u"alice@example.org/phone"_s);
    test.expectPacketRandomOrder(infoRequest(u"alice@example.org/phone"_s));
}

void tst_QXmppDiscoveryManager::watchInfoCaps()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // the caps node is requested
    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
    test.expectNoPacket();
    auto watch = disco->watchInfo(u"romeo@montague.lit/orchard"_s);
    QVERIFY(watch.changesTracked().value());
    test.expect(capsRequest(u"romeo@montague.lit/orchard"_s));
    test.inject(capsResponse(u"romeo@montague.lit/orchard"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QVERIFY(watch.watchFeature(QXmpp::Namespace::Muc).supported().value());

    // the info is cached for other entities with the same caps
    auto otherWatch = disco->watchInfo(u"benvolio@montague.lit/garden"_s);
    test.expect(infoRequest(u"benvolio@montague.lit/garden"_s));
    QCOMPARE(otherWatch.state().value(), State::Loading);
    test.injectPresence(capsPresence(u"benvolio@montague.lit/garden"_s));
    QCOMPARE(otherWatch.state().value(), State::Loaded);
    QVERIFY(otherWatch.changesTracked().value());
    QCOMPARE(watchedFeatures(otherWatch), watchedFeatures(watch));
    test.expectNoPacket();
    test.inject(capsResponse(u"benvolio@montague.lit/garden"_s));

    // also on new streams
    otherWatch = {};
    test.simulateDisconnected();
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Stale);
    QVERIFY(!watch.changesTracked().value());
    test.expectNoPacket();
    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QVERIFY(watch.changesTracked().value());
    test.expectNoPacket();

    // the caps are dropped with the presence
    test.injectPresence(presence(u"romeo@montague.lit/orchard"_s, QXmppPresence::Unavailable));
    QVERIFY(!watch.changesTracked().value());
    QCOMPARE(watch.state().value(), State::Unknown);
    test.expectNoPacket();
}

void tst_QXmppDiscoveryManager::watchInfoCapsChanged()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
    auto watch = disco->watchInfo(u"romeo@montague.lit/orchard"_s);
    test.expect(capsRequest(u"romeo@montague.lit/orchard"_s));
    test.inject(capsResponse(u"romeo@montague.lit/orchard"_s));
    QCOMPARE(watch.state().value(), State::Loaded);

    // servers may strip unchanged caps
    test.injectPresence(presence(u"romeo@montague.lit/orchard"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QVERIFY(watch.changesTracked().value());
    test.expectNoPacket();

    // new caps: the old info is kept until the new info has been received
    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s, u"sha-1"_s, "66/0NaeaBKkwk85efJTGmU47vXI="));
    QCOMPARE(watch.state().value(), State::Stale);
    test.expect(capsRequest(u"romeo@montague.lit/orchard"_s, u"66/0NaeaBKkwk85efJTGmU47vXI="_s));
}

void tst_QXmppDiscoveryManager::watchInfoCapsInvalid()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // the info is used for the entity itself
    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
    auto watch = disco->watchInfo(u"romeo@montague.lit/orchard"_s);
    test.expect(capsRequest(u"romeo@montague.lit/orchard"_s));
    test.inject(capsResponse(u"romeo@montague.lit/orchard"_s, u"urn:xmpp:jingle:1"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QVERIFY(watch.watchFeature(u"urn:xmpp:jingle:1"_s).supported().value());

    // but not cached for other entities
    test.injectPresence(capsPresence(u"benvolio@montague.lit/garden"_s));
    auto otherWatch = disco->watchInfo(u"benvolio@montague.lit/garden"_s);
    test.expect(capsRequest(u"benvolio@montague.lit/garden"_s));
    test.inject(capsResponse(u"benvolio@montague.lit/garden"_s));
    QCOMPARE(otherWatch.state().value(), State::Loaded);
    QVERIFY(!otherWatch.watchFeature(u"urn:xmpp:jingle:1"_s).supported().value());

    // the verified info is cached
    test.injectPresence(capsPresence(u"juliet@capulet.lit/balcony"_s));
    auto thirdWatch = disco->watchInfo(u"juliet@capulet.lit/balcony"_s);
    QCOMPARE(thirdWatch.state().value(), State::Loaded);
    test.expectNoPacket();
}

void tst_QXmppDiscoveryManager::watchInfoCapsUnknownHash()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // the info is requested, but not cached
    for (const auto &jid : { u"romeo@montague.lit/orchard"_s, u"benvolio@montague.lit/garden"_s }) {
        test.injectPresence(capsPresence(jid, u"md5"_s));
        auto watch = disco->watchInfo(jid);
        QVERIFY(watch.changesTracked().value());
        test.expect(capsRequest(jid));
        test.inject(capsResponse(jid));
        QCOMPARE(watch.state().value(), State::Loaded);
    }
}

void tst_QXmppDiscoveryManager::watchInfoCapsSameVer()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // only one entity is requested
    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
    test.injectPresence(capsPresence(u"benvolio@montague.lit/garden"_s));
    auto watch = disco->watchInfo(u"romeo@montague.lit/orchard"_s);
    auto otherWatch = disco->watchInfo(u"benvolio@montague.lit/garden"_s);
    test.expect(capsRequest(u"romeo@montague.lit/orchard"_s));
    test.expectNoPacket();
    QCOMPARE(otherWatch.state().value(), State::Loading);

    test.inject(capsResponse(u"romeo@montague.lit/orchard"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(otherWatch.state().value(), State::Loaded);
    test.expectNoPacket();
}

void tst_QXmppDiscoveryManager::watchInfoCapsSameVerInvalid()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
    test.injectPresence(capsPresence(u"benvolio@montague.lit/garden"_s));
    auto watch = disco->watchInfo(u"romeo@montague.lit/orchard"_s);
    auto otherWatch = disco->watchInfo(u"benvolio@montague.lit/garden"_s);
    test.expect(capsRequest(u"romeo@montague.lit/orchard"_s));

    // the other entity is requested if the verification fails
    test.inject(capsResponse(u"romeo@montague.lit/orchard"_s, u"urn:xmpp:jingle:1"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(otherWatch.state().value(), State::Loading);
    test.expect(capsRequest(u"benvolio@montague.lit/garden"_s));
    test.inject(capsResponse(u"benvolio@montague.lit/garden"_s));
    QCOMPARE(otherWatch.state().value(), State::Loaded);
    QVERIFY(!otherWatch.watchFeature(u"urn:xmpp:jingle:1"_s).supported().value());
}

void tst_QXmppDiscoveryManager::watchInfoAwaitPresence()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    auto *d = QXmppDiscoveryManagerPrivate::get(disco);
    auto romeo = disco->watchInfo(u"romeo@montague.lit/orchard"_s);
    auto benvolio = disco->watchInfo(u"benvolio@montague.lit/garden"_s);
    auto juliet = disco->watchInfo(u"juliet@capulet.lit/balcony"_s);
    auto server = disco->watchInfo(u"montague.lit"_s);

    // the info of full JIDs is requested once their presence has been received
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expect(infoRequest(u"montague.lit"_s));
    test.inject(infoResponse(u"montague.lit"_s, u"urn:xmpp:mam:2"_s));
    test.expectNoPacket();
    QCOMPARE(romeo.state().value(), State::Loading);
    QVERIFY(d->presenceTimer.isActive());

    // other watches do not request the info either
    auto otherRomeo = disco->watchInfo(u"romeo@montague.lit/orchard"_s);
    test.expectNoPacket();

    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
    test.expect(capsRequest(u"romeo@montague.lit/orchard"_s));
    test.inject(capsResponse(u"romeo@montague.lit/orchard"_s));
    QCOMPARE(romeo.state().value(), State::Loaded);

    // entities with the same caps need no request
    test.injectPresence(capsPresence(u"benvolio@montague.lit/garden"_s));
    QCOMPARE(benvolio.state().value(), State::Loaded);
    test.expectNoPacket();

    // entities that become unavailable are not requested
    test.injectPresence(presence(u"juliet@capulet.lit/balcony"_s, QXmppPresence::Unavailable));
    QCOMPARE(juliet.state().value(), State::Unknown);
    test.expectNoPacket();

    // the known info is kept while waiting
    test.simulateDisconnected();
    test.simulateConnected();
    QCOMPARE(romeo.state().value(), State::Stale);
    QVERIFY(romeo.info().value());
    test.expect(infoRequest(u"montague.lit"_s));
    test.inject(infoResponse(u"montague.lit"_s, u"urn:xmpp:mam:2"_s));
    test.expectNoPacket();

    // with the same caps the info is loaded without request
    QList<State> states;
    auto notifier = romeo.state().addNotifier([&] { states.append(romeo.state().value()); });
    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
    QCOMPARE(romeo.state().value(), State::Loaded);
    QCOMPARE(states, QList { State::Loaded });
    test.expectNoPacket();
}

void tst_QXmppDiscoveryManager::watchInfoAwaitPresenceTimeout()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    auto *d = QXmppDiscoveryManagerPrivate::get(disco);
    auto watch = disco->watchInfo(u"coven@chat.shakespeare.lit/firstwitch"_s);

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expectNoPacket();

    // the waiting continues on resumed streams
    test.simulateDisconnected();
    QVERIFY(!d->presenceTimer.isActive());
    QCOMPARE(watch.state().value(), State::Unknown);
    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Loading);
    test.expectNoPacket();

    // entities without presence are requested after a timeout
    QVERIFY(d->presenceTimer.isActive());
    d->presenceTimer.setInterval(0);
    d->presenceTimer.start();
    QTRY_VERIFY(!d->presenceTimer.isActive());
    test.expect(infoRequest(u"coven@chat.shakespeare.lit/firstwitch"_s));
    test.inject(infoResponse(u"coven@chat.shakespeare.lit/firstwitch"_s, u"urn:xmpp:jingle:1"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
}

// Finishes loads only when requested, so waiting entities can be tested.
class TestCapsStorage : public QXmppEntityCapsStorage
{
public:
    QXmppTask<std::optional<QString>> load(const Key &key) override
    {
        QXmppPromise<std::optional<QString>> promise;
        auto task = promise.task();
        loads.push_back({ key, std::move(promise) });
        return task;
    }
    QXmppTask<void> store(const QList<Key> &keys, const QString &xml) override
    {
        for (const auto &key : keys) {
            entries.push_back({ key, xml });
        }
        return makeReadyTask();
    }

    std::optional<QString> find(const Key &key) const
    {
        auto itr = std::ranges::find(entries, key, &std::pair<Key, QString>::first);
        return itr != entries.end() ? std::optional(itr->second) : std::nullopt;
    }
    void finishLoads()
    {
        for (auto &[key, promise] : std::exchange(loads, {})) {
            promise.finish(find(key));
        }
    }

    std::vector<std::pair<Key, QXmppPromise<std::optional<QString>>>> loads;
    std::vector<std::pair<Key, QString>> entries;
};

static const QXmppEntityCapsStorage::Key capsStorageKey { QXmppEntityCapsStorage::Method::EntityCapabilities, QXmpp::HashAlgorithm::Sha1, QByteArray::fromBase64("QgayPKawpkPSDYmwT/WM94uAlu0=") };

void tst_QXmppDiscoveryManager::entityCapsStorage()
{
    using State = QXmppDiscoInfoWatch::State;

    auto storage = std::make_shared<TestCapsStorage>();
    {
        TestClient test;
        auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
        disco->setEntityCapsStorage(storage);
        QCOMPARE(disco->entityCapsStorage(), storage);
        test.setStreamManagementState(QXmppClient::NewStream);
        test.simulateConnected();

        // unknown info is requested and stored once it has been verified
        test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
        auto watch = disco->watchInfo(u"romeo@montague.lit/orchard"_s);
        test.expectNoPacket();
        QCOMPARE(storage->loads.size(), 1);
        storage->finishLoads();
        test.expect(capsRequest(u"romeo@montague.lit/orchard"_s));
        test.inject(capsResponse(u"romeo@montague.lit/orchard"_s));
        QCOMPARE(watch.state().value(), State::Loaded);

        const auto xml = storage->find(capsStorageKey);
        QVERIFY(xml);
        QVERIFY(xml->contains(u"http://jabber.org/protocol/muc"_s));
        QVERIFY(!xml->contains(u"node="_s));

        // unverified info is not stored
        test.injectPresence(capsPresence(u"benvolio@montague.lit/garden"_s, u"sha-1"_s, "66/0NaeaBKkwk85efJTGmU47vXI="));
        auto otherWatch = disco->watchInfo(u"benvolio@montague.lit/garden"_s);
        storage->finishLoads();
        test.expect(capsRequest(u"benvolio@montague.lit/garden"_s, u"66/0NaeaBKkwk85efJTGmU47vXI="_s));
        test.inject(capsResponse(u"benvolio@montague.lit/garden"_s));
        QCOMPARE(otherWatch.state().value(), State::Loaded);
        QCOMPARE(storage->entries.size(), 1);
    }

    // the stored info is used by other sessions and only loaded once for the same caps
    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    disco->setEntityCapsStorage(storage);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
    test.injectPresence(capsPresence(u"benvolio@montague.lit/garden"_s));
    auto watch = disco->watchInfo(u"romeo@montague.lit/orchard"_s);
    auto otherWatch = disco->watchInfo(u"benvolio@montague.lit/garden"_s);
    QCOMPARE(storage->loads.size(), 1);
    QCOMPARE(watch.state().value(), State::Loading);

    storage->finishLoads();
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(otherWatch.state().value(), State::Loaded);
    QVERIFY(watch.watchFeature(QXmpp::Namespace::Muc).supported().value());
    test.expectNoPacket();
}

void tst_QXmppDiscoveryManager::entityCapsStorageInvalid()
{
    using State = QXmppDiscoInfoWatch::State;

    // e.g. corrupted or modified by another application
    auto storage = std::make_shared<TestCapsStorage>();
    storage->entries.push_back({ capsStorageKey,
                                 u"<query xmlns='http://jabber.org/protocol/disco#info'>"
                                 "<identity category='client' name='Exodus 0.9.1' type='pc'/>"
                                 "<feature var='urn:xmpp:jingle:1'/>"
                                 "</query>"_s });

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    disco->setEntityCapsStorage(storage);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
    auto watch = disco->watchInfo(u"romeo@montague.lit/orchard"_s);
    storage->finishLoads();
    test.expect(capsRequest(u"romeo@montague.lit/orchard"_s));
    test.inject(capsResponse(u"romeo@montague.lit/orchard"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QVERIFY(!watch.watchFeature(u"urn:xmpp:jingle:1"_s).supported().value());
}

void tst_QXmppDiscoveryManager::infoCaps()
{
    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    test.injectPresence(capsPresence(u"romeo@montague.lit/orchard"_s));
    auto task = disco->info(u"romeo@montague.lit/orchard"_s);
    test.expect(capsRequest(u"romeo@montague.lit/orchard"_s));
    test.inject(capsResponse(u"romeo@montague.lit/orchard"_s));
    QVERIFY(expectFutureVariant<QXmppDiscoInfo>(task).features().contains(u"http://jabber.org/protocol/muc"_s));

    // cached info is up to date, also with the strict policy
    test.injectPresence(capsPresence(u"benvolio@montague.lit/garden"_s));
    task = disco->info(u"benvolio@montague.lit/garden"_s, {}, QXmppDiscoveryManager::CachePolicy::Strict);
    QVERIFY(task.isFinished());
    QVERIFY(expectFutureVariant<QXmppDiscoInfo>(task).features().contains(u"http://jabber.org/protocol/muc"_s));
    test.expectNoPacket();

    // unverified info is only requested once, too
    test.injectPresence(capsPresence(u"mercutio@verona.lit/street"_s, u"sha-1"_s, "66/0NaeaBKkwk85efJTGmU47vXI="));
    task = disco->info(u"mercutio@verona.lit/street"_s);
    test.expect(capsRequest(u"mercutio@verona.lit/street"_s, u"66/0NaeaBKkwk85efJTGmU47vXI="_s));
    test.inject(capsResponse(u"mercutio@verona.lit/street"_s));
    QVERIFY(expectFutureVariant<QXmppDiscoInfo>(task).features().contains(u"http://jabber.org/protocol/muc"_s));
    task = disco->info(u"mercutio@verona.lit/street"_s, {}, QXmppDiscoveryManager::CachePolicy::Strict);
    QVERIFY(task.isFinished());
    test.expectNoPacket();
}

void tst_QXmppDiscoveryManager::watchAccountInfoAccountChange()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setJid(u"alice@example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto watch = disco->watchAccountInfo();
    test.expect(infoRequest(u"alice@example.org"_s));
    test.inject(infoResponse(u"alice@example.org"_s, u"urn:xmpp:mam:2"_s));
    QCOMPARE(watch.state().value(), State::Loaded);

    // information of another account is not shown as stale information
    test.simulateDisconnected();
    test.configuration().setJid(u"bob@example.net"_s);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    QCOMPARE(watch.state().value(), State::Loading);
    QVERIFY(!watch.info().value());

    test.expect(infoRequest(u"bob@example.net"_s));
    test.inject(infoResponse(u"bob@example.net"_s, u"urn:xmpp:mix:pam:2"_s));
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(watchedFeatures(watch), QStringList { u"urn:xmpp:mix:pam:2"_s });
}

void tst_QXmppDiscoveryManager::watchInfoLifetime()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // an unwatched entity is not requested again on a new stream
    {
        auto watch = disco->watchServerInfo();
        test.expect(infoRequest(u"example.org"_s));
    }
    // done by the stream when a new stream is opened
    test.streamPrivate()->iqManager.cancelAll();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expectNoPacket();

    auto watch = disco->watchServerInfo();
    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:mam:2"_s));

    // watches stay usable after the manager has been deleted
    test.removeExtension(disco);

    watch.refresh();
    test.expectNoPacket();
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(watchedFeatures(watch), QStringList { u"urn:xmpp:mam:2"_s });
}

void tst_QXmppDiscoveryManager::watchInfoModifiedByNotifier()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // user code destroys the notified watch and creates new ones while being notified
    constexpr qsizetype createdCount = 32;
    std::optional<QXmppDiscoInfoWatch> watch;
    std::vector<QXmppDiscoInfoWatch> createdWatches;
    QList<State> states;
    QPropertyNotifier notifier;
    auto watchServer = [&] {
        watch = disco->watchServerInfo();
        notifier = watch->state().addNotifier([&] {
            states.append(watch->state().value());
            watch.reset();
            for (auto i = qsizetype(createdWatches.size()); i < createdCount; i++) {
                createdWatches.push_back(disco->watchInfo(u"service%1.example.org"_s.arg(i)));
            }
        });
    };

    // notified by a response
    watchServer();
    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:mam:2"_s));

    QCOMPARE(states, QList { State::Loaded });
    QVERIFY(!watch);
    QCOMPARE(qsizetype(createdWatches.size()), createdCount);

    // notified on a new stream
    watchServer();
    QCOMPARE(watch->state().value(), State::Loaded);
    createdWatches.clear();

    test.streamPrivate()->iqManager.cancelAll();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    QCOMPARE(states, (QList { State::Loaded, State::Stale }));
    QVERIFY(!watch);
    QCOMPARE(qsizetype(createdWatches.size()), createdCount);

    // the map is still consistent, the known info is kept by the running request
    auto serverWatch = disco->watchServerInfo();
    QCOMPARE(serverWatch.state().value(), State::Stale);
    QVERIFY(serverWatch.info().value());
    auto id = test.expectPacketRandomOrder(infoRequest(u"example.org"_s));
    test.inject(u"<iq id='" + id + u"' from='example.org' type='result'>"
                                   "<query xmlns='http://jabber.org/protocol/disco#info'><feature var='urn:xmpp:mam:2'/></query>"
                                   "</iq>");
    QCOMPARE(serverWatch.state().value(), State::Loaded);
}

void tst_QXmppDiscoveryManager::watchInfoDefault()
{
    QXmppDiscoInfoWatch watch;
    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Unknown);
    QVERIFY(!watch.info().value());

    watch.refresh();
    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Unknown);
}

static QString infoResponse(const QString &from, const QStringList &features)
{
    QString featureElements;
    for (const auto &feature : features) {
        featureElements += u"<feature var='%1'/>"_s.arg(feature);
    }
    return u"<iq id='qx1' from='%1' type='result'>"
           "<query xmlns='http://jabber.org/protocol/disco#info'>%2</query>"
           "</iq>"_s.arg(from, featureElements);
}

void tst_QXmppDiscoveryManager::watchFeature()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    auto mam = disco->watchServerInfo().watchFeature(u"urn:xmpp:mam:2"_s);
    auto blocking = disco->watchServerInfo().watchFeature(u"urn:xmpp:blocking"_s);
    QVERIFY(!mam.supported().value());
    QCOMPARE(mam.state().value(), State::Unknown);

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QVERIFY(!mam.supported().value());
    QCOMPARE(mam.state().value(), State::Loading);

    // feature watches share the request of their info watch
    test.expect(infoRequest(u"example.org"_s));
    test.expectNoPacket();
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:mam:2"_s));

    QVERIFY(mam.supported().value());
    QCOMPARE(mam.state().value(), State::Loaded);
    QVERIFY(!blocking.supported().value());
    QCOMPARE(blocking.state().value(), State::Loaded);
}

void tst_QXmppDiscoveryManager::watchFeatures()
{
    TestClient test;
    test.configuration().setJid(u"alice@example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto info = disco->watchAccountInfo();
    auto mix = info.watchFeatures({ u"urn:xmpp:mix:pam:2"_s, u"urn:xmpp:mix:pam:2#archive"_s });
    auto none = info.watchFeatures(QStringList {});
    QVERIFY(!mix.supported().value());
    QVERIFY(!none.supported().value());

    test.expect(infoRequest(u"alice@example.org"_s));
    test.inject(infoResponse(u"alice@example.org"_s, u"urn:xmpp:mix:pam:2"_s));

    // all features must be supported
    QVERIFY(!mix.supported().value());
    QVERIFY(none.supported().value());

    info.refresh();
    test.expect(infoRequest(u"alice@example.org"_s));
    test.inject(infoResponse(u"alice@example.org"_s, QStringList { u"urn:xmpp:mix:pam:2"_s, u"urn:xmpp:mix:pam:2#archive"_s }));
    QVERIFY(mix.supported().value());
}

void tst_QXmppDiscoveryManager::watchFeatureStale()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto mam = disco->watchServerInfo().watchFeature(u"urn:xmpp:mam:2"_s);
    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:mam:2"_s));
    QVERIFY(mam.supported().value());

    int supportedChanges = 0;
    auto notifier = mam.supported().addNotifier([&] { supportedChanges++; });

    // the support stays available while the information is refreshed
    test.streamPrivate()->iqManager.cancelAll();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QCOMPARE(mam.state().value(), State::Stale);
    QVERIFY(mam.supported().value());

    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:mam:2"_s));
    QCOMPARE(mam.state().value(), State::Loaded);
    QVERIFY(mam.supported().value());
    QCOMPARE(supportedChanges, 0);

    // changed support is applied
    test.streamPrivate()->iqManager.cancelAll();
    test.simulateConnected();
    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:blocking"_s));
    QVERIFY(!mam.supported().value());
    QCOMPARE(supportedChanges, 1);
}

void tst_QXmppDiscoveryManager::watchFeatureError()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto muc = disco->watchInfo(u"room@muc.example.org"_s).watchFeature(u"http://jabber.org/protocol/muc"_s);
    test.expect(infoRequest(u"room@muc.example.org"_s));
    test.inject(u"<iq id='qx1' from='room@muc.example.org' type='error'>"
                "<error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);

    QCOMPARE(muc.state().value(), State::Error);
    QVERIFY(!muc.supported().value());
}

void tst_QXmppDiscoveryManager::watchFeatureLifetime()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    // the feature watch keeps its info watch alive
    auto mam = disco->watchServerInfo().watchFeature(u"urn:xmpp:mam:2"_s);
    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:mam:2"_s));
    QVERIFY(mam.supported().value());

    // bindings on the feature watch are updated
    QProperty<bool> enabled;
    enabled.setBinding(mam.supported().makeBinding());
    QVERIFY(enabled.value());

    test.streamPrivate()->iqManager.cancelAll();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:blocking"_s));
    QVERIFY(!enabled.value());
}

void tst_QXmppDiscoveryManager::watchFeatureNamespace()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto info = disco->watchServerInfo();
    auto mam = info.watchFeature(QXmpp::Namespace::Mam2);
    auto mamAndBlocking = info.watchFeatures({ QXmpp::Namespace::Mam2, QXmpp::Namespace::Blocking });
    auto carbons = info.watchFeatures({ QXmpp::Namespace::Carbons2 });

    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, QStringList { u"urn:xmpp:mam:2"_s, u"urn:xmpp:blocking"_s }));

    QVERIFY(mam.supported().value());
    QVERIFY(mamAndBlocking.supported().value());
    QVERIFY(!carbons.supported().value());
}

void tst_QXmppDiscoveryManager::watchFeatureDefault()
{
    QXmppDiscoFeatureWatch watch;
    QCOMPARE(watch.state().value(), QXmppDiscoInfoWatch::State::Unknown);
    QVERIFY(!watch.supported().value());
}

void tst_QXmppDiscoveryManager::resolveFeature()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    // waits for the connection and the response, the task keeps the temporary watch alive
    auto task = disco->watchServerInfo().watchFeature(u"urn:xmpp:mam:2"_s).resolve();
    QVERIFY(!task.isFinished());

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expect(infoRequest(u"example.org"_s));
    QVERIFY(!task.isFinished());

    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:mam:2"_s));
    QVERIFY(task.isFinished());
    QVERIFY(task.result());

    // known information
    auto blocking = disco->watchServerInfo().watchFeature(u"urn:xmpp:blocking"_s).resolve();
    QVERIFY(blocking.isFinished());
    QVERIFY(!blocking.result());

    // stale information is used without waiting for the new response
    auto mam = disco->watchServerInfo().watchFeature(u"urn:xmpp:mam:2"_s);
    test.simulateDisconnected();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QCOMPARE(mam.state().value(), State::Stale);

    auto stale = mam.resolve();
    QVERIFY(stale.isFinished());
    QVERIFY(stale.result());
}

void tst_QXmppDiscoveryManager::resolveFeatureError()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    auto task = disco->watchInfo(u"room@muc.example.org"_s).watchFeature(u"http://jabber.org/protocol/muc"_s).resolve();
    test.expect(infoRequest(u"room@muc.example.org"_s));
    test.inject(u"<iq id='qx1' from='room@muc.example.org' type='error'>"
                "<error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
                "</iq>"_s);

    QVERIFY(task.isFinished());
    QVERIFY(!task.result());
}

void tst_QXmppDiscoveryManager::resolveFeatureDefault()
{
    auto task = QXmppDiscoFeatureWatch().resolve();
    QVERIFY(task.isFinished());
    QVERIFY(!task.result());
}

void tst_QXmppDiscoveryManager::resolveFeatureManagerDestroyed()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();

    bool called = false;
    auto task = disco->watchServerInfo().watchFeature(u"urn:xmpp:mam:2"_s).resolve();
    task.then(&test, [&](bool) { called = true; });

    // the waiting task is cancelled
    test.removeExtension(disco);
    QVERIFY(!called);
}

void tst_QXmppDiscoveryManager::resolveFeatureContinuation()
{
    TestClient test;
    test.configuration().setDomain(u"example.org"_s);
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    std::optional<QXmppDiscoInfoWatch> info = disco->watchServerInfo();
    std::vector<QXmppDiscoInfoWatch> created;
    bool called = false;

    // the continuation runs while the watch is notified and modifies the watches
    info->watchFeature(u"urn:xmpp:mam:2"_s).resolve().then(&test, [&](bool supported) {
        called = true;
        QVERIFY(supported);
        info.reset();
        for (int i = 0; i < 32; i++) {
            created.push_back(disco->watchInfo(u"user%1@example.org"_s.arg(i)));
        }
    });

    test.expect(infoRequest(u"example.org"_s));
    test.inject(infoResponse(u"example.org"_s, u"urn:xmpp:mam:2"_s));

    QVERIFY(called);
    QVERIFY(!info);
    QCOMPARE(created.size(), size_t(32));
    QCOMPARE(disco->watchServerInfo().state().value(), QXmppDiscoInfoWatch::State::Loaded);
}

}  // namespace Discovery

// ============================================================

namespace Roster {

using namespace QXmpp::Private;

class tst_QXmppRosterManager : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void initTestCase();

    Q_SLOT void testDiscoFeatures();
    Q_SLOT void testRenameItem();
    Q_SLOT void testSubscriptionRequestReceived();
    Q_SLOT void testMovedSubscriptionRequestReceived_data();
    Q_SLOT void testMovedSubscriptionRequestReceived();
    Q_SLOT void testAddItem();
    Q_SLOT void testRemoveItem();
    Q_SLOT void pushSender();
    Q_SLOT void testUpdateGroups();
    Q_SLOT void testDefaultStorage();
    Q_SLOT void testSetStorage();
    Q_SLOT void testPushPersistsAdd();
    Q_SLOT void testPushPersistsRemove();
    Q_SLOT void testClearCache();
    Q_SLOT void testRosterIqVerSerialization();
    Q_SLOT void presencesKeptOnResumption();

private:
    QXmppClient client;
    QXmppLogger logger;
    QXmppRosterManager *manager;
};

void tst_QXmppRosterManager::initTestCase()
{
    client.configuration().setJid(u"juliet@capulet.lit"_s);
    logger.setLoggingType(QXmppLogger::SignalLogging);
    client.setLogger(&logger);

    manager = client.findExtension<QXmppRosterManager>();
}

void tst_QXmppRosterManager::presencesKeptOnResumption()
{
    TestClient test;
    auto *roster = test.addNewExtension<QXmppRosterManager>(&test);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();

    QXmppPresence presence;
    presence.setFrom(u"alice@example.org/phone"_s);
    test.injectPresence(presence);
    QCOMPARE(roster->getResources(u"alice@example.org"_s), QStringList { u"phone"_s });

    // presence changes are received after the resumption
    test.setStreamResumable(true);
    test.simulateDisconnected();
    test.setStreamManagementState(QXmppClient::ResumedStream);
    test.simulateConnected();
    QCOMPARE(roster->getResources(u"alice@example.org"_s), QStringList { u"phone"_s });

    test.setStreamResumable(false);
    test.simulateDisconnected();
    QVERIFY(roster->getResources(u"alice@example.org"_s).isEmpty());
}

void tst_QXmppRosterManager::testDiscoFeatures()
{
    QCOMPARE(addedDiscoveryFeatures<QXmppRosterManager>(), QStringList());
}

void tst_QXmppRosterManager::testRenameItem()
{
    // used to clean up lambda signal connections
    QObject context;

    auto createItem = [](const QString &jid, const QString &ask = {}) -> QXmppRosterIq::Item {
        QXmppRosterIq::Item item;
        item.setBareJid(jid);
        item.setSubscriptionStatus(ask);
        return item;
    };

    // fill roster with initial contacts to rename
    QXmppRosterIq initialItems;
    initialItems.setType(QXmppIq::Set);
    initialItems.addItem(createItem("stpeter@jabber.org"));
    initialItems.addItem(createItem("bob@qxmpp.org"));

    QVERIFY(TestClient::handleStanza(manager, writePacketToDom(initialItems)));

    // set a subscription state for bob (the subscription state MUST NOT be
    // sent when renaming an item, so we need to check that it's not)
    QXmppRosterIq bobAsk;
    bobAsk.setType(QXmppIq::Set);
    bobAsk.addItem(createItem("bob@qxmpp.org", "subscribe"));

    QVERIFY(TestClient::handleStanza(manager, writePacketToDom(bobAsk)));
    QCOMPARE(manager->getRosterEntry("bob@qxmpp.org").subscriptionStatus(), u"subscribe"_s);

    // rename bob
    bool requestSent = false;
    connect(&logger, &QXmppLogger::message, &context, [&](QXmppLogger::MessageType type, const QString &text) {
        if (type == QXmppLogger::SentMessage) {
            requestSent = true;

            QXmppRosterIq renameRequest;
            parsePacket(renameRequest, text.toUtf8());
            QCOMPARE(renameRequest.items().size(), 1);
            QCOMPARE(renameRequest.items().first().bareJid(), u"bob@qxmpp.org"_s);
            QCOMPARE(renameRequest.items().first().name(), u"Bob"_s);
            // check that subscription state ('ask') for bob is not included
            QVERIFY(renameRequest.items().first().subscriptionStatus().isNull());
        }
    });

    manager->renameItem("bob@qxmpp.org", "Bob");
    QVERIFY(requestSent);
}

void tst_QXmppRosterManager::testSubscriptionRequestReceived()
{
    QXmppPresence presence;
    presence.setType(QXmppPresence::Subscribe);
    presence.setFrom(u"alice@example.org/notebook"_s);
    presence.setStatusText(u"Hi, I'm Alice."_s);

    bool subscriptionRequestReceived = false;

    connect(manager, &QXmppRosterManager::subscriptionRequestReceived, this, [&](const QString &subscriberBareJid, const QXmppPresence &presence) {
        subscriptionRequestReceived = true;

        QCOMPARE(subscriberBareJid, u"alice@example.org"_s);
        QCOMPARE(presence.statusText(), u"Hi, I'm Alice."_s);
    });

    Q_EMIT client.presenceReceived(presence);
    QVERIFY(subscriptionRequestReceived);
}

void tst_QXmppRosterManager::testMovedSubscriptionRequestReceived_data()
{
    QTest::addColumn<bool>("movedManagerAdded");
    QTest::addColumn<QString>("oldJid");
    QTest::addColumn<QString>("oldJidResponse");
    QTest::addColumn<bool>("valid");

    QTest::newRow("noMovedManagerNoJid")
        << false
        << QString()
        << QString()
        << false;
    QTest::newRow("noMovedManagerJid")
        << false
        << u"old@example.org"_s
        << QString()
        << false;
    QTest::newRow("oldJidEmpty")
        << true
        << QString()
        << QString()
        << false;
    QTest::newRow("oldJidNotInRoster")
        << true
        << u"old-invalid@example.org"_s
        << QString()
        << false;
    QTest::newRow("oldJidRespondingWithError")
        << true
        << u"old@example.org"_s
        << u"<iq id='qx1' from='old@example.org' type='error'>"
           u"<error type='cancel'>"
           u"<not-allowed xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
           u"</error>"
           u"</iq>"_s
        << false;
    QTest::newRow("oldJidValid")
        << true
        << u"old@example.org"_s
        << u"<iq id='qx1' from='old@example.org' type='result'>"
           "<pubsub xmlns='http://jabber.org/protocol/pubsub'>"
           "<items node='urn:xmpp:moved:1'>"
           "<item id='current'>"
           "<moved xmlns='urn:xmpp:moved:1'>"
           "<new-jid>new@example.org</new-jid>"
           "</moved>"
           "</item>"
           "</items>"
           "</pubsub>"
           "</iq>"_s
        << true;
}

void tst_QXmppRosterManager::testMovedSubscriptionRequestReceived()
{
    TestClient client;
    client.configuration().setJid(u"alice@example.org"_s);
    auto *rosterManager = client.addNewExtension<QXmppRosterManager>(&client);

    QFETCH(bool, movedManagerAdded);
    QFETCH(QString, oldJid);
    QFETCH(QString, oldJidResponse);
    QFETCH(bool, valid);

    if (movedManagerAdded) {
        client.addNewExtension<QXmppDiscoveryManager>();
        client.addNewExtension<QXmppPubSubManager>();
        client.addNewExtension<QXmppMovedManager>();

        QXmppRosterIq::Item rosterItem;
        rosterItem.setBareJid(u"old@example.org"_s);
        rosterItem.setSubscriptionType(QXmppRosterIq::Item::SubscriptionType::Both);

        QXmppRosterIq rosterIq;
        rosterIq.setType(QXmppIq::Set);
        rosterIq.setItems({ rosterItem });
        TestClient::handleStanza(rosterManager, writePacketToDom(rosterIq));
    }

    QXmppPresence presence;
    presence.setType(QXmppPresence::Subscribe);
    presence.setFrom(u"new@example.org/notebook"_s);
    presence.setOldJid(oldJid);

    bool subscriptionRequestReceived = false;
    client.resetIdCount();

    connect(rosterManager, &QXmppRosterManager::subscriptionRequestReceived, this, [&](const QString &subscriberBareJid, const QXmppPresence &presence) {
        subscriptionRequestReceived = true;
        QCOMPARE(subscriberBareJid, u"new@example.org"_s);
        if (valid && movedManagerAdded) {
            QCOMPARE(oldJid, presence.oldJid());
        } else {
            QVERIFY(presence.oldJid().isEmpty());
        }
    });

    Q_EMIT client.presenceReceived(presence);

    if (!oldJidResponse.isEmpty()) {
        client.inject(oldJidResponse);
    }

    QVERIFY(subscriptionRequestReceived);
}

void tst_QXmppRosterManager::testAddItem()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit"_s);
    auto *rosterManager = test.addNewExtension<QXmppRosterManager>(&test);

    auto future = rosterManager->addRosterItem("contact@example.org");
    test.expect("<iq id='qx1' type='set'><query xmlns='jabber:iq:roster'><item jid='contact@example.org'/></query></iq>");
    test.inject<QString>("<iq id='qx1' type='result'/>");
    expectFutureVariant<QXmpp::Success>(future);

    future = rosterManager->addRosterItem("contact@example.org");
    test.expect("<iq id='qx1' type='set'><query xmlns='jabber:iq:roster'><item jid='contact@example.org'/></query></iq>");
    test.inject<QString>(R"(
<iq id='qx1' type='error'>
    <error type='modify'>
        <not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>
        <text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>This is not allowed</text>
    </error>
</iq>)");
    auto err = expectFutureVariant<QXmppError>(future);
    auto error = err.value<QXmppStanza::Error>().value();
    QCOMPARE(error.type(), QXmppStanza::Error::Modify);
    QCOMPARE(error.text(), u"This is not allowed"_s);
}

void tst_QXmppRosterManager::testRemoveItem()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit"_s);
    auto *rosterManager = test.addNewExtension<QXmppRosterManager>(&test);

    auto future = rosterManager->removeRosterItem("contact@example.org");
    test.expect("<iq id='qx1' type='set'><query xmlns='jabber:iq:roster'><item jid='contact@example.org' subscription='remove'/></query></iq>");
    test.inject<QString>("<iq id='qx1' type='result'/>");
    expectFutureVariant<QXmpp::Success>(future);

    future = rosterManager->removeRosterItem("contact@example.org");
    test.expect("<iq id='qx1' type='set'><query xmlns='jabber:iq:roster'><item jid='contact@example.org' subscription='remove'/></query></iq>");
    test.inject<QString>(R"(
<iq id='qx1' type='error'>
    <error type='cancel'>
        <item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>
        <text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>Not found</text>
    </error>
</iq>)");
    auto err = expectFutureVariant<QXmppError>(future);
    auto error = err.value<QXmppStanza::Error>().value();
    QCOMPARE(error.type(), QXmppStanza::Error::Cancel);
    QCOMPARE(error.text(), u"Not found"_s);
}

void tst_QXmppRosterManager::pushSender()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit/balcony"_s);
    auto *rosterManager = test.addNewExtension<QXmppRosterManager>(&test);

    auto push = [](const QString &from, const QString &jid) {
        return u"<iq id='push' %1 type='set'><query xmlns='jabber:iq:roster'><item jid='%2'/></query></iq>"_s.arg(from, jid);
    };

    test.handleStanza(push(u"from='juliet@capulet.lit/other'"_s, u"mallory@example.org"_s));
    test.handleStanza(push(u"from='romeo@montague.lit'"_s, u"mallory@example.org"_s));
    QVERIFY(rosterManager->getRosterBareJids().isEmpty());

    test.handleStanza(push(u"from='juliet@capulet.lit'"_s, u"romeo@montague.lit"_s));
    test.handleStanza(push({}, u"nurse@capulet.lit"_s));
    QCOMPARE(rosterManager->getRosterBareJids().size(), 2);
}

void tst_QXmppRosterManager::testUpdateGroups()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit"_s);
    auto *rosterManager = test.addNewExtension<QXmppRosterManager>(&test);

    // seed the roster with a contact that has a name (to verify it is preserved);
    // a roster push (type set) is needed, since handleStanza() only stores those
    QXmppRosterIq::Item item;
    item.setBareJid(u"contact@example.org"_s);
    item.setName(u"Romeo"_s);
    QXmppRosterIq initialItems;
    initialItems.setType(QXmppIq::Set);
    initialItems.addItem(item);
    QVERIFY(TestClient::handleStanza(rosterManager, writePacketToDom(initialItems)));
    // discard the result IQ the manager sends in response to the push
    test.ignore();

    // success: groups are replaced and the name is preserved
    auto future = rosterManager->updateRosterGroups(u"contact@example.org"_s, { u"Friends"_s });
    test.expect("<iq id='qx1' type='set'><query xmlns='jabber:iq:roster'><item jid='contact@example.org' name='Romeo'><group>Friends</group></item></query></iq>");
    test.inject<QString>("<iq id='qx1' type='result'/>");
    expectFutureVariant<QXmpp::Success>(future);

    // unknown JID: ready error, no IQ sent
    auto missing = rosterManager->updateRosterGroups(u"stranger@example.org"_s, { u"Friends"_s });
    test.expectNoPacket();
    expectFutureVariant<QXmppError>(missing);

    // error response
    future = rosterManager->updateRosterGroups(u"contact@example.org"_s, { u"Family"_s });
    test.expect("<iq id='qx1' type='set'><query xmlns='jabber:iq:roster'><item jid='contact@example.org' name='Romeo'><group>Family</group></item></query></iq>");
    test.inject<QString>(R"(
<iq id='qx1' type='error'>
    <error type='modify'>
        <not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>
        <text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>This is not allowed</text>
    </error>
</iq>)");
    auto err = expectFutureVariant<QXmppError>(future);
    auto error = err.value<QXmppStanza::Error>().value();
    QCOMPARE(error.type(), QXmppStanza::Error::Modify);
    QCOMPARE(error.text(), u"This is not allowed"_s);
}

void tst_QXmppRosterManager::testDefaultStorage()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit"_s);
    auto *rosterManager = test.addNewExtension<QXmppRosterManager>(&test);

    // The manager wires up a default in-memory storage automatically.
    QVERIFY(rosterManager->storage() != nullptr);
}

void tst_QXmppRosterManager::testSetStorage()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit"_s);
    auto *rosterManager = test.addNewExtension<QXmppRosterManager>(&test);

    auto external = std::make_unique<QXmppRosterMemoryStorage>();
    auto *externalPtr = external.get();
    rosterManager->setStorage(std::move(external));
    QCOMPARE(rosterManager->storage(), externalPtr);

    // Passing an empty unique_ptr restores the internal default.
    rosterManager->setStorage(nullptr);
    QVERIFY(rosterManager->storage() != nullptr);
}

void tst_QXmppRosterManager::testPushPersistsAdd()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit"_s);
    auto *rosterManager = test.addNewExtension<QXmppRosterManager>(&test);

    rosterManager->setStorage(std::make_unique<QXmppRosterMemoryStorage>());

    // Inject a roster-set push carrying a new version.
    QXmppRosterIq::Item item;
    item.setBareJid(u"alice@example.org"_s);
    item.setName(u"Alice"_s);
    QXmppRosterIq push;
    push.setType(QXmppIq::Set);
    push.setVersion(u"v42"_s);
    push.addItem(item);

    QVERIFY(TestClient::handleStanza(rosterManager, writePacketToDom(push)));

    auto cache = rosterManager->storage()->load().takeResult();
    QCOMPARE(cache.version, u"v42"_s);
    QCOMPARE(cache.items.size(), 1u);
    QCOMPARE(find(cache.items, u"alice@example.org"_s, &QXmppRosterIq::Item::bareJid)->name(), u"Alice"_s);
}

void tst_QXmppRosterManager::testPushPersistsRemove()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit"_s);
    auto *rosterManager = test.addNewExtension<QXmppRosterManager>(&test);

    rosterManager->setStorage(std::make_unique<QXmppRosterMemoryStorage>());

    // First push: add Alice.
    QXmppRosterIq::Item item;
    item.setBareJid(u"alice@example.org"_s);
    QXmppRosterIq add;
    add.setType(QXmppIq::Set);
    add.setVersion(u"v1"_s);
    add.addItem(item);
    QVERIFY(TestClient::handleStanza(rosterManager, writePacketToDom(add)));

    // Second push: remove Alice with a new version.
    QXmppRosterIq::Item removed;
    removed.setBareJid(u"alice@example.org"_s);
    removed.setSubscriptionType(QXmppRosterIq::Item::Remove);
    QXmppRosterIq remove;
    remove.setType(QXmppIq::Set);
    remove.setVersion(u"v2"_s);
    remove.addItem(removed);
    QVERIFY(TestClient::handleStanza(rosterManager, writePacketToDom(remove)));

    auto cache = rosterManager->storage()->load().takeResult();
    QCOMPARE(cache.version, u"v2"_s);
    QVERIFY(cache.items.empty());
}

void tst_QXmppRosterManager::testClearCache()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit"_s);
    auto *rosterManager = test.addNewExtension<QXmppRosterManager>(&test);

    rosterManager->setStorage(std::make_unique<QXmppRosterMemoryStorage>());

    QXmppRosterIq::Item item;
    item.setBareJid(u"alice@example.org"_s);
    QXmppRosterIq push;
    push.setType(QXmppIq::Set);
    push.setVersion(u"v1"_s);
    push.addItem(item);
    QVERIFY(TestClient::handleStanza(rosterManager, writePacketToDom(push)));

    auto task = rosterManager->clearCache();
    QVERIFY(task.isFinished());

    QVERIFY(rosterManager->getRosterBareJids().isEmpty());
    auto cache = rosterManager->storage()->load().takeResult();
    QVERIFY(cache.version.isEmpty());
    QVERIFY(cache.items.empty());
}

void tst_QXmppRosterManager::testRosterIqVerSerialization()
{
    // No version set: ver attribute is omitted entirely.
    {
        QXmppRosterIq iq;
        iq.setType(QXmppIq::Get);
        QByteArray xml;
        QXmlStreamWriter writer(&xml);
        iq.toXml(&writer);
        QVERIFY(!xml.contains("ver="));
    }

    // Explicit empty ver (RFC 6121 §2.6 support advertisement): emit ver="".
    {
        QXmppRosterIq iq;
        iq.setType(QXmppIq::Get);
        iq.setVersion(QString());
        QByteArray xml;
        QXmlStreamWriter writer(&xml);
        iq.toXml(&writer);
        QVERIFY(xml.contains("ver=\"\""));
    }

    // Explicit non-empty ver: emit ver="abc".
    {
        QXmppRosterIq iq;
        iq.setType(QXmppIq::Get);
        iq.setVersion(u"abc"_s);
        QByteArray xml;
        QXmlStreamWriter writer(&xml);
        iq.toXml(&writer);
        QVERIFY(xml.contains("ver=\"abc\""));
    }

    // Parse: an empty IQ result without <query> sets hasQuery() == false.
    {
        QXmppRosterIq iq;
        parsePacket(iq, "<iq id='qx1' type='result'/>");
        QVERIFY(!iq.hasQuery());
        QVERIFY(!iq.versionOpt().has_value());
    }

    // Parse: an IQ result with <query/> sets hasQuery() == true.
    {
        QXmppRosterIq iq;
        parsePacket(iq, "<iq id='qx1' type='result'><query xmlns='jabber:iq:roster' ver='abc'/></iq>");
        QVERIFY(iq.hasQuery());
        QCOMPARE(iq.versionOpt(), std::optional { u"abc"_s });
    }
}

}  // namespace Roster

// ============================================================

namespace RosterMemoryStorage {

using namespace QXmpp::Private;

class tst_QXmppRosterMemoryStorage : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void testEmpty();
    Q_SLOT void testReplaceAll();
    Q_SLOT void testUpsert();
    Q_SLOT void testRemove();
    Q_SLOT void testClear();

    static QXmppRosterIq::Item makeItem(const QString &jid, const QString &name = {})
    {
        QXmppRosterIq::Item item;
        item.setBareJid(jid);
        if (!name.isEmpty()) {
            item.setName(name);
        }
        return item;
    }
};

void tst_QXmppRosterMemoryStorage::testEmpty()
{
    QXmppRosterMemoryStorage storage;
    auto future = storage.load();
    QVERIFY(future.isFinished());
    auto cache = future.takeResult();
    QVERIFY(cache.version.isEmpty());
    QVERIFY(cache.items.empty());
}

void tst_QXmppRosterMemoryStorage::testReplaceAll()
{
    QXmppRosterMemoryStorage storage;
    const std::vector<QXmppRosterIq::Item> items = {
        makeItem(u"alice@example.org"_s, u"Alice"_s),
        makeItem(u"bob@example.org"_s, u"Bob"_s),
    };
    auto setFuture = storage.replaceAll(u"v1"_s, items);
    QVERIFY(setFuture.isFinished());

    auto cache = storage.load().takeResult();
    QCOMPARE(cache.version, u"v1"_s);
    QCOMPARE(cache.items.size(), 2u);
    QCOMPARE(find(cache.items, u"alice@example.org"_s, &QXmppRosterIq::Item::bareJid)->name(), u"Alice"_s);
    QCOMPARE(find(cache.items, u"bob@example.org"_s, &QXmppRosterIq::Item::bareJid)->name(), u"Bob"_s);

    // A second replaceAll wipes the prior set.
    storage.replaceAll(u"v2"_s, { makeItem(u"carol@example.org"_s) });
    cache = storage.load().takeResult();
    QCOMPARE(cache.version, u"v2"_s);
    QCOMPARE(cache.items.size(), 1u);
    QVERIFY(find(cache.items, u"carol@example.org"_s, &QXmppRosterIq::Item::bareJid).has_value());
}

void tst_QXmppRosterMemoryStorage::testUpsert()
{
    QXmppRosterMemoryStorage storage;
    storage.upsertItem(u"v1"_s, makeItem(u"alice@example.org"_s, u"Alice"_s));
    auto cache = storage.load().takeResult();
    QCOMPARE(cache.version, u"v1"_s);
    QCOMPARE(find(cache.items, u"alice@example.org"_s, &QXmppRosterIq::Item::bareJid)->name(), u"Alice"_s);

    // Second upsert with same JID replaces the prior value and advances the version.
    storage.upsertItem(u"v2"_s, makeItem(u"alice@example.org"_s, u"Alice in Wonderland"_s));
    cache = storage.load().takeResult();
    QCOMPARE(cache.version, u"v2"_s);
    QCOMPARE(cache.items.size(), 1u);
    QCOMPARE(find(cache.items, u"alice@example.org"_s, &QXmppRosterIq::Item::bareJid)->name(), u"Alice in Wonderland"_s);
}

void tst_QXmppRosterMemoryStorage::testRemove()
{
    QXmppRosterMemoryStorage storage;
    storage.replaceAll(u"v1"_s, { makeItem(u"alice@example.org"_s), makeItem(u"bob@example.org"_s) });

    storage.removeItem(u"v2"_s, u"alice@example.org"_s);
    auto cache = storage.load().takeResult();
    QCOMPARE(cache.version, u"v2"_s);
    QCOMPARE(cache.items.size(), 1u);
    QVERIFY(!find(cache.items, u"alice@example.org"_s, &QXmppRosterIq::Item::bareJid).has_value());

    // Removing a non-existing JID is idempotent but still advances the version.
    storage.removeItem(u"v3"_s, u"nonexistent@example.org"_s);
    cache = storage.load().takeResult();
    QCOMPARE(cache.version, u"v3"_s);
    QCOMPARE(cache.items.size(), 1u);
}

void tst_QXmppRosterMemoryStorage::testClear()
{
    QXmppRosterMemoryStorage storage;
    storage.replaceAll(u"v1"_s, { makeItem(u"alice@example.org"_s) });

    storage.clear();
    auto cache = storage.load().takeResult();
    QVERIFY(cache.version.isEmpty());
    QVERIFY(cache.items.empty());
}

}  // namespace RosterMemoryStorage

// ============================================================

namespace DiscoveryIq {

class tst_QXmppDiscoveryIq : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void discovery();
    Q_SLOT void discoveryWithForm();
    Q_SLOT void discoInfo();
    Q_SLOT void capsVerificationString_data();
    Q_SLOT void capsVerificationString();
    Q_SLOT void discoItems();
    Q_SLOT void discoContactAddresses();
    Q_SLOT void discoMessageRetractionLimits();
};

void tst_QXmppDiscoveryIq::discovery()
{
    const QByteArray xml(
        "<iq id=\"disco1\" from=\"benvolio@capulet.lit/230193\" type=\"result\">"
        "<query xmlns=\"http://jabber.org/protocol/disco#info\">"
        "<identity category=\"client\" name=\"Exodus 0.9.1\" type=\"pc\"/>"
        "<feature var=\"http://jabber.org/protocol/caps\"/>"
        "<feature var=\"http://jabber.org/protocol/disco#info\"/>"
        "<feature var=\"http://jabber.org/protocol/disco#items\"/>"
        "<feature var=\"http://jabber.org/protocol/muc\"/>"
        "</query>"
        "</iq>");

    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    QXmppDiscoveryIq disco;
    QT_WARNING_POP
    parsePacket(disco, xml);
    QCOMPARE(disco.verificationString(), QByteArray::fromBase64("QgayPKawpkPSDYmwT/WM94uAlu0="));
    serializePacket(disco, xml);
}

void tst_QXmppDiscoveryIq::discoveryWithForm()
{
    const QByteArray xml(
        "<iq id=\"disco1\" to=\"juliet@capulet.lit/chamber\" from=\"benvolio@capulet.lit/230193\" type=\"result\">"
        "<query xmlns=\"http://jabber.org/protocol/disco#info\" node=\"http://psi-im.org#q07IKJEyjvHSyhy//CH0CxmKi8w=\">"
        "<identity xml:lang=\"en\" category=\"client\" name=\"Psi 0.11\" type=\"pc\"/>"
        "<identity xml:lang=\"el\" category=\"client\" name=\"Ψ 0.11\" type=\"pc\"/>"
        "<feature var=\"http://jabber.org/protocol/caps\"/>"
        "<feature var=\"http://jabber.org/protocol/disco#info\"/>"
        "<feature var=\"http://jabber.org/protocol/disco#items\"/>"
        "<feature var=\"http://jabber.org/protocol/muc\"/>"
        "<x xmlns=\"jabber:x:data\" type=\"result\">"
        "<field type=\"hidden\" var=\"FORM_TYPE\">"
        "<value>urn:xmpp:dataforms:softwareinfo</value>"
        "</field>"
        "<field type=\"text-multi\" var=\"ip_version\">"
        "<value>ipv4</value>"
        "<value>ipv6</value>"
        "</field>"
        "<field type=\"text-single\" var=\"os\">"
        "<value>Mac</value>"
        "</field>"
        "<field type=\"text-single\" var=\"os_version\">"
        "<value>10.5.1</value>"
        "</field>"
        "<field type=\"text-single\" var=\"software\">"
        "<value>Psi</value>"
        "</field>"
        "<field type=\"text-single\" var=\"software_version\">"
        "<value>0.11</value>"
        "</field>"
        "</x>"
        "</query>"
        "</iq>");

    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    QXmppDiscoveryIq disco;
    QT_WARNING_POP
    parsePacket(disco, xml);
    QCOMPARE(disco.verificationString(), QByteArray::fromBase64("q07IKJEyjvHSyhy//CH0CxmKi8w="));
    serializePacket(disco, xml);

    auto softinfoForm = disco.dataForm(u"urn:xmpp:dataforms:softwareinfo");
    QVERIFY(softinfoForm.has_value());
}

void tst_QXmppDiscoveryIq::discoInfo()
{
    const auto xml = QByteArrayLiteral(
        "<query xmlns=\"http://jabber.org/protocol/disco#info\" node=\"http://psi-im.org#q07IKJEyjvHSyhy//CH0CxmKi8w=\">"
        "<identity xml:lang=\"en\" category=\"client\" name=\"Psi 0.11\" type=\"pc\"/>"
        "<identity xml:lang=\"el\" category=\"client\" name=\"Ψ 0.11\" type=\"pc\"/>"
        "<feature var=\"http://jabber.org/protocol/caps\"/>"
        "<feature var=\"http://jabber.org/protocol/disco#info\"/>"
        "<feature var=\"http://jabber.org/protocol/disco#items\"/>"
        "<feature var=\"http://jabber.org/protocol/muc\"/>"
        "<x xmlns=\"jabber:x:data\" type=\"result\">"
        "<field type=\"hidden\" var=\"FORM_TYPE\">"
        "<value>urn:xmpp:dataforms:softwareinfo</value>"
        "</field>"
        "<field type=\"text-multi\" var=\"ip_version\">"
        "<value>ipv4</value>"
        "<value>ipv6</value>"
        "</field>"
        "<field type=\"text-single\" var=\"os\">"
        "<value>Mac</value>"
        "</field>"
        "<field type=\"text-single\" var=\"os_version\">"
        "<value>10.5.1</value>"
        "</field>"
        "<field type=\"text-single\" var=\"software\">"
        "<value>Psi</value>"
        "</field>"
        "<field type=\"text-single\" var=\"software_version\">"
        "<value>0.11</value>"
        "</field>"
        "</x>"
        "</query>");

    auto info = unwrap(QXmppDiscoInfo::fromDom(xmlToDom(xml)));
    QCOMPARE(info.calculateEntityCapabilitiesHash(), QByteArray::fromBase64("q07IKJEyjvHSyhy//CH0CxmKi8w="));
    serializePacket(info, xml);

    // the hash is generated from the serialized values, duplicate features are ignored
    info = unwrap(QXmppDiscoInfo::fromDom(xmlToDom(
        u"<query xmlns='http://jabber.org/protocol/disco#info'>"
        "<identity category='client' type='pc'/>"
        "<feature var='urn:x'/>"
        "<feature var='urn:x'/>"
        "<x xmlns='jabber:x:data' type='result'>"
        "<field var='FORM_TYPE' type='hidden'><value>urn:y</value></field>"
        "<field var='muc#roomconfig_x' type='boolean'><value>1</value></field>"
        "</x>"
        "</query>"_s)));
    QCOMPARE(info.calculateEntityCapabilitiesHash(), QByteArray::fromBase64("rK7XqKVrZPXCIej/ajYkMLFoEzA="));

    // comparison
    auto parse = [](const QString &field) {
        return unwrap(QXmppDiscoInfo::fromDom(xmlToDom(
            u"<query xmlns='http://jabber.org/protocol/disco#info'>"
            "<identity category='client' type='pc'/>"
            "<feature var='urn:x'/>"
            "<x xmlns='jabber:x:data' type='result'>"
            "<field var='FORM_TYPE' type='hidden'><value>urn:y</value></field>" +
            field + u"</x></query>")));
    };
    const auto a = parse(u"<field var='os'><value>Mac</value></field>"_s);
    QVERIFY(a == parse(u"<field var='os'><value>Mac</value></field>"_s));
    QVERIFY(a != parse(u"<field var='os'><value>Linux</value></field>"_s));
    QVERIFY((QXmppDiscoService { u"a.example.org"_s, a }) == (QXmppDiscoService { u"a.example.org"_s, a }));
    QVERIFY((QXmppDiscoService { u"a.example.org"_s, a }) != (QXmppDiscoService { u"b.example.org"_s, a }));
}

void tst_QXmppDiscoveryIq::capsVerificationString_data()
{
    QTest::addColumn<QString>("xml");
    QTest::addColumn<QString>("hash");
    QTest::addColumn<QByteArray>("ver");

    const auto exodus =
        u"<identity category='client' name='Exodus 0.9.1' type='pc'/>"
        "<feature var='http://jabber.org/protocol/disco#info'/>"
        "<feature var='http://jabber.org/protocol/caps'/>"
        "<feature var='http://jabber.org/protocol/muc'/>"
        "<feature var='http://jabber.org/protocol/disco#items'/>"_s;
    auto form = [](const QString &fields) {
        return u"<x xmlns='jabber:x:data' type='result'>"_s + fields + u"</x>";
    };
    const auto formType = u"<field var='FORM_TYPE' type='hidden'><value>urn:y</value></field>"_s;
    const auto client = u"<identity category='client' type='pc'/><feature var='urn:x'/>"_s;

    QTest::newRow("simple")
        << exodus << u"sha-1"_s << QByteArray("QgayPKawpkPSDYmwT/WM94uAlu0=");
    QTest::newRow("sha-256")
        << exodus << u"sha-256"_s << QByteArray("Wr6IGEKhx6b9627gBmi/cCmpxXBc/GYq5zWuYfWGWoc=");
    QTest::newRow("complex")
        << u"<identity xml:lang='en' category='client' name='Psi 0.11' type='pc'/>"
           "<identity xml:lang='el' category='client' name='Ψ 0.11' type='pc'/>"
           "<feature var='http://jabber.org/protocol/caps'/>"
           "<feature var='http://jabber.org/protocol/disco#info'/>"
           "<feature var='http://jabber.org/protocol/disco#items'/>"
           "<feature var='http://jabber.org/protocol/muc'/>"
           "<x xmlns='jabber:x:data' type='result'>"
           "<field var='FORM_TYPE' type='hidden'><value>urn:xmpp:dataforms:softwareinfo</value></field>"
           "<field var='ip_version' type='text-multi'><value>ipv6</value><value>ipv4</value></field>"
           "<field var='os'><value>Mac</value></field>"
           "<field var='os_version'><value>10.5.1</value></field>"
           "<field var='software'><value>Psi</value></field>"
           "<field var='software_version'><value>0.11</value></field>"
           "</x>"_s
        << u"sha-1"_s << QByteArray("q07IKJEyjvHSyhy//CH0CxmKi8w=");
    QTest::newRow("boolean-field")
        << client + form(formType + u"<field var='muc#roomconfig_x' type='boolean'><value>1</value></field>")
        << u"sha-1"_s << QByteArray("nM4WmnHGbjDJenp7gpC+CEWGYfM=");
    QTest::newRow("empty-field")
        << client + form(formType + u"<field var='empty'/>")
        << u"sha-1"_s << QByteArray("sEn1/xVCL3IF5ZBC5DBBfAEvLlg=");
    QTest::newRow("octet-collation")
        << u"<identity category='client' type='pc'/><feature var='urn:😀'/><feature var='urn:�'/>"_s
        << u"sha-1"_s << QByteArray("TzzjVtUlAIRxjzuIC/9D8arqVLk=");
    QTest::newRow("form-without-form-type")
        << exodus + form(u"<field var='os'><value>Mac</value></field>"_s)
        << u"sha-1"_s << QByteArray("QgayPKawpkPSDYmwT/WM94uAlu0=");
    QTest::newRow("form-type-not-hidden")
        << exodus + form(u"<field var='FORM_TYPE'><value>urn:y</value></field>"_s)
        << u"sha-1"_s << QByteArray("QgayPKawpkPSDYmwT/WM94uAlu0=");
    QTest::newRow("duplicate-identity")
        << exodus + u"<identity category='client' name='Exodus 0.9.1' type='pc'/>"
        << u"sha-1"_s << QByteArray();
    QTest::newRow("duplicate-feature")
        << exodus + u"<feature var='http://jabber.org/protocol/muc'/>"
        << u"sha-1"_s << QByteArray();
    QTest::newRow("duplicate-form-type")
        << client + form(formType) + form(formType)
        << u"sha-1"_s << QByteArray();
    QTest::newRow("ambiguous-form-type")
        << client + form(u"<field var='FORM_TYPE' type='hidden'><value>urn:y</value><value>urn:z</value></field>"_s)
        << u"sha-1"_s << QByteArray();
}

void tst_QXmppDiscoveryIq::capsVerificationString()
{
    QFETCH(QString, xml);
    QFETCH(QString, hash);
    QFETCH(QByteArray, ver);

    const auto query = xmlToDom(u"<query xmlns='http://jabber.org/protocol/disco#info'>" + xml + u"</query>");
    const auto result = QXmpp::Private::capsVerificationString(query, unwrap(capsHashAlgorithm(hash)));
    if (ver.isEmpty()) {
        QVERIFY(!result);
    } else {
        QCOMPARE(result->toBase64(), ver);
    }
}

void tst_QXmppDiscoveryIq::discoItems()
{
    const auto xml = QByteArrayLiteral(
        "<query xmlns='http://jabber.org/protocol/disco#items'>"
        "<item jid='368866411b877c30064a5f62b917cffe@test.org'/>"
        "<item jid='3300659945416e274474e469a1f0154c@test.org'/>"
        "<item jid='4e30f35051b7b8b42abe083742187228@test.org'/>"
        "<item jid='ae890ac52d0df67ed7cfdf51b644e901@test.org'/>"
        "</query>");

    auto items = unwrap(QXmppDiscoItems::fromDom(xmlToDom(xml)));
    QCOMPARE(items.items().size(), 4);
    QCOMPARE(items.items().at(0).jid(), u"368866411b877c30064a5f62b917cffe@test.org");
    serializePacket(items, xml);
}

void tst_QXmppDiscoveryIq::discoContactAddresses()
{
    auto xml = QByteArrayLiteral(
        "<x xmlns='jabber:x:data' type='result'>"
        "<field type='hidden' var='FORM_TYPE'>"
        "<value>http://jabber.org/network/serverinfo</value>"
        "</field>"
        "<field type='list-multi' var='abuse-addresses'>"
        "<value>mailto:abuse@shakespeare.lit</value>"
        "<value>xmpp:abuse@shakespeare.lit</value>"
        "</field>"
        "<field type='list-multi' var='admin-addresses'>"
        "<value>mailto:xmpp@shakespeare.lit</value>"
        "<value>xmpp:admins@shakespeare.lit</value>"
        "</field>"
        "<field type='list-multi' var='feedback-addresses'>"
        "<value>http://shakespeare.lit/feedback.php</value>"
        "<value>mailto:feedback@shakespeare.lit</value>"
        "<value>xmpp:feedback@shakespeare.lit</value>"
        "</field>"
        "<field type='list-multi' var='sales-addresses'>"
        "<value>xmpp:bard@shakespeare.lit</value>"
        "</field>"
        "<field type='list-multi' var='security-addresses'>"
        "<value>xmpp:security@shakespeare.lit</value>"
        "</field>"
        "<field type='list-multi' var='status-addresses'>"
        "<value>https://status.shakespeare.lit</value>"
        "</field>"
        "<field type='list-multi' var='support-addresses'>"
        "<value>http://shakespeare.lit/support.php</value>"
        "<value>xmpp:support@shakespeare.lit</value>"
        "</field>"
        "</x>");

    QXmppDataForm form;
    parsePacket(form, xml);

    auto parsed = QXmppContactAddresses::fromDataForm(form);
    QVERIFY(parsed.has_value());

    QCOMPARE(parsed->abuseAddresses(), (QStringList { u"mailto:abuse@shakespeare.lit"_s, u"xmpp:abuse@shakespeare.lit"_s }));

    form = parsed->toDataForm();
    form.setType(QXmppDataForm::Result);
    QVERIFY(!form.isNull());
    xml = QString::fromUtf8(xml).remove(QChar('\n')).toUtf8();
    serializePacket(form, xml);

    // findForm with parsing
    QXmppDiscoInfo info;
    info.setDataForms({ parsed->toDataForm() });
    auto contactAddresses = info.dataForm<QXmppContactAddresses>();
    QVERIFY(contactAddresses);
    QCOMPARE(contactAddresses->supportAddresses().constFirst(), u"http://shakespeare.lit/support.php");
}

void tst_QXmppDiscoveryIq::discoMessageRetractionLimits()
{
    auto xml = QByteArrayLiteral(
        "<x xmlns='jabber:x:data' type='result'>"
        "<field type='hidden' var='FORM_TYPE'>"
        "<value>urn:xmpp:message-retract:1</value>"
        "</field>"
        "<field type='text-single' var='max-age'>"
        "<value>1800</value>"
        "</field>"
        "</x>");

    QXmppDataForm form;
    parsePacket(form, xml);

    auto parsed = QXmppMessageRetractionLimits::fromDataForm(form);
    QVERIFY(parsed.has_value());
    QCOMPARE(parsed->maxAge(), std::optional<std::chrono::seconds>(std::chrono::minutes(30)));

    form = parsed->toDataForm();
    form.setType(QXmppDataForm::Result);
    QVERIFY(!form.isNull());
    xml = QString::fromUtf8(xml).remove(QChar('\n')).toUtf8();
    serializePacket(form, xml);

    // findForm with parsing
    QXmppDiscoInfo info;
    info.setDataForms({ parsed->toDataForm() });
    auto limits = info.dataForm<QXmppMessageRetractionLimits>();
    QVERIFY(limits);
    QCOMPARE(limits->maxAge(), std::optional<std::chrono::seconds>(std::chrono::minutes(30)));

    // An entity that does not enforce a limit does not advertise one.
    QXmppMessageRetractionLimits empty;
    QVERIFY(!empty.maxAge().has_value());
    QCOMPARE(empty.toDataForm().constFields().size(), 1);
}

}  // namespace DiscoveryIq

// ============================================================

namespace RosterIq {

class tst_QXmppRosterIq : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void rosterItem_data();
    Q_SLOT void rosterItem();
    Q_SLOT void rosterApproved_data();
    Q_SLOT void rosterApproved();
    Q_SLOT void rosterVersion_data();
    Q_SLOT void rosterVersion();
    Q_SLOT void rosterMixAnnotate();
    Q_SLOT void rosterMixChannel();
};

void tst_QXmppRosterIq::rosterItem_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<QString>("name");
    QTest::addColumn<QString>("subscriptionStatus");
    QTest::addColumn<int>("subscriptionType");
    QTest::addColumn<bool>("approved");

    QTest::newRow("none")
        << QByteArray(R"(<item jid="foo@example.com" subscription="none" approved="true"/>)")
        << ""
        << ""
        << int(QXmppRosterIq::Item::None)
        << true;
    QTest::newRow("from")
        << QByteArray(R"(<item jid="foo@example.com" subscription="from"/>)")
        << ""
        << ""
        << int(QXmppRosterIq::Item::From)
        << false;
    QTest::newRow("to")
        << QByteArray(R"(<item jid="foo@example.com" subscription="to"/>)")
        << ""
        << ""
        << int(QXmppRosterIq::Item::To)
        << false;
    QTest::newRow("both")
        << QByteArray(R"(<item jid="foo@example.com" subscription="both"/>)")
        << ""
        << ""
        << int(QXmppRosterIq::Item::Both)
        << false;
    QTest::newRow("remove")
        << QByteArray(R"(<item jid="foo@example.com" subscription="remove"/>)")
        << ""
        << ""
        << int(QXmppRosterIq::Item::Remove)
        << false;
    QTest::newRow("notset")
        << QByteArray("<item jid=\"foo@example.com\"/>")
        << ""
        << ""
        << int(QXmppRosterIq::Item::NotSet)
        << false;

    QTest::newRow("ask-subscribe")
        << QByteArray("<item jid=\"foo@example.com\" ask=\"subscribe\"/>")
        << ""
        << "subscribe"
        << int(QXmppRosterIq::Item::NotSet)
        << false;
    QTest::newRow("ask-unsubscribe")
        << QByteArray("<item jid=\"foo@example.com\" ask=\"unsubscribe\"/>")
        << ""
        << "unsubscribe"
        << int(QXmppRosterIq::Item::NotSet)
        << false;

    QTest::newRow("name")
        << QByteArray(R"(<item jid="foo@example.com" name="foo bar"/>)")
        << "foo bar"
        << ""
        << int(QXmppRosterIq::Item::NotSet)
        << false;
}

void tst_QXmppRosterIq::rosterItem()
{
    QFETCH(QByteArray, xml);
    QFETCH(QString, name);
    QFETCH(QString, subscriptionStatus);
    QFETCH(int, subscriptionType);
    QFETCH(bool, approved);

    QXmppRosterIq::Item item;
    parsePacket(item, xml);
    QCOMPARE(item.bareJid(), QLatin1String("foo@example.com"));
    QCOMPARE(item.groups(), QSet<QString>());
    QCOMPARE(item.name(), name);
    QCOMPARE(item.subscriptionStatus(), subscriptionStatus);
    QCOMPARE(int(item.subscriptionType()), subscriptionType);
    QCOMPARE(item.isApproved(), approved);
    serializePacket(item, xml);

    item = QXmppRosterIq::Item();
    item.setBareJid("foo@example.com");
    item.setName(name);
    item.setSubscriptionStatus(subscriptionStatus);
    item.setSubscriptionType(QXmppRosterIq::Item::SubscriptionType(subscriptionType));
    item.setIsApproved(approved);
    serializePacket(item, xml);
}

void tst_QXmppRosterIq::rosterApproved_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<bool>("approved");

    QTest::newRow("true") << QByteArray(R"(<item jid="foo@example.com" approved="true"/>)") << true;
    QTest::newRow("1") << QByteArray(R"(<item jid="foo@example.com" approved="1"/>)") << true;
    QTest::newRow("false") << QByteArray(R"(<item jid="foo@example.com" approved="false"/>)") << false;
    QTest::newRow("0") << QByteArray(R"(<item jid="foo@example.com" approved="0"/>)") << false;
    QTest::newRow("empty") << QByteArray(R"(<item jid="foo@example.com"/>)") << false;
}

void tst_QXmppRosterIq::rosterApproved()
{
    QFETCH(QByteArray, xml);
    QFETCH(bool, approved);

    QXmppRosterIq::Item item;
    parsePacket(item, xml);
    QCOMPARE(item.isApproved(), approved);
}

void tst_QXmppRosterIq::rosterVersion_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<QString>("version");

    QTest::newRow("noversion")
        << QByteArray(R"(<iq id="woodyisacat" to="woody@zam.tw/cat" type="result"><query xmlns="jabber:iq:roster"/></iq>)")
        << "";

    QTest::newRow("version")
        << QByteArray(R"(<iq id="woodyisacat" to="woody@zam.tw/cat" type="result"><query xmlns="jabber:iq:roster" ver="3345678"/></iq>)")
        << "3345678";
}

void tst_QXmppRosterIq::rosterVersion()
{
    QFETCH(QByteArray, xml);
    QFETCH(QString, version);

    QXmppRosterIq iq;
    parsePacket(iq, xml);
    QCOMPARE(iq.versionOpt().value_or(QString()), version);
    serializePacket(iq, xml);
}

void tst_QXmppRosterIq::rosterMixAnnotate()
{
    const QByteArray xml(
        "<iq id='1' from=\"juliet@example.com/balcony\" "
        "type=\"get\">"
        "<query xmlns=\"jabber:iq:roster\">"
        "<annotate xmlns=\"urn:xmpp:mix:roster:0\"/>"
        "</query>"
        "</iq>");

    QXmppRosterIq iq;
    parsePacket(iq, xml);
    QCOMPARE(iq.mixAnnotate(), true);
    serializePacket(iq, xml);

    iq.setMixAnnotate(false);
    QCOMPARE(iq.mixAnnotate(), false);
}

void tst_QXmppRosterIq::rosterMixChannel()
{
    const QByteArray xml(
        "<item jid=\"balcony@example.net\">"
        "<channel xmlns=\"urn:xmpp:mix:roster:0\" participant-id=\"123456\"/>"
        "</item>");

    QXmppRosterIq::Item item;
    parsePacket(item, xml);
    QCOMPARE(item.isMixChannel(), true);
    QCOMPARE(item.mixParticipantId(), u"123456"_s);
    serializePacket(item, xml);

    item.setIsMixChannel(false);
    QCOMPARE(item.isMixChannel(), false);
    item.setMixParticipantId("23a7n");
    QCOMPARE(item.mixParticipantId(), u"23a7n"_s);
}

}  // namespace RosterIq

namespace HookTests {

using namespace QXmpp;

// Hooks defined by an extension, nothing is declared in QXmpp for them.
struct Notified {
    static constexpr QStringView Name = u"test.notified";
    using Signature = void(const QString &value);
};

struct Filter {
    static constexpr QStringView Name = u"test.filter";
    using Signature = HookResult(QString &value);
};

struct Collect {
    static constexpr QStringView Name = u"test.collect";
    using Signature = void(QStringList &values, const QString &input);
};

// same name as Notified, different signature
struct NotifiedWithInt {
    static constexpr QStringView Name = u"test.notified";
    using Signature = void(int value);
};

struct AsyncNotified {
    static constexpr QStringView Name = u"test.async-notified";
    using Signature = QXmppTask<void>(QStringList &calls);
};

struct AsyncFilter {
    static constexpr QStringView Name = u"test.async-filter";
    using Signature = QXmppTask<HookResult>(QStringList &calls, QString value);
};

static_assert(HookDefinition<Notified>);
static_assert(HookDefinition<Filter>);
static_assert(HookDefinition<AsyncNotified>);
static_assert(HookDefinition<AsyncFilter>);

struct NotHook {
    using Signature = void(QString);
};
static_assert(!HookDefinition<NotHook>);

// keyed hooks
struct KeyedNotified {
    static constexpr QStringView Name = u"test.keyed-notified";
    using Key = QString;
    using Signature = void(const QString &value);
};

struct TupleKeyed {
    static constexpr QStringView Name = u"test.tuple-keyed";
    using Key = std::tuple<QString, QString>;
    using Signature = void(QStringList &calls);
};

// same name as KeyedNotified, other key type
struct KeyedNotifiedByView {
    static constexpr QStringView Name = u"test.keyed-notified";
    using Key = QStringView;
    using Signature = void(const QString &value);
};

static_assert(KeyedHookDefinition<KeyedNotified>);
static_assert(KeyedHookDefinition<TupleKeyed>);
static_assert(!KeyedHookDefinition<Notified>);

// single responders
struct Lookup {
    static constexpr QStringView Name = u"test.lookup";
    using Signature = int(const QString &value);
};

struct AsyncLookup {
    static constexpr QStringView Name = u"test.async-lookup";
    using Key = QString;
    using Signature = QXmppTask<QString>(const QString &value);
};

static_assert(HookDefinition<Lookup>);
static_assert(Private::HookSignature<Lookup::Signature>::IsSingleResponder);
static_assert(Private::HookSignature<AsyncLookup::Signature>::IsSingleResponder);
static_assert(!Private::HookSignature<Filter::Signature>::IsSingleResponder);

// an adapted hook: typed handlers on a hook working on serialized data
struct Serialized {
    static constexpr QStringView Name = u"test.serialized";
    using Key = QString;
    using Signature = QXmppTask<QString>(const QString &json);
};

struct Number {
    int value;
};

template<int Id>
struct NumberRequest {
    using Target = Serialized;
    static QString key() { return u"number-"_s + QString::number(Id); }

    template<typename Handler>
        requires std::is_invocable_r_v<int, Handler &, const Number &>
    static auto adapt(Handler &&handler)
    {
        return [handler = std::forward<Handler>(handler)](const QString &json) mutable {
            return QString::number(handler(Number { json.toInt() }));
        };
    }
};

static_assert(AdaptedHookDefinition<NumberRequest<1>>);
static_assert(!AdaptedHookDefinition<Notified>);

// Runs the hook it defines.
class DefiningManager : public QXmppClientExtension
{
    Q_OBJECT
public:
    void notify(const QString &value) { hooks().run<Notified>(value); }
};

// Registers on a hook of another manager via a (private) object.
class ListeningManagerPrivate
{
public:
    void onNotified(const QString &value) { received << value; }

    QStringList received;
};

class ListeningManager : public QXmppClientExtension
{
    Q_OBJECT
public:
    ListeningManagerPrivate d;
    int unregisteredCount = 0;

protected:
    void onRegistered(QXmppClient *) override
    {
        hooks().add<Notified>(&d, &ListeningManagerPrivate::onNotified);
    }
    void onUnregistered(QXmppClient *) override
    {
        unregisteredCount++;
    }
};

// Adds its handlers in the constructor, before it is added to a client.
class ConstructorListeningManager : public QXmppClientExtension
{
    Q_OBJECT
public:
    ConstructorListeningManager()
    {
        hooks().add<Notified>(&d, &ListeningManagerPrivate::onNotified);
    }

    ListeningManagerPrivate d;
};

class tst_QXmppHooks : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void hooksRunAll();
    Q_SLOT void hooksSequence();
    Q_SLOT void hooksStop();
    Q_SLOT void hooksFold();
    Q_SLOT void hooksSignatureMismatch();
    Q_SLOT void hooksOwnerDestroyed();
    Q_SLOT void hooksRemoveDuringRun();
    Q_SLOT void hooksAddDuringRun();
    Q_SLOT void hooksHasHandlers();
    Q_SLOT void hooksExtensions();
    Q_SLOT void hooksExtensionWithoutClient();
    Q_SLOT void hooksExtensionConstructor();
    Q_SLOT void hooksAsync();
    Q_SLOT void hooksAsyncSync();
    Q_SLOT void hooksAsyncStop();
    Q_SLOT void hooksAsyncOwnerDestroyed();
    Q_SLOT void hooksAsyncTaskDropped();
    Q_SLOT void hooksAsyncRegistryDestroyed();
    Q_SLOT void hooksKeyed();
    Q_SLOT void hooksKeyedTuple();
    Q_SLOT void hooksKeyedSignatureMismatch();
    Q_SLOT void hooksSingleResponder();
    Q_SLOT void hooksSingleResponderAsync();
    Q_SLOT void hooksAdapted();
    Q_SLOT void hooksStanzaReceived();
    Q_SLOT void hooksMessageHandlerLegacy();
    Q_SLOT void hooksIqRequest();
    Q_SLOT void hooksIqRequestError();
    Q_SLOT void hooksIqRequestAsync();
    Q_SLOT void hooksIqRequestSender();
    Q_SLOT void hooksIqRequestOwnerDestroyed();
    Q_SLOT void hooksIqRequestEncrypted();
    Q_SLOT void hooksIqRequestSequence();
    Q_SLOT void hooksIqRequestInvalid();
};

void tst_QXmppHooks::hooksRunAll()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    // no handlers
    hooks.run<Notified>(u"nobody"_s);

    QStringList calls;
    hooks.add<Notified>([&](const QString &value) { calls << u"a:" + value; });
    hooks.add<Notified>([&](const QString &value) { calls << u"b:" + value; });

    client.hooks(nullptr).run<Notified>(u"x"_s);
    QCOMPARE(calls, (QStringList { u"a:x"_s, u"b:x"_s }));
}

void tst_QXmppHooks::hooksSequence()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    QStringList calls;
    hooks.add<Notified>([&](const QString &) { calls << u"late"_s; }, HookSequence::Late);
    hooks.add<Notified>([&](const QString &) { calls << u"default1"_s; });
    hooks.add<Notified>([&](const QString &) { calls << u"first"_s; }, HookSequence::First);
    hooks.add<Notified>([&](const QString &) { calls << u"default2"_s; });

    hooks.run<Notified>(QString());
    QCOMPARE(calls, (QStringList { u"first"_s, u"default1"_s, u"default2"_s, u"late"_s }));
}

void tst_QXmppHooks::hooksStop()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    QString empty;
    QCOMPARE(hooks.run<Filter>(empty), HookResult::Continue);

    int lateCalls = 0;
    hooks.add<Filter>([](QString &value) {
        value += u"a";
        return HookResult::Continue;
    });
    hooks.add<Filter>([](QString &value) {
        value += u"b";
        return value.startsWith(u"stop") ? HookResult::Stop : HookResult::Continue;
    });
    hooks.add<Filter>([&](QString &) {
        lateCalls++;
        return HookResult::Continue;
    });

    QString value = u"stop"_s;
    QCOMPARE(hooks.run<Filter>(value), HookResult::Stop);
    QCOMPARE(value, u"stopab"_s);
    QCOMPARE(lateCalls, 0);

    value = u"go"_s;
    QCOMPARE(hooks.run<Filter>(value), HookResult::Continue);
    QCOMPARE(value, u"goab"_s);
    QCOMPARE(lateCalls, 1);
}

void tst_QXmppHooks::hooksFold()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    hooks.add<Collect>([](QStringList &values, const QString &input) { values << input.toUpper(); });
    hooks.add<Collect>([](QStringList &values, const QString &input) { values << input + input; });

    QStringList values;
    hooks.run<Collect>(values, u"ab"_s);
    QCOMPARE(values, (QStringList { u"AB"_s, u"abab"_s }));
}

void tst_QXmppHooks::hooksSignatureMismatch()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    QStringList calls;
    hooks.add<Notified>([&](const QString &value) { calls << value; });

    QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"Rejected handler for hook.*"_s));
    hooks.add<NotifiedWithInt>([&](int) { calls << u"int"_s; });

    QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"Hook.*was run with a different signature.*"_s));
    hooks.run<NotifiedWithInt>(1);
    QVERIFY(calls.isEmpty());

    hooks.run<Notified>(u"string"_s);
    QCOMPARE(calls, QStringList { u"string"_s });
}

void tst_QXmppHooks::hooksOwnerDestroyed()
{
    QXmppClient client;
    auto owner = std::make_unique<QObject>();
    QObject otherOwner;

    QStringList calls;
    client.hooks(owner.get()).add<Notified>([&](const QString &) { calls << u"owner"_s; });
    client.hooks(&otherOwner).add<Notified>([&](const QString &) { calls << u"other"_s; });

    owner.reset();
    client.hooks(nullptr).run<Notified>(QString());
    QCOMPARE(calls, QStringList { u"other"_s });

    client.hooks(&otherOwner).removeAll();
    calls.clear();
    client.hooks(nullptr).run<Notified>(QString());
    QVERIFY(calls.isEmpty());

    // adding without owner is not possible
    QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"Cannot add handler for hook.*without an owner.*"_s));
    client.hooks(nullptr).add<Notified>([&](const QString &) { calls << u"no owner"_s; });
    client.hooks(nullptr).run<Notified>(QString());
    QVERIFY(calls.isEmpty());
}

void tst_QXmppHooks::hooksRemoveDuringRun()
{
    QXmppClient client;
    QObject owner1;
    auto owner2 = std::make_unique<QObject>();

    QStringList calls;
    client.hooks(&owner1).add<Notified>([&](const QString &) {
        calls << u"1"_s;
        owner2.reset();
    });
    client.hooks(owner2.get()).add<Notified>([&](const QString &) { calls << u"2"_s; });

    client.hooks(nullptr).run<Notified>(QString());
    QCOMPARE(calls, QStringList { u"1"_s });
}

void tst_QXmppHooks::hooksAddDuringRun()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    QStringList calls;
    bool added = false;
    hooks.add<Notified>([&](const QString &) {
        calls << u"first"_s;
        if (!added) {
            added = true;
            hooks.add<Notified>([&](const QString &) { calls << u"added"_s; });
        }
    });

    hooks.run<Notified>(QString());
    QCOMPARE(calls, QStringList { u"first"_s });

    calls.clear();
    hooks.run<Notified>(QString());
    QCOMPARE(calls, (QStringList { u"first"_s, u"added"_s }));
}

void tst_QXmppHooks::hooksHasHandlers()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    QVERIFY(!hooks.hasHandlers<Notified>());
    hooks.add<Notified>([](const QString &) { });
    QVERIFY(hooks.hasHandlers<Notified>());
    QVERIFY(!hooks.hasHandlers<Filter>());
    hooks.removeAll();
    QVERIFY(!hooks.hasHandlers<Notified>());
}

void tst_QXmppHooks::hooksExtensions()
{
    QXmppClient client(QXmppClient::NoExtensions);

    // the listener is added before the extension defining the hook
    auto *listener = client.addNewExtension<ListeningManager>();
    auto *definer = client.addNewExtension<DefiningManager>();

    definer->notify(u"hello"_s);
    QCOMPARE(listener->d.received, QStringList { u"hello"_s });

    // handlers are removed together with the extension
    QVERIFY(client.removeExtension(listener));
    QVERIFY(!client.hooks(nullptr).hasHandlers<Notified>());
    definer->notify(u"after removal"_s);
}

void tst_QXmppHooks::hooksExtensionWithoutClient()
{
    DefiningManager definer;
    // not registered: running is a no-op
    definer.notify(u"nothing"_s);
}

void tst_QXmppHooks::hooksExtensionConstructor()
{
    auto *listener = new ConstructorListeningManager();

    QXmppClient client(QXmppClient::NoExtensions);
    auto *definer = client.addNewExtension<DefiningManager>();
    QVERIFY(!client.hooks(nullptr).hasHandlers<Notified>());

    client.addExtension(listener);
    definer->notify(u"hello"_s);
    QCOMPARE(listener->d.received, QStringList { u"hello"_s });

    // an extension can only be added to one client
    QXmppClient otherClient(QXmppClient::NoExtensions);
    QTest::ignoreMessage(QtWarningMsg, "Cannot add extension, it has already been added to another client");
    QVERIFY(!otherClient.addExtension(listener));
    QVERIFY(client.hooks(nullptr).hasHandlers<Notified>());

    QVERIFY(client.removeExtension(listener));
    QVERIFY(!client.hooks(nullptr).hasHandlers<Notified>());
}

void tst_QXmppHooks::hooksAsync()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    // no handlers
    QStringList calls;
    QVERIFY(hooks.run<AsyncNotified>(calls).isFinished());

    std::optional<QXmppPromise<void>> pending;
    hooks.add<AsyncNotified>([&](QStringList &calls) {
        calls << u"a"_s;
        pending.emplace();
        return pending->task();
    });
    // synchronous handler
    hooks.add<AsyncNotified>([](QStringList &calls) { calls << u"b"_s; });

    auto task = hooks.run<AsyncNotified>(calls);
    QVERIFY(!task.isFinished());
    QCOMPARE(calls, QStringList { u"a"_s });

    pending->finish();
    QVERIFY(task.isFinished());
    QCOMPARE(calls, (QStringList { u"a"_s, u"b"_s }));
}

void tst_QXmppHooks::hooksAsyncSync()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    // only synchronous handlers: finished immediately
    QStringList calls;
    hooks.add<AsyncNotified>([](QStringList &calls) { calls << u"a"_s; });
    hooks.add<AsyncNotified>([](QStringList &calls) { calls << u"b"_s; });

    auto task = hooks.run<AsyncNotified>(calls);
    QVERIFY(task.isFinished());
    QCOMPARE(calls, (QStringList { u"a"_s, u"b"_s }));
}

void tst_QXmppHooks::hooksAsyncStop()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    std::optional<QXmppPromise<HookResult>> pending;
    hooks.add<AsyncFilter>([&](QStringList &calls, QString value) {
        calls << u"a:" + value;
        pending.emplace();
        return pending->task();
    });
    hooks.add<AsyncFilter>([](QStringList &calls, QString value) {
        calls << u"b:" + value;
        return HookResult::Continue;
    });

    // arguments passed by value are copied
    QStringList calls;
    auto task = hooks.run<AsyncFilter>(calls, u"x"_s);
    pending->finish(HookResult::Stop);
    QVERIFY(task.isFinished());
    QCOMPARE(task.result(), HookResult::Stop);
    QCOMPARE(calls, QStringList { u"a:x"_s });

    calls.clear();
    task = hooks.run<AsyncFilter>(calls, u"y"_s);
    pending->finish(HookResult::Continue);
    QVERIFY(task.isFinished());
    QCOMPARE(task.result(), HookResult::Continue);
    QCOMPARE(calls, (QStringList { u"a:y"_s, u"b:y"_s }));
}

void tst_QXmppHooks::hooksAsyncOwnerDestroyed()
{
    QXmppClient client;
    auto owner = std::make_unique<QObject>();
    QObject otherOwner;

    // the promise outlives the owner, e.g. it is held by a database thread
    std::optional<QXmppPromise<void>> pending;
    client.hooks(owner.get()).add<AsyncNotified>([&](QStringList &calls) {
        calls << u"owner"_s;
        pending.emplace();
        return pending->task();
    });
    client.hooks(&otherOwner).add<AsyncNotified>([](QStringList &calls) { calls << u"other"_s; });

    QStringList calls;
    auto task = client.hooks(nullptr).run<AsyncNotified>(calls);
    QVERIFY(!task.isFinished());

    // the handler is skipped
    owner.reset();
    QVERIFY(task.isFinished());
    QCOMPARE(calls, (QStringList { u"owner"_s, u"other"_s }));

    pending->finish();
    QCOMPARE(calls, (QStringList { u"owner"_s, u"other"_s }));
}

void tst_QXmppHooks::hooksAsyncTaskDropped()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    std::optional<QXmppPromise<void>> pending;
    hooks.add<AsyncNotified>([&](QStringList &calls) {
        calls << u"a"_s;
        pending.emplace();
        return pending->task();
    });
    hooks.add<AsyncNotified>([](QStringList &calls) { calls << u"b"_s; });

    QStringList calls;
    auto task = hooks.run<AsyncNotified>(calls);
    QVERIFY(!task.isFinished());

    // the handler is skipped
    pending.reset();
    QVERIFY(task.isFinished());
    QCOMPARE(calls, (QStringList { u"a"_s, u"b"_s }));
}

void tst_QXmppHooks::hooksAsyncRegistryDestroyed()
{
    auto client = std::make_unique<QXmppClient>();
    QObject owner;

    std::optional<QXmppPromise<void>> pending;
    client->hooks(&owner).add<AsyncNotified>([&](QStringList &calls) {
        calls << u"a"_s;
        pending.emplace();
        return pending->task();
    });
    client->hooks(&owner).add<AsyncNotified>([](QStringList &calls) { calls << u"b"_s; });

    QStringList calls;
    auto task = client->hooks(nullptr).run<AsyncNotified>(calls);

    // the running hook keeps its handlers
    client.reset();
    pending->finish();
    QVERIFY(task.isFinished());
    QCOMPARE(calls, (QStringList { u"a"_s, u"b"_s }));
}

void tst_QXmppHooks::hooksKeyed()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);
    QVERIFY(!hooks.hasHandlers<KeyedNotified>());

    QStringList calls;
    hooks.add<KeyedNotified>(u"a"_s, [&](const QString &value) { calls << u"a:"_s + value; });
    hooks.add<KeyedNotified>(u"b"_s, [&](const QString &value) { calls << u"b:"_s + value; });
    hooks.add<KeyedNotified>(u"a"_s, [&](const QString &value) { calls << u"a2:"_s + value; }, HookSequence::Early);

    // only the handlers of the key, in their order
    hooks.run<KeyedNotified>(u"a"_s, u"x"_s);
    QCOMPARE(calls, (QStringList { u"a2:x"_s, u"a:x"_s }));
    calls.clear();
    hooks.run<KeyedNotified>(u"c"_s, u"x"_s);
    QVERIFY(calls.isEmpty());

    QVERIFY(hooks.hasHandlers<KeyedNotified>());
    QVERIFY(hooks.hasHandlers<KeyedNotified>(u"b"_s));
    QVERIFY(!hooks.hasHandlers<KeyedNotified>(u"c"_s));

    // also removed per owner
    QObject otherOwner;
    client.hooks(&otherOwner).add<KeyedNotified>(u"c"_s, [&](const QString &) { calls << u"c"_s; });
    hooks.removeAll();
    QVERIFY(!hooks.hasHandlers<KeyedNotified>(u"a"_s));
    QVERIFY(hooks.hasHandlers<KeyedNotified>());
    hooks.run<KeyedNotified>(u"c"_s, u"x"_s);
    QCOMPARE(calls, QStringList { u"c"_s });
}

void tst_QXmppHooks::hooksKeyedTuple()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    hooks.add<TupleKeyed>({ u"a:b"_s, u"c"_s }, [](QStringList &calls) { calls << u"first"_s; });
    hooks.add<TupleKeyed>({ u"a"_s, u"b:c"_s }, [](QStringList &calls) { calls << u"second"_s; });

    // the elements are not simply joined
    QStringList calls;
    hooks.run<TupleKeyed>({ u"a"_s, u"b:c"_s }, calls);
    QCOMPARE(calls, QStringList { u"second"_s });
    QCOMPARE(Private::hookKeyString(std::tuple { u"a:b"_s, u"c"_s }) == Private::hookKeyString(std::tuple { u"a"_s, u"b:c"_s }), false);
    QCOMPARE(Private::hookKeyString(std::tuple { QString(), u"ab"_s }) == Private::hookKeyString(std::tuple { u"a"_s, u"b"_s }), false);
}

void tst_QXmppHooks::hooksKeyedSignatureMismatch()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    QStringList calls;
    hooks.add<KeyedNotified>(u"a"_s, [&](const QString &value) { calls << value; });

    // same name and signature, other key type
    QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"Rejected handler for hook.*"_s));
    hooks.add<KeyedNotifiedByView>(u"a", [&](const QString &) { calls << u"view"_s; });

    QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"Hook.*was run with a different signature.*"_s));
    hooks.run<KeyedNotifiedByView>(u"a", u"x"_s);
    QVERIFY(calls.isEmpty());

    hooks.run<KeyedNotified>(u"a"_s, u"x"_s);
    QCOMPARE(calls, QStringList { u"x"_s });
}

void tst_QXmppHooks::hooksSingleResponder()
{
    QXmppClient client;
    QObject owner;
    auto hooks = client.hooks(&owner);

    // no handler
    QVERIFY(!hooks.run<Lookup>(u"x"_s));

    QStringList calls;
    hooks.add<Lookup>([&](const QString &value) {
        calls << u"default:"_s + value;
        return 1;
    });

    // another handler is reported, the sequence decides which one is used
    QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"Hook test.lookup already has a handler.*"_s));
    hooks.add<Lookup>([&](const QString &value) {
        calls << u"early:"_s + value;
        return 2;
    },
                      HookSequence::Early);

    QCOMPARE(hooks.run<Lookup>(u"x"_s), std::optional(2));
    // only the first handler runs
    QCOMPARE(calls, QStringList { u"early:x"_s });
}

void tst_QXmppHooks::hooksSingleResponderAsync()
{
    QXmppClient client;
    auto owner = std::make_unique<QObject>();
    QObject otherOwner;

    // a handler may return the value directly
    client.hooks(&otherOwner).add<AsyncLookup>(u"direct"_s, [](const QString &value) { return value + u"!"_s; });
    auto task = client.hooks(nullptr).run<AsyncLookup>(u"direct"_s, u"x"_s);
    QVERIFY(task.isFinished());
    QCOMPARE(task.result(), std::optional(u"x!"_s));

    // no handler
    auto none = client.hooks(nullptr).run<AsyncLookup>(u"none"_s, u"x"_s);
    QVERIFY(none.isFinished());
    QVERIFY(!none.result());

    std::optional<QXmppPromise<QString>> pending;
    auto waiting = [&](const QString &) {
        pending.emplace();
        return pending->task();
    };
    client.hooks(owner.get()).add<AsyncLookup>(u"waiting"_s, waiting);

    task = client.hooks(nullptr).run<AsyncLookup>(u"waiting"_s, u"x"_s);
    QVERIFY(!task.isFinished());
    pending->finish(u"result"_s);
    QVERIFY(task.isFinished());
    QCOMPARE(task.result(), std::optional(u"result"_s));

    // owner destroyed: the result is lost, no other handler replaces it
    QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u"Hook test.async-lookup \\(key waiting\\) already has a handler.*"_s));
    client.hooks(&otherOwner).add<AsyncLookup>(u"waiting"_s, [](const QString &) { return u"fallback"_s; });
    task = client.hooks(nullptr).run<AsyncLookup>(u"waiting"_s, u"x"_s);
    QVERIFY(!task.isFinished());
    owner.reset();
    QVERIFY(task.isFinished());
    QVERIFY(!task.result());

    // task dropped: the result is lost too
    QObject dropOwner;
    client.hooks(&dropOwner).add<AsyncLookup>(u"dropped"_s, waiting);
    task = client.hooks(nullptr).run<AsyncLookup>(u"dropped"_s, u"x"_s);
    QVERIFY(!task.isFinished());
    pending.reset();
    QVERIFY(task.isFinished());
    QVERIFY(!task.result());
}

// Adds a typed handler via an adapted hook in its constructor.
class AdaptingManager : public QXmppClientExtension
{
    Q_OBJECT
public:
    AdaptingManager()
    {
        hooks().add<NumberRequest<1>>([](const Number &number) { return number.value * 2; });
    }
};

void tst_QXmppHooks::hooksAdapted()
{
    QXmppClient client(QXmppClient::NoExtensions);
    QObject owner;
    auto hooks = client.hooks(&owner);
    QVERIFY(!hooks.hasHandlers<NumberRequest<2>>());

    hooks.add<NumberRequest<2>>([](const Number &number) { return number.value + 1; });
    QVERIFY(hooks.hasHandlers<NumberRequest<2>>());
    QVERIFY(!hooks.hasHandlers<NumberRequest<1>>());

    // the target is run with the serialized data
    auto task = hooks.run<Serialized>(u"number-2"_s, u"41"_s);
    QVERIFY(task.isFinished());
    QCOMPARE(task.result(), std::optional(u"42"_s));

    // added by an extension in its constructor
    auto *manager = new AdaptingManager();
    QVERIFY(!hooks.hasHandlers<NumberRequest<1>>());
    client.addExtension(manager);
    QVERIFY(hooks.hasHandlers<NumberRequest<1>>());
    QCOMPARE(hooks.run<Serialized>(u"number-1"_s, u"21"_s).result(), std::optional(u"42"_s));

    // removed with the owner
    client.removeExtension(manager);
    QVERIFY(!hooks.hasHandlers<NumberRequest<1>>());
    hooks.removeAll();
    QVERIFY(!hooks.hasHandlers<NumberRequest<2>>());
}

// extensions still implementing the deprecated interfaces
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
class LegacyStanzaHandler : public QXmppClientExtension, public QXmppMessageHandler
{
public:
    bool handleStanza(const QDomElement &stanza, const std::optional<QXmppE2eeMetadata> &e2eeMetadata) override
    {
        stanzas << stanza.attribute(u"id"_s) + (e2eeMetadata ? u":encrypted"_s : QString());
        return stanza.attribute(u"id"_s) == u"legacy";
    }
    bool handleMessage(const QXmppMessage &message) override
    {
        messages << message.id();
        return message.id() == u"legacy";
    }

    QStringList stanzas;
    QStringList messages;
};
QT_WARNING_POP

void tst_QXmppHooks::hooksStanzaReceived()
{
    TestClient client;
    auto *legacy = client.addNewExtension<LegacyStanzaHandler>();
    QObject owner;

    QStringList calls;
    client.hooks(&owner).add<QXmpp::Connection::StanzaReceived>([&](const QDomElement &stanza, const std::optional<QXmppE2eeMetadata> &e2eeMetadata) {
        calls << stanza.attribute(u"id"_s) + (e2eeMetadata ? u":encrypted"_s : QString());
        return stanza.attribute(u"id"_s) == u"hook" ? HookResult::Stop : HookResult::Continue;
    });

    // handled by a handler of the hook, not passed to the deprecated handleStanza()
    QVERIFY(client.handleStanza(u"<iq id='hook' type='get' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s));
    QCOMPARE(calls, QStringList { u"hook"_s });
    QVERIFY(legacy->stanzas.isEmpty());

    // the deprecated handleStanza() is still called afterwards
    QVERIFY(client.handleStanza(u"<iq id='legacy' type='get' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s));
    QCOMPARE(calls, (QStringList { u"hook"_s, u"legacy"_s }));
    QCOMPARE(legacy->stanzas, QStringList { u"legacy"_s });

    // with the metadata of decrypted stanzas
    QXmppE2eeMetadata metadata;
    QVERIFY(!client.handleStanza(xmlToDom(u"<iq id='decrypted' type='get' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s), metadata));
    QCOMPARE(calls.last(), u"decrypted:encrypted"_s);
    QCOMPARE(legacy->stanzas.last(), u"decrypted:encrypted"_s);
}

void tst_QXmppHooks::hooksMessageHandlerLegacy()
{
    TestClient client;
    auto *legacy = client.addNewExtension<LegacyStanzaHandler>();
    QSignalSpy spy(&client, &QXmppClient::messageReceived);
    QObject owner;

    QStringList received;
    client.hooks(&owner).add<Messages::Received>([&](Messages::Context &context) {
        received << context.message().id();
        return context.message().id() == u"hook" ? HookResult::Stop : HookResult::Continue;
    });

    // consumed by a handler of the hook, not passed to the deprecated handleMessage()
    client.injectMessage(u"<message id='hook' from='alice@example.org/a' type='chat'><body>a</body></message>"_s);
    QCOMPARE(received, QStringList { u"hook"_s });
    QVERIFY(legacy->messages.isEmpty());
    QCOMPARE(spy.size(), 0);

    // the deprecated handleMessage() is still called afterwards
    client.injectMessage(u"<message id='legacy' from='alice@example.org/a' type='chat'><body>b</body></message>"_s);
    QCOMPARE(legacy->messages, QStringList { u"legacy"_s });
    QCOMPARE(spy.size(), 0);
    client.injectMessage(u"<message id='other' from='alice@example.org/a' type='chat'><body>c</body></message>"_s);
    QCOMPARE(legacy->messages, (QStringList { u"legacy"_s, u"other"_s }));
    QCOMPARE(spy.size(), 1);
}

// payload of an application, only serializable with QXmlStreamWriter
struct TestQuery {
    static constexpr std::tuple XmlTag = { u"query", u"urn:test" };

    QString value;

    static std::optional<TestQuery> fromDom(const QDomElement &el)
    {
        if (el.hasAttribute(u"invalid"_s)) {
            return {};
        }
        return TestQuery { el.attribute(u"value"_s) };
    }
    void toXml(QXmlStreamWriter *writer) const
    {
        writer->writeStartElement(u"query"_s);
        writer->writeDefaultNamespace(u"urn:test"_s);
        if (!value.isEmpty()) {
            writer->writeAttribute(u"value"_s, value);
        }
        writer->writeEndElement();
    }
};

void tst_QXmppHooks::hooksIqRequest()
{
    TestClient client;
    QObject owner;

    QStringList stanzas;
    client.hooks(&owner).add<QXmpp::Connection::StanzaReceived>([&](const QDomElement &stanza, const auto &) {
        stanzas << stanza.attribute(u"id"_s);
        return HookResult::Continue;
    });
    // the request type is deduced for generic lambdas
    client.hooks(&owner).add<Iq::Received<Iq::Get<TestQuery>>>([](auto &&iq) {
        return TestQuery { iq.payload.value + u"-pong"_s };
    });
    client.hooks(&owner).add<Iq::Received<Iq::Set<TestQuery>>>([](auto &&, const auto &) {
        return Success();
    });
    QVERIFY(client.hooks(&owner).hasHandlers<Iq::Received<Iq::Get<TestQuery>>>());

    QVERIFY(client.handleStanza(u"<iq id='q1' type='get' from='alice@example.org/a'><query xmlns='urn:test' value='ping'/></iq>"_s));
    client.expect(u"<iq id='q1' to='alice@example.org/a' type='result'><query xmlns='urn:test' value='ping-pong'/></iq>"_s);

    // empty result
    QVERIFY(client.handleStanza(u"<iq id='q2' type='set' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s));
    client.expect(u"<iq id='q2' to='alice@example.org/a' type='result'/>"_s);

    // requests with a handler are not passed to StanzaReceived
    QVERIFY(stanzas.isEmpty());

    // other payloads and responses are passed to StanzaReceived
    QVERIFY(!client.handleStanza(u"<iq id='q3' type='get' from='alice@example.org/a'><query xmlns='urn:other'/></iq>"_s));
    QVERIFY(!client.handleStanza(u"<iq id='q4' type='result' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s));
    QCOMPARE(stanzas, (QStringList { u"q3"_s, u"q4"_s }));
    client.expectNoPacket();

    // removed with the owner
    client.hooks(&owner).removeAll();
    QVERIFY(!client.handleStanza(u"<iq id='q5' type='get' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s));
}

void tst_QXmppHooks::hooksIqRequestError()
{
    TestClient client;
    QObject owner;

    client.hooks(&owner).add<Iq::Received<Iq::Get<TestQuery>>>([](Iq::Get<TestQuery> &&iq) -> std::variant<TestQuery, QXmppStanza::Error> {
        if (iq.payload.value == u"forbidden") {
            return QXmppStanza::Error(QXmppStanza::Error::Auth, QXmppStanza::Error::Forbidden);
        }
        return TestQuery {};
    });

    QVERIFY(client.handleStanza(u"<iq id='e1' type='get' from='alice@example.org/a'><query xmlns='urn:test' value='forbidden'/></iq>"_s));
    client.expect(u"<iq id='e1' to='alice@example.org/a' type='error'><error type='auth'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);

    // payload that cannot be parsed
    QVERIFY(client.handleStanza(u"<iq id='e2' type='get' from='alice@example.org/a'><query xmlns='urn:test' invalid='1'/></iq>"_s));
    client.expect(u"<iq id='e2' to='alice@example.org/a' type='error'><error type='modify'><bad-request xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
}

void tst_QXmppHooks::hooksIqRequestAsync()
{
    TestClient client;
    QObject owner;

    QXmppPromise<std::variant<TestQuery, QXmppStanza::Error>> promise;
    QString from;
    client.hooks(&owner).add<Iq::Received<Iq::Get<TestQuery>>>([&](Iq::Get<TestQuery> &&, const Iq::Context &context) {
        from = context.from();
        return promise.task();
    });

    QVERIFY(client.handleStanza(u"<iq id='a1' type='get' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s));
    QCOMPARE(from, u"alice@example.org/a"_s);
    client.expectNoPacket();

    promise.finish(TestQuery { u"later"_s });
    client.expect(u"<iq id='a1' to='alice@example.org/a' type='result'><query xmlns='urn:test' value='later'/></iq>"_s);
}

void tst_QXmppHooks::hooksIqRequestSender()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    QObject owner;

    QList<Jid> senders;
    client.hooks(&owner).add<Iq::Received<Iq::Get<TestQuery>>>([&](Iq::Get<TestQuery> &&, const Iq::Context &context) {
        senders << context.from();
        return TestQuery {};
    });

    // the sender is in its canonical form, the reply goes to the address of the request
    QVERIFY(client.handleStanza(u"<iq id='s1' type='get' from='Alice@Example.org/a'><query xmlns='urn:test'/></iq>"_s));
    client.expect(u"<iq id='s1' to='Alice@Example.org/a' type='result'><query xmlns='urn:test'/></iq>"_s);
    // requests without 'from' are from the own account
    QVERIFY(client.handleStanza(u"<iq id='s2' type='get'><query xmlns='urn:test'/></iq>"_s));
    client.expect(u"<iq id='s2' type='result'><query xmlns='urn:test'/></iq>"_s);
    QCOMPARE(senders, (QList<Jid> { u"alice@example.org/a"_jid, u"me@example.org"_jid }));
}

void tst_QXmppHooks::hooksIqRequestOwnerDestroyed()
{
    TestClient client;
    auto owner = std::make_unique<QObject>();

    QXmppPromise<TestQuery> promise;
    client.hooks(owner.get()).add<Iq::Received<Iq::Get<TestQuery>>>([&](Iq::Get<TestQuery> &&) {
        return promise.task();
    });

    QVERIFY(client.handleStanza(u"<iq id='o1' type='get' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s));
    client.expectNoPacket();

    // the request is still answered
    owner.reset();
    client.expect(u"<iq id='o1' to='alice@example.org/a' type='error'><error type='cancel'><service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
}

void tst_QXmppHooks::hooksIqRequestEncrypted()
{
    TestClient client;
    QObject owner;

    QList<bool> encrypted;
    client.hooks(&owner).add<Iq::Received<Iq::Get<TestQuery>>>([&](Iq::Get<TestQuery> &&iq, const Iq::Context &context) -> Iq::Reply {
        encrypted << context.isEncrypted();
        if (context.isEncrypted() && iq.payload.value == u"plain-only") {
            return Iq::Reply::encryptionNotSupported();
        }
        return Iq::Reply::result(TestQuery { u"ok"_s });
    });

    // end-to-end encrypted requests are passed to the handler by default
    QVERIFY(client.handleStanza(xmlToDom(u"<iq id='c1' type='get' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s), QXmppE2eeMetadata()));
    client.expect(u"<iq id='c1' to='alice@example.org/a' type='result'><query xmlns='urn:test' value='ok'/></iq>"_s);

    // handlers can refuse them
    QVERIFY(client.handleStanza(xmlToDom(u"<iq id='c2' type='get' from='alice@example.org/a'><query xmlns='urn:test' value='plain-only'/></iq>"_s), QXmppE2eeMetadata()));
    client.expect(u"<iq id='c2' to='alice@example.org/a' type='error'><error type='cancel'><feature-not-implemented xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/><text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas' xml:lang='en'>Not supported with end-to-end encryption.</text></error></iq>"_s);
    QCOMPARE(encrypted, (QList<bool> { true, true }));
}

void tst_QXmppHooks::hooksIqRequestSequence()
{
    TestClient client;
    QObject owner;

    client.hooks(&owner).add<Iq::Received<Iq::Get<TestQuery>>>([](Iq::Get<TestQuery> &&) {
        return TestQuery { u"default"_s };
    });

    // a second handler replaces the first one with a lower sequence number
    QTest::ignoreMessage(QtWarningMsg, QRegularExpression(u".*org.qxmpp.iq.request-received.*"_s));
    client.hooks(&owner).add<Iq::Received<Iq::Get<TestQuery>>>([](Iq::Get<TestQuery> &&) {
        return TestQuery { u"early"_s };
    },
                                                               HookSequence::Early);

    QVERIFY(client.handleStanza(u"<iq id='s1' type='get' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s));
    client.expect(u"<iq id='s1' to='alice@example.org/a' type='result'><query xmlns='urn:test' value='early'/></iq>"_s);
}

void tst_QXmppHooks::hooksIqRequestInvalid()
{
    TestClient client;
    QObject owner;

    QStringList stanzas;
    client.hooks(&owner).add<QXmpp::Connection::StanzaReceived>([&](const QDomElement &stanza, const auto &) {
        stanzas << stanza.attribute(u"id"_s);
        return HookResult::Continue;
    });
    client.hooks(&owner).add<Iq::Received<Iq::Get<TestQuery>>>([](Iq::Get<TestQuery> &&) {
        return TestQuery {};
    });

    // requests need exactly one payload
    QVERIFY(client.handleStanza(u"<iq id='i1' type='get' from='alice@example.org/a'/>"_s));
    client.expect(u"<iq id='i1' to='alice@example.org/a' type='error'><error type='modify'><bad-request xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/><text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas' xml:lang='en'>IQ requests must contain exactly one child element.</text></error></iq>"_s);
    QVERIFY(client.handleStanza(u"<iq id='i2' type='get' from='alice@example.org/a'><query xmlns='urn:test'/><query xmlns='urn:test'/></iq>"_s));
    client.expect(u"<iq id='i2' to='alice@example.org/a' type='error'><error type='modify'><bad-request xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/><text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas' xml:lang='en'>IQ requests must contain exactly one child element.</text></error></iq>"_s);

    // requests without an id can't be answered and are dropped
    QVERIFY(client.handleStanza(u"<iq type='get' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s));
    QVERIFY(client.handleStanza(u"<iq id='' type='get' from='alice@example.org/a'><query xmlns='urn:test'/></iq>"_s));
    client.expectNoPacket();

    QVERIFY(stanzas.isEmpty());
}

}  // namespace HookTests

namespace MessagesTests {

using namespace QXmpp;
using namespace QXmpp::Messages;

// Element containing the encrypted content of the test encryption.
// an encryption unknown to QXmpp
constexpr QStringView TestEncryption = u"urn:test:e2ee";

struct TestEncrypted {
    static constexpr std::tuple XmlTag = { u"encrypted", TestEncryption };

    QString data;

    static std::optional<TestEncrypted> fromDom(const QDomElement &el)
    {
        return TestEncrypted { el.attribute(u"data"_s) };
    }

    void toXml(QXmlStreamWriter *w) const
    {
        w->writeStartElement(u"encrypted"_s);
        w->writeDefaultNamespace(u"urn:test:e2ee"_s);
        w->writeAttribute(u"data"_s, data);
        w->writeEndElement();
    }
};

// Decrypts asynchronously, the test finishes the requests.
class TestE2eeManager : public QXmppClientExtension
{
public:
    TestE2eeManager()
    {
        QXmpp::E2ee::Providers(hooks()).add(E2ee::Provider {
            .encryption = TestEncryption,
            .decryptMessage = [this](E2ee::DecryptRequest request) {
                requests.push_back(request);
                QXmppPromise<E2ee::DecryptResult> promise;
                auto task = promise.task();
                promises.push_back(std::move(promise));
                return task; },
            .encryptMessage = [this](E2ee::EncryptRequest request) {
                encryptRequests.push_back(request);
                QXmppPromise<E2ee::EncryptResult> promise;
                auto task = promise.task();
                encryptPromises.push_back(std::move(promise));
                return task; },
            // the "encrypted" data is the XML of the payload
            .encryptIq = [this](E2ee::EncryptIqRequest request) {
                QByteArray content;
                QXmlStreamWriter writer(&content);
                request.writeContent(&writer);
                const auto payload = QString::fromUtf8(content);
                encryptedIqPayloads << payload;
                encryptedIqRecipients << request.recipientJids();
                Xml::Extensions elements;
                elements.add(TestEncrypted { payload });
                E2ee::Encrypted encrypted;
                encrypted.setElements(std::move(elements));
                return makeReadyTask<E2ee::EncryptResult>(std::move(encrypted)); },
            .decryptIq = [](E2ee::DecryptIqRequest request) {
                const auto data = request.iq().firstChildElement(u"encrypted"_s).attribute(u"data"_s);
                if (data.isEmpty()) {
                    return makeReadyTask<E2ee::DecryptResult>(QXmppError { u"No session"_s, {} });
                }
                E2ee::Decrypted decrypted;
                decrypted.setContent(xmlToDom(u"<content xmlns='urn:xmpp:sce:1'>"_s + data + u"</content>"_s));
                return makeReadyTask<E2ee::DecryptResult>(std::move(decrypted)); },
        });
    }

    QStringList encryptedIqPayloads;
    QList<QList<Jid>> encryptedIqRecipients;
    std::vector<E2ee::DecryptRequest> requests;
    std::vector<QXmppPromise<E2ee::DecryptResult>> promises;
    std::vector<E2ee::EncryptRequest> encryptRequests;
    std::vector<QXmppPromise<E2ee::EncryptResult>> encryptPromises;
};

static E2ee::Encrypted encrypted(const QString &data)
{
    Xml::Extensions elements;
    elements.add(TestEncrypted { data });
    E2ee::Encrypted result;
    result.setElements(std::move(elements));
    return result;
}

static E2ee::Decrypted decrypted(const QString &body, const std::optional<Jid> &from, const std::optional<Jid> &to)
{
    E2ee::Decrypted result;
    result.setContent(xmlToDom(u"<content xmlns='urn:xmpp:sce:1'><body xmlns='jabber:client'>"_s + body + u"</body></content>"_s));
    // the encryption of the metadata is set by the pipeline
    result.setMetadata(QXmppE2eeMetadata());
    result.setSceFrom(from);
    result.setSceTo(to);
    return result;
}

static QString encryptedMessage(const QString &from, const QString &id)
{
    return u"<message from='"_s + from + u"' to='me@example.org/res' type='chat' id='"_s + id + u"'>"
                                                                                                "<body>fallback</body>"
                                                                                                "<unknown xmlns='urn:test:unknown'/>"
                                                                                                "<encrypted xmlns='urn:test:e2ee' data='x'/>"
                                                                                                "</message>"_s;
}

static QString plainMessage(const QString &from, const QString &id)
{
    return u"<message from='"_s + from + u"' to='me@example.org/res' type='chat' id='"_s + id + u"'><body>plain</body></message>"_s;
}

// Encrypts only the body, like OMEMO 0.
constexpr QStringView TestBodyEncryption = u"urn:test:body-e2ee";

struct TestBodyEncrypted {
    static constexpr std::tuple XmlTag = { u"encrypted", TestBodyEncryption };

    QString data;

    static std::optional<TestBodyEncrypted> fromDom(const QDomElement &el)
    {
        return TestBodyEncrypted { el.attribute(u"data"_s) };
    }

    void toXml(QXmlStreamWriter *w) const
    {
        w->writeStartElement(u"encrypted"_s);
        w->writeDefaultNamespace(TestBodyEncryption.toString());
        w->writeAttribute(u"data"_s, data);
        w->writeEndElement();
    }
};

// "Encrypts" by reversing the body.
static QString reversed(QString text)
{
    std::reverse(text.begin(), text.end());
    return text;
}

class TestBodyE2eeManager : public QXmppClientExtension
{
public:
    explicit TestBodyE2eeManager(int priority = 0, std::function<bool()> isEnabled = {})
    {
        QXmpp::E2ee::Providers(hooks()).add(E2ee::Provider {
            .encryption = TestBodyEncryption,
            .contentEncryption = E2ee::ContentEncryption::BodyOnly,
            .decryptMessage = [](E2ee::DecryptRequest request) {
                const auto body = reversed(request.message().extensions().get<TestBodyEncrypted>()->data);
                E2ee::Decrypted decrypted;
                decrypted.setContent(xmlToDom(u"<content xmlns='urn:xmpp:sce:1'><body xmlns='jabber:client'>"_s + body + u"</body></content>"_s));
                return makeReadyTask<E2ee::DecryptResult>(std::move(decrypted)); },
            .encryptMessage = [](E2ee::EncryptRequest request) {
                const auto message = request.bodyOnlyMessage();
                if (!message) {
                    return makeReadyTask<E2ee::EncryptResult>(QXmppError { u"unsupported"_s, SendError::EncryptionError });
                }
                Xml::Extensions elements;
                if (!message->body().isEmpty()) {
                    elements.add(TestBodyEncrypted { reversed(message->body()) });
                }
                E2ee::Encrypted encrypted;
                encrypted.setElements(std::move(elements));
                return makeReadyTask<E2ee::EncryptResult>(std::move(encrypted)); },
            .priority = priority,
            .isEnabled = std::move(isEnabled),
        });
    }
};

class tst_QXmppMessages : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void initTestCase();
    Q_SLOT void cleanupTestCase();
    Q_SLOT void messagesUnencrypted();
    Q_SLOT void messagesResolveSenderStop();
    Q_SLOT void messagesResolveSenderAsync();
    Q_SLOT void messagesDecrypt();
    Q_SLOT void messagesDecryptSenderMismatch();
    Q_SLOT void messagesDecryptFailed();
    Q_SLOT void messagesDecryptWithoutFrom();
    Q_SLOT void messagesDecryptMissingJids();
    Q_SLOT void messagesNoEnvelope();
    Q_SLOT void messagesDecryptRecipientMismatch();
    Q_SLOT void messagesDecryptGroupChatWithoutRecipient();
    Q_SLOT void messagesDecryptMucPrivateMessage();
    Q_SLOT void messagesDecryptWithoutContent();
    Q_SLOT void messagesUnsupported();
    Q_SLOT void messagesReceiptEncrypted();
    Q_SLOT void outgoingUnencrypted();
    Q_SLOT void outgoingPrepareStop();
    Q_SLOT void outgoingEncrypted();
    Q_SLOT void outgoingEncryptionError();
    Q_SLOT void outgoingForcedEncryption();
    Q_SLOT void outgoingAlreadyEncrypted();
    Q_SLOT void outgoingStoreHint();
    Q_SLOT void outgoingRequired();
    Q_SLOT void outgoingForcedRequired();
    Q_SLOT void outgoingReply();
    Q_SLOT void outgoingConfirmDelivery();
    Q_SLOT void outgoingConfirmDeliveryLegacyEncrypted();
    Q_SLOT void sendMessageUnencrypted();
    Q_SLOT void sendMessageEncrypted();
    Q_SLOT void sendMessageConfirmed();
    Q_SLOT void iqEncrypted();
    Q_SLOT void iqEncryptedError();
    Q_SLOT void iqWithoutSelection();
    Q_SLOT void iqForcedEncryption();
    Q_SLOT void iqRequired();
    Q_SLOT void iqIncoming();
    Q_SLOT void iqIncomingNotDecrypted();
    Q_SLOT void bodyOnlyDecrypt();
    Q_SLOT void bodyOnlyFallbackMarkers_data();
    Q_SLOT void bodyOnlyFallbackMarkers();
    Q_SLOT void decryptContentEncryption_data();
    Q_SLOT void decryptContentEncryption();
    Q_SLOT void bodyOnlyClearTrustMessage();
    Q_SLOT void bodyOnlyEncrypt();
    Q_SLOT void bodyOnlyDrop();
    Q_SLOT void bodyOnlyCorrection();
    Q_SLOT void bodyOnlyWithoutBody();
    Q_SLOT void bodyOnlyRewritten();
    Q_SLOT void bodyOnlyUnsupported();
    Q_SLOT void bodyOnlyNotRequested();
    Q_SLOT void bodyOnlyMediaSharingSend_data();
    Q_SLOT void bodyOnlyMediaSharingSend();
    Q_SLOT void bodyOnlyMediaSharingMetadataOnly();
    Q_SLOT void bodyOnlyMediaSharingReceive_data();
    Q_SLOT void bodyOnlyMediaSharingReceive();
    Q_SLOT void encryptionOverride();
    Q_SLOT void decryptPreferred_data();
    Q_SLOT void decryptPreferred();
    Q_SLOT void decryptDisabled();
};

void tst_QXmppMessages::initTestCase()
{
    Xml::Registry::registerEncryptedContainer<TestEncrypted>(Xml::Scope::Message);
    Xml::Registry::registerEncryptedContainer<TestBodyEncrypted>(Xml::Scope::Message);
}

void tst_QXmppMessages::cleanupTestCase()
{
    Xml::Registry::unregisterElement<TestEncrypted>();
    Xml::Registry::unregisterElement<TestBodyEncrypted>();
}

void tst_QXmppMessages::messagesUnencrypted()
{
    TestClient client;
    QObject owner;
    QSignalSpy spy(&client, &QXmppClient::messageReceived);

    QStringList calls;
    std::optional<Origin> origin;
    QString senderJid, conversationJid;
    std::optional<DecryptionState> state;
    client.hooks(&owner).add<ResolveSender>([&](Context &context) {
        origin = context.origin();
        senderJid = jidString(context.senderJid());
        conversationJid = jidString(context.conversationJid());
        calls << u"resolve"_s;
        return HookResult::Continue;
    });
    client.hooks(&owner).add<Received>([&](Context &context) {
        state = context.decryptionState();
        calls << u"received:"_s + context.message().id();
        return context.message().id() == u"consumed" ? HookResult::Stop : HookResult::Continue;
    });

    client.injectMessage(plainMessage(u"alice@example.org/phone"_s, u"1"_s));
    QCOMPARE(calls, (QStringList { u"resolve"_s, u"received:1"_s }));
    QCOMPARE(origin, Origin::Stream);
    QCOMPARE(senderJid, u"alice@example.org"_s);
    QCOMPARE(conversationJid, u"alice@example.org"_s);
    QCOMPARE(state, DecryptionState::NotEncrypted);
    QCOMPARE(spy.size(), 1);
    QCOMPARE(spy.at(0).at(0).value<QXmppMessage>().body(), u"plain"_s);

    // consumed messages are not delivered
    client.injectMessage(plainMessage(u"alice@example.org/phone"_s, u"consumed"_s));
    QCOMPARE(spy.size(), 1);
}

void tst_QXmppMessages::messagesResolveSenderStop()
{
    TestClient client;
    QObject owner;
    QSignalSpy spy(&client, &QXmppClient::messageReceived);

    bool received = false;
    client.hooks(&owner).add<ResolveSender>([](Context &) { return HookResult::Stop; });
    client.hooks(&owner).add<Received>([&](Context &) {
        received = true;
        return HookResult::Continue;
    });

    client.injectMessage(plainMessage(u"alice@example.org/phone"_s, u"1"_s));
    QVERIFY(!received);
    QCOMPARE(spy.size(), 0);
}

void tst_QXmppMessages::messagesResolveSenderAsync()
{
    TestClient client;
    QObject owner;

    // waits for the first message, e.g. for a database
    std::vector<std::pair<QString, QXmppPromise<HookResult>>> resolving;
    client.hooks(&owner).add<ResolveSender>([&](Context &context) {
        resolving.emplace_back(context.message().id(), QXmppPromise<HookResult>());
        if (context.message().id() != u"1") {
            auto &promise = resolving.back().second;
            promise.finish(context.message().id() == u"dropped" ? HookResult::Stop : HookResult::Continue);
        } else {
            context.setSenderJid(u"resolved@example.org"_jid);
        }
        return resolving.back().second.task();
    });
    QStringList received;
    client.hooks(&owner).add<Received>([&](Context &context) {
        received << context.message().id() + u':' + jidString(context.senderJid());
        return HookResult::Continue;
    });

    client.injectMessage(plainMessage(u"alice@example.org/phone"_s, u"1"_s));
    client.injectMessage(plainMessage(u"alice@example.org/phone"_s, u"dropped"_s));
    client.injectMessage(plainMessage(u"alice@example.org/phone"_s, u"2"_s));
    // other conversations are not blocked
    client.injectMessage(plainMessage(u"bob@example.org/phone"_s, u"3"_s));
    // all are started right away
    QCOMPARE(resolving.size(), 4);
    QCOMPARE(received, (QStringList { u"3:bob@example.org"_s }));

    // the order of the conversation is kept
    resolving.at(0).second.finish(HookResult::Continue);
    QCOMPARE(received, (QStringList { u"3:bob@example.org"_s, u"1:resolved@example.org"_s, u"2:alice@example.org"_s }));
}

void tst_QXmppMessages::messagesDecrypt()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;

    std::vector<std::tuple<QString, DecryptionState, QString>> delivered;
    QXmppMessage decryptedMessage;
    std::optional<QXmppE2eeMetadata> decryptedMetadata;
    QString decryptedEncryption, contextEncryption;
    QList<bool> contentEncrypted;
    client.hooks(&owner).add<Received>([&](Context &context) {
        delivered.emplace_back(context.message().id(), context.decryptionState(), context.message().body());
        contentEncrypted.append(context.isFullyEncrypted());
        if (context.decryptionState() == DecryptionState::Decrypted) {
            decryptedMessage = context.message();
            decryptedMetadata = context.e2eeMetadata();
            decryptedEncryption = context.e2eeMetadata()->encryptionNamespace();
            contextEncryption = context.encryptionNamespace();
        }
        return HookResult::Continue;
    });

    client.injectMessage(encryptedMessage(u"alice@example.org/phone"_s, u"1"_s));
    client.injectMessage(plainMessage(u"alice@example.org/phone"_s, u"2"_s));
    client.injectMessage(plainMessage(u"bob@example.org/pc"_s, u"3"_s));

    // other conversations are not blocked by the decryption
    QCOMPARE(delivered.size(), 1);
    QCOMPARE(std::get<0>(delivered.at(0)), u"3"_s);

    QCOMPARE(e2ee->requests.size(), 1);
    QCOMPARE(e2ee->requests.at(0).senderJid(), u"alice@example.org"_s);

    e2ee->promises.at(0).finish(decrypted(u"secret"_s, u"alice@example.org"_jid, u"me@example.org"_jid));

    // the order of the conversation is kept
    QCOMPARE(delivered.size(), 3);
    QCOMPARE(delivered.at(1), std::make_tuple(u"1"_s, DecryptionState::Decrypted, u"secret"_s));
    QCOMPARE(delivered.at(2), std::make_tuple(u"2"_s, DecryptionState::NotEncrypted, u"plain"_s));

    // the encrypted element is removed, elements of the public part are kept apart
    QVERIFY(!decryptedMessage.extensions().contains<TestEncrypted>());
    QVERIFY(!decryptedMessage.extensions().contains<Xml::Element>());
    QVERIFY(decryptedMessage.publicExtensions().contains<Xml::Element>());
    QCOMPARE(decryptedMetadata->contentEncryption(), E2ee::ContentEncryption::Sce);
    QCOMPARE(contentEncrypted.at(0), false);
    QCOMPARE(contentEncrypted.at(1), true);
    QCOMPARE(contentEncrypted.at(2), false);
    QCOMPARE(decryptedMessage.e2eeFallbackBody(), u"fallback"_s);
    QCOMPARE(decryptedEncryption, TestEncryption);
    QCOMPARE(contextEncryption, TestEncryption);
    QCOMPARE(decryptedMetadata->encryption(), QXmpp::UnknownEncryption);
}

void tst_QXmppMessages::messagesDecryptSenderMismatch()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    QSignalSpy spy(&client, &QXmppClient::messageReceived);

    std::optional<DecryptionState> state;
    QString encryption;
    bool hasError = false, hasMetadata = false;
    client.hooks(&owner).add<Received>([&](Context &context) {
        state = context.decryptionState();
        encryption = context.encryptionNamespace();
        hasError = context.decryptionError().has_value();
        hasMetadata = context.e2eeMetadata().has_value();
        return HookResult::Continue;
    });

    client.injectMessage(encryptedMessage(u"alice@example.org/phone"_s, u"1"_s));
    e2ee->promises.at(0).finish(decrypted(u"secret"_s, u"mallory@example.org"_jid, u"me@example.org"_jid));

    QCOMPARE(state, DecryptionState::Failed);
    QCOMPARE(encryption, TestEncryption);
    QVERIFY(hasError);
    QVERIFY(!hasMetadata);
    QCOMPARE(spy.size(), 1);
    const auto message = spy.at(0).at(0).value<QXmppMessage>();
    QVERIFY(message.body().isEmpty());
    QCOMPARE(message.e2eeFallbackBody(), u"fallback"_s);
}

// The metadata is only provided for decrypted messages, the encryption also otherwise.
void tst_QXmppMessages::messagesDecryptFailed()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;

    std::optional<DecryptionState> state;
    QString encryption;
    bool hasError = false, hasMetadata = false;
    client.hooks(&owner).add<Received>([&](Context &context) {
        state = context.decryptionState();
        encryption = context.encryptionNamespace();
        hasError = context.decryptionError().has_value();
        hasMetadata = context.e2eeMetadata().has_value();
        return HookResult::Continue;
    });

    client.injectMessage(encryptedMessage(u"alice@example.org/phone"_s, u"1"_s));
    e2ee->promises.at(0).finish(QXmppError { u"No session"_s, {} });

    QCOMPARE(state, DecryptionState::Failed);
    QCOMPARE(encryption, TestEncryption);
    QVERIFY(hasError);
    QVERIFY(!hasMetadata);
}

// A message without 'from' is sent by the own account.
void tst_QXmppMessages::messagesDecryptWithoutFrom()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QSignalSpy spy(&client, &QXmppClient::messageReceived);

    client.injectMessage(u"<message to='me@example.org/res' type='chat' id='1'>"
                         "<encrypted xmlns='urn:test:e2ee' data='x'/>"
                         "</message>"_s);
    QCOMPARE(e2ee->requests.size(), 1);
    QCOMPARE(e2ee->requests.at(0).senderJid(), u"me@example.org"_s);
    e2ee->promises.at(0).finish(decrypted(u"secret"_s, u"me@example.org"_jid, u"me@example.org"_jid));

    QCOMPARE(spy.size(), 1);
    QCOMPARE(spy.at(0).at(0).value<QXmppMessage>().body(), u"secret"_s);
}

// Missing JIDs must not pass the checks of the sender and the recipient.
void tst_QXmppMessages::messagesDecryptMissingJids()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;

    bool unknownSender = false;
    client.hooks(&owner).add<ResolveSender>([&](Context &context) {
        if (unknownSender) {
            context.setSenderJid({});
        }
        return HookResult::Continue;
    });
    std::optional<DecryptionState> state;
    client.hooks(&owner).add<Received>([&](Context &context) {
        state = context.decryptionState();
        return HookResult::Continue;
    });

    // no recipient to compare the affix with
    client.injectMessage(encryptedMessage(u"alice@example.org/phone"_s, u"1"_s).replace(u" to='me@example.org/res'"_s, QString()));
    e2ee->promises.at(0).finish(decrypted(u"secret"_s, u"alice@example.org"_jid, u"me@example.org"_jid));
    QCOMPARE(state, DecryptionState::Failed);

    // group chat message without a room, the affix is the own JID
    state.reset();
    client.injectMessage(u"<message to='me@example.org/res' type='groupchat' id='2'>"
                         "<encrypted xmlns='urn:test:e2ee' data='x'/>"
                         "</message>"_s);
    e2ee->promises.at(1).finish(decrypted(u"secret"_s, u"me@example.org"_jid, u"me@example.org"_jid));
    QCOMPARE(state, DecryptionState::Failed);

    // not decrypted without a sender
    state.reset();
    unknownSender = true;
    client.injectMessage(encryptedMessage(u"alice@example.org/phone"_s, u"3"_s));
    QCOMPARE(state, DecryptionState::Failed);
    QCOMPARE(e2ee->requests.size(), 2);
}

void tst_QXmppMessages::messagesNoEnvelope()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;

    std::optional<DecryptionState> state;
    QString encryption;
    bool hasMetadata = false;
    client.hooks(&owner).add<Received>([&](Context &context) {
        state = context.decryptionState();
        encryption = context.encryptionNamespace();
        hasMetadata = context.e2eeMetadata().has_value();
        return HookResult::Continue;
    });

    client.injectMessage(encryptedMessage(u"alice@example.org/phone"_s, u"1"_s));
    e2ee->promises.at(0).finish(E2ee::NoEnvelope {});
    QCOMPARE(state, DecryptionState::NoEnvelope);
    QCOMPARE(encryption, TestEncryption);
    QVERIFY(!hasMetadata);

    // the sending device does not encrypt for itself
    client.injectMessage(encryptedMessage(u"me@example.org/res"_s, u"2"_s));
    e2ee->promises.at(1).finish(E2ee::NoEnvelope { .sentByThisDevice = true });
    QCOMPARE(state, DecryptionState::SentByThisDevice);
}

void tst_QXmppMessages::messagesDecryptRecipientMismatch()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;

    std::optional<DecryptionState> state;
    client.hooks(&owner).add<Received>([&](Context &context) {
        state = context.decryptionState();
        return HookResult::Continue;
    });

    // content encrypted for someone else and forwarded
    client.injectMessage(encryptedMessage(u"alice@example.org/phone"_s, u"1"_s));
    e2ee->promises.at(0).finish(decrypted(u"secret"_s, u"alice@example.org"_jid, u"carol@example.org"_jid));
    QCOMPARE(state, DecryptionState::Failed);
}

void tst_QXmppMessages::messagesDecryptGroupChatWithoutRecipient()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;

    std::optional<DecryptionState> state;
    client.hooks(&owner).add<Received>([&](Context &context) {
        state = context.decryptionState();
        return HookResult::Continue;
    });

    auto groupChatMessage = [](const QString &id) {
        return encryptedMessage(u"room@muc.example.org/alice"_s, id).replace(u"type='chat'"_s, u"type='groupchat'"_s);
    };

    // e.g. a private message turned into a group chat message by a server
    client.injectMessage(groupChatMessage(u"1"_s));
    e2ee->promises.at(0).finish(decrypted(u"secret"_s, {}, {}));
    QCOMPARE(state, DecryptionState::Failed);

    client.injectMessage(groupChatMessage(u"2"_s));
    e2ee->promises.at(1).finish(decrypted(u"secret"_s, {}, u"room@muc.example.org"_jid));
    QCOMPARE(state, DecryptionState::Decrypted);
}

void tst_QXmppMessages::messagesDecryptMucPrivateMessage()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;

    // like the MUC manager for private messages
    client.hooks(&owner).add<ResolveSender>([&](Context &context) {
        context.setConversationJid(u"room@muc.example.org/alice"_jid);
        context.setSenderJid(u"alice@example.org"_jid);
        return HookResult::Continue;
    });
    std::optional<DecryptionState> state;
    client.hooks(&owner).add<Received>([&](Context &context) {
        state = context.decryptionState();
        return HookResult::Continue;
    });

    // the sender addressed the occupant JID (XEP-0420 §3)
    client.injectMessage(encryptedMessage(u"room@muc.example.org/alice"_s, u"1"_s));
    e2ee->promises.at(0).finish(decrypted(u"secret"_s, u"alice@example.org"_jid, u"room@muc.example.org"_jid));
    QCOMPARE(state, DecryptionState::Decrypted);

    client.injectMessage(encryptedMessage(u"room@muc.example.org/alice"_s, u"2"_s));
    e2ee->promises.at(1).finish(decrypted(u"secret"_s, u"alice@example.org"_jid, u"carol@example.org"_jid));
    QCOMPARE(state, DecryptionState::Failed);
}

void tst_QXmppMessages::messagesDecryptWithoutContent()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    QSignalSpy spy(&client, &QXmppClient::messageReceived);

    bool received = false;
    client.hooks(&owner).add<Received>([&](Context &) {
        received = true;
        return HookResult::Continue;
    });

    // e.g. an OMEMO key exchange
    client.injectMessage(encryptedMessage(u"alice@example.org/phone"_s, u"1"_s));
    e2ee->promises.at(0).finish(E2ee::Decrypted {});
    QVERIFY(!received);
    QCOMPARE(spy.size(), 0);
}

// A receipt is encrypted like the message it confirms.
void tst_QXmppMessages::messagesReceiptEncrypted()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    client.addNewExtension<QXmppMessageReceiptManager>();

    client.injectMessage(encryptedMessage(u"alice@example.org/phone"_s, u"1"_s));
    E2ee::Decrypted result;
    result.setContent(xmlToDom(u"<content xmlns='urn:xmpp:sce:1'><body xmlns='jabber:client'>secret</body><request xmlns='urn:xmpp:receipts'/></content>"_s));
    result.setMetadata(QXmppE2eeMetadata());
    result.setSceFrom(u"alice@example.org"_jid);
    result.setSceTo(u"me@example.org"_jid);
    e2ee->promises.at(0).finish(std::move(result));

    QCOMPARE(e2ee->encryptRequests.size(), 1);
    client.expectNoPacket();
}

void tst_QXmppMessages::messagesUnsupported()
{
    TestClient client;
    QObject owner;
    QSignalSpy spy(&client, &QXmppClient::messageReceived);

    std::optional<DecryptionState> state;
    QString encryption;
    client.hooks(&owner).add<Received>([&](Context &context) {
        state = context.decryptionState();
        encryption = context.encryptionNamespace();
        return HookResult::Continue;
    });

    // without provider, the message is parsed completely like before
    client.injectMessage(encryptedMessage(u"alice@example.org/phone"_s, u"1"_s));
    QCOMPARE(state, DecryptionState::Unsupported);
    QCOMPARE(encryption, TestEncryption);
    QCOMPARE(spy.size(), 1);
    QCOMPARE(spy.at(0).at(0).value<QXmppMessage>().body(), u"fallback"_s);
}

void tst_QXmppMessages::outgoingUnencrypted()
{
    TestClient client;
    QObject owner;

    QStringList calls;
    client.hooks(&owner).add<SelectEncryption>([&](EncryptionSelection &selection) {
        calls << u"select:"_s + (selection.isRequired() ? u"required"_s : u"optional"_s);
    });
    client.hooks(&owner).add<Prepare>([&](OutgoingMessage &message) {
        calls << u"prepare:"_s + message.encryption();
        message.message().setThread(u"prepared"_s);
        return HookResult::Continue;
    });
    client.hooks(&owner).add<ResolveRecipients>([&](OutgoingMessage &) { calls << u"recipients"_s; });

    client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"hello"_s));
    const auto packet = client.takePacket();
    QVERIFY(packet.contains(u"<body>hello</body>"_s));
    QVERIFY(packet.contains(u"<thread>prepared</thread>"_s));
    // only for encrypted messages
    QCOMPARE(calls, (QStringList { u"select:optional"_s, u"prepare:"_s }));

    // IQs and presences are not processed
    calls.clear();
    client.send(QXmppPresence());
    client.takePacket();
    QVERIFY(calls.isEmpty());
}

void tst_QXmppMessages::outgoingPrepareStop()
{
    TestClient client;
    QObject owner;
    client.hooks(&owner).add<Prepare>([](OutgoingMessage &) { return HookResult::Stop; });

    auto task = client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"hello"_s));
    auto error = expectFutureVariant<QXmppError>(task);
    QCOMPARE(error.value<SendError>(), SendError::Cancelled);
    client.expectNoPacket();
}

void tst_QXmppMessages::outgoingEncrypted()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;

    // selected asynchronously, e.g. after a database query
    std::vector<QXmppPromise<void>> selections;
    client.hooks(&owner).add<SelectEncryption>([&](EncryptionSelection &selection) {
        if (selection.message().body() == u"secret") {
            selection.setEncryption(TestEncryption);
        }
        selections.emplace_back();
        return selections.back().task();
    });
    QString preparedEncryption;
    client.hooks(&owner).add<Prepare>([&](OutgoingMessage &message) {
        preparedEncryption = message.encryption();
        return HookResult::Continue;
    });
    client.hooks(&owner).add<ResolveRecipients>([](OutgoingMessage &message) {
        message.recipientJids().append(u"bob@example.org"_jid);
    });

    auto message = QXmppMessage(u"me@example.org/res"_s, u"alice@example.org/phone"_s, u"secret"_s);
    message.setFallbackMarkers({ QXmppFallback { u"urn:xmpp:reply:0"_s, { { QXmppFallback::Body, {} } } } });
    client.send(std::move(message));
    // the order of a conversation is kept
    client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org/phone"_s, u"plain"_s));
    // other conversations are not blocked
    client.send(QXmppMessage(u"me@example.org/res"_s, u"bob@example.org"_s, u"other"_s));

    QCOMPARE(selections.size(), 2);
    selections.at(1).finish();
    QVERIFY(client.takePacket().contains(u"<body>other</body>"_s));
    client.expectNoPacket();

    selections.at(0).finish();
    QCOMPARE(preparedEncryption, TestEncryption);
    QCOMPARE(e2ee->encryptRequests.size(), 1);
    const auto &request = e2ee->encryptRequests.at(0);
    QCOMPARE(request.message().body(), u"secret"_s);
    QCOMPARE(request.recipientJids(), (QList<Jid> { u"alice@example.org"_jid, u"bob@example.org"_jid }));
    client.expectNoPacket();

    e2ee->encryptPromises.at(0).finish(encrypted(u"ciphertext"_s));
    const auto packet = client.takePacket();
    QVERIFY(packet.contains(u"<encrypted xmlns=\"urn:test:e2ee\" data=\"ciphertext\"/>"_s));
    // the test encryption only escapes the payload
    QVERIFY(!packet.contains(u"<query"_s));
    QVERIFY(packet.contains(u"<body>This message is encrypted with urn:test:e2ee but could not be decrypted</body>"_s));
    QVERIFY(packet.contains(u"<encryption xmlns=\"urn:xmpp:eme:0\" namespace=\"urn:test:e2ee\"/>"_s));
    // the fallback marker of the reply is encrypted, the one of the fallback body is public
    QVERIFY(!packet.contains(u"urn:xmpp:reply:0"_s));
    QVERIFY(packet.contains(u"<fallback xmlns=\"urn:xmpp:fallback:0\" for=\"urn:test:e2ee\">"_s));

    // the next message of the conversation is sent afterwards
    QCOMPARE(selections.size(), 3);
    selections.at(2).finish();
    QVERIFY(client.takePacket().contains(u"<body>plain</body>"_s));
    client.expectNoPacket();
}

void tst_QXmppMessages::outgoingAlreadyEncrypted()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestEncryption);
    });

    // e.g. a key exchange created by a provider
    QXmppMessage message(u"me@example.org/res"_s, u"alice@example.org"_s);
    message.extensions().add(TestEncrypted { u"key exchange"_s });
    auto task = client.send(std::move(message), [] {
        QXmppSendStanzaParams params;
        params.setEncryptionRequired(true);
        return params;
    }());

    // sent as it is, not encrypted again
    QVERIFY(e2ee->encryptRequests.empty());
    const auto packet = client.takePacket();
    QCOMPARE(packet.count(u"<encrypted"_s), 1);
    QVERIFY(packet.contains(u"key exchange"_s));
}

void tst_QXmppMessages::outgoingStoreHint()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestEncryption);
    });

    // messages without a body that should be archived are marked by the sender
    QXmppMessage message(u"me@example.org/res"_s, u"alice@example.org"_s);
    message.setAttentionRequested(true);
    message.addHint(QXmppMessage::Store);
    client.send(std::move(message));

    QCOMPARE(e2ee->encryptRequests.size(), 1);
    e2ee->encryptPromises.at(0).finish(E2ee::Encrypted());
    // the hint is public
    QVERIFY(client.takePacket().contains(u"<store xmlns=\"urn:xmpp:hints\"/>"_s));
}

void tst_QXmppMessages::outgoingEncryptionError()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(selection.message().body() == u"unknown" ? u"urn:test:unknown"_s : TestEncryption.toString());
    });

    // no provider
    auto task = client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"unknown"_s));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<SendError>(), SendError::EncryptionError);

    // the provider fails
    task = client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"hello"_s));
    e2ee->encryptPromises.at(0).finish(QXmppError { u"No devices"_s, SendError::EncryptionError });
    QCOMPARE(expectFutureVariant<QXmppError>(task).description, u"No devices"_s);
    client.expectNoPacket();
}

void tst_QXmppMessages::outgoingForcedEncryption()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    int selections = 0;
    client.hooks(&owner).add<SelectEncryption>([&](EncryptionSelection &selection) {
        selections++;
        selection.setEncryption(TestEncryption);
    });
    const auto paramsWith = [](std::optional<QString> encryption, bool required = false) {
        QXmppSendStanzaParams params;
        params.setForcedEncryption(std::move(encryption));
        params.setEncryptionRequired(required);
        return params;
    };

    // unencrypted without running the hook
    client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"plain"_s), paramsWith(QString()));
    QVERIFY(client.takePacket().contains(u"<body>plain</body>"_s));
    QCOMPARE(selections, 0);
    QVERIFY(e2ee->encryptRequests.empty());

    // encrypted with the given encryption
    client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s), paramsWith(TestEncryption.toString()));
    QCOMPARE(selections, 0);
    QCOMPARE(e2ee->encryptRequests.size(), 1);
    e2ee->encryptPromises.at(0).finish(E2ee::Encrypted());
    client.takePacket();

    // unencrypted, but encryption is required
    auto task = client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"plain"_s), paramsWith(QString(), true));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<SendError>(), SendError::EncryptionError);

    // no provider
    task = client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s), paramsWith(u"urn:test:unknown"_s));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<SendError>(), SendError::EncryptionError);
    client.expectNoPacket();
    QCOMPARE(selections, 0);

    // selected by the hook if not given
    client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s));
    QCOMPARE(selections, 1);
    QCOMPARE(e2ee->encryptRequests.size(), 2);
}

// tests the deprecated API
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
void tst_QXmppMessages::outgoingRequired()
{
    TestClient client;
    QObject owner;
    bool required = false;
    client.hooks(&owner).add<SelectEncryption>([&](EncryptionSelection &selection) {
        required = selection.isRequired();
    });

    QXmppSendStanzaParams params;
    params.setEncryptionRequired(true);
    auto task = client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"hello"_s), params);
    QVERIFY(required);
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<SendError>(), SendError::EncryptionError);
    client.expectNoPacket();

    // like before: without encryption extension, sendSensitive() sends unencrypted
    required = false;
    client.sendSensitive(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"hello"_s));
    QVERIFY(required);
    QVERIFY(client.takePacket().contains(u"<body>hello</body>"_s));
}
QT_WARNING_POP

// tests that the deprecated encryption extension is not used
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
void tst_QXmppMessages::outgoingForcedRequired()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    int selections = 0;
    client.hooks(&owner).add<SelectEncryption>([&](EncryptionSelection &) { selections++; });
    QString preparedEncryption;
    client.hooks(&owner).add<Prepare>([&](OutgoingMessage &message) {
        preparedEncryption = message.encryption();
        return HookResult::Continue;
    });

    const auto forced = [](QString encryption, QXmppSendStanzaParams params = {}) {
        params.setForcedEncryption(std::move(encryption));
        params.setEncryptionRequired(true);
        return params;
    };

    // encrypted with the forced encryption, the hook is not run
    QXmppSendStanzaParams params;
    params.setAcceptedTrustLevels(TrustLevel::Authenticated);
    auto task = client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s), forced(TestEncryption.toString(), params));
    QCOMPARE(selections, 0);
    QCOMPARE(preparedEncryption, TestEncryption);
    QCOMPARE(e2ee->encryptRequests.size(), 1);
    const auto &request = e2ee->encryptRequests.at(0);
    QVERIFY(request.params().isEncryptionRequired());
    QCOMPARE(request.params().acceptedTrustLevels(), TrustLevels { TrustLevel::Authenticated });
    QCOMPARE(request.recipientJids(), QList<Jid> { u"alice@example.org"_jid });
    e2ee->encryptPromises.at(0).finish(encrypted(u"ciphertext"_s));
    const auto packet = client.takePacket();
    QVERIFY(packet.contains(u"<encrypted xmlns=\"urn:test:e2ee\" data=\"ciphertext\"/>"_s));
    QVERIFY(!packet.contains(u"secret"_s));

    // never sent unencrypted
    task = client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s), forced(u"urn:test:unknown"_s));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<SendError>(), SendError::EncryptionError);
    client.expectNoPacket();

    task = client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s), forced(QString()));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<SendError>(), SendError::EncryptionError);
    client.expectNoPacket();
    QCOMPARE(selections, 0);

    // the encryption extension is not used, it may implement another encryption
    ::Client::EncryptionExtension encrypter;
    client.setEncryptionExtension(&encrypter);
    task = client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s), forced(u"urn:test:unknown"_s));
    QVERIFY(!encrypter.messageCalled);
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<SendError>(), SendError::EncryptionError);
    client.expectNoPacket();

    // not encrypted only with the body if the message has no variant for that
    client.addNewExtension<TestBodyE2eeManager>();
    QXmppMessage withoutBody(u"me@example.org/res"_s, u"alice@example.org"_s);
    withoutBody.setReplaceId(u"secret"_s);
    task = client.send(std::move(withoutBody), forced(TestBodyEncryption.toString()));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<SendError>(), SendError::EncryptionError);
    client.expectNoPacket();
    client.setEncryptionExtension(nullptr);
}
QT_WARNING_POP

// tests the deprecated API
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
void tst_QXmppMessages::outgoingReply()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();

    QXmppE2eeMetadata metadata;
    metadata.setEncryptionNamespace(TestEncryption.toString());

    // without handler, replies are encrypted like the received message
    client.reply(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"hello"_s), metadata);
    QCOMPARE(e2ee->encryptRequests.size(), 1);
    e2ee->encryptPromises.at(0).finish(encrypted(u"x"_s));
    QVERIFY(client.takePacket().contains(u"urn:test:e2ee"_s));

    // a handler can override it
    QObject owner;
    QString preset;
    client.hooks(&owner).add<SelectEncryption>([&](EncryptionSelection &selection) {
        preset = selection.encryption();
        selection.setEncryption({});
    });
    client.reply(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"hello"_s), metadata);
    QCOMPARE(preset, TestEncryption);
    QVERIFY(client.takePacket().contains(u"<body>hello</body>"_s));
    QCOMPARE(e2ee->encryptRequests.size(), 1);
}
QT_WARNING_POP

// tests the deprecated API
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
void tst_QXmppMessages::outgoingConfirmDeliveryLegacyEncrypted()
{
    class Encrypter : public QXmppE2eeExtension
    {
    public:
        QXmppTask<MessageEncryptResult> encryptMessage(QXmppMessage &&message, const std::optional<QXmppSendStanzaParams> &) override
        {
            message.setBody({});
            message.setE2eeFallbackBody(u"encrypted"_s);
            co_return std::make_unique<QXmppMessage>(std::move(message));
        }
        QXmppTask<MessageDecryptResult> decryptMessage(QXmppMessage &&) override
        {
            co_return QXmppError { u"it's only a test"_s, {} };
        }
        QXmppTask<IqEncryptResult> encryptIq(QXmppIq &&, const std::optional<QXmppSendStanzaParams> &) override
        {
            co_return QXmppError { u"it's only a test"_s, {} };
        }
        QXmppTask<IqDecryptResult> decryptIq(const QDomElement &) override
        {
            co_return QXmppError { u"it's only a test"_s, {} };
        }
        bool isEncrypted(const QDomElement &) override { return false; }
        bool isEncrypted(const QXmppMessage &) override { return false; }
    };

    TestClient client;
    Encrypter encrypter;
    client.setEncryptionExtension(&encrypter);

    // the handlers get the unencrypted message
    QObject owner;
    QStringList bodies;
    client.hooks(&owner).add<ConfirmDelivery>([&](const OutgoingMessage &message, std::optional<Result<Confirmation>> &) {
        bodies << message.message().body() << message.message().originId();
    });

    QXmppMessage message(u"me@example.org/res"_s, u"alice@example.org"_s, u"hello"_s);
    message.setOriginId(u"origin"_s);
    client.sendSensitive(std::move(message));
    QCOMPARE(bodies, (QStringList { u"hello"_s, u"origin"_s }));
    const auto packet = client.takePacket();
    QVERIFY(packet.contains(u"encrypted"_s));
    QVERIFY(!packet.contains(u"hello"_s));
    client.setEncryptionExtension(nullptr);
}
QT_WARNING_POP

void tst_QXmppMessages::outgoingConfirmDelivery()
{
    TestClient client;
    QObject owner;

    // e.g. waiting for a reflection
    std::vector<std::pair<QXmppPromise<void>, std::optional<Result<Confirmation>> *>> confirmations;
    QStringList messages;
    client.hooks(&owner).add<ConfirmDelivery>([&](const OutgoingMessage &message, std::optional<Result<Confirmation>> &result) {
        messages << message.message().body();
        confirmations.emplace_back(QXmppPromise<void>(), &result);
        return confirmations.back().first.task();
    });

    auto task1 = client.send(QXmppMessage(u"me@example.org/res"_s, u"room@example.org"_s, u"1"_s));
    auto task2 = client.send(QXmppMessage(u"me@example.org/res"_s, u"room@example.org"_s, u"2"_s));
    auto task3 = client.send(QXmppMessage(u"me@example.org/res"_s, u"room@example.org"_s, u"3"_s));

    // the next message is sent without waiting for the confirmation
    QCOMPARE(messages, (QStringList { u"1"_s, u"2"_s, u"3"_s }));
    QVERIFY(client.takePacket().contains(u"<body>1</body>"_s));
    QVERIFY(client.takePacket().contains(u"<body>2</body>"_s));
    QVERIFY(client.takePacket().contains(u"<body>3</body>"_s));
    QVERIFY(!task1.isFinished());

    // confirmed in any order
    *confirmations.at(1).second = QXmppError { u"Rejected"_s, {} };
    confirmations.at(1).first.finish();
    QCOMPARE(expectFutureVariant<QXmppError>(task2).description, u"Rejected"_s);

    *confirmations.at(0).second = Confirmation();
    confirmations.at(0).first.finish();
    QVERIFY(expectFutureVariant<SendSuccess>(task1).acknowledged);

    // without confirmation, the result of the stream is used
    confirmations.at(2).first.finish();
    QVERIFY(!task3.isFinished());
}

void tst_QXmppMessages::sendMessageUnencrypted()
{
    TestClient client;
    QObject owner;
    client.hooks(&owner).add<Prepare>([](OutgoingMessage &message) {
        message.message().setThread(u"prepared"_s);
        return HookResult::Continue;
    });

    auto task = client.sendMessage(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"hello"_s));
    QVERIFY(client.takePacket().contains(u"<body>hello</body>"_s));
    QVERIFY(!task.isFinished());

    // reached the own server, not necessarily the recipient
    client.handlePacketReceived(xmlToDom(u"<a xmlns='urn:xmpp:sm:3' h='1'/>"_s));
    auto sent = expectFutureVariant<Sent>(task);
    QCOMPARE(sent.deliveryState(), DeliveryState::ServerAcknowledged);
    QCOMPARE(sent.message().body(), u"hello"_s);
    QCOMPARE(sent.message().thread(), u"prepared"_s);
    QVERIFY(sent.encryption().isEmpty());
    QVERIFY(!sent.contentEncryption());
    QVERIFY(sent.recipientJids().isEmpty());
    QVERIFY(!sent.encryptionInfo().has_value());

    // invalid recipients fail like on the server
    auto malformed = client.sendMessage(QXmppMessage(u"me@example.org/res"_s, u"alice@"_s, u"hello"_s));
    QCOMPARE(expectFutureVariant<QXmppError>(malformed).value<QXmppStanza::Error>()->condition(), QXmppStanza::Error::JidMalformed);
    client.expectNoPacket();

    // errors are reported like by send()
    client.hooks(&owner).add<Prepare>([](OutgoingMessage &) { return HookResult::Stop; });
    auto cancelled = client.sendMessage(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"hello"_s));
    QCOMPARE(expectFutureVariant<QXmppError>(cancelled).value<SendError>(), SendError::Cancelled);
}

void tst_QXmppMessages::sendMessageEncrypted()
{
    TestClient client;
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestEncryption);
    });
    client.hooks(&owner).add<ResolveRecipients>([](OutgoingMessage &message) {
        message.recipientJids().append(u"bob@example.org"_jid);
    });
    std::optional<OutgoingMessage> confirmed;
    client.hooks(&owner).add<ConfirmDelivery>([&](const OutgoingMessage &message, std::optional<Result<Confirmation>> &) {
        confirmed = message;
    });

    auto task = client.sendMessage(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s));
    // a provider combining several encryptions reports the one it has used
    auto result = encrypted(u"ciphertext"_s);
    result.setEncryption(u"urn:test:e2ee:used"_s);
    result.setInfo(u"info of the provider"_s);
    e2ee->encryptPromises.at(0).finish(std::move(result));
    QVERIFY(client.takePacket().contains(u"data=\"ciphertext\""_s));

    // also available while confirming the delivery
    QVERIFY(confirmed);
    QCOMPARE(confirmed->encryption(), u"urn:test:e2ee:used"_s);
    QCOMPARE(confirmed->message().body(), u"secret"_s);

    client.handlePacketReceived(xmlToDom(u"<a xmlns='urn:xmpp:sm:3' h='1'/>"_s));
    auto sent = expectFutureVariant<Sent>(task);
    QCOMPARE(sent.deliveryState(), DeliveryState::ServerAcknowledged);
    // without the encrypted elements and the fallback body
    QCOMPARE(sent.message().body(), u"secret"_s);
    QVERIFY(sent.message().encryptionMethodNs().isEmpty());
    QCOMPARE(sent.encryption(), u"urn:test:e2ee:used"_s);
    QCOMPARE(sent.contentEncryption(), E2ee::ContentEncryption::Sce);
    QCOMPARE(sent.recipientJids(), (QList<Jid> { u"alice@example.org"_jid, u"bob@example.org"_jid }));
    QCOMPARE(std::any_cast<QString>(sent.encryptionInfo()), u"info of the provider"_s);
}

void tst_QXmppMessages::sendMessageConfirmed()
{
    TestClient client;
    QObject owner;
    QXmppPromise<void> reflection;
    client.hooks(&owner).add<ConfirmDelivery>([&](const OutgoingMessage &, std::optional<Result<Confirmation>> &confirmation) {
        return reflection.task().then(&owner, [&confirmation] { confirmation = Confirmation { QXmppStanzaId { u"archive-id"_s, u"room@muc.example.org"_s } }; });
    });

    auto task = client.sendMessage(QXmppMessage(u"me@example.org/res"_s, u"room@muc.example.org"_s, u"hello"_s));
    client.takePacket();
    QVERIFY(!task.isFinished());

    // accepted by the recipient, also before the acknowledgement of the own server
    reflection.finish();
    auto sent = expectFutureVariant<Sent>(task);
    QCOMPARE(sent.deliveryState(), DeliveryState::Confirmed);
    QVERIFY(sent.archiveId());
    QCOMPARE(sent.archiveId()->id, u"archive-id"_s);
    QCOMPARE(sent.archiveId()->by, u"room@muc.example.org"_s);
}

static QString encryptedIqResponse(const QString &type, const QString &payload)
{
    return u"<iq type='"_s + type + u"' id='qx1' from='alice@example.org/phone' to='me@example.org/res'>"
                                    "<encrypted xmlns='urn:test:e2ee' data='"_s +
        payload.toHtmlEscaped().replace(u'\'', u"&apos;"_s) + u"'/></iq>"_s;
}

void tst_QXmppMessages::iqEncrypted()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    std::optional<Iq::EncryptionSelection> selected;
    client.hooks(&owner).add<Iq::SelectEncryption>([&](Iq::EncryptionSelection &selection) {
        selection.setEncryption(TestEncryption);
        selected = selection;
    });

    // the payload of the subclass is encrypted
    const auto cid = QXmppBitsOfBinaryContentId::fromContentId(u"sha1+8f35fef110ffc5df08d579a50083ff9308fb6242@bob.xmpp.org"_s);
    QXmppBitsOfBinaryIq request;
    request.setTo(u"alice@example.org/phone"_s);
    request.setCid(cid);
    request.setId(u"qx1"_s);
    auto task = client.sendSensitiveIq(std::move(request));
    QVERIFY(selected);
    QCOMPARE(selected->type(), Iq::Type::Get);
    QCOMPARE(selected->to(), u"alice@example.org/phone"_s);
    QVERIFY(!selected->isRequired());
    QCOMPARE(e2ee->encryptedIqPayloads.size(), 1);
    QVERIFY(e2ee->encryptedIqPayloads.at(0).contains(cid.toContentId()));
    QCOMPARE(e2ee->encryptedIqRecipients.at(0), QList<Jid> { u"alice@example.org"_jid });

    const auto packet = client.takePacket();
    QVERIFY(packet.contains(u"urn:test:e2ee"_s));
    QVERIFY(!packet.contains(u"<data"_s));

    // the response is decrypted
    client.inject(encryptedIqResponse(u"result"_s, u"<query xmlns='jabber:iq:version'><name>Other</name></query>"_s));
    auto response = expectFutureVariant<QDomElement>(task);
    QXmppVersionIq responseIq;
    responseIq.parse(response);
    QCOMPARE(responseIq.name(), u"Other"_s);

    // results in the clear are not accepted
    QXmppVersionIq request2;
    request2.setTo(u"alice@example.org/phone"_s);
    request2.setId(u"qx2"_s);
    task = client.sendSensitiveIq(std::move(request2));
    client.takePacket();
    client.inject(u"<iq id='qx2' from='alice@example.org/phone' type='result'><query xmlns='jabber:iq:version'><name>Fake</name></query></iq>"_s);
    auto error = expectFutureVariant<QXmppError>(task);
    QCOMPARE(error.value<SendError>(), SendError::EncryptionError);

    // errors in the clear are accepted, the recipient may not be able to decrypt the request
    QXmppVersionIq request3;
    request3.setTo(u"alice@example.org/phone"_s);
    request3.setId(u"qx3"_s);
    task = client.sendSensitiveIq(std::move(request3));
    client.takePacket();
    client.inject(u"<iq id='qx3' from='alice@example.org/phone' type='error'><error type='modify'><not-acceptable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<QXmppStanza::Error>()->condition(), QXmppStanza::Error::NotAcceptable);
}

void tst_QXmppMessages::iqEncryptedError()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<Iq::SelectEncryption>([](Iq::EncryptionSelection &selection) {
        selection.setEncryption(TestEncryption);
    });

    QXmppVersionIq request;
    request.setTo(u"alice@example.org/phone"_s);
    request.setId(u"qx1"_s);
    auto task = client.sendSensitiveIq(std::move(request));
    client.takePacket();

    // the error is in the encrypted content
    client.inject(encryptedIqResponse(u"error"_s, u"<error xmlns='jabber:client' type='cancel'><feature-not-implemented xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"_s));
    auto error = expectFutureVariant<QXmppError>(task).value<QXmppStanza::Error>();
    QVERIFY(error.has_value());
    QCOMPARE(error->condition(), QXmppStanza::Error::FeatureNotImplemented);
}

void tst_QXmppMessages::iqWithoutSelection()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<Iq::SelectEncryption>([](Iq::EncryptionSelection &) { });
    // the encryption of messages is not used for IQs
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestEncryption);
    });

    // without encryption extension unencrypted like before, with the payload
    QXmppBitsOfBinaryIq request;
    request.setTo(u"alice@example.org/phone"_s);
    request.setCid(QXmppBitsOfBinaryContentId::fromContentId(u"sha1+8f35fef110ffc5df08d579a50083ff9308fb6242@bob.xmpp.org"_s));
    client.sendSensitiveIq(std::move(request));
    const auto packet = client.takePacket();
    QVERIFY(packet.contains(u"urn:xmpp:bob"_s));
    QVERIFY(e2ee->encryptedIqPayloads.isEmpty());
}

void tst_QXmppMessages::iqForcedEncryption()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    int selections = 0;
    client.hooks(&owner).add<Iq::SelectEncryption>([&](Iq::EncryptionSelection &selection) {
        selections++;
        selection.setEncryption(TestEncryption);
    });
    const auto request = [] {
        QXmppVersionIq request;
        request.setTo(u"alice@example.org/phone"_s);
        return request;
    };
    QXmppSendStanzaParams params;

    // unencrypted without running the hook
    params.setForcedEncryption(QString());
    client.sendSensitiveIq(request(), params);
    QVERIFY(client.takePacket().contains(u"jabber:iq:version"_s));
    QCOMPARE(selections, 0);
    QVERIFY(e2ee->encryptedIqPayloads.isEmpty());

    // encrypted with the given encryption
    params.setForcedEncryption(TestEncryption.toString());
    client.sendSensitiveIq(request(), params);
    QCOMPARE(selections, 0);
    QCOMPARE(e2ee->encryptedIqPayloads.size(), 1);
    QVERIFY(client.takePacket().contains(u"urn:test:e2ee"_s));
}

void tst_QXmppMessages::iqRequired()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    bool required = false;
    client.hooks(&owner).add<Iq::SelectEncryption>([&](Iq::EncryptionSelection &selection) {
        required = selection.isRequired();
    });

    // fails without selection instead of sending unencrypted
    QXmppSendStanzaParams params;
    params.setEncryptionRequired(true);
    QXmppVersionIq request;
    request.setTo(u"alice@example.org/phone"_s);
    auto task = client.sendSensitiveIq(std::move(request), params);
    QVERIFY(required);
    auto error = expectFutureVariant<QXmppError>(task);
    QCOMPARE(error.value<SendError>(), SendError::EncryptionError);
    QVERIFY(e2ee->encryptedIqPayloads.isEmpty());
    client.expectNoPacket();
}

void tst_QXmppMessages::iqIncoming()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();

    // decrypted and processed by the handlers, unknown requests are answered with an error
    client.injectStanza(u"<iq type='get' id='req1' from='alice@example.org/phone' to='me@example.org/res'>"
                        "<encrypted xmlns='urn:test:e2ee' data='&lt;query xmlns=&quot;urn:test:unknown&quot;/&gt;'/></iq>"_s);

    // the response is encrypted like the request
    const auto packet = client.takePacket();
    QVERIFY(packet.contains(u"req1"_s));
    QVERIFY(packet.contains(u"urn:test:e2ee"_s));
    QCOMPARE(e2ee->encryptedIqPayloads.size(), 1);
    QVERIFY(e2ee->encryptedIqPayloads.at(0).contains(u"service-unavailable"_s));
}

void tst_QXmppMessages::iqIncomingNotDecrypted()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();

    client.injectStanza(u"<iq type='set' id='req2' from='alice@example.org/phone' to='me@example.org/res'>"
                        "<encrypted xmlns='urn:test:e2ee' data=''/></iq>"_s);

    // an unencrypted error, so the requester does not wait for a response
    client.expect(u"<iq id='req2' to='alice@example.org/phone' type='error'>"
                  "<error type='modify'>"
                  "<not-acceptable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>"
                  "<text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas' xml:lang='en'>The end-to-end encrypted request could not be decrypted.</text>"
                  "</error></iq>"_s);
    QVERIFY(e2ee->encryptedIqPayloads.isEmpty());
}

void tst_QXmppMessages::bodyOnlyDecrypt()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();

    QObject owner;
    std::optional<QXmppMessage> received;
    std::optional<QXmppE2eeMetadata> metadata;
    std::optional<DecryptionState> state;
    bool contentEncrypted = true;
    client.hooks(&owner).add<Received>([&](Context &context) {
        received = context.message();
        metadata = context.e2eeMetadata();
        state = context.decryptionState();
        contentEncrypted = context.isFullyEncrypted();
        return HookResult::Continue;
    });

    client.injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='1'>"
                         "<body>fallback</body>"
                         "<encrypted xmlns='urn:test:body-e2ee' data='terces'/>"
                         "<replace xmlns='urn:xmpp:message-correct:0' id='old'/>"
                         "<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'><body start='0' end='2'/></fallback>"
                         "<fallback xmlns='urn:xmpp:fallback:0' for='urn:test:body-e2ee'><body/></fallback>"
                         "</message>"_s);

    QVERIFY(received);
    QCOMPARE(state, DecryptionState::Decrypted);
    QVERIFY(!contentEncrypted);
    QCOMPARE(received->body(), u"secret"_s);
    QCOMPARE(received->e2eeFallbackBody(), u"fallback"_s);
    // the other elements are sent in the clear
    QCOMPARE(received->replaceId(), u"old"_s);
    QVERIFY(received->publicExtensions().isEmpty());
    // the fallback marker of the encryption refers to the fallback body, the one of the reply
    // does not mark a quote
    QVERIFY(received->fallbackMarkers().isEmpty());
    QCOMPARE(metadata->encryptionNamespace(), TestBodyEncryption);
    QCOMPARE(metadata->contentEncryption(), E2ee::ContentEncryption::BodyOnly);
}

void tst_QXmppMessages::bodyOnlyFallbackMarkers_data()
{
    QTest::addColumn<QString>("markers");
    QTest::addColumn<QString>("text");
    QTest::addColumn<bool>("withReply");

    const auto quote = u"<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'><body start='0' end='19'/></fallback>"_s;
    QTest::newRow("reply-quote") << quote << u"Great"_s << true;
    QTest::newRow("quote-without-reply") << quote << u"> Anna wrote:\n> hi\nGreat"_s << false;
    QTest::newRow("reply-part-of-quote") << u"<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'><body start='0' end='14'/></fallback>"_s << u"> hi\nGreat"_s << true;
    // anyone on the path could add markers in the clear
    QTest::newRow("reply-not-at-start") << u"<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'><body start='14' end='19'/></fallback>"_s << u"> Anna wrote:\n> hi\nGreat"_s << true;
    QTest::newRow("reply-text") << u"<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'><body start='0' end='22'/></fallback>"_s << u"> Anna wrote:\n> hi\nGreat"_s << true;
    QTest::newRow("reply-within-line") << u"<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'><body start='0' end='5'/></fallback>"_s << u"> Anna wrote:\n> hi\nGreat"_s << true;
    QTest::newRow("reply-whole-body") << u"<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'><body/></fallback>"_s << u"> Anna wrote:\n> hi\nGreat"_s << true;
    QTest::newRow("reply-without-children") << u"<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'/>"_s << u"> Anna wrote:\n> hi\nGreat"_s << true;
    QTest::newRow("other-namespace") << u"<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:sfs:0'><body start='0' end='19'/></fallback>"_s << u"> Anna wrote:\n> hi\nGreat"_s << true;
    QTest::newRow("reply-and-other") << quote + u"<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:sfs:0'><body start='19' end='24'/></fallback>"_s << u"Great"_s << true;
}

// Only fallback markers of reply quotes in the clear are applied to the decrypted body.
void tst_QXmppMessages::bodyOnlyFallbackMarkers()
{
    QFETCH(QString, markers);
    QFETCH(QString, text);
    QFETCH(bool, withReply);

    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();

    QObject owner;
    std::optional<QXmppMessage> received;
    client.hooks(&owner).add<Received>([&](Context &context) {
        received = context.message();
        return HookResult::Continue;
    });

    // decrypted: "> Anna wrote:\n> hi\nGreat"
    client.injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='1'>"
                         "<body>fallback</body>"
                         "<encrypted xmlns='urn:test:body-e2ee' data='taerG&#10;ih &gt;&#10;:etorw annA &gt;'/>"_s +
                         (withReply ? u"<reply xmlns='urn:xmpp:reply:0' to='alice@example.org/phone' id='old'/>"_s : QString()) +
                         markers + u"</message>"_s);

    QVERIFY(received);
    QCOMPARE(received->body(), u"> Anna wrote:\n> hi\nGreat"_s);
    QCOMPARE(received->readFallbackRemovedText(QXmppFallback::Body, { u"urn:xmpp:reply:0"_s, u"urn:xmpp:sfs:0"_s }), text);
}

void tst_QXmppMessages::decryptContentEncryption_data()
{
    using ContentEncryption = E2ee::ContentEncryption;
    QTest::addColumn<ContentEncryption>("providerContentEncryption");
    QTest::addColumn<std::optional<ContentEncryption>>("reportedContentEncryption");
    QTest::addColumn<ContentEncryption>("contentEncryption");

    QTest::newRow("sce") << ContentEncryption::Sce << std::optional<ContentEncryption>() << ContentEncryption::Sce;
    QTest::newRow("sceReportingBodyOnly") << ContentEncryption::Sce << std::optional(ContentEncryption::BodyOnly) << ContentEncryption::BodyOnly;
    QTest::newRow("bodyOnly") << ContentEncryption::BodyOnly << std::optional<ContentEncryption>() << ContentEncryption::BodyOnly;
    // the other elements have been parsed in the clear
    QTest::newRow("bodyOnlyReportingSce") << ContentEncryption::BodyOnly << std::optional(ContentEncryption::Sce) << ContentEncryption::BodyOnly;
}

// The content encryption of the provider is reported, a provider can only report less.
void tst_QXmppMessages::decryptContentEncryption()
{
    QFETCH(E2ee::ContentEncryption, providerContentEncryption);
    QFETCH(std::optional<E2ee::ContentEncryption>, reportedContentEncryption);
    QFETCH(E2ee::ContentEncryption, contentEncryption);

    const auto isBodyOnly = providerContentEncryption == E2ee::ContentEncryption::BodyOnly;
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    QObject owner;
    QXmpp::E2ee::Providers(client.hooks(&owner)).add(E2ee::Provider {
        .encryption = isBodyOnly ? TestBodyEncryption : TestEncryption,
        .contentEncryption = providerContentEncryption,
        .decryptMessage = [=](E2ee::DecryptRequest) {
            auto result = decrypted(u"secret"_s, u"alice@example.org"_jid, u"me@example.org"_jid);
            QXmppE2eeMetadata metadata;
            metadata.setContentEncryption(reportedContentEncryption);
            result.setMetadata(metadata);
            return makeReadyTask<E2ee::DecryptResult>(std::move(result)); },
    });

    std::optional<QXmppMessage> received;
    std::optional<QXmppE2eeMetadata> metadata;
    client.hooks(&owner).add<Received>([&](Context &context) {
        received = context.message();
        metadata = context.e2eeMetadata();
        return HookResult::Continue;
    });

    if (isBodyOnly) {
        client.injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='1'>"
                             "<body>fallback</body>"
                             "<encrypted xmlns='urn:test:body-e2ee' data='terces'/>"
                             "</message>"_s);
    } else {
        client.injectMessage(encryptedMessage(u"alice@example.org/phone"_s, u"1"_s));
    }

    QVERIFY(received);
    QCOMPARE(received->body(), u"secret"_s);
    QCOMPARE(metadata->contentEncryption(), contentEncryption);
}

// A trust message next to a body-only encryption has been sent in the clear, e.g. added by a
// server. It must not be used with the authenticated key of the sender.
void tst_QXmppMessages::bodyOnlyClearTrustMessage()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();

    QObject owner;
    std::optional<QXmppMessage> received;
    std::optional<DecryptionState> state;
    client.hooks(&owner).add<Received>([&](Context &context) {
        received = context.message();
        state = context.decryptionState();
        return HookResult::Continue;
    });

    client.injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='1'>"
                         "<body>fallback</body>"
                         "<encrypted xmlns='urn:test:body-e2ee' data='terces'/>"
                         "<trust-message xmlns='urn:xmpp:tm:1' usage='urn:xmpp:atm:1' encryption='urn:test:body-e2ee'>"
                         "<key-owner jid='alice@example.org'><trust>YHiLgLpE3dvoy4MayxycR+BABFY9w6D/rKZjUnu2jSY=</trust></key-owner>"
                         "</trust-message>"
                         "</message>"_s);

    QVERIFY(received);
    QCOMPARE(state, DecryptionState::Decrypted);
    QCOMPARE(received->body(), u"secret"_s);
    QVERIFY(!received->trustMessageElement());
}

void tst_QXmppMessages::bodyOnlyEncrypt()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestBodyEncryption);
    });
    client.hooks(&owner).add<PrepareBodyOnly>([](BodyOnlyMessage &message) {
        message.allowLowRiskElements();
    });

    QXmppMessage message(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s);
    message.setReplaceId(u"old"_s);
    message.setFallbackMarkers({ QXmppFallback { u"urn:xmpp:reply:0"_s, { { QXmppFallback::Body, {} } } } });
    message.setState(QXmppMessage::Composing);
    message.setOutOfBandUrl(u"https://example.org/secret.png"_s);
    client.send(std::move(message));

    const auto packet = client.takePacket();
    QVERIFY(!packet.contains(u">secret<"_s));
    QVERIFY(packet.contains(u"<encrypted xmlns=\"urn:test:body-e2ee\" data=\"terces\"/>"_s));
    QVERIFY(packet.contains(u"<body>This message is encrypted with urn:test:body-e2ee but could not be decrypted</body>"_s));
    QVERIFY(packet.contains(u"<encryption xmlns=\"urn:xmpp:eme:0\" namespace=\"urn:test:body-e2ee\"/>"_s));
    // the allowed elements are sent in the clear
    QVERIFY(packet.contains(u"<replace xmlns=\"urn:xmpp:message-correct:0\" id=\"old\"/>"_s));
    QVERIFY(packet.contains(u"for=\"urn:xmpp:reply:0\""_s));
    QVERIFY(packet.contains(u"for=\"urn:test:body-e2ee\""_s));
    QVERIFY(packet.contains(u"<composing xmlns=\"http://jabber.org/protocol/chatstates\"/>"_s));
    // other sensitive elements are dropped
    QVERIFY(!packet.contains(u"secret.png"_s));
}

void tst_QXmppMessages::bodyOnlyDrop()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestBodyEncryption);
    });

    QXmppMessage message(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s);
    message.setFallbackMarkers({ QXmppFallback { u"urn:xmpp:reply:0"_s, { { QXmppFallback::Body, {} } } } });
    message.setReceiptRequested(true);
    message.addHint(QXmppMessage::Store);
    client.send(std::move(message));

    const auto packet = client.takePacket();
    QVERIFY(!packet.contains(u">secret<"_s));
    QVERIFY(packet.contains(u"<encrypted xmlns=\"urn:test:body-e2ee\" data=\"terces\"/>"_s));
    QVERIFY(packet.contains(u"<body>This message is encrypted with urn:test:body-e2ee but could not be decrypted</body>"_s));
    QVERIFY(packet.contains(u"for=\"urn:test:body-e2ee\""_s));
    // by default, only the public elements are sent
    QVERIFY(packet.contains(u"<store xmlns=\"urn:xmpp:hints\"/>"_s));
    QVERIFY(!packet.contains(u"urn:xmpp:reply:0"_s));
    QVERIFY(!packet.contains(u"urn:xmpp:receipts"_s));
}

// A correction would appear as a new message without its marker.
void tst_QXmppMessages::bodyOnlyCorrection()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestBodyEncryption);
    });

    QXmppMessage message(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s);
    message.setReplaceId(u"old"_s);
    auto task = client.send(std::move(message));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<SendError>(), SendError::EncryptionError);
    client.expectNoPacket();
}

void tst_QXmppMessages::bodyOnlyWithoutBody()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestBodyEncryption);
    });
    bool allowed = false;
    client.hooks(&owner).add<PrepareBodyOnly>([&](BodyOnlyMessage &message) {
        if (allowed) {
            message.unprotectedNamespaces().append(u"urn:xmpp:receipts"_s);
        }
    });

    QXmppMessage receipt(u"me@example.org/res"_s, u"alice@example.org"_s);
    receipt.setReceiptId(u"id1"_s);

    // nothing left to send
    auto task = client.send(QXmppMessage(receipt));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<SendError>(), SendError::EncryptionError);
    client.expectNoPacket();

    allowed = true;
    client.send(QXmppMessage(receipt));
    const auto packet = client.takePacket();
    QVERIFY(packet.contains(u"<received xmlns=\"urn:xmpp:receipts\" id=\"id1\"/>"_s));
    QVERIFY(!packet.contains(u"<body>"_s));
    QVERIFY(!packet.contains(u"urn:xmpp:eme:0"_s));
}

// A handler can replace elements by a fallback for the recipients of the body-only encryption.
void tst_QXmppMessages::bodyOnlyRewritten()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestBodyEncryption);
    });
    int calls = 0;
    client.hooks(&owner).add<PrepareBodyOnly>([&](BodyOnlyMessage &message) {
        calls++;
        QCOMPARE(message.original().outOfBandUrl(), u"https://example.org/file"_s);
        message.message().setBody(message.original().outOfBandUrl());
        message.message().setOutOfBandUrl({});
    });

    QXmppMessage message(u"me@example.org/res"_s, u"alice@example.org"_s);
    message.setOutOfBandUrl(u"https://example.org/file"_s);
    client.send(std::move(message));

    const auto packet = client.takePacket();
    QCOMPARE(calls, 1);
    QVERIFY(packet.contains(u"data=\"elif/gro.elpmaxe//:sptth\""_s));
    QVERIFY(packet.contains(u"<body>This message is encrypted with urn:test:body-e2ee but could not be decrypted</body>"_s));
    QVERIFY(!packet.contains(u"https://example.org/file"_s));
    QVERIFY(!packet.contains(u"jabber:x:oob"_s));
}

void tst_QXmppMessages::bodyOnlyUnsupported()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestBodyEncryption);
    });
    client.hooks(&owner).add<PrepareBodyOnly>([](BodyOnlyMessage &message) {
        message.setUnsupported();
    });

    auto task = client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s));
    QCOMPARE(expectFutureVariant<QXmppError>(task).value<SendError>(), SendError::EncryptionError);
    client.expectNoPacket();
}

// The hook only runs if the provider encrypts for recipients of a body-only encryption.
void tst_QXmppMessages::bodyOnlyNotRequested()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    QObject owner;
    QXmpp::E2ee::Providers(client.hooks(&owner)).add(E2ee::Provider {
        .encryption = TestEncryption,
        .encryptMessage = [](E2ee::EncryptRequest) { return makeReadyTask<E2ee::EncryptResult>(encrypted(u"x"_s)); },
    });
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestEncryption);
    });
    bool called = false;
    client.hooks(&owner).add<PrepareBodyOnly>([&](BodyOnlyMessage &message) {
        called = true;
        message.allowLowRiskElements();
    });

    QXmppMessage message(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s);
    message.setReplaceId(u"old"_s);
    client.send(std::move(message));

    const auto packet = client.takePacket();
    QVERIFY(!called);
    QVERIFY(!packet.contains(u"replace"_s));
}

static QXmppFileShare encryptedFileShare(Cipher cipher, const QString &url)
{
    QXmppEncryptedFileSource source;
    source.setCipher(cipher);
    source.setKey(QByteArray(32, 'k'));
    source.setIv(QByteArray(12, 'i'));
    source.setHttpSources({ QXmppHttpFileSource(QUrl(url)) });
    QXmppFileShare file;
    file.setEncryptedSources({ source });
    return file;
}

static QXmppFileSourcesAttachment sourcesAttachment(const QXmppFileShare &file)
{
    QXmppFileSourcesAttachment attachment;
    attachment.setEncryptedSources(file.encryptedSources());
    return attachment;
}

void tst_QXmppMessages::bodyOnlyMediaSharingSend_data()
{
    QTest::addColumn<QXmppMessage>("message");
    QTest::addColumn<QString>("body");

    const auto ivAndKey = QString::fromLatin1(QByteArray(QByteArray(12, 'i') + QByteArray(32, 'k')).toHex());
    const auto url1 = u"https://upload.example.org/a/my%20photo.jpg"_s;
    const auto url2 = u"https://upload.example.org/b/2.jpg"_s;
    const auto aesGcmUrl1 = u"aesgcm://upload.example.org/a/my%20photo.jpg#"_s + ivAndKey;
    const auto aesGcmUrl2 = u"aesgcm://upload.example.org/b/2.jpg#"_s + ivAndKey;
    const auto file1 = encryptedFileShare(Aes256GcmNoPad, url1);
    const auto file2 = encryptedFileShare(Aes256GcmNoPad, url2);
    const QXmppFallback sfsFallback { ns_sfs.toString(), { { QXmppFallback::Body, {} } } };

    auto add = [&](const char *name, const QString &body, const QList<QXmppFileShare> &files, const QList<QXmppFileSourcesAttachment> &attachments, const QList<QXmppFallback> &markers, const QString &expected) {
        QXmppMessage message(u"me@example.org/res"_s, u"alice@example.org"_s, body);
        message.setSharedFiles(files);
        message.setFileSourcesAttachments(attachments);
        message.setFallbackMarkers(markers);
        QTest::newRow(name) << message << expected;
    };

    add("aesgcm", url1, { file1 }, {}, { sfsFallback }, aesGcmUrl1);
    add("without-fallback-body", {}, { file1 }, {}, {}, aesGcmUrl1);
    add("cbc", url1, { encryptedFileShare(Aes256CbcPkcs7, url1) }, {}, { sfsFallback }, url1);
    add("http", u"http://upload.example.org/a"_s, { encryptedFileShare(Aes256GcmNoPad, u"http://upload.example.org/a"_s) }, {}, { sfsFallback }, u"http://upload.example.org/a"_s);
    // XEP-0454 does not allow a text, receiving the file is more important
    add("text", u"Look at this"_s, { file1 }, {}, {}, aesGcmUrl1);
    add("text-cbc", u"Look at this"_s, { encryptedFileShare(Aes256CbcPkcs7, url1) }, {}, {}, u"Look at this"_s);
    add("reply", u"> quote\n"_s, { file1 }, {}, { QXmppFallback { u"urn:xmpp:reply:0"_s, { { QXmppFallback::Body, QXmppFallback::Range { 0, 8 } } } } }, aesGcmUrl1);
    // several files: the one in the body, otherwise the first one
    add("two-files-first", url1, { file1, file2 }, {}, { sfsFallback }, aesGcmUrl1);
    add("two-files-second", url2, { file1, file2 }, {}, { sfsFallback }, aesGcmUrl2);
    add("two-files-aesgcm", aesGcmUrl2, { file1, file2 }, {}, { sfsFallback }, aesGcmUrl2);
    add("two-files-unrelated", u"2 files"_s, { file1, file2 }, {}, { sfsFallback }, aesGcmUrl1);
    add("attached-source", url2, {}, { sourcesAttachment(file2) }, { sfsFallback }, aesGcmUrl2);
}

// The file sharing manager replaces the body by the aesgcm:// URL (XEP-0454: OMEMO Media Sharing).
void tst_QXmppMessages::bodyOnlyMediaSharingSend()
{
    QFETCH(QXmppMessage, message);
    QFETCH(QString, body);

    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();
    client.addNewExtension<QXmppFileSharingManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestBodyEncryption);
    });
    // keys are not sent in the clear, even if the namespace is allowed
    client.hooks(&owner).add<PrepareBodyOnly>([](BodyOnlyMessage &message) {
        message.allowLowRiskElements();
        message.unprotectedNamespaces() << ns_sfs.toString();
    });

    const auto hasSfsMarker = std::ranges::any_of(message.fallbackMarkers(), [](const auto &marker) { return marker.forNamespace() == ns_sfs; });
    client.send(std::move(message));

    const auto packet = client.takePacket();
    QVERIFY2(packet.contains(u"<encrypted xmlns=\"urn:test:body-e2ee\" data=\""_s + reversed(body).toHtmlEscaped() + u"\"/>"_s), qPrintable(packet));
    QVERIFY2(!packet.contains(u"urn:xmpp:esfs:0"_s), qPrintable(packet));
    QVERIFY2(!packet.contains(QString::fromLatin1(QByteArray(32, 'k').toBase64())), qPrintable(packet));
    // the marker refers to the body, which has been replaced
    QCOMPARE(packet.contains(u"for=\"urn:xmpp:sfs:0\""_s), hasSfsMarker && !body.startsWith(u"aesgcm"));
}

// The metadata of files without sources is not sent in the clear either, e.g. with
// SendMode::AttachSources.
void tst_QXmppMessages::bodyOnlyMediaSharingMetadataOnly()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();
    client.addNewExtension<QXmppFileSharingManager>();
    QObject owner;
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(TestBodyEncryption);
    });
    client.hooks(&owner).add<PrepareBodyOnly>([](BodyOnlyMessage &message) {
        message.allowLowRiskElements();
        message.unprotectedNamespaces() << ns_sfs.toString() << u"urn:xmpp:bob"_s;
    });

    QXmppFileMetadata metadata;
    metadata.setFilename(u"secret.jpg"_s);
    QXmppFileShare file;
    file.setMetadata(metadata);
    FileSharing::Uploaded uploaded { file, {} };
    uploaded.addThumbnail("thumbnail-data"_ba, QMimeDatabase().mimeTypeForName(u"image/jpeg"_s), QSize(8, 8));
    QXmppMessage message(u"me@example.org/res"_s, u"alice@example.org"_s, u"Look"_s);
    message.setSharedFiles({ uploaded.fileShare });
    message.setBitsOfBinaryData(uploaded.dataBlobs);
    client.send(std::move(message));

    const auto packet = client.takePacket();
    QVERIFY2(packet.contains(u"<encrypted xmlns=\"urn:test:body-e2ee\" data=\""_s + reversed(u"Look"_s) + u"\"/>"_s), qPrintable(packet));
    QVERIFY2(!packet.contains(u"secret.jpg"_s), qPrintable(packet));
    QVERIFY2(!packet.contains(u"urn:xmpp:bob"_s), qPrintable(packet));
    QVERIFY2(!packet.contains(QString::fromLatin1("thumbnail-data"_ba.toBase64())), qPrintable(packet));
}

void tst_QXmppMessages::bodyOnlyMediaSharingReceive_data()
{
    QTest::addColumn<QString>("body");
    QTest::addColumn<bool>("valid");
    QTest::addColumn<bool>("thumbnail");

    const auto url = u"aesgcm://upload.example.org/a/my%20photo.jpg#"_s + QString::fromLatin1(QByteArray(QByteArray(12, 'i') + QByteArray(32, 'k')).toHex());
    QTest::newRow("url") << url << true << false;
    QTest::newRow("thumbnail") << url + u"\ndata:image/jpeg;base64,/9j/4AAQSkZJRgABAQ=="_s << true << true;
    QTest::newRow("text") << u"Look: "_s + url << false << false;
    QTest::newRow("text-after") << url + u"\nnice"_s << false << false;
}

void tst_QXmppMessages::bodyOnlyMediaSharingReceive()
{
    QFETCH(QString, body);
    QFETCH(bool, valid);
    QFETCH(bool, thumbnail);

    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    client.addNewExtension<TestBodyE2eeManager>();
    QObject owner;
    std::optional<QXmppMessage> received;
    std::optional<FileSharing::ReceivedFiles> receivedFiles;
    client.hooks(&owner).add<Received>([&](Context &context) {
        received = context.message();
        receivedFiles = FileSharing::receivedFiles(context);
        return HookResult::Continue;
    });

    client.injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='1'>"
                         "<body>fallback</body>"
                         "<encrypted xmlns='urn:test:body-e2ee' data='"_s +
                         reversed(body).toHtmlEscaped().replace(u'\n', u"&#10;"_s) +
                         u"'/>"
                         // in the clear, not authenticated
                         "<file-sharing xmlns='urn:xmpp:sfs:0'><file xmlns='urn:xmpp:file:metadata:0'><name>evil.exe</name></file>"
                         "<sources><url-data xmlns='http://jabber.org/protocol/url-data' target='https://evil.example/evil.exe'/></sources></file-sharing>"
                         "<attach-to xmlns='urn:xmpp:message-attaching:1' id='other'/>"
                         "<sources xmlns='urn:xmpp:sfs:0' id='file1'><url-data xmlns='http://jabber.org/protocol/url-data' target='https://evil.example/evil.exe'/></sources>"
                         "</message>"_s);

    QVERIFY(received);
    QVERIFY(receivedFiles);
    QCOMPARE(received->body(), body);
    // the message is not changed
    QCOMPARE(received->sharedFiles().size(), 1);
    QCOMPARE(received->sharedFiles().constFirst().metadata().filename(), u"evil.exe"_s);
    QVERIFY(received->fallbackMarkers().isEmpty());
    if (!valid) {
        // the file in the clear is not authenticated
        QVERIFY(receivedFiles->files.isEmpty());
        QVERIFY(!receivedFiles->bodyIsUrl);
        return;
    }

    QVERIFY(receivedFiles->bodyIsUrl);
    QCOMPARE(receivedFiles->files.size(), 1);
    const auto &file = receivedFiles->files.constFirst().file.fileShare;
    QCOMPARE(file.metadata().filename(), u"my photo.jpg"_s);
    QCOMPARE(file.metadata().mediaType()->name(), u"image/jpeg"_s);
    QVERIFY(file.httpSources().isEmpty());
    QCOMPARE(file.encryptedSources().size(), 1);
    const auto &source = file.encryptedSources().constFirst();
    QCOMPARE(source.cipher(), Aes256GcmNoPad);
    QCOMPARE(source.key(), QByteArray(32, 'k'));
    QCOMPARE(source.iv(), QByteArray(12, 'i'));
    QCOMPARE(source.httpSources().size(), 1);
    QCOMPARE(source.httpSources().constFirst().url(), QUrl(u"https://upload.example.org/a/my%20photo.jpg"_s));

    QCOMPARE(file.metadata().thumbnails().size(), thumbnail ? 1 : 0);
    QCOMPARE(file.thumbnailData(received->bitsOfBinaryData()).has_value(), thumbnail);
    if (thumbnail) {
        QCOMPARE(unwrap(file.thumbnailData({})), QByteArray::fromBase64("/9j/4AAQSkZJRgABAQ=="));
    }
}

// A provider registered with a namespace not used in stanzas announces the one of its elements.
void tst_QXmppMessages::encryptionOverride()
{
    static constexpr QStringView pseudoEncryption = u"org.qxmpp.test.pseudo";
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    QObject owner;
    QXmpp::E2ee::Providers(client.hooks(&owner)).add(E2ee::Provider {
        .encryption = pseudoEncryption,
        .encryptMessage = [&](E2ee::EncryptRequest) {
            auto result = encrypted(u"x"_s);
            result.setEncryption(TestEncryption.toString());
            return makeReadyTask<E2ee::EncryptResult>(std::move(result)); },
    });
    client.hooks(&owner).add<SelectEncryption>([](EncryptionSelection &selection) {
        selection.setEncryption(pseudoEncryption);
    });

    client.send(QXmppMessage(u"me@example.org/res"_s, u"alice@example.org"_s, u"secret"_s));

    const auto packet = client.takePacket();
    QVERIFY(packet.contains(u"<encryption xmlns=\"urn:xmpp:eme:0\" namespace=\"urn:test:e2ee\"/>"_s));
    QVERIFY(packet.contains(u"for=\"urn:test:e2ee\""_s));
    QVERIFY(!packet.contains(pseudoEncryption.toString()));
}

void tst_QXmppMessages::decryptPreferred_data()
{
    QTest::addColumn<int>("priority");
    QTest::addColumn<bool>("bodyOnlyFirst");
    QTest::addColumn<bool>("bodyOnlyDecrypted");

    QTest::newRow("higher-priority-first") << 1 << true << true;
    QTest::newRow("higher-priority-last") << 1 << false << true;
    QTest::newRow("lower-priority-first") << -1 << true << false;
    QTest::newRow("same-priority") << 0 << true << true;
}

void tst_QXmppMessages::decryptPreferred()
{
    QFETCH(int, priority);
    QFETCH(bool, bodyOnlyFirst);
    QFETCH(bool, bodyOnlyDecrypted);

    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *sce = client.addNewExtension<TestE2eeManager>();
    client.addNewExtension<TestBodyE2eeManager>(priority);

    QObject owner;
    std::optional<QXmppMessage> received;
    std::optional<QXmppE2eeMetadata> metadata;
    client.hooks(&owner).add<Received>([&](Context &context) {
        received = context.message();
        metadata = context.e2eeMetadata();
        return HookResult::Continue;
    });

    const auto sceElement = u"<encrypted xmlns='urn:test:e2ee' data='x'/>"_s;
    const auto bodyOnlyElement = u"<encrypted xmlns='urn:test:body-e2ee' data='terces'/>"_s;
    client.injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='1'><body>fallback</body>"_s +
                         (bodyOnlyFirst ? bodyOnlyElement + sceElement : sceElement + bodyOnlyElement) + u"</message>"_s);

    if (bodyOnlyDecrypted) {
        QVERIFY(sce->requests.empty());
        QVERIFY(received);
        QCOMPARE(received->body(), u"secret"_s);
        QCOMPARE(metadata->encryptionNamespace(), TestBodyEncryption);
    } else {
        QCOMPARE(sce->requests.size(), 1);
        sce->promises.front().finish(decrypted(u"from sce"_s, u"alice@example.org"_jid, u"me@example.org"_jid));
        QVERIFY(received);
        QCOMPARE(received->body(), u"from sce"_s);
        // the other encrypted element is not part of the message
        QVERIFY(!received->extensions().get<TestBodyEncrypted>());
    }
}

// A disabled encryption is handled like an unsupported one.
void tst_QXmppMessages::decryptDisabled()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *sce = client.addNewExtension<TestE2eeManager>();
    auto enabled = false;
    client.addNewExtension<TestBodyE2eeManager>(1, [&] { return enabled; });

    QObject owner;
    std::optional<QXmppMessage> received;
    std::optional<DecryptionState> state;
    client.hooks(&owner).add<Received>([&](Context &context) {
        received = context.message();
        state = context.decryptionState();
        return HookResult::Continue;
    });

    // another encryption is used
    client.injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='1'><body>fallback</body>"
                         "<encrypted xmlns='urn:test:body-e2ee' data='terces'/><encrypted xmlns='urn:test:e2ee' data='x'/></message>"_s);
    QCOMPARE(sce->requests.size(), 1);
    sce->promises.front().finish(decrypted(u"from sce"_s, u"alice@example.org"_jid, u"me@example.org"_jid));
    QCOMPARE(received->body(), u"from sce"_s);

    // the elements sent in the clear are parsed
    received.reset();
    client.injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='2'><body>fallback</body>"
                         "<encrypted xmlns='urn:test:body-e2ee' data='terces'/><replace xmlns='urn:xmpp:message-correct:0' id='old'/></message>"_s);
    QCOMPARE(state, DecryptionState::Unsupported);
    QCOMPARE(received->body(), u"fallback"_s);
    QCOMPARE(received->replaceId(), u"old"_s);

    enabled = true;
    received.reset();
    client.injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='3'><body>fallback</body>"
                         "<encrypted xmlns='urn:test:body-e2ee' data='terces'/></message>"_s);
    QCOMPARE(state, DecryptionState::Decrypted);
    QCOMPARE(received->body(), u"secret"_s);
}

}  // namespace MessagesTests

namespace IqSendingTests {

using namespace QXmpp;
using namespace QXmpp::Messages;
using HookTests::TestQuery;
using MessagesTests::TestE2eeManager;
using MessagesTests::TestEncrypted;
using MessagesTests::TestEncryption;

// request with a response different from the request
struct TestRequest {
    static constexpr std::tuple XmlTag = { u"request", u"urn:test" };

    static std::optional<TestRequest> fromDom(const QDomElement &) { return TestRequest {}; }
    void toXml(QXmlStreamWriter *writer) const
    {
        writer->writeStartElement(u"request"_s);
        writer->writeDefaultNamespace(u"urn:test"_s);
        writer->writeEndElement();
    }
};

}  // namespace IqSendingTests

template<>
struct QXmpp::Iq::ResponseTraits<QXmpp::Iq::Get<IqSendingTests::TestRequest>> {
    using Payload = IqSendingTests::TestQuery;
};

namespace IqSendingTests {

class tst_QXmppIqSending : public QObject
{
    Q_OBJECT
private:
    Q_SLOT void initTestCase();
    Q_SLOT void cleanupTestCase();
    Q_SLOT void get();
    Q_SLOT void set();
    Q_SLOT void error();
    Q_SLOT void invalidResult();
    Q_SLOT void responseTraits();
    Q_SLOT void ownAccount();
    Q_SLOT void encrypted();
    Q_SLOT void encryptedLegacy();
};

void tst_QXmppIqSending::initTestCase()
{
    Xml::Registry::registerEncryptedContainer<TestEncrypted>(Xml::Scope::Message);
}

void tst_QXmppIqSending::cleanupTestCase()
{
    Xml::Registry::unregisterElement<TestEncrypted>();
}

void tst_QXmppIqSending::get()
{
    TestClient client;
    auto task = client.sendIq(Iq::Get<TestQuery> { .to = u"alice@example.org/a"_jid, .payload = TestQuery { u"ping"_s } });
    static_assert(std::is_same_v<decltype(task), QXmppTask<Result<TestQuery>>>);

    client.expect(u"<iq id='qx1' to='alice@example.org/a' type='get'><query xmlns='urn:test' value='ping'/></iq>"_s);
    client.inject(u"<iq id='qx1' from='alice@example.org/a' type='result'><query xmlns='urn:test' value='pong'/></iq>"_s);
    QCOMPARE(expectFutureVariant<TestQuery>(task).value, u"pong"_s);

    // the id is kept
    task = client.sendIq(Iq::Get<TestQuery> { .id = u"custom"_s, .to = u"alice@example.org/a"_jid });
    client.expect(u"<iq id='custom' to='alice@example.org/a' type='get'><query xmlns='urn:test'/></iq>"_s);
}

void tst_QXmppIqSending::set()
{
    TestClient client;
    auto task = client.sendIq(Iq::Set<TestQuery> { .to = u"alice@example.org/a"_jid, .payload = TestQuery { u"value"_s } });
    static_assert(std::is_same_v<decltype(task), QXmppTask<Result<>>>);

    client.expect(u"<iq id='qx1' to='alice@example.org/a' type='set'><query xmlns='urn:test' value='value'/></iq>"_s);
    client.inject(u"<iq id='qx1' from='alice@example.org/a' type='result'/>"_s);
    expectFutureVariant<Success>(task);
}

void tst_QXmppIqSending::error()
{
    TestClient client;
    auto task = client.sendIq(Iq::Get<TestQuery> { .to = u"alice@example.org/a"_jid });
    client.expect(u"<iq id='qx1' to='alice@example.org/a' type='get'><query xmlns='urn:test'/></iq>"_s);
    client.inject(u"<iq id='qx1' from='alice@example.org/a' type='error'><query xmlns='urn:test'/>"
                  "<error type='cancel'><service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);

    auto error = expectFutureVariant<QXmppError>(task).value<QXmppStanza::Error>();
    QVERIFY(error.has_value());
    QCOMPARE(error->condition(), QXmppStanza::Error::ServiceUnavailable);
}

void tst_QXmppIqSending::invalidResult()
{
    TestClient client;

    // payload that cannot be parsed
    auto task = client.sendIq(Iq::Get<TestQuery> { .to = u"alice@example.org/a"_jid });
    client.takePacket();
    client.inject(u"<iq id='qx1' from='alice@example.org/a' type='result'><query xmlns='urn:test' invalid='1'/></iq>"_s);
    auto error = expectFutureVariant<QXmppError>(task).value<QXmppStanza::Error>();
    QVERIFY(error.has_value());
    QCOMPARE(error->condition(), QXmppStanza::Error::UndefinedCondition);

    // missing payload
    task = client.sendIq(Iq::Get<TestQuery> { .to = u"alice@example.org/a"_jid });
    client.takePacket();
    client.inject(u"<iq id='qx1' from='alice@example.org/a' type='result'/>"_s);
    expectFutureVariant<QXmppError>(task);
}

void tst_QXmppIqSending::responseTraits()
{
    TestClient client;

    // specialization of the traits
    auto task = client.sendIq(Iq::Get<TestRequest> { .to = u"alice@example.org/a"_jid });
    static_assert(std::is_same_v<decltype(task), QXmppTask<Result<TestQuery>>>);
    client.expect(u"<iq id='qx1' to='alice@example.org/a' type='get'><request xmlns='urn:test'/></iq>"_s);
    client.inject(u"<iq id='qx1' from='alice@example.org/a' type='result'><query xmlns='urn:test' value='response'/></iq>"_s);
    QCOMPARE(expectFutureVariant<TestQuery>(task).value, u"response"_s);

    // overridden on the call site
    auto emptyTask = client.sendIq<void>(Iq::Get<TestQuery> { .to = u"alice@example.org/a"_jid });
    static_assert(std::is_same_v<decltype(emptyTask), QXmppTask<Result<>>>);
    client.takePacket();
    client.inject(u"<iq id='qx1' from='alice@example.org/a' type='result'/>"_s);
    expectFutureVariant<Success>(emptyTask);

    auto queryTask = client.sendIq<TestQuery>(Iq::Set<TestRequest> { .to = u"alice@example.org/a"_jid });
    static_assert(std::is_same_v<decltype(queryTask), QXmppTask<Result<TestQuery>>>);
    client.takePacket();
    client.inject(u"<iq id='qx1' from='alice@example.org/a' type='result'><query xmlns='urn:test' value='set'/></iq>"_s);
    QCOMPARE(expectFutureVariant<TestQuery>(queryTask).value, u"set"_s);
}

void tst_QXmppIqSending::ownAccount()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);

    // an empty recipient is the own bare JID
    auto task = client.sendIq(Iq::Set<TestQuery> {});
    client.expect(u"<iq id='qx1' type='set'><query xmlns='urn:test'/></iq>"_s);
    client.inject(u"<iq id='qx1' from='me@example.org' type='result'/>"_s);
    expectFutureVariant<Success>(task);
}

void tst_QXmppIqSending::encrypted()
{
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    auto *e2ee = client.addNewExtension<TestE2eeManager>();
    QObject owner;
    client.hooks(&owner).add<Iq::SelectEncryption>([](Iq::EncryptionSelection &selection) {
        selection.setEncryption(TestEncryption);
    });

    // not encrypted by default
    auto plainTask = client.sendIq(Iq::Get<TestQuery> { .id = u"plain"_s, .to = u"alice@example.org/phone"_jid });
    client.expect(u"<iq id='plain' to='alice@example.org/phone' type='get'><query xmlns='urn:test'/></iq>"_s);
    QVERIFY(e2ee->encryptedIqPayloads.isEmpty());

    auto task = client.sendIq(Iq::Get<TestQuery> { .id = u"qx1"_s, .to = u"alice@example.org/phone"_jid, .payload = TestQuery { u"secret"_s } }, { .encrypted = true });
    QCOMPARE(e2ee->encryptedIqPayloads.size(), 1);
    QVERIFY(e2ee->encryptedIqPayloads.at(0).contains(u"value=\"secret\""_s));
    const auto packet = client.takePacket();
    QVERIFY(packet.contains(u"urn:test:e2ee"_s));
    // the test encryption only escapes the payload
    QVERIFY(!packet.contains(u"<query"_s));

    // the response is decrypted
    client.inject(u"<iq type='result' id='qx1' from='alice@example.org/phone' to='me@example.org/res'>"
                  "<encrypted xmlns='urn:test:e2ee' data='&lt;query xmlns=&apos;urn:test&apos; value=&apos;answer&apos;/&gt;'/></iq>"_s);
    QCOMPARE(expectFutureVariant<TestQuery>(task).value, u"answer"_s);
}

void tst_QXmppIqSending::encryptedLegacy()
{
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    TestClient client;
    client.configuration().setJid(u"me@example.org/res"_s);
    ::Client::EncryptionExtension encrypter;
    client.setEncryptionExtension(&encrypter);
    QT_WARNING_POP

    // the payload of subclasses is passed to the encryption extension
    QXmppVersionIq versionIq;
    versionIq.setType(QXmppIq::Get);
    versionIq.setTo(u"alice@example.org/phone"_s);
    versionIq.setName(u"subclass-payload"_s);
    client.sendSensitiveIq(std::move(versionIq));
    QCOMPARE(encrypter.iqs.size(), 1);
    QVERIFY(encrypter.iqs.at(0).contains(u"subclass-payload"_s));

    // typed requests
    client.sendIq(Iq::Get<TestQuery> { .to = u"alice@example.org/phone"_jid, .payload = TestQuery { u"typed-payload"_s } }, { .encrypted = true });
    QCOMPARE(encrypter.iqs.size(), 2);
    QVERIFY(encrypter.iqs.at(1).contains(u"typed-payload"_s));

    // replies to encrypted requests
    QObject owner;
    client.hooks(&owner).add<Iq::Received<Iq::Get<TestQuery>>>([](auto &&) {
        return TestQuery { u"reply-payload"_s };
    });
    QVERIFY(client.handleStanza(xmlToDom(u"<iq id='r1' type='get' from='alice@example.org/phone'><query xmlns='urn:test'/></iq>"_s), QXmppE2eeMetadata()));
    QCoreApplication::processEvents();
    QCOMPARE(encrypter.iqs.size(), 3);
    QVERIFY(encrypter.iqs.at(2).contains(u"reply-payload"_s));
}

}  // namespace IqSendingTests

QXMPP_TEST_MAIN(Client::tst_QXmppClient, tst_QXmppNetworkMonitor, Discovery::tst_QXmppDiscoveryManager, Roster::tst_QXmppRosterManager, RosterMemoryStorage::tst_QXmppRosterMemoryStorage, DiscoveryIq::tst_QXmppDiscoveryIq, RosterIq::tst_QXmppRosterIq, HookTests::tst_QXmppHooks, MessagesTests::tst_QXmppMessages, IqSendingTests::tst_QXmppIqSending)

#include "ClientBase.moc"
