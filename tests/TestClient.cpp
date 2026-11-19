// SPDX-FileCopyrightText: 2021 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "TestClient.h"

#include "QXmppClientExtension.h"  // needed for qDeleteAll(d->extensions)
#include "QXmppClient_p.h"
#include "QXmppOutgoingClient.h"
#include "QXmppOutgoingClient_p.h"
#include "QXmppSasl_p.h"
#include "QXmppUtils_p.h"

#include <QEventLoop>
#include <QTimer>

TestClient::TestClient(bool enableDebug, bool enableAutoReset)
    : QXmppClient(),
      debugEnabled(enableDebug),
      autoResetEnabled(enableAutoReset)
{
    // clear extensions
    qDeleteAll(d->extensions);
    d->extensions.clear();
    // enable stream management (so IQ requests are not stopped)
    d->stream->enableStreamManagement(true);
    // tests use local servers in place of remote ones
    d->loopbackIgnoresNetwork = false;
    // setup logging (for expect()), with an own logger, so clients do not see the packets of
    // other clients
    setLogger(new QXmppLogger(this));
    logger()->setLoggingType(QXmppLogger::SignalLogging);
    connect(logger(), &QXmppLogger::message, this, &TestClient::onLoggerMessage);
    // In all case, start with a 0 default id
    resetIdCount();
}

TestClient::~TestClient() = default;

QXmppOutgoingClient *TestClient::stream() const { return d->stream; }
QXmppOutgoingClientPrivate *TestClient::streamPrivate() const { return d->stream->d.get(); }

void TestClient::startSasl2Auth(const QXmpp::Private::Sasl2::StreamFeature &feature)
{
    d->stream->startSasl2Auth(feature);
}

void TestClient::startResourceBinding()
{
    d->stream->startResourceBinding();
}

void TestClient::handlePacketReceived(const QDomElement &el)
{
    d->stream->handlePacketReceived(el);
}

void TestClient::injectPresence(const QXmppPresence &presence) { Q_EMIT presenceReceived(presence); }
// runs the session hooks like the stream, depending on the stream management state
void TestClient::simulateConnected()
{
    const auto &sm = d->stream->c2sStreamManager();
    Q_EMIT d->stream->connected(QXmpp::Private::SessionBegin { sm.enabled(), sm.streamResumed(), false, false, QXmpp::Private::AuthenticationMethod::Sasl });
}

void TestClient::simulateDisconnected()
{
    Q_EMIT d->stream->disconnected(QXmpp::Private::SessionEnd { d->stream->c2sStreamManager().canResume(), false });
}

void TestClient::injectMessage(const QString &xml)
{
    d->incomingMessages.processElement(xmlToDom(xml), d->encryptionExtension);
}

void TestClient::injectStanza(const QString &xml)
{
    bool handled = false;
    _q_elementReceived(xmlToDom(xml), handled);
}

void TestClient::injectFromNetwork(const QString &xml)
{
    d->stream->handleElement(xmlToDom(xml));
}

void TestClient::inject(const QDomElement &element)
{
    if (!d->stream->handleIqResponse(element)) {
        handleStanza(element);
    }
    if (autoResetEnabled) {
        resetIdCount();
    }
}

bool TestClient::handleStanza(QXmppClientExtension *extension, const QDomElement &element, const std::optional<QXmppE2eeMetadata> &e2eeMetadata)
{
    auto *client = qobject_cast<QXmppClient *>(extension->parent());
    Q_ASSERT_X(client, "TestClient::handleStanza", "the extension must be added to a client");
    return client->d->handleStanza(element, e2eeMetadata);
}

bool TestClient::handleStanza(const QDomElement &element, const std::optional<QXmppE2eeMetadata> &e2eeMetadata)
{
    return d->handleStanza(element, e2eeMetadata);
}

void TestClient::expect(QString &&packet)
{
    QVERIFY2(!m_sentPackets.empty(), "No packet was sent!");

    auto expectedXml = rewriteXml(packet);
    auto actualXml = rewriteXml(m_sentPackets.takeFirst());
    QCOMPARE(actualXml, expectedXml);

    if (autoResetEnabled) {
        resetIdCount();
    }
}

QString TestClient::expectPacketRandomOrder(QString &&expected)
{
    VERIFY2(!m_sentPackets.empty(), "No packet was sent!");

    auto [expectedXml, _] = rewriteXmlWithoutStanzaId(expected);
    for (const auto &packet : std::as_const(m_sentPackets)) {
        auto [packetFormattedXml, stanzaId] = rewriteXmlWithoutStanzaId(packet);
        if (packetFormattedXml == expectedXml) {
            []() { QVERIFY(true); }();
            m_sentPackets.removeOne(packet);
            return stanzaId;
        }
    }

    // Failure
    qDebug() << "Expected:";
    qDebug() << expectedXml;
    qDebug() << "Got:";
    for (const auto &packet : m_sentPackets) {
        auto [xml, id] = rewriteXmlWithoutStanzaId(packet);
        qDebug() << xml;
    }

    []() { QFAIL("Expected packet was not sent!"); }();
    return {};
}

void TestClient::connectAndAnswerDiscoInfo(const QString &jid, const QStringList &features)
{
    setStreamManagementState(QXmppClient::NewStream);
    simulateConnected();

    auto id = expectPacketRandomOrder(
        u"<iq id='qx1' to='" + jid + u"' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>");

    QString featureElements;
    for (const auto &feature : features) {
        featureElements += u"<feature var='" + feature + u"'/>";
    }
    inject(u"<iq id='%1' from='%2' type='result'>"
           "<query xmlns='http://jabber.org/protocol/disco#info'>%3</query>"
           "</iq>"_s.arg(id, jid, featureElements));
}

QString TestClient::takePacket()
{
    [this]() { QVERIFY(!m_sentPackets.isEmpty()); }();
    return m_sentPackets.takeFirst();
}

QString TestClient::takeLastPacket()
{
    [this]() { QVERIFY(!m_sentPackets.isEmpty()); }();
    return m_sentPackets.takeLast();
}

void TestClient::expectNoPacket() const
{
    if (!m_sentPackets.empty()) {
        qDebug() << "Unexpected:";
        for (const auto &packet : m_sentPackets) {
            qDebug().noquote() << " *" << packet;
        }
    }
    VERIFY2(m_sentPackets.empty(), "Unexpected packet sent!");
}

void TestClient::ignore()
{
    m_sentPackets.takeFirst();
    if (autoResetEnabled) {
        resetIdCount();
    }
}

void TestClient::resetIdCount()
{
    QXmpp::Private::globalStanzaIdCounter = 0;
}

void TestClient::setStreamManagementState(QXmppClient::StreamManagementState state)
{
    switch (state) {
    case QXmppClient::StreamManagementState::NoStreamManagement:
        d->stream->c2sStreamManager().setEnabled(false);
        break;
    case QXmppClient::StreamManagementState::NewStream:
        d->stream->c2sStreamManager().setEnabled(true);
        d->stream->c2sStreamManager().setResumed(false);
        break;
    case QXmppClient::StreamManagementState::ResumedStream:
        d->stream->c2sStreamManager().setEnabled(true);
        d->stream->c2sStreamManager().setResumed(true);
        break;
    }
}

void TestClient::setLoopbackIgnoresNetwork(bool ignores)
{
    d->loopbackIgnoresNetwork = ignores;
}

void TestClient::setStreamResumable(bool resumable)
{
    d->stream->c2sStreamManager().setCanResume(resumable);
}

void TestClient::simulateKeepAliveTimeout()
{
    d->stream->throwKeepAliveError();
}

void TestClient::simulateSocketError()
{
    d->stream->setError(u"Connection reset"_s, QAbstractSocket::RemoteHostClosedError);
}

std::chrono::milliseconds TestClient::reconnectionInterval() const
{
    return d->reconnectionTimer->intervalAsDuration();
}

bool TestClient::isReconnectionScheduled() const
{
    return d->reconnectionTimer->isActive();
}

void TestClient::sendRegularPing()
{
    auto &pingManager = streamPrivate()->pingManager;
    pingManager.sendPing(pingManager.keepAliveTimeout());
}

// Returns the timeout of the pending ping, or zero if no ping is pending.
void TestClient::expirePingTimer()
{
    streamPrivate()->pingManager.onPingTimerExpired();
}

std::chrono::milliseconds TestClient::pingTimeout() const
{
    const auto *timer = streamPrivate()->pingManager.timeoutTimer;
    return timer->isActive() ? timer->intervalAsDuration() : std::chrono::milliseconds::zero();
}

std::chrono::milliseconds TestClient::nextPingCheck() const
{
    const auto *timer = streamPrivate()->pingManager.pingTimer;
    return timer->isActive() ? timer->intervalAsDuration() : std::chrono::milliseconds::zero();
}

void TestClient::waitForConnect()
{
    QEventLoop loop;
    connect(this, &QXmppClient::connected, &loop, &QEventLoop::quit);
    connect(this, &QXmppClient::disconnected, &loop, &QEventLoop::quit);
    loop.exec();

    QVERIFY(isConnected());
}

void TestClient::onLoggerMessage(QXmppLogger::MessageType type, const QString &text)
{
    if (text == u"<r xmlns=\"urn:xmpp:sm:3\"/>") {
        return;
    }

    if (debugEnabled) {
        QStringView typeString;
        switch (type) {
        case QXmppLogger::DebugMessage:
            typeString = u"DEBUG";
            break;
        case QXmppLogger::InformationMessage:
            typeString = u"INFO";
            break;
        case QXmppLogger::WarningMessage:
            typeString = u"WARNING";
            break;
        case QXmppLogger::ReceivedMessage:
            typeString = u"RECEIVED";
            break;
        case QXmppLogger::SentMessage:
            typeString = u"SENT";
            break;
        default:
            Q_UNREACHABLE();
        }
        qDebug().noquote() << typeString << text;
    }

    if (type == QXmppLogger::SentMessage) {
        m_sentPackets << text;
    }
}
