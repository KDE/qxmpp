// SPDX-FileCopyrightText: 2016 Jeremy Lainé <jeremy.laine@m4x.org>
// SPDX-FileCopyrightText: 2016 Manjeet Dahiya <manjeetdahiya@gmail.com>
// SPDX-FileCopyrightText: 2017 Niels Ole Salscheider <niels_ole@salscheider-online.de>
// SPDX-FileCopyrightText: 2019 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

// Combined test binary for the message-related managers. Merging the MAM,
// carbon, attention and message receipt manager tests into one translation
// unit parses the shared Qt/QXmpp headers once instead of once per file. Each
// original test keeps its own namespace; main() runs them in turn.

#include "QXmppArchiveIq.h"
#include "QXmppArchiveManager.h"
#include "QXmppAsync_p.h"
#include "QXmppAttentionManager.h"
#include "QXmppCarbonManager.h"
#include "QXmppCarbonManagerV2.h"
#include "QXmppClient.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppE2eeExtension.h"
#include "QXmppE2eeMetadata.h"
#include "QXmppE2eeProvider.h"
#include "QXmppHooks.h"
#include "QXmppJid_p.h"
#include "QXmppMamManager.h"
#include "QXmppMessage.h"
#include "QXmppMessageContext.h"
#include "QXmppMessageHandler.h"
#include "QXmppMessageReceiptManager.h"
#include "QXmppMessages.h"
#include "QXmppRosterManager.h"
#include "QXmppUtils.h"
#include "QXmppXmlRegistry.h"

#include "Async.h"
#include "TestClient.h"
#include "util.h"

#include <QCoreApplication>
#include <QObject>
#include <QScopeGuard>

namespace Mam {

using namespace QXmpp::Private;

class EncryptionExtension : public QXmppE2eeExtension
{
public:
    QXmppTask<MessageEncryptResult> encryptMessage(QXmppMessage &&, const std::optional<QXmppSendStanzaParams> &) override
    {
        co_return QXmppError { "it's only a test", QXmpp::SendError::EncryptionError };
    }
    QXmppTask<MessageDecryptResult> decryptMessage(QXmppMessage &&m) override
    {
        m.setBody(m.e2eeFallbackBody());
        m.setE2eeFallbackBody({});
        co_return m;
    }

    QXmppTask<IqEncryptResult> encryptIq(QXmppIq &&, const std::optional<QXmppSendStanzaParams> &) override
    {
        co_return QXmppError { "it's only a test", QXmpp::SendError::EncryptionError };
    }

    QXmppTask<IqDecryptResult> decryptIq(const QDomElement &) override
    {
        co_return QXmppError { "it's only a test", QXmpp::SendError::EncryptionError };
    }

    bool isEncrypted(const QDomElement &e) override { return !e.firstChildElement("test-encrypted").isNull(); };
    bool isEncrypted(const QXmppMessage &) override { return false; };
};

class QXmppMamTestHelper : public QObject
{
    Q_OBJECT

public:
    Q_SLOT void archivedMessageReceived(const QString &queryId, const QXmppMessage &message);
    Q_SLOT void resultsRecieved(const QString &queryId, const QXmppResultSetReply &resultSetReply, bool complete);

    QXmppMessage m_expectedMessage;
    QXmppResultSetReply m_expectedResultSetReply;
    QString m_expectedQueryId;
    bool m_expectedComplete;
    bool m_signalTriggered;

    void compareMessages(const QXmppMessage &lhs, const QXmppMessage &rhs) const;
    void compareResultSetReplys(const QXmppResultSetReply &lhs, const QXmppResultSetReply &rhs) const;
};

// an encryption unknown to QXmpp, decrypted by a provider
constexpr QStringView MamTestEncryption = u"urn:test:mam-e2ee";

struct MamTestEncrypted {
    static constexpr std::tuple XmlTag = { u"encrypted", MamTestEncryption };

    QString body;

    static std::optional<MamTestEncrypted> fromDom(const QDomElement &el)
    {
        return MamTestEncrypted { el.attribute(u"body"_s) };
    }

    void toXml(QXmlStreamWriter *w) const
    {
        w->writeStartElement(u"encrypted"_s);
        w->writeDefaultNamespace(MamTestEncryption.toString());
        w->writeAttribute(u"body"_s, body);
        w->writeEndElement();
    }
};

class MamTestE2eeManager : public QXmppClientExtension
{
    Q_OBJECT
public:
    MamTestE2eeManager()
    {
        QXmpp::E2ee::Providers(hooks()).add(QXmpp::E2ee::Provider {
            .encryption = MamTestEncryption,
            .decryptMessage = [](QXmpp::E2ee::DecryptRequest request) {
                QXmpp::E2ee::Decrypted decrypted;
                const auto body = request.message().extensions().get<MamTestEncrypted>()->body;
                const auto bodyXml = body.isEmpty() ? QString() : u"<body xmlns='jabber:client'>"_s + body + u"</body>"_s;
                decrypted.setContent(xmlToDom(u"<content xmlns='urn:xmpp:sce:1'>"_s + bodyXml + u"</content>"_s));
                return makeReadyTask<QXmpp::E2ee::DecryptResult>(std::move(decrypted));
            },
        });
    }
};

// Takes the MAM query sent first and returns its random query ID.
static QString takeQueryId(TestClient &test)
{
    auto queryId = xmlToDom(test.takePacket()).firstChildElement().attribute(u"queryid"_s);
    test.resetIdCount();
    return queryId;
}

// Compares the MAM query sent first with expected, in which QUERYID stands for the random query
// ID, and returns the query ID.
static QString expectMamQuery(TestClient &test, QString expected)
{
    auto packet = test.takePacket();
    auto queryId = xmlToDom(packet).firstChildElement().attribute(u"queryid"_s);
    [&] {
        QVERIFY(!queryId.isEmpty());
        QCOMPARE(rewriteXml(packet), rewriteXml(expected.replace(u"QUERYID"_s, queryId)));
    }();
    test.resetIdCount();
    return queryId;
}

// Passes a MAM result to the manager, QUERYID in xml stands for the query ID.
static void handleMamResult(QXmppMamManager *mam, const QString &queryId, QString xml)
{
    TestClient::handleStanza(mam, xmlToDom(xml.replace(u"QUERYID"_s, queryId)));
}

static QString mamResult(const QString &id, const QString &message, const QString &from = {})
{
    return u"<message to='juliet@capulet.lit/chamber'"_s + (from.isEmpty() ? QString() : u" from='"_s + from + u'\'') +
        u"><result xmlns='urn:xmpp:mam:2' queryid='QUERYID' id='"_s +
        id + u"'><forwarded xmlns='urn:xmpp:forward:0'><delay xmlns='urn:xmpp:delay' from='capulet.lit' stamp='2010-07-10T23:08:25Z'/>"_s +
        message + u"</forwarded></result></message>"_s;
}

class tst_QXmppMamManager : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void watchAccountSupport();
    Q_SLOT void initTestCase();

    Q_SLOT void testHandleStanza_data();
    Q_SLOT void testHandleStanza();

    Q_SLOT void testHandleResultIq_data();
    Q_SLOT void testHandleResultIq();
    Q_SLOT void payloads();

    Q_SLOT void retrieveArchivedMessages();

    // test for task-based API
    Q_SLOT void retrieveMessagesUnencrypted();
    Q_SLOT void retrieveMessagesEncrypted();
    Q_SLOT void retrieveMessagesPipeline();
    Q_SLOT void retrieve();
    Q_SLOT void retrieveLegacyEncrypted();
    Q_SLOT void retrieveError();
    Q_SLOT void retrieveExtended();
    Q_SLOT void retrieveUnexpectedSender();
    Q_SLOT void retrieveMissingJids();
    Q_SLOT void requestQueryForm();
    Q_SLOT void requestMetadata();

    QXmppMamTestHelper m_helper;
    TestClient m_client;
    QXmppMamManager *m_manager = m_client.addNewExtension<QXmppMamManager>();
};

void tst_QXmppMamManager::watchAccountSupport()
{
    checkWatchSupport<QXmppMamManager>(&QXmppMamManager::watchAccountSupport, u"juliet@capulet.example"_s, u"urn:xmpp:mam:2"_s);
}

void tst_QXmppMamManager::initTestCase()
{
    connect(m_manager, &QXmppMamManager::archivedMessageReceived,
            &m_helper, &QXmppMamTestHelper::archivedMessageReceived);

    connect(m_manager, &QXmppMamManager::resultsRecieved,
            &m_helper, &QXmppMamTestHelper::resultsRecieved);
}

void tst_QXmppMamManager::testHandleStanza_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<bool>("accept");
    QTest::addColumn<QByteArray>("expectedMessage");
    QTest::addColumn<QString>("expectedQueryId");

    QTest::newRow("stanza1")
        << QByteArray("<message id='aeb213' to='juliet@capulet.lit/chamber'>"
                      "<result xmlns='urn:xmpp:mam:2' queryid='f27' id='28482-98726-73623'>"
                      "<forwarded xmlns='urn:xmpp:forward:0'>"
                      "<delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:08:25Z'/>"
                      "<message xmlns='jabber:client'"
                      " to='juliet@capulet.lit/balcony'"
                      " from='romeo@montague.lit/orchard'"
                      " type='chat'>"
                      "<body>Call me but love, and I'll be new baptized; Henceforth I never will be Romeo.</body>"
                      "</message>"
                      "</forwarded>"
                      "</result>"
                      "</message>")
        << true
        << QByteArray("<message xmlns='jabber:client'"
                      " to='juliet@capulet.lit/balcony'"
                      " from='romeo@montague.lit/orchard'"
                      " type='chat'>"
                      "<delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:08:25Z'/>"
                      "<body>Call me but love, and I'll be new baptized; Henceforth I never will be Romeo.</body>"
                      "</message>")
        << u"f27"_s;

    QTest::newRow("stanza2")
        << QByteArray("<message id='aeb214' to='juliet@capulet.lit/chamber'>"
                      "<result queryid='f27' id='5d398-28273-f7382'>"
                      "<forwarded xmlns='urn:xmpp:forward:0'>"
                      "<delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:09:32Z'/>"
                      "<message xmlns='jabber:client'"
                      " to='romeo@montague.lit/orchard'"
                      " from='juliet@capulet.lit/balcony'"
                      " type='chat' id='8a54s'>"
                      "<body>What man art thou that thus bescreen'd in night so stumblest on my counsel?</body>"
                      "</message>"
                      "</forwarded>"
                      "</result>"
                      "</message>")
        << false
        << QByteArray()
        << QString();

    QTest::newRow("stanza3")
        << QByteArray(
               "<message id='aeb214' xmlns='urn:xmpp:mam:2' to='juliet@capulet.lit/chamber'>"
               "<forwarded xmlns='urn:xmpp:forward:0'>"
               "<delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:08:25Z'/>"
               "<message xmlns='jabber:client'"
               " to='juliet@capulet.lit/balcony'"
               " from='romeo@montague.lit/orchard'"
               " type='chat'>"
               "<body>Call me but love, and I'll be new baptized; Henceforth I never will be Romeo.</body>"
               "</message>"
               "</forwarded>"
               "</message>")
        << false
        << QByteArray()
        << QString();
}

void tst_QXmppMamManager::testHandleStanza()
{
    QFETCH(QByteArray, xml);
    QFETCH(bool, accept);
    QFETCH(QByteArray, expectedMessage);
    QFETCH(QString, expectedQueryId);

    m_helper.m_signalTriggered = false;
    m_helper.m_expectedMessage = QXmppMessage();
    if (!expectedMessage.isEmpty()) {
        parsePacket(m_helper.m_expectedMessage, expectedMessage);
    }
    m_helper.m_expectedQueryId = expectedQueryId;

    bool accepted = TestClient::handleStanza(m_manager, xmlToDom(xml));
    QCOMPARE(accepted, accept);
    QCOMPARE(m_helper.m_signalTriggered, accept);
}

void tst_QXmppMamManager::testHandleResultIq_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<bool>("accept");
    QTest::addColumn<QByteArray>("expectedResultSetReply");
    QTest::addColumn<bool>("expectedComplete");

    QTest::newRow("stanza1")
        << QByteArray("<iq type='result' id='juliet1'>"
                      "<fin xmlns='urn:xmpp:mam:2'>"
                      "<set xmlns='http://jabber.org/protocol/rsm'>"
                      "<first index='0'>28482-98726-73623</first>"
                      "<last>09af3-cc343-b409f</last>"
                      "</set>"
                      "</fin>"
                      "</iq>")
        << true
        << QByteArray("<set xmlns='http://jabber.org/protocol/rsm'>"
                      "<first index='0'>28482-98726-73623</first>"
                      "<last>09af3-cc343-b409f</last>"
                      "</set>")
        << false;

    QTest::newRow("stanza2")
        << QByteArray("<iq type='result' id='juliet1'>"
                      "<fin xmlns='urn:xmpp:mam:2' complete='true'>"
                      "<set xmlns='http://jabber.org/protocol/rsm'>"
                      "<first index='0'>28482-98726-73623</first>"
                      "<last>09af3-cc343-b409f</last>"
                      "</set>"
                      "</fin>"
                      "</iq>")
        << true
        << QByteArray("<set xmlns='http://jabber.org/protocol/rsm'>"
                      "<first index='0'>28482-98726-73623</first>"
                      "<last>09af3-cc343-b409f</last>"
                      "</set>")
        << true;
}

void tst_QXmppMamManager::testHandleResultIq()
{
    QFETCH(QByteArray, xml);
    QFETCH(bool, accept);
    QFETCH(QByteArray, expectedResultSetReply);
    QFETCH(bool, expectedComplete);

    m_helper.m_signalTriggered = false;
    m_helper.m_expectedResultSetReply = QXmppResultSetReply();
    if (!expectedResultSetReply.isEmpty()) {
        parsePacket(m_helper.m_expectedResultSetReply, expectedResultSetReply);
    }
    m_helper.m_expectedComplete = expectedComplete;

    bool accepted = TestClient::handleStanza(m_manager, xmlToDom(xml));
    QCOMPARE(accepted, accept);
    QCOMPARE(m_helper.m_signalTriggered, accept);
}

void tst_QXmppMamManager::payloads()
{
    using namespace QXmpp::Mam;

    const QByteArray resultXml =
        "<fin xmlns='urn:xmpp:mam:2' complete='true'>"
        "<set xmlns='http://jabber.org/protocol/rsm'>"
        "<first index='0'>28482-98726-73623</first>"
        "<last>09af3-cc343-b409f</last>"
        "</set>"
        "</fin>";
    auto result = QueryResult::fromDom(xmlToDom(resultXml));
    QVERIFY(result);
    QVERIFY(result->complete);
    QCOMPARE(result->resultSetReply.first(), u"28482-98726-73623"_s);
    QCOMPARE(result->resultSetReply.last(), u"09af3-cc343-b409f"_s);
    serializePacket(*result, resultXml);

    const QByteArray emptyResultXml = "<fin xmlns='urn:xmpp:mam:2'/>";
    result = QueryResult::fromDom(xmlToDom(emptyResultXml));
    QVERIFY(result);
    QVERIFY(!result->complete);
    QVERIFY(result->resultSetReply.isNull());
    serializePacket(*result, emptyResultXml);

    QVERIFY(!QueryResult::fromDom(xmlToDom("<fin xmlns='urn:xmpp:mam:1'/>")));

    const QByteArray queryXml =
        "<query xmlns='urn:xmpp:mam:2' node='princely_musings' queryid='f27'>"
        "<x xmlns='jabber:x:data' type='submit'>"
        "<field type='hidden' var='FORM_TYPE'><value>urn:xmpp:mam:2</value></field>"
        "</x>"
        "<set xmlns='http://jabber.org/protocol/rsm'><max>10</max></set>"
        "</query>";
    auto query = QueryRequest::fromDom(xmlToDom(queryXml));
    QVERIFY(query);
    QCOMPARE(query->node, u"princely_musings"_s);
    QCOMPARE(query->queryId, u"f27"_s);
    QCOMPARE(query->form.formType(), u"urn:xmpp:mam:2"_s);
    QCOMPARE(query->resultSetQuery.max(), 10);
    QVERIFY(!query->flipPage);
    serializePacket(*query, queryXml);

    const QByteArray flippedQueryXml =
        "<query xmlns='urn:xmpp:mam:2'>"
        "<set xmlns='http://jabber.org/protocol/rsm'><max>10</max><before/></set>"
        "<flip-page/>"
        "</query>";
    query = QueryRequest::fromDom(xmlToDom(flippedQueryXml));
    QVERIFY(query);
    QVERIFY(query->flipPage);
    serializePacket(*query, flippedQueryXml);

    const QByteArray unstableResultXml = "<fin xmlns='urn:xmpp:mam:2' complete='true' stable='false'/>";
    result = QueryResult::fromDom(xmlToDom(unstableResultXml));
    QVERIFY(result);
    QVERIFY(result->complete);
    QVERIFY(!result->stable);
    serializePacket(*result, unstableResultXml);
    QVERIFY(QueryResult::fromDom(xmlToDom("<fin xmlns='urn:xmpp:mam:2' stable='true'/>"))->stable);
    QVERIFY(QueryResult::fromDom(xmlToDom(emptyResultXml))->stable);

    const QByteArray metadataXml =
        "<metadata xmlns='urn:xmpp:mam:2'>"
        "<start id='YWxwaGEg' timestamp='2008-08-22T21:09:04Z'/>"
        "<end id='b21lZ2Eg' timestamp='2020-04-20T14:34:21Z'/>"
        "</metadata>";
    auto metadata = ArchiveMetadata::fromDom(xmlToDom(metadataXml));
    QVERIFY(metadata);
    QVERIFY(metadata->start);
    QCOMPARE(metadata->start->id, u"YWxwaGEg"_s);
    QCOMPARE(metadata->start->timestamp, QDateTime(QDate(2008, 8, 22), QTime(21, 9, 4), TimeZoneUTC));
    QVERIFY(metadata->end);
    QCOMPARE(metadata->end->id, u"b21lZ2Eg"_s);
    QCOMPARE(metadata->end->timestamp, QDateTime(QDate(2020, 4, 20), QTime(14, 34, 21), TimeZoneUTC));
    serializePacket(*metadata, metadataXml);

    const QByteArray emptyMetadataXml = "<metadata xmlns='urn:xmpp:mam:2'/>";
    metadata = ArchiveMetadata::fromDom(xmlToDom(emptyMetadataXml));
    QVERIFY(metadata);
    QVERIFY(!metadata->start);
    QVERIFY(!metadata->end);
    serializePacket(*metadata, emptyMetadataXml);
}

void tst_QXmppMamManager::retrieveArchivedMessages()
{
    TestClient test;
    auto *mam = test.addNewExtension<QXmppMamManager>();
    QSignalSpy messages(mam, &QXmppMamManager::archivedMessageReceived);
    QSignalSpy results(mam, &QXmppMamManager::resultsRecieved);

    auto queryId = mam->retrieveArchivedMessages(u"mam.server.org"_s, {}, u"romeo@montague.lit"_s);
    QVERIFY(!queryId.isEmpty());
    QCOMPARE(expectMamQuery(test, u"<iq id='qx1' to='mam.server.org' type='set'>"
                                  "<query xmlns='urn:xmpp:mam:2' queryid='QUERYID'>"
                                  "<x xmlns='jabber:x:data' type='submit'>"
                                  "<field type='hidden' var='FORM_TYPE'><value>urn:xmpp:mam:2</value></field>"
                                  "<field type='jid-single' var='with'><value>romeo@montague.lit</value></field>"
                                  "</x>"
                                  "</query>"
                                  "</iq>"_s),
             queryId);
    handleMamResult(mam, queryId, mamResult(u"1"_s, u"<message xmlns='jabber:client' to='juliet@capulet.lit/balcony' from='romeo@montague.lit/orchard' type='chat'>"
                                                    "<body>Hi</body></message>"_s,
                                            u"mam.server.org"_s));
    QCOMPARE(messages.size(), 1);
    QCOMPARE(messages.at(0).at(0).toString(), queryId);
    QCOMPARE(messages.at(0).at(1).value<QXmppMessage>().body(), u"Hi"_s);
    QCOMPARE(results.size(), 0);

    test.inject(u"<iq type='result' id='qx1' from='mam.server.org'>"
                "<fin xmlns='urn:xmpp:mam:2' complete='true'>"
                "<set xmlns='http://jabber.org/protocol/rsm'><first index='0'>1</first><last>1</last></set>"
                "</fin>"
                "</iq>"_s);
    QCOMPARE(results.size(), 1);
    QCOMPARE(results.at(0).at(0).toString(), queryId);
    QCOMPARE(results.at(0).at(1).value<QXmppResultSetReply>().last(), u"1"_s);
    QCOMPARE(results.at(0).at(2).toBool(), true);
}

// tests the deprecated API
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
void tst_QXmppMamManager::retrieveMessagesUnencrypted()
{
    TestClient test;
    auto *mam = test.addNewExtension<QXmppMamManager>();
    auto task = mam->retrieveMessages("mam.server.org");
    auto queryId = expectMamQuery(test, "<iq id='qx1' to='mam.server.org' type='set'>"
                                        "<query xmlns='urn:xmpp:mam:2' queryid='QUERYID'>"
                                        "<x xmlns='jabber:x:data' type='submit'>"
                                        "<field type='hidden' var='FORM_TYPE'><value>urn:xmpp:mam:2</value></field>"
                                        "</x>"
                                        "</query>"
                                        "</iq>");
    handleMamResult(mam, queryId, "<message id='aeb213' to='juliet@capulet.lit/chamber' from='mam.server.org'>"
                                  "<result xmlns='urn:xmpp:mam:2' queryid='QUERYID' id='28482-98726-73623'>"
                                  "<forwarded xmlns='urn:xmpp:forward:0'>"
                                  "<delay xmlns='urn:xmpp:delay' from='capulet.lit' stamp='2010-07-10T23:08:25Z'/>"
                                  "<message xmlns='jabber:client'"
                                  " to='juliet@capulet.lit/balcony'"
                                  " from='romeo@montague.lit/orchard'"
                                  " type='chat'>"
                                  "<body>Call me but love, and I'll be new baptized; Henceforth I never will be Romeo.</body>"
                                  "</message>"
                                  "</forwarded>"
                                  "</result>"
                                  "</message>");
    handleMamResult(mam, queryId, "<message id='aeb214' to='juliet@capulet.lit/chamber' from='mam.server.org'>"
                                  "<result xmlns='urn:xmpp:mam:2' queryid='QUERYID' id='5d398-28273-f7382'>"
                                  "<forwarded xmlns='urn:xmpp:forward:0'>"
                                  "<delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:09:32Z'/>"
                                  "<message xmlns='jabber:client'"
                                  " to='romeo@montague.lit/orchard'"
                                  " from='juliet@capulet.lit/balcony'"
                                  " type='chat' id='8a54s'>"
                                  "<body>What man art thou that thus bescreen'd in night so stumblest on my counsel?</body>"
                                  "</message>"
                                  "</forwarded>"
                                  "</result>"
                                  "</message>");
    test.inject("<iq type='result' id='qx1'>"
                "<fin xmlns='urn:xmpp:mam:2'>"
                "<set xmlns='http://jabber.org/protocol/rsm'>"
                "<first index='0'>28482-98726-73623</first>"
                "<last>09af3-cc343-b409f</last>"
                "</set>"
                "</fin>"
                "</iq>");

    auto retrieved = expectFutureVariant<QXmppMamManager::RetrievedMessages>(task);
    QCOMPARE(retrieved.messages.size(), 2);
    QCOMPARE(retrieved.messages.at(0).body(), "Call me but love, and I'll be new baptized; Henceforth I never will be Romeo.");
    QCOMPARE(retrieved.messages.at(0).stampBy(), u"capulet.lit"_jid);
    QVERIFY(!retrieved.messages.at(1).stampBy());
    QCOMPARE(retrieved.messages.at(1).body(), "What man art thou that thus bescreen'd in night so stumblest on my counsel?");
    QCOMPARE(retrieved.result.resultSetReply().first(), "28482-98726-73623");
}

void tst_QXmppMamManager::retrieveMessagesEncrypted()
{
    TestClient test;
    // e2ee
    auto e2ee = std::make_unique<EncryptionExtension>();
    test.setEncryptionExtension(e2ee.get());
    // mam manager
    auto *mam = test.addNewExtension<QXmppMamManager>();

    // start request
    auto task = mam->retrieveMessages("mam.server.org");
    auto queryId = expectMamQuery(test, "<iq id='qx1' to='mam.server.org' type='set'>"
                                        "<query xmlns='urn:xmpp:mam:2' queryid='QUERYID'>"
                                        "<x xmlns='jabber:x:data' type='submit'>"
                                        "<field type='hidden' var='FORM_TYPE'><value>urn:xmpp:mam:2</value></field>"
                                        "</x>"
                                        "</query>"
                                        "</iq>");
    handleMamResult(mam, queryId, "<message id='aeb213' to='juliet@capulet.lit/chamber' from='mam.server.org'>"
                                  "<result xmlns='urn:xmpp:mam:2' queryid='QUERYID' id='28482-98726-73623'>"
                                  "<forwarded xmlns='urn:xmpp:forward:0'>"
                                  "<delay xmlns='urn:xmpp:delay' from='capulet.lit' stamp='2010-07-10T23:08:25Z'/>"
                                  "<message xmlns='jabber:client'"
                                  " to='juliet@capulet.lit/balcony'"
                                  " from='romeo@montague.lit/orchard'"
                                  " type='chat'>"
                                  "<test-encrypted/>"
                                  "<body>Call me but love, and I'll be new baptized; Henceforth I never will be Romeo.</body>"
                                  "</message>"
                                  "</forwarded>"
                                  "</result>"
                                  "</message>");
    handleMamResult(mam, queryId, "<message id='aeb214' to='juliet@capulet.lit/chamber' from='mam.server.org'>"
                                  "<result xmlns='urn:xmpp:mam:2' queryid='QUERYID' id='5d398-28273-f7382'>"
                                  "<forwarded xmlns='urn:xmpp:forward:0'>"
                                  "<delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:09:32Z'/>"
                                  "<message xmlns='jabber:client'"
                                  " to='romeo@montague.lit/orchard'"
                                  " from='juliet@capulet.lit/balcony'"
                                  " type='chat' id='8a54s'>"
                                  "<body>What man art thou that thus bescreen'd in night so stumblest on my counsel?</body>"
                                  "</message>"
                                  "</forwarded>"
                                  "</result>"
                                  "</message>");
    test.inject("<iq type='result' id='qx1'>"
                "<fin xmlns='urn:xmpp:mam:2'>"
                "<set xmlns='http://jabber.org/protocol/rsm'>"
                "<first index='0'>28482-98726-73623</first>"
                "<last>09af3-cc343-b409f</last>"
                "</set>"
                "</fin>"
                "</iq>");

    // check results
    auto retrieved = expectFutureVariant<QXmppMamManager::RetrievedMessages>(task);
    QCOMPARE(retrieved.messages.size(), 2);
    QCOMPARE(retrieved.messages.at(0).body(), "Call me but love, and I'll be new baptized; Henceforth I never will be Romeo.");
    QCOMPARE(retrieved.messages.at(0).stampBy(), u"capulet.lit"_jid);
    QVERIFY(!retrieved.messages.at(1).stampBy());
    QCOMPARE(retrieved.messages.at(1).body(), "What man art thou that thus bescreen'd in night so stumblest on my counsel?");
    QCOMPARE(retrieved.result.resultSetReply().first(), "28482-98726-73623");
}

void tst_QXmppMamManager::retrieveMessagesPipeline()
{
    using namespace QXmpp::Messages;

    QXmpp::Xml::Registry::registerEncryptedContainer<MamTestEncrypted>(QXmpp::Xml::Scope::Message);
    auto cleanup = qScopeGuard([] { QXmpp::Xml::Registry::unregisterElement<MamTestEncrypted>(); });

    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit/chamber"_s);
    test.addNewExtension<MamTestE2eeManager>();
    auto *mam = test.addNewExtension<QXmppMamManager>();

    QObject owner;
    int received = 0;
    test.hooks(&owner).add<Received>([&](Context &) {
        received++;
        return QXmpp::HookResult::Continue;
    });
    QSignalSpy liveMessages(&test, &QXmppClient::messageReceived);

    auto task = mam->retrieveMessages();
    auto queryId = takeQueryId(test);
    handleMamResult(mam, queryId, mamResult(u"1"_s, u"<message xmlns='jabber:client' to='juliet@capulet.lit/balcony' from='romeo@montague.lit/orchard' type='chat'>"
                                                    "<body>fallback</body><encrypted xmlns='urn:test:mam-e2ee' body='secret'/></message>"_s));
    handleMamResult(mam, queryId, mamResult(u"2"_s, u"<message xmlns='jabber:client' to='romeo@montague.lit/orchard' from='juliet@capulet.lit/balcony' type='chat'>"
                                                    "<body>sent</body></message>"_s));
    test.inject(u"<iq type='result' id='qx1'><fin xmlns='urn:xmpp:mam:2'/></iq>"_s);

    auto retrieved = expectFutureVariant<QXmppMamManager::RetrievedMessages>(task);
    QCOMPARE(retrieved.messages.size(), 2);
    QCOMPARE(retrieved.messages.at(0).body(), u"secret"_s);
    QCOMPARE(retrieved.messages.at(0).e2eeMetadata()->encryptionNamespace(), MamTestEncryption);
    QCOMPARE(retrieved.messages.at(0).stamp(), QDateTime(QDate(2010, 7, 10), QTime(23, 8, 25), QTimeZone::UTC));
    QCOMPARE(retrieved.messages.at(0).stampBy(), u"capulet.lit"_jid);
    QCOMPARE(retrieved.messages.at(1).body(), u"sent"_s);

    // archived messages are neither passed to Received nor delivered as live messages
    QCOMPARE(received, 0);
    QCOMPARE(liveMessages.size(), 0);
}

QT_WARNING_POP

void tst_QXmppMamManager::retrieve()
{
    using namespace QXmpp::Messages;

    QXmpp::Xml::Registry::registerEncryptedContainer<MamTestEncrypted>(QXmpp::Xml::Scope::Message);
    auto cleanup = qScopeGuard([] { QXmpp::Xml::Registry::unregisterElement<MamTestEncrypted>(); });

    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit/chamber"_s);
    test.addNewExtension<MamTestE2eeManager>();
    auto *mam = test.addNewExtension<QXmppMamManager>();

    QObject owner;
    QStringList processed;
    test.hooks(&owner).add<QXmpp::Mam::MessageReceived>([&](Context &context) {
        const auto *archive = context.attachment<ArchiveInfo>();
        processed << (context.origin() == Origin::Mam && archive ? archive->queryId() + u' ' + archive->archiveJid() + u' ' + archive->id() + u' ' + jidString(context.conversationJid()) : u"no archive"_s);
        // consumed by an extension
        return context.message().body() == u"consumed" ? QXmpp::HookResult::Stop : QXmpp::HookResult::Continue;
    });

    auto task = mam->retrieve({ .with = u"romeo@montague.lit"_jid });
    auto queryId = expectMamQuery(test, u"<iq id='qx1' type='set'>"
                                        "<query xmlns='urn:xmpp:mam:2' queryid='QUERYID'>"
                                        "<x xmlns='jabber:x:data' type='submit'>"
                                        "<field type='hidden' var='FORM_TYPE'><value>urn:xmpp:mam:2</value></field>"
                                        "<field type='jid-single' var='with'><value>romeo@montague.lit</value></field>"
                                        "</x>"
                                        "</query>"
                                        "</iq>"_s);
    handleMamResult(mam, queryId, mamResult(u"1"_s, u"<message xmlns='jabber:client' to='juliet@capulet.lit/balcony' from='romeo@montague.lit/orchard' type='chat'>"
                                                    "<body>fallback</body><encrypted xmlns='urn:test:mam-e2ee' body='secret'/></message>"_s));
    handleMamResult(mam, queryId, mamResult(u"2"_s, u"<message xmlns='jabber:client' to='romeo@montague.lit/orchard' from='juliet@capulet.lit/balcony' type='chat'>"
                                                    "<body>sent</body></message>"_s));
    handleMamResult(mam, queryId, mamResult(u"3"_s, u"<message xmlns='jabber:client' to='juliet@capulet.lit/balcony' from='romeo@montague.lit/orchard' type='chat'>"
                                                    "<body>consumed</body></message>"_s));

    // processed before the query has finished
    const QStringList expected { queryId + u" juliet@capulet.lit 1 romeo@montague.lit"_s, queryId + u" juliet@capulet.lit 2 romeo@montague.lit"_s, queryId + u" juliet@capulet.lit 3 romeo@montague.lit"_s };
    QCOMPARE(processed, expected);
    QVERIFY(!task.isFinished());

    test.inject(u"<iq type='result' id='qx1'><fin xmlns='urn:xmpp:mam:2' complete='true'/></iq>"_s);

    auto page = expectVariant<QXmpp::Mam::Page>(task.takeResult());
    QVERIFY(page.result.complete);
    QCOMPARE(page.messages.size(), 2);

    const auto &decrypted = page.messages.at(0);
    QCOMPARE(decrypted.origin(), Origin::Mam);
    QCOMPARE(decrypted.decryptionState(), DecryptionState::Decrypted);
    QCOMPARE(decrypted.e2eeMetadata()->encryptionNamespace(), MamTestEncryption);
    QCOMPARE(decrypted.senderJid(), u"romeo@montague.lit"_s);
    QCOMPARE(decrypted.message().body(), u"secret"_s);
    QCOMPARE(decrypted.attachment<ArchiveInfo>()->id(), u"1"_s);

    const auto &sent = page.messages.at(1);
    QCOMPARE(sent.decryptionState(), DecryptionState::NotEncrypted);
    QCOMPARE(sent.senderJid(), u"juliet@capulet.lit"_s);
    QCOMPARE(sent.conversationJid(), u"romeo@montague.lit"_s);
    QCOMPARE(sent.message().body(), u"sent"_s);

    QCOMPARE(processed, expected);
}

void tst_QXmppMamManager::retrieveLegacyEncrypted()
{
    using namespace QXmpp::Messages;

    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit/chamber"_s);
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    auto e2ee = std::make_unique<EncryptionExtension>();
    test.setEncryptionExtension(e2ee.get());
    QT_WARNING_POP
    auto *mam = test.addNewExtension<QXmppMamManager>();

    int processed = 0;
    QObject owner;
    test.hooks(&owner).add<QXmpp::Mam::MessageReceived>([&](Context &) {
        processed++;
        return QXmpp::HookResult::Continue;
    });

    auto task = mam->retrieve({});
    auto queryId = takeQueryId(test);
    handleMamResult(mam, queryId, mamResult(u"1"_s, u"<message xmlns='jabber:client' to='juliet@capulet.lit/balcony' from='romeo@montague.lit/orchard' type='chat'>"
                                                    "<test-encrypted/><body>secret</body></message>"_s));
    handleMamResult(mam, queryId, mamResult(u"2"_s, u"<message xmlns='jabber:client' to='juliet@capulet.lit/balcony' from='romeo@montague.lit/orchard' type='chat'>"
                                                    "<body>plain</body></message>"_s));
    test.inject(u"<iq type='result' id='qx1'><fin xmlns='urn:xmpp:mam:2'/></iq>"_s);

    auto page = expectVariant<QXmpp::Mam::Page>(task.takeResult());
    QCOMPARE(page.messages.size(), 2);
    QCOMPARE(page.messages.at(0).decryptionState(), DecryptionState::Decrypted);
    QCOMPARE(page.messages.at(0).message().body(), u"secret"_s);
    QCOMPARE(page.messages.at(0).attachment<ArchiveInfo>()->id(), u"1"_s);
    QCOMPARE(page.messages.at(1).decryptionState(), DecryptionState::NotEncrypted);
    QCOMPARE(page.messages.at(1).message().body(), u"plain"_s);
    QCOMPARE(processed, 2);
}

void tst_QXmppMamManager::retrieveError()
{
    using namespace QXmpp::Messages;

    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit/chamber"_s);
    auto *mam = test.addNewExtension<QXmppMamManager>();

    int processed = 0;
    QObject owner;
    test.hooks(&owner).add<QXmpp::Mam::MessageReceived>([&](Context &) {
        processed++;
        return QXmpp::HookResult::Continue;
    });

    auto task = mam->retrieve({});
    auto queryId = takeQueryId(test);
    handleMamResult(mam, queryId, mamResult(u"1"_s, u"<message xmlns='jabber:client' to='juliet@capulet.lit/balcony' from='romeo@montague.lit/orchard' type='chat'>"
                                                    "<body>Hi</body></message>"_s));
    test.inject(u"<iq type='error' id='qx1'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);

    expectVariant<QXmppError>(task.takeResult());
    // the messages received before are still processed
    QCOMPARE(processed, 1);
}

void tst_QXmppMamManager::retrieveExtended()
{
    using namespace QXmpp::Messages;

    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit/chamber"_s);
    auto *mam = test.addNewExtension<QXmppMamManager>();

    QObject owner;
    QStringList processed;
    test.hooks(&owner).add<QXmpp::Mam::MessageReceived>([&](Context &context) {
        processed << context.attachment<ArchiveInfo>()->id();
        return QXmpp::HookResult::Continue;
    });

    QXmppDataForm::Field search;
    search.setKey(u"{urn:example:mam}fulltext"_s);
    search.setValue(u"balcony"_s);

    QXmppResultSetQuery rsm;
    rsm.setMax(2);
    rsm.setBefore(u""_s);

    auto task = mam->retrieve({
        .to = u"coven@chat.shakespeare.lit"_jid,
        .beforeId = u"9"_s,
        .afterId = u"0"_s,
        .ids = { u"1"_s, u"2"_s },
        .includeGroupchat = false,
        .additionalFields = { search },
        .resultSetQuery = rsm,
        .flipPage = true,
    });
    auto queryId = expectMamQuery(test, u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='set'>"
                                        "<query xmlns='urn:xmpp:mam:2' queryid='QUERYID'>"
                                        "<x xmlns='jabber:x:data' type='submit'>"
                                        "<field type='hidden' var='FORM_TYPE'><value>urn:xmpp:mam:2</value></field>"
                                        "<field type='text-single' var='before-id'><value>9</value></field>"
                                        "<field type='text-single' var='after-id'><value>0</value></field>"
                                        "<field type='list-multi' var='ids'><value>1</value><value>2</value></field>"
                                        "<field type='boolean' var='include-groupchat'><value>false</value></field>"
                                        "<field type='text-single' var='{urn:example:mam}fulltext'><value>balcony</value></field>"
                                        "</x>"
                                        "<set xmlns='http://jabber.org/protocol/rsm'><max>2</max><before/></set>"
                                        "<flip-page/>"
                                        "</query>"
                                        "</iq>"_s);

    // flipped page: newest message first
    auto result = [](const QString &id, const QString &body) {
        return u"<message to='juliet@capulet.lit/chamber' from='coven@chat.shakespeare.lit'>"
               u"<result xmlns='urn:xmpp:mam:2' queryid='QUERYID' id='"_s +
            id +
            u"'><forwarded xmlns='urn:xmpp:forward:0'><delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:08:25Z'/>"
            u"<message xmlns='jabber:client' from='coven@chat.shakespeare.lit/firstwitch' type='groupchat'><body>"_s +
            body + u"</body></message></forwarded></result></message>"_s;
    };
    handleMamResult(mam, queryId, result(u"2"_s, u"newer"_s));
    handleMamResult(mam, queryId, result(u"1"_s, u"older"_s));
    QCOMPARE(processed, (QStringList { u"2"_s, u"1"_s }));

    test.inject(u"<iq type='result' id='qx1' from='coven@chat.shakespeare.lit'>"
                "<fin xmlns='urn:xmpp:mam:2' complete='true' stable='false'>"
                "<set xmlns='http://jabber.org/protocol/rsm'><first index='0'>1</first><last>2</last></set>"
                "</fin>"
                "</iq>"_s);

    auto page = expectVariant<QXmpp::Mam::Page>(task.takeResult());
    QVERIFY(page.result.complete);
    QVERIFY(!page.result.stable);
    // chronological order
    QCOMPARE(page.messages.size(), 2);
    QCOMPARE(page.messages.at(0).message().body(), u"older"_s);
    QCOMPARE(page.messages.at(1).message().body(), u"newer"_s);

    // archive ignoring <flip-page/>: the page stays in chronological order
    processed.clear();
    task = mam->retrieve({ .to = u"coven@chat.shakespeare.lit"_jid, .flipPage = true });
    queryId = takeQueryId(test);
    handleMamResult(mam, queryId, result(u"1"_s, u"older"_s));
    handleMamResult(mam, queryId, result(u"2"_s, u"newer"_s));
    QCOMPARE(processed, (QStringList { u"1"_s, u"2"_s }));
    test.inject(u"<iq type='result' id='qx1' from='coven@chat.shakespeare.lit'>"
                "<fin xmlns='urn:xmpp:mam:2' complete='true'>"
                "<set xmlns='http://jabber.org/protocol/rsm'><first index='0'>1</first><last>2</last></set>"
                "</fin>"
                "</iq>"_s);

    page = expectVariant<QXmpp::Mam::Page>(task.takeResult());
    QCOMPARE(page.messages.size(), 2);
    QCOMPARE(page.messages.at(0).message().body(), u"older"_s);
    QCOMPARE(page.messages.at(1).message().body(), u"newer"_s);
}

// Missing JIDs must not be mistaken for the own one.
void tst_QXmppMamManager::retrieveMissingJids()
{
    TestClient test;
    auto *mam = test.addNewExtension<QXmppMamManager>();

    // the own archive is unknown
    auto ownArchive = mam->retrieve({});
    QVERIFY(ownArchive.isFinished());
    expectVariant<QXmppError>(ownArchive.takeResult());

    auto result = [](const QString &id, const QString &from) -> QString {
        return u"<message from='coven@chat.shakespeare.lit'><result xmlns='urn:xmpp:mam:2' queryid='QUERYID' id='"_s + id +
            u"'><forwarded xmlns='urn:xmpp:forward:0'>"
            u"<message xmlns='jabber:client' to='juliet@capulet.lit'"_s +
            from + u" type='chat'><body>Hi</body></message></forwarded></result></message>"_s;
    };

    // the sender is not the own account, even if both are unknown
    auto task = mam->retrieve({ .to = u"coven@chat.shakespeare.lit"_jid });
    auto queryId = takeQueryId(test);
    handleMamResult(mam, queryId, result(u"1"_s, {}));
    handleMamResult(mam, queryId, result(u"2"_s, u" from='@invalid'"_s));
    test.inject(u"<iq type='result' id='qx1' from='coven@chat.shakespeare.lit'><fin xmlns='urn:xmpp:mam:2' complete='true'/></iq>"_s);

    auto page = expectVariant<QXmpp::Mam::Page>(task.takeResult());
    QCOMPARE(page.messages.size(), 2);
    for (const auto &message : std::as_const(page.messages)) {
        QVERIFY(!message.senderJid());
        QVERIFY(!message.conversationJid());
        QCOMPARE(message.attachment<QXmpp::Messages::ArchiveInfo>()->archiveJid(), u"coven@chat.shakespeare.lit"_jid);
    }
}

void tst_QXmppMamManager::retrieveUnexpectedSender()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit/chamber"_s);
    auto *mam = test.addNewExtension<QXmppMamManager>();

    auto result = [](const QString &from, const QString &id) -> QString {
        return u"<message to='juliet@capulet.lit/chamber'"_s + (from.isEmpty() ? QString() : u" from='"_s + from + u'\'') +
            u"><result xmlns='urn:xmpp:mam:2' queryid='QUERYID' id='"_s + id +
            u"'><forwarded xmlns='urn:xmpp:forward:0'>"
            u"<message xmlns='jabber:client' to='juliet@capulet.lit/balcony' from='romeo@montague.lit/orchard' type='chat'><body>Hi</body></message>"
            u"</forwarded></result></message>"_s;
    };

    // archive of the own account
    auto task = mam->retrieve({});
    auto queryId = takeQueryId(test);
    handleMamResult(mam, queryId, result(u"romeo@montague.lit"_s, u"spoofed"_s));
    handleMamResult(mam, queryId, result(u"juliet@capulet.lit/balcony"_s, u"spoofed"_s));
    handleMamResult(mam, queryId, result({}, u"1"_s));
    handleMamResult(mam, queryId, result(u"juliet@capulet.lit"_s, u"2"_s));
    test.inject(u"<iq type='result' id='qx1'><fin xmlns='urn:xmpp:mam:2' complete='true'/></iq>"_s);

    auto page = expectVariant<QXmpp::Mam::Page>(task.takeResult());
    QCOMPARE(page.messages.size(), 2);
    QCOMPARE(page.messages.at(0).attachment<QXmpp::Messages::ArchiveInfo>()->id(), u"1"_s);
    QCOMPARE(page.messages.at(1).attachment<QXmpp::Messages::ArchiveInfo>()->id(), u"2"_s);

    // MUC archive: occupants and the own server must not inject results
    task = mam->retrieve({ .to = u"coven@chat.shakespeare.lit"_jid });
    queryId = takeQueryId(test);
    handleMamResult(mam, queryId, result(u"coven@chat.shakespeare.lit/firstwitch"_s, u"spoofed"_s));
    handleMamResult(mam, queryId, result({}, u"spoofed"_s));
    handleMamResult(mam, queryId, result(u"coven@chat.shakespeare.lit"_s, u"3"_s));
    test.inject(u"<iq type='result' id='qx1' from='coven@chat.shakespeare.lit'><fin xmlns='urn:xmpp:mam:2' complete='true'/></iq>"_s);

    page = expectVariant<QXmpp::Mam::Page>(task.takeResult());
    QCOMPARE(page.messages.size(), 1);
    QCOMPARE(page.messages.at(0).attachment<QXmpp::Messages::ArchiveInfo>()->id(), u"3"_s);

    // signal-based API
    QSignalSpy messages(mam, &QXmppMamManager::archivedMessageReceived);
    mam->retrieveArchivedMessages(u"coven@chat.shakespeare.lit"_s);
    queryId = takeQueryId(test);
    handleMamResult(mam, queryId, result(u"coven@chat.shakespeare.lit/firstwitch"_s, u"spoofed"_s));
    handleMamResult(mam, queryId, result({}, u"spoofed"_s));
    handleMamResult(mam, queryId, result(u"coven@chat.shakespeare.lit"_s, u"4"_s));
    QCOMPARE(messages.size(), 1);
    test.inject(u"<iq type='result' id='qx1' from='coven@chat.shakespeare.lit'><fin xmlns='urn:xmpp:mam:2' complete='true'/></iq>"_s);

    // results of unknown queries, e.g. sent manually, are only accepted from the own archive
    handleMamResult(mam, queryId, result(u"coven@chat.shakespeare.lit/firstwitch"_s, u"spoofed"_s));
    handleMamResult(mam, queryId, result(u"coven@chat.shakespeare.lit"_s, u"spoofed"_s));
    handleMamResult(mam, u"unknown"_s, result(u"romeo@montague.lit"_s, u"spoofed"_s));
    QCOMPARE(messages.size(), 1);
    handleMamResult(mam, u"unknown"_s, result({}, u"5"_s));
    handleMamResult(mam, u"unknown"_s, result(u"juliet@capulet.lit"_s, u"6"_s));
    QCOMPARE(messages.size(), 3);
}

void tst_QXmppMamManager::requestQueryForm()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit/chamber"_s);
    auto *mam = test.addNewExtension<QXmppMamManager>();

    auto task = mam->requestQueryForm();
    test.expect(u"<iq id='qx1' type='get'><query xmlns='urn:xmpp:mam:2'/></iq>"_s);
    test.inject(u"<iq type='result' id='qx1'>"
                "<query xmlns='urn:xmpp:mam:2'>"
                "<x xmlns='jabber:x:data' type='form'>"
                "<field type='hidden' var='FORM_TYPE'><value>urn:xmpp:mam:2</value></field>"
                "<field type='jid-single' var='with'/>"
                "<field type='text-single' var='start'/>"
                "<field type='text-single' var='end'/>"
                "<field type='text-single' var='before-id'/>"
                "<field type='text-single' var='after-id'/>"
                "<field type='list-multi' var='ids'>"
                "<validate xmlns='http://jabber.org/protocol/xdata-validate' datatype='xs:string'><open/></validate>"
                "</field>"
                "<field type='boolean' var='include-groupchat'/>"
                "<field type='text-single' var='{http://example.com/}free-text-search'/>"
                "</x>"
                "</query>"
                "</iq>"_s);

    auto form = expectFutureVariant<QXmppDataForm>(task);
    QCOMPARE(form.type(), QXmppDataForm::Form);
    QCOMPARE(form.formType(), u"urn:xmpp:mam:2"_s);
    QCOMPARE(std::as_const(form).fields().size(), 9);
    QCOMPARE(std::as_const(form).fields().last().key(), u"{http://example.com/}free-text-search"_s);

    // archive of a pubsub node
    task = mam->requestQueryForm(u"pubsub.shakespeare.lit"_jid, u"fdp/submitted/capulet.lit/sonnets"_s);
    test.expect(u"<iq id='qx1' to='pubsub.shakespeare.lit' type='get'><query xmlns='urn:xmpp:mam:2' node='fdp/submitted/capulet.lit/sonnets'/></iq>"_s);
    test.inject(u"<iq type='error' id='qx1' from='pubsub.shakespeare.lit'><error type='cancel'><feature-not-implemented xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"_s);
    expectFutureVariant<QXmppError>(task);
}

void tst_QXmppMamManager::requestMetadata()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit/chamber"_s);
    auto *mam = test.addNewExtension<QXmppMamManager>();

    auto task = mam->requestMetadata();
    test.expect(u"<iq id='qx1' type='get'><metadata xmlns='urn:xmpp:mam:2'/></iq>"_s);
    test.inject(u"<iq type='result' id='qx1'>"
                "<metadata xmlns='urn:xmpp:mam:2'>"
                "<start id='YWxwaGEg' timestamp='2008-08-22T21:09:04Z'/>"
                "<end id='b21lZ2Eg' timestamp='2020-04-20T14:34:21Z'/>"
                "</metadata>"
                "</iq>"_s);
    auto metadata = expectFutureVariant<QXmpp::Mam::ArchiveMetadata>(task);
    QCOMPARE(metadata.start->id, u"YWxwaGEg"_s);
    QCOMPARE(metadata.end->id, u"b21lZ2Eg"_s);

    // empty archive of a MUC
    task = mam->requestMetadata(u"coven@chat.shakespeare.lit"_jid);
    test.expect(u"<iq id='qx1' to='coven@chat.shakespeare.lit' type='get'><metadata xmlns='urn:xmpp:mam:2'/></iq>"_s);
    test.inject(u"<iq type='result' id='qx1' from='coven@chat.shakespeare.lit'><metadata xmlns='urn:xmpp:mam:2'/></iq>"_s);
    metadata = expectFutureVariant<QXmpp::Mam::ArchiveMetadata>(task);
    QVERIFY(!metadata.start);
    QVERIFY(!metadata.end);
}

void QXmppMamTestHelper::archivedMessageReceived(const QString &queryId, const QXmppMessage &message)
{
    m_signalTriggered = true;

    compareMessages(message, m_expectedMessage);
    QCOMPARE(queryId, m_expectedQueryId);
}

void QXmppMamTestHelper::resultsRecieved(const QString &queryId, const QXmppResultSetReply &resultSetReply, bool complete)
{
    Q_UNUSED(queryId);
    m_signalTriggered = true;

    compareResultSetReplys(resultSetReply, m_expectedResultSetReply);
    QCOMPARE(complete, m_expectedComplete);
}

void QXmppMamTestHelper::compareMessages(const QXmppMessage &lhs, const QXmppMessage &rhs) const
{
    QCOMPARE(lhs.body(), rhs.body());
    QCOMPARE(lhs.from(), rhs.from());
    QCOMPARE(lhs.id(), rhs.id());
    QCOMPARE(lhs.isAttentionRequested(), rhs.isAttentionRequested());
    QCOMPARE(lhs.isMarkable(), rhs.isMarkable());
    QCOMPARE(lhs.isPrivate(), rhs.isPrivate());
    QCOMPARE(lhs.isReceiptRequested(), rhs.isReceiptRequested());
    QCOMPARE(lhs.lang(), rhs.lang());
    QCOMPARE(lhs.to(), rhs.to());
    QCOMPARE(lhs.thread(), rhs.thread());
    QCOMPARE(lhs.stamp(), rhs.stamp());
    QCOMPARE(lhs.type(), rhs.type());
}

void QXmppMamTestHelper::compareResultSetReplys(const QXmppResultSetReply &lhs, const QXmppResultSetReply &rhs) const
{
    QCOMPARE(lhs.first(), rhs.first());
    QCOMPARE(lhs.last(), rhs.last());
    QCOMPARE(lhs.count(), rhs.count());
    QCOMPARE(lhs.index(), rhs.index());
    QCOMPARE(lhs.isNull(), rhs.isNull());
}

}  // namespace Mam

// ============================================================

namespace Carbon {

void compareMessages(const QXmppMessage &lhs, const QXmppMessage &rhs)
{
    QCOMPARE(lhs.body(), rhs.body());
    QCOMPARE(lhs.from(), rhs.from());
    QCOMPARE(lhs.id(), rhs.id());
    QCOMPARE(lhs.isAttentionRequested(), rhs.isAttentionRequested());
    QCOMPARE(lhs.isMarkable(), rhs.isMarkable());
    QCOMPARE(lhs.isPrivate(), rhs.isPrivate());
    QCOMPARE(lhs.isReceiptRequested(), rhs.isReceiptRequested());
    QCOMPARE(lhs.lang(), rhs.lang());
    QCOMPARE(lhs.to(), rhs.to());
    QCOMPARE(lhs.thread(), rhs.thread());
    QCOMPARE(lhs.stamp(), rhs.stamp());
    QCOMPARE(lhs.type(), rhs.type());
    QCOMPARE(lhs.isCarbonForwarded(), rhs.isCarbonForwarded());
}

class QXmppCarbonTestHelper : public QObject
{
    Q_OBJECT

public:
    Q_SLOT void messageSent(const QXmppMessage &msg)
    {
        m_signalTriggered = true;
        QCOMPARE(m_expectSent, true);

        compareMessages(m_expectedMessage, msg);
    }
    Q_SLOT void messageReceived(const QXmppMessage &msg)
    {
        m_signalTriggered = true;
        QCOMPARE(m_expectSent, false);

        compareMessages(m_expectedMessage, msg);
    }

    QXmppMessage m_expectedMessage;
    bool m_expectSent;
    bool m_signalTriggered;
};

class MessageHandler : public QXmppClientExtension
{
public:
    MessageHandler()
    {
        hooks().add<QXmpp::Messages::Received>([this](QXmpp::Messages::Context &context) {
            received.push_back(context.message());
            return QXmpp::HookResult::Continue;
        });
    }

    std::vector<QXmppMessage> received;
};

class tst_QXmppCarbonManager : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void watchServerSupport();
    Q_SLOT void enableCarbons();
    Q_SLOT void enableCarbonsUnsupported();
    Q_SLOT void enableCarbonsWithoutDiscoveryManager();
    Q_SLOT void enableCarbonsDiscoveryManagerAddedLater();
    Q_SLOT void enableCarbonsOncePerStream();
    Q_SLOT void initTestCase();

    Q_SLOT void testHandleStanza_data();
    Q_SLOT void testHandleStanza();
    Q_SLOT void pipeline();

    QXmppCarbonTestHelper m_helper;
    MessageHandler *m_messageHandler;
    QXmppCarbonManager *m_managerV1;
    QXmppCarbonManagerV2 *m_managerV2;
    QXmppClient client;
    // separate, both managers handle the same stanzas
    QXmppClient clientV1;
};

void tst_QXmppCarbonManager::watchServerSupport()
{
    checkWatchSupport<QXmppCarbonManagerV2>(&QXmppCarbonManagerV2::watchServerSupport, u"capulet.example"_s, u"urn:xmpp:carbons:2"_s);
}

static const auto carbonsEnableRequest = u"<iq id='qx1' type='set'><enable xmlns='urn:xmpp:carbons:2'/></iq>"_s;

void tst_QXmppCarbonManager::enableCarbons()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.example"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *manager = test.addNewExtension<QXmppCarbonManagerV2>();

    // the support is checked first
    test.connectAndAnswerDiscoInfo(u"capulet.example"_s, { u"urn:xmpp:carbons:2"_s });
    auto id = test.expectPacketRandomOrder(QString(carbonsEnableRequest));
    test.inject(u"<iq id='" + id + u"' type='result'/>");
    QVERIFY(manager->enabled().value());

    // on reconnection the known support is used, carbons are enabled without waiting
    test.simulateDisconnected();
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QVERIFY(!manager->enabled().value());

    id = test.expectPacketRandomOrder(QString(carbonsEnableRequest));
    test.inject(u"<iq id='" + id + u"' type='result'/>");
    QVERIFY(manager->enabled().value());
}

void tst_QXmppCarbonManager::enableCarbonsUnsupported()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.example"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *manager = test.addNewExtension<QXmppCarbonManagerV2>();

    test.connectAndAnswerDiscoInfo(u"capulet.example"_s, {});
    test.expectNoPacket();
    QVERIFY(!manager->enabled().value());
}

void tst_QXmppCarbonManager::enableCarbonsWithoutDiscoveryManager()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.example"_s);
    auto *manager = test.addNewExtension<QXmppCarbonManagerV2>();

    // the support cannot be checked, so carbons are enabled anyway
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    test.expect(QString(carbonsEnableRequest));
    test.inject(u"<iq id='qx1' type='result'/>"_s);
    QVERIFY(manager->enabled().value());
}

void tst_QXmppCarbonManager::enableCarbonsDiscoveryManagerAddedLater()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.example"_s);
    auto *manager = test.addNewExtension<QXmppCarbonManagerV2>();
    test.addNewExtension<QXmppDiscoveryManager>();

    test.connectAndAnswerDiscoInfo(u"capulet.example"_s, { u"urn:xmpp:carbons:2"_s });
    auto id = test.expectPacketRandomOrder(QString(carbonsEnableRequest));
    test.inject(u"<iq id='" + id + u"' type='result'/>");
    QVERIFY(manager->enabled().value());
}

void tst_QXmppCarbonManager::enableCarbonsOncePerStream()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.example"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    test.addNewExtension<QXmppCarbonManagerV2>();

    // the support is not known before the next stream
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    auto id = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.simulateDisconnected();
    test.simulateConnected();
    test.expectNoPacket();

    // only the attempt of the new stream enables carbons
    test.inject(u"<iq id='" + id + u"' from='capulet.example' type='result'>"
                                   "<query xmlns='http://jabber.org/protocol/disco#info'><feature var='urn:xmpp:carbons:2'/></query>"
                                   "</iq>");
    test.expectPacketRandomOrder(QString(carbonsEnableRequest));
    test.expectNoPacket();
}

void tst_QXmppCarbonManager::initTestCase()
{
    client.configuration().setJid("romeo@montague.example");
    clientV1.configuration().setJid("romeo@montague.example");
    m_managerV1 = clientV1.addNewExtension<QXmppCarbonManager>();
    m_managerV2 = client.addNewExtension<QXmppCarbonManagerV2>();
    m_messageHandler = client.addNewExtension<MessageHandler>();

    connect(m_managerV1, &QXmppCarbonManager::messageSent,
            &m_helper, &QXmppCarbonTestHelper::messageSent);

    connect(m_managerV1, &QXmppCarbonManager::messageReceived,
            &m_helper, &QXmppCarbonTestHelper::messageReceived);
}

void tst_QXmppCarbonManager::testHandleStanza_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<bool>("accept");
    QTest::addColumn<bool>("sent");
    QTest::addColumn<QByteArray>("forwardedxml");

    QTest::newRow("received1")
        << QByteArray("<message xmlns='jabber:client'"
                      " from='romeo@montague.example'"
                      " to='romeo@montague.example/home'"
                      " type='chat'>"
                      "<received xmlns='urn:xmpp:carbons:2'>"
                      "<forwarded xmlns='urn:xmpp:forward:0'>"
                      "<message xmlns='jabber:client'"
                      " from='juliet@capulet.example/balcony'"
                      " to='romeo@montague.example/garden'"
                      " type='chat'>"
                      "<body>What man art thou that, thus bescreen'd in night, so stumblest on my counsel?</body>"
                      "<thread>0e3141cd80894871a68e6fe6b1ec56fa</thread>"
                      "</message>"
                      "</forwarded>"
                      "</received>"
                      "</message>")
        << true << false
        << QByteArray("<message xmlns='jabber:client'"
                      " from='juliet@capulet.example/balcony'"
                      " to='romeo@montague.example/garden'"
                      " type='chat'>"
                      "<body>What man art thou that, thus bescreen'd in night, so stumblest on my counsel?</body>"
                      "<thread>0e3141cd80894871a68e6fe6b1ec56fa</thread>"
                      "</message>");

    QTest::newRow("sent1")
        << QByteArray("<message xmlns='jabber:client'"
                      " from='romeo@montague.example'"
                      " to='romeo@montague.example/garden'"
                      " type='chat'>"
                      "<sent xmlns='urn:xmpp:carbons:2'>"
                      "<forwarded xmlns='urn:xmpp:forward:0'>"
                      "<message xmlns='jabber:client'"
                      " to='juliet@capulet.example/balcony'"
                      " from='romeo@montague.example/home'"
                      " type='chat'>"
                      "<body>Neither, fair saint, if either thee dislike.</body>"
                      "<thread>0e3141cd80894871a68e6fe6b1ec56fa</thread>"
                      "</message>"
                      "</forwarded>"
                      "</sent>"
                      "</message>")
        << true << true
        << QByteArray("<message xmlns='jabber:client'"
                      " to='juliet@capulet.example/balcony'"
                      " from='romeo@montague.example/home'"
                      " type='chat'>"
                      "<body>Neither, fair saint, if either thee dislike.</body>"
                      "<thread>0e3141cd80894871a68e6fe6b1ec56fa</thread>"
                      "</message>");

    QTest::newRow("received-wrong-from")
        << QByteArray("<message xmlns='jabber:client'"
                      " from='not-romeo@montague.example'"
                      " to='romeo@montague.example/home'"
                      " type='chat'>"
                      "<received xmlns='urn:xmpp:carbons:2'>"
                      "<forwarded xmlns='urn:xmpp:forward:0'>"
                      "<message xmlns='jabber:client'"
                      " from='juliet@capulet.example/balcony'"
                      " to='romeo@montague.example/garden'"
                      " type='chat'>"
                      "<body>What man art thou that, thus bescreen'd in night, so stumblest on my counsel?</body>"
                      "<thread>0e3141cd80894871a68e6fe6b1ec56fa</thread>"
                      "</message>"
                      "</forwarded>"
                      "</received>"
                      "</message>")
        << false << false
        << QByteArray("<message xmlns='jabber:client'"
                      " from='juliet@capulet.example/balcony'"
                      " to='romeo@montague.example/garden'"
                      " type='chat'>"
                      "<body>What man art thou that, thus bescreen'd in night, so stumblest on my counsel?</body>"
                      "<thread>0e3141cd80894871a68e6fe6b1ec56fa</thread>"
                      "</message>");

    QTest::newRow("sent-wrong-from")
        << QByteArray("<message xmlns='jabber:client'"
                      " from='not-romeo@montague.example'"
                      " to='romeo@montague.example/garden'"
                      " type='chat'>"
                      "<sent xmlns='urn:xmpp:carbons:2'>"
                      "<forwarded xmlns='urn:xmpp:forward:0'>"
                      "<message xmlns='jabber:client'"
                      " to='juliet@capulet.example/balcony'"
                      " from='romeo@montague.example/home'"
                      " type='chat'>"
                      "<body>Neither, fair saint, if either thee dislike.</body>"
                      "<thread>0e3141cd80894871a68e6fe6b1ec56fa</thread>"
                      "</message>"
                      "</forwarded>"
                      "</sent>"
                      "</message>")
        << false << true
        << QByteArray("<message xmlns='jabber:client'"
                      " to='juliet@capulet.example/balcony'"
                      " from='romeo@montague.example/home'"
                      " type='chat'>"
                      "<body>Neither, fair saint, if either thee dislike.</body>"
                      "<thread>0e3141cd80894871a68e6fe6b1ec56fa</thread>"
                      "</message>");

    QTest::newRow("forwarded_normal")
        << QByteArray("<message to='mercutio@verona.lit' from='romeo@montague.lit/orchard' type='chat' id='28gs'>"
                      "<body>A most courteous exposition!</body>"
                      "<forwarded xmlns='urn:xmpp:forward:0'>"
                      "<delay xmlns='urn:xmpp:delay' stamp='2010-07-10T23:08:25Z'/>"
                      "<message from='juliet@capulet.lit/orchard'"
                      " id='0202197'"
                      " to='romeo@montague.lit'"
                      " type='chat'"
                      " xmlns='jabber:client'>"
                      "<body>Yet I should kill thee with much cherishing.</body>"
                      "<mood xmlns='http://jabber.org/protocol/mood'>"
                      "<amorous/>"
                      "</mood>"
                      "</message>"
                      "</forwarded>"
                      "</message>")
        << false << false
        << QByteArray();
}

void tst_QXmppCarbonManager::testHandleStanza()
{
    QFETCH(QByteArray, xml);
    QFETCH(bool, accept);
    QFETCH(bool, sent);
    QFETCH(QByteArray, forwardedxml);

    QXmppMessage expectedMessage;
    if (!forwardedxml.isEmpty()) {
        parsePacket(expectedMessage, forwardedxml);
    }
    expectedMessage.setCarbonForwarded(true);

    {
        m_helper.m_expectedMessage = expectedMessage;
        m_helper.m_expectSent = sent;
        m_helper.m_signalTriggered = false;

        bool accepted = TestClient::handleStanza(m_managerV1, xmlToDom(xml));

        QCOMPARE(accepted, accept);
        QCOMPARE(m_helper.m_signalTriggered, accept);
    }
    {
        m_messageHandler->received.clear();

        bool accepted = TestClient::handleStanza(m_managerV2, xmlToDom(xml), {});
        QCOMPARE(accepted, accept);

        if (accept) {
            QCOMPARE(m_messageHandler->received.size(), size_t(1));
            compareMessages(m_messageHandler->received[0], expectedMessage);
        } else {
            QCOMPARE(m_messageHandler->received.size(), size_t(0));
        }
    }
}

void tst_QXmppCarbonManager::pipeline()
{
    using namespace QXmpp::Messages;

    QXmpp::Xml::Registry::registerEncryptedContainer<Mam::MamTestEncrypted>(QXmpp::Xml::Scope::Message);
    auto cleanup = qScopeGuard([] { QXmpp::Xml::Registry::unregisterElement<Mam::MamTestEncrypted>(); });

    TestClient test;
    test.configuration().setJid(u"juliet@capulet.lit/balcony"_s);
    test.addNewExtension<Mam::MamTestE2eeManager>();
    auto *carbons = test.addNewExtension<QXmppCarbonManagerV2>();

    QObject owner;
    QStringList received;
    test.hooks(&owner).add<Received>([&](Context &context) {
        received << QString::number(int(context.origin())) + u' ' + jidString(context.senderJid()) + u' ' + jidString(context.conversationJid()) + u' ' + context.message().body();
        return QXmpp::HookResult::Continue;
    });

    auto carbon = [](const QString &type, const QString &from, const QString &to, const QString &content) {
        return u"<message xmlns='jabber:client' from='juliet@capulet.lit' to='juliet@capulet.lit/balcony' type='chat'><%1 xmlns='urn:xmpp:carbons:2'><forwarded xmlns='urn:xmpp:forward:0'><message xmlns='jabber:client' from='%2' to='%3' type='chat'>%4</message></forwarded></%1></message>"_s.arg(type, from, to, content);
    };
    TestClient::handleStanza(carbons, xmlToDom(carbon(u"received"_s, u"romeo@montague.lit/orchard"_s, u"juliet@capulet.lit/chamber"_s, u"<body>hi</body>"_s)), std::nullopt);
    TestClient::handleStanza(carbons, xmlToDom(carbon(u"sent"_s, u"juliet@capulet.lit/chamber"_s, u"romeo@montague.lit/orchard"_s, u"<body>hello</body>"_s)), std::nullopt);
    // encrypted without body, e.g. a reaction: the fallback body is not the body
    TestClient::handleStanza(carbons, xmlToDom(carbon(u"sent"_s, u"juliet@capulet.lit/chamber"_s, u"romeo@montague.lit/orchard"_s, u"<body>fallback</body><encrypted xmlns='urn:test:mam-e2ee' body=''/>"_s)),
                             std::nullopt);

    QCOMPARE(received, (QStringList {
                           QString::number(int(Origin::CarbonReceived)) + u" romeo@montague.lit romeo@montague.lit hi"_s,
                           QString::number(int(Origin::CarbonSent)) + u" juliet@capulet.lit romeo@montague.lit hello"_s,
                           QString::number(int(Origin::CarbonSent)) + u" juliet@capulet.lit romeo@montague.lit "_s,
                       }));
}

}  // namespace Carbon

// ============================================================

namespace Attention {

class tst_QXmppAttentionManager : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void initTestCase();

    Q_SLOT void testDiscoFeatures();
    Q_SLOT void testReceived_data();
    Q_SLOT void testReceived();
    Q_SLOT void testRateLimiting();
    Q_SLOT void testRateLimitingCleanUp();
    Q_SLOT void testSendRequest();

    void setOwnJid(const QString &jid);
    void addToRoster(const QString &jid);

    QXmppClient client;
    QXmppLogger logger;
    QXmppAttentionManager *manager;
};

void tst_QXmppAttentionManager::initTestCase()
{
    logger.setLoggingType(QXmppLogger::SignalLogging);
    client.setLogger(&logger);

    manager = new QXmppAttentionManager();
    client.addExtension(manager);
}

void tst_QXmppAttentionManager::testDiscoFeatures()
{
    QCOMPARE(addedDiscoveryFeatures<QXmppAttentionManager>(), QStringList { u"urn:xmpp:attention:0"_s });
}

void tst_QXmppAttentionManager::testReceived_data()
{
    QTest::addColumn<QXmppMessage>("msg");
    QTest::addColumn<bool>("accepted");
    QTest::addColumn<bool>("rateLimited");

    auto createMessage = [](const QString &from, bool attention, const QDateTime &stamp = {}) -> QXmppMessage {
        QXmppMessage msg;
        msg.setBody("Moin moin");
        msg.setFrom(from);
        msg.setAttentionRequested(attention);
        msg.setStamp(stamp);
        return msg;
    };

    QTest::newRow("basic")
        << createMessage("other-user@qxmpp.org/Qlient", true)
        << true;
    QTest::newRow("no-attention-requested")
        << createMessage("other-user@qxmpp.org/Qlient", false)
        << false;
    QTest::newRow("with-stamp")
        << createMessage("other-user@qxmpp.org/Qlient", true, QDateTime::currentDateTimeUtc())
        << false;
    QTest::newRow("own-account")
        << createMessage("me@qxmpp.org/Klient", true)
        << false;
    QTest::newRow("trusted")
        << createMessage("other-user@qxmpp.org/Klient", true)
        << true;
}

void tst_QXmppAttentionManager::testReceived()
{
    QFETCH(QXmppMessage, msg);
    QFETCH(bool, accepted);

    QObject context;
    setOwnJid("me@qxmpp.org");
    addToRoster("contact@qxmpp.org");
    bool signalCalled = false;
    bool limitedCalled = false;

    connect(manager, &QXmppAttentionManager::attentionRequested, &context, [&](const QXmppMessage &receivedMsg, bool isTrusted) {
        signalCalled = true;
        QCOMPARE(isTrusted, QXmpp::Private::jidBare(receivedMsg.from()) == u"contact@qxmpp.org");
        QCOMPARE(receivedMsg.body(), msg.body());
    });

    connect(manager, &QXmppAttentionManager::attentionRequestRateLimited, &context, [&](const QXmppMessage &) {
        limitedCalled = true;
    });

    Q_EMIT client.messageReceived(msg);

    QCOMPARE(signalCalled, accepted);
    QVERIFY(!limitedCalled);
}

void tst_QXmppAttentionManager::testRateLimiting()
{
    int count = 1e3;
    int allowed = 3;

    client.removeExtension(manager);
    manager = new QXmppAttentionManager(allowed, QTime(0, 0, 1));
    client.addExtension(manager);

    QObject context;
    setOwnJid("me@qxmpp.org");

    int signalCalled = 0;
    int rateLimitedCalled = 0;

    connect(manager, &QXmppAttentionManager::attentionRequested, &context, [&](const QXmppMessage &, bool) {
        signalCalled++;
    });

    connect(manager, &QXmppAttentionManager::attentionRequestRateLimited, &context, [&](const QXmppMessage &) {
        rateLimitedCalled++;
    });

    QXmppMessage msg;
    msg.setAttentionRequested(true);

    for (int i = 0; i < count; i++) {
        Q_EMIT client.messageReceived(msg);
    }

    QCOMPARE(signalCalled, allowed);
    QCOMPARE(rateLimitedCalled, count - allowed);

    // Wait until the rate limit time frame has passed. The events need to be
    // processed while waiting so that the clean up timer is run reliably, a
    // single processEvents() call after sleeping is not enough on Windows.
    QTest::qWait(1500);

    for (int i = 0; i < count; i++) {
        Q_EMIT client.messageReceived(msg);
    }

    QCOMPARE(signalCalled, allowed * 2);
    QCOMPARE(rateLimitedCalled, (count - allowed) * 2);
}

void tst_QXmppAttentionManager::testRateLimitingCleanUp()
{
    client.removeExtension(manager);
    manager = new QXmppAttentionManager(1, QTime(0, 0, 0, 100));
    client.addExtension(manager);

    QObject context;
    setOwnJid("me@qxmpp.org");

    int signalCalled = 0;
    int rateLimitedCalled = 0;

    connect(manager, &QXmppAttentionManager::attentionRequested, &context, [&](const QXmppMessage &, bool) {
        signalCalled++;
    });

    connect(manager, &QXmppAttentionManager::attentionRequestRateLimited, &context, [&](const QXmppMessage &) {
        rateLimitedCalled++;
    });

    QXmppMessage msg;
    msg.setAttentionRequested(true);

    Q_EMIT client.messageReceived(msg);
    Q_EMIT client.messageReceived(msg);
    QCOMPARE(signalCalled, 1);
    QCOMPARE(rateLimitedCalled, 1);

    // The clean up timer must not fire again once all requests are removed.
    QTest::qWait(500);

    Q_EMIT client.messageReceived(msg);
    Q_EMIT client.messageReceived(msg);
    QCOMPARE(signalCalled, 2);
    QCOMPARE(rateLimitedCalled, 2);
}

void tst_QXmppAttentionManager::testSendRequest()
{
    QObject context;

    bool signalCalled = false;
    connect(&logger, &QXmppLogger::message, &context, [&](QXmppLogger::MessageType type, const QString &message) {
        if (type == QXmppLogger::SentMessage) {
            signalCalled = true;

            QXmppMessage msg;
            parsePacket(msg, message.toUtf8());
            QCOMPARE(msg.type(), QXmppMessage::Chat);
            QCOMPARE(msg.id().size(), 36);
            QCOMPARE(msg.originId().size(), 36);
            QCOMPARE(msg.to(), u"account@qxmpp.org"_s);
            QCOMPARE(msg.body(), u"Hello"_s);
            QVERIFY(msg.isAttentionRequested());
        }
    });

    // the client is offline, so the message can't be sent and no id is returned
    QVERIFY(manager->requestAttention("account@qxmpp.org", "Hello").isEmpty());
    QVERIFY(signalCalled);
}

void tst_QXmppAttentionManager::setOwnJid(const QString &jid)
{
    client.connectToServer(jid, {});
    client.disconnectFromServer();
}

void tst_QXmppAttentionManager::addToRoster(const QString &jid)
{
    auto *rosterManager = client.findExtension<QXmppRosterManager>();

    QXmppRosterIq::Item newItem;
    newItem.setBareJid(jid);
    newItem.setSubscriptionType(QXmppRosterIq::Item::Both);

    QXmppRosterIq iq;
    iq.setFrom("qxmpp.org");
    iq.setType(QXmppIq::Set);
    iq.addItem(newItem);

    TestClient::handleStanza(rosterManager, writePacketToDom(iq));
}

}  // namespace Attention

// ============================================================

namespace MessageReceipt {

class tst_QXmppMessageReceiptManager : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void initTestCase();

    Q_SLOT void testReceipt_data();
    Q_SLOT void testReceipt();
    Q_SLOT void carbonCopies();

    void handleMessageDelivered(const QString &, const QString &)
    {
        m_messageDelivered = true;
    }
    void onLoggerMessage(QXmppLogger::MessageType, const QString &)
    {
        m_receiptSent = true;
    }

    QXmppMessageReceiptManager *m_manager;
    QXmppClient m_client;
    QXmppLogger m_logger;
    bool m_messageDelivered = false;
    bool m_receiptSent = false;
};

void tst_QXmppMessageReceiptManager::initTestCase()
{
    m_manager = new QXmppMessageReceiptManager();

    m_client.addExtension(m_manager);
    m_logger.setLoggingType(QXmppLogger::SignalLogging);
    m_client.setLogger(&m_logger);

    connect(&m_logger, &QXmppLogger::message,
            this, &tst_QXmppMessageReceiptManager::onLoggerMessage);

    connect(m_manager, &QXmppMessageReceiptManager::messageDelivered,
            this, &tst_QXmppMessageReceiptManager::handleMessageDelivered);
}

void tst_QXmppMessageReceiptManager::testReceipt_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<bool>("accept");
    QTest::addColumn<bool>("sent");
    QTest::addColumn<bool>("handled");

    QTest::newRow("correct")
        << QByteArray(
               "<message id=\"bi29sg183b4v\" "
               "to=\"northumberland@shakespeare.lit/westminster\" "
               "from=\"kingrichard@royalty.england.lit/throne\" "
               "type=\"normal\">"
               "<received xmlns=\"urn:xmpp:receipts\" id=\"richard2-4.1.247\"/>"
               "</message>")
        << true
        << false
        << true;
    QTest::newRow("from-to-equal")
        << QByteArray(
               "<message id=\"bi29sg183b4v\" "
               "to=\"kingrichard@royalty.england.lit/westminster\" "
               "from=\"kingrichard@royalty.england.lit/throne\" "
               "type=\"normal\">"
               "<received xmlns=\"urn:xmpp:receipts\" id=\"richard2-4.1.247\"/>"
               "</message>")
        << false
        << false
        << true;
    QTest::newRow("error-request")
        << QByteArray(
               "<message xml:lang=\"en\" "
               "to=\"northumberland@shakespeare.lit/westminster\" "
               "from=\"kingrichard@royalty.england.lit/throne\" "
               "type=\"error\" id=\"bi29sg183b4v\" "
               "> "
               "<archived xmlns=\"urn:xmpp:mam:tmp\" by=\"kingrichard@royalty.england.lit\" id=\"1585254642941569\"/> "
               "<stanza-id xmlns=\"urn:xmpp:sid:0\" by=\"kingrichard@royalty.england.lit\" id=\"1585254642941569\"/> "
               "<delay xmlns=\"urn:xmpp:delay\" stamp=\"2020-03-26T20:30:41.678Z\"/> "
               "<request xmlns=\"urn:xmpp:receipts\"/> "
               "<error code=\"500\" type=\"wait\"> "
               "<resource-constraint xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\"/> "
               "<text xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\" xml:lang=\"en\">"
               "Your contact offline message queue is full. The message has been discarded."
               "</text>"
               "</error>"
               "<body>1</body> "
               "</message>")
        << false
        << false
        << false;
    QTest::newRow("error-receipt")
        << QByteArray(
               "<message xml:lang=\"en\" "
               "to=\"northumberland@shakespeare.lit/westminster\" "
               "from=\"kingrichard@royalty.england.lit/throne\" "
               "type=\"error\" id=\"bi29sg183b4v\" "
               "> "
               "<received xmlns=\"urn:xmpp:receipts\" id=\"richard2-4.1.247\"/>"
               "<error code=\"500\" type=\"wait\"> "
               "<resource-constraint xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\"/> "
               "<text xmlns=\"urn:ietf:params:xml:ns:xmpp-stanzas\" xml:lang=\"en\">"
               "Your contact offline message queue is full. The message has been discarded."
               "</text>"
               "</error>"
               "<body>1</body> "
               "</message>")
        << false
        << false
        << false;
    QTest::newRow("message with receipt request")
        << QByteArray(
               "<message xml:lang=\"en\" "
               "to=\"northumberland@shakespeare.lit/westminster\" "
               "from=\"kingrichard@royalty.england.lit/throne\" "
               "type=\"chat\" id=\"bi29sg183b4v\" "
               "> "
               "<archived xmlns=\"urn:xmpp:mam:tmp\" by=\"kingrichard@royalty.england.lit\" id=\"1585254642941569\"/> "
               "<stanza-id xmlns=\"urn:xmpp:sid:0\" by=\"kingrichard@royalty.england.lit\" id=\"1585254642941569\"/> "
               "<request xmlns=\"urn:xmpp:receipts\"/> "
               "<body>1</body> "
               "</message>")
        << false
        << true
        << false;

    QTest::newRow("group chat message with receipt request")
        << QByteArray(
               "<message to=\"northumberland@shakespeare.lit/westminster\" "
               "from=\"coven@chat.shakespeare.lit/thirdwitch\" "
               "type=\"groupchat\" id=\"bi29sg183b4v\">"
               "<request xmlns=\"urn:xmpp:receipts\"/>"
               "<body>1</body>"
               "</message>")
        << false
        << false
        << false;

    QTest::newRow("message with no receipt request")
        << QByteArray(
               "<message xml:lang=\"en\" "
               "to=\"northumberland@shakespeare.lit/westminster\" "
               "from=\"kingrichard@royalty.england.lit/throne\" "
               "type=\"chat\" id=\"bi29sg183b4v\" "
               "> "
               "<archived xmlns=\"urn:xmpp:mam:tmp\" by=\"kingrichard@royalty.england.lit\" id=\"1585254642941569\"/> "
               "<stanza-id xmlns=\"urn:xmpp:sid:0\" by=\"kingrichard@royalty.england.lit\" id=\"1585254642941569\"/> "
               "<body>1</body> "
               "</message>")
        << false
        << false
        << false;
}

void tst_QXmppMessageReceiptManager::testReceipt()
{
    m_messageDelivered = false;
    m_receiptSent = false;

    QFETCH(QByteArray, xml);
    QFETCH(bool, accept);
    QFETCH(bool, sent);
    QFETCH(bool, handled);

    QXmppMessage msg;
    msg.parse(xmlToDom(xml));

    QCOMPARE(m_manager->handleMessage(QXmpp::Messages::Context(std::move(msg), QXmpp::Messages::Origin::Stream)), handled);
    QCOMPARE(m_messageDelivered, accept);
    QCOMPARE(m_receiptSent, sent);
}

void tst_QXmppMessageReceiptManager::carbonCopies()
{
    TestClient test;
    test.configuration().setJid(u"northumberland@shakespeare.lit/westminster"_s);
    auto *manager = test.addNewExtension<QXmppMessageReceiptManager>();
    QSignalSpy deliveredSpy(manager, &QXmppMessageReceiptManager::messageDelivered);

    // copy of a message with request received by another own client, which confirms it
    QXmppMessage message;
    message.parse(xmlToDom(u"<message to='northumberland@shakespeare.lit/other' from='kingrichard@royalty.england.lit/throne' type='chat' id='m1'>"
                           u"<request xmlns='urn:xmpp:receipts'/><body>1</body></message>"_s));
    message.setCarbonForwarded(true);
    QVERIFY(!manager->handleMessage(QXmpp::Messages::Context(std::move(message), QXmpp::Messages::Origin::CarbonReceived)));
    test.expectNoPacket();

    // copy of a receipt sent by another own client
    QXmppMessage receipt;
    receipt.parse(xmlToDom(u"<message to='kingrichard@royalty.england.lit/throne' from='northumberland@shakespeare.lit/other' type='chat'>"
                           u"<received xmlns='urn:xmpp:receipts' id='m1'/></message>"_s));
    receipt.setCarbonForwarded(true);
    QVERIFY(manager->handleMessage(QXmpp::Messages::Context(std::move(receipt), QXmpp::Messages::Origin::CarbonSent)));
    QCOMPARE(deliveredSpy.size(), 0);
}

}  // namespace MessageReceipt

// ============================================================

namespace Archive {

class tst_QXmppArchiveManager : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void onlyOwnArchive();
};

void tst_QXmppArchiveManager::onlyOwnArchive()
{
    TestClient client;
    client.configuration().setJid(u"juliet@capulet.lit/balcony"_s);
    auto *manager = client.addNewExtension<QXmppArchiveManager>();
    QSignalSpy chatSpy(manager, &QXmppArchiveManager::archiveChatReceived);

    auto chat = [](const QString &from) {
        return u"<iq id='qx1' %1 type='result'>"
               u"<chat xmlns='urn:xmpp:archive' with='romeo@montague.lit' start='2026-01-01T12:00:00Z'>"
               u"<from secs='0'><body>Fake</body></from>"
               u"</chat>"
               u"</iq>"_s.arg(from);
    };

    QVERIFY(!client.handleStanza(chat(u"from='mallory@example.org/res'"_s)));
    QCOMPARE(chatSpy.size(), 0);

    QVERIFY(client.handleStanza(chat({})));
    QVERIFY(client.handleStanza(chat(u"from='juliet@capulet.lit'"_s)));
    QCOMPARE(chatSpy.size(), 2);
}

}  // namespace Archive

// ============================================================

namespace ArchiveIq {

class tst_QXmppArchiveIq : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void testArchiveList_data();
    Q_SLOT void testArchiveList();
    Q_SLOT void testArchiveChat_data();
    Q_SLOT void testArchiveChat();
    Q_SLOT void testArchiveRemove();
    Q_SLOT void testArchiveRetrieve_data();
    Q_SLOT void testArchiveRetrieve();
};

void tst_QXmppArchiveIq::testArchiveList_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<int>("max");

    QTest::newRow("no rsm") << QByteArray(
                                   "<iq id=\"list_1\" type=\"get\">"
                                   "<list xmlns=\"urn:xmpp:archive\" with=\"juliet@capulet.com\""
                                   " start=\"1469-07-21T02:00:00Z\" end=\"1479-07-21T04:00:00Z\"/>"
                                   "</iq>")
                            << -1;

    QTest::newRow("with rsm") << QByteArray(
                                     "<iq id=\"list_1\" type=\"get\">"
                                     "<list xmlns=\"urn:xmpp:archive\" with=\"juliet@capulet.com\""
                                     " start=\"1469-07-21T02:00:00Z\" end=\"1479-07-21T04:00:00Z\">"
                                     "<set xmlns=\"http://jabber.org/protocol/rsm\">"
                                     "<max>30</max>"
                                     "</set>"
                                     "</list>"
                                     "</iq>")
                              << 30;
}

void tst_QXmppArchiveIq::testArchiveList()
{
    QFETCH(QByteArray, xml);
    QFETCH(int, max);

    QXmppArchiveListIq iq;
    parsePacket(iq, xml);
    QCOMPARE(iq.type(), QXmppIq::Get);
    QCOMPARE(iq.id(), u"list_1");
    QCOMPARE(iq.with(), u"juliet@capulet.com");
    QCOMPARE(iq.start(), QDateTime(QDate(1469, 7, 21), QTime(2, 0, 0), TimeZoneUTC));
    QCOMPARE(iq.end(), QDateTime(QDate(1479, 7, 21), QTime(4, 0, 0), TimeZoneUTC));
    QCOMPARE(iq.resultSetQuery().max(), max);
    serializePacket(iq, xml);
}

void tst_QXmppArchiveIq::testArchiveChat_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<int>("count");

    QTest::newRow("no rsm") << QByteArray(
                                   "<iq id=\"chat_1\" type=\"result\">"
                                   "<chat xmlns=\"urn:xmpp:archive\""
                                   " with=\"juliet@capulet.com\""
                                   " start=\"1469-07-21T02:56:15Z\""
                                   " subject=\"She speaks!\""
                                   " version=\"4\""
                                   ">"
                                   "<from secs=\"0\"><body>Art thou not Romeo, and a Montague?</body></from>"
                                   "<to secs=\"11\"><body>Neither, fair saint, if either thee dislike.</body></to>"
                                   "<from secs=\"7\"><body>How cam&apos;st thou hither, tell me, and wherefore?</body></from>"
                                   "</chat>"
                                   "</iq>")
                            << -1;

    QTest::newRow("with rsm") << QByteArray(
                                     "<iq id=\"chat_1\" type=\"result\">"
                                     "<chat xmlns=\"urn:xmpp:archive\""
                                     " with=\"juliet@capulet.com\""
                                     " start=\"1469-07-21T02:56:15Z\""
                                     " subject=\"She speaks!\""
                                     " version=\"4\""
                                     ">"
                                     "<from secs=\"0\"><body>Art thou not Romeo, and a Montague?</body></from>"
                                     "<to secs=\"11\"><body>Neither, fair saint, if either thee dislike.</body></to>"
                                     "<from secs=\"7\"><body>How cam&apos;st thou hither, tell me, and wherefore?</body></from>"
                                     "<set xmlns=\"http://jabber.org/protocol/rsm\">"
                                     "<count>3</count>"
                                     "</set>"
                                     "</chat>"
                                     "</iq>")
                              << 3;
}

void tst_QXmppArchiveIq::testArchiveChat()
{
    QFETCH(QByteArray, xml);
    QFETCH(int, count);

    QXmppArchiveChatIq iq;
    parsePacket(iq, xml);
    QCOMPARE(iq.type(), QXmppIq::Result);
    QCOMPARE(iq.id(), QLatin1String("chat_1"));
    QCOMPARE(iq.chat().with(), QLatin1String("juliet@capulet.com"));
    QCOMPARE(iq.chat().messages().size(), 3);
    QCOMPARE(iq.chat().messages()[0].isReceived(), true);
    QCOMPARE(iq.chat().messages()[0].body(), QLatin1String("Art thou not Romeo, and a Montague?"));
    QCOMPARE(iq.chat().messages()[0].date(), QDateTime(QDate(1469, 7, 21), QTime(2, 56, 15), TimeZoneUTC));
    QCOMPARE(iq.chat().messages()[1].isReceived(), false);
    QCOMPARE(iq.chat().messages()[1].date(), QDateTime(QDate(1469, 7, 21), QTime(2, 56, 26), TimeZoneUTC));
    QCOMPARE(iq.chat().messages()[1].body(), QLatin1String("Neither, fair saint, if either thee dislike."));
    QCOMPARE(iq.chat().messages()[2].isReceived(), true);
    QCOMPARE(iq.chat().messages()[2].date(), QDateTime(QDate(1469, 7, 21), QTime(2, 56, 33), TimeZoneUTC));
    QCOMPARE(iq.chat().messages()[2].body(), QLatin1String("How cam'st thou hither, tell me, and wherefore?"));
    QCOMPARE(iq.resultSetReply().count(), count);
    serializePacket(iq, xml);
}

void tst_QXmppArchiveIq::testArchiveRemove()
{
    const QByteArray xml(
        "<iq id=\"remove_1\" type=\"set\">"
        "<remove xmlns=\"urn:xmpp:archive\" with=\"juliet@capulet.com\""
        " start=\"1469-07-21T02:00:00Z\" end=\"1479-07-21T04:00:00Z\"/>"
        "</iq>");

    QXmppArchiveRemoveIq iq;
    parsePacket(iq, xml);
    QCOMPARE(iq.type(), QXmppIq::Set);
    QCOMPARE(iq.id(), QLatin1String("remove_1"));
    QCOMPARE(iq.with(), QLatin1String("juliet@capulet.com"));
    QCOMPARE(iq.start(), QDateTime(QDate(1469, 7, 21), QTime(2, 0, 0), TimeZoneUTC));
    QCOMPARE(iq.end(), QDateTime(QDate(1479, 7, 21), QTime(4, 0, 0), TimeZoneUTC));
    serializePacket(iq, xml);
}

void tst_QXmppArchiveIq::testArchiveRetrieve_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<int>("max");

    QTest::newRow("no rsm") << QByteArray(
                                   "<iq id=\"retrieve_1\" type=\"get\">"
                                   "<retrieve xmlns=\"urn:xmpp:archive\" with=\"juliet@capulet.com\""
                                   " start=\"1469-07-21T02:00:00Z\"/>"
                                   "</iq>")
                            << -1;

    QTest::newRow("with rsm") << QByteArray(
                                     "<iq id=\"retrieve_1\" type=\"get\">"
                                     "<retrieve xmlns=\"urn:xmpp:archive\" with=\"juliet@capulet.com\""
                                     " start=\"1469-07-21T02:00:00Z\">"
                                     "<set xmlns=\"http://jabber.org/protocol/rsm\">"
                                     "<max>30</max>"
                                     "</set>"
                                     "</retrieve>"
                                     "</iq>")
                              << 30;
}

void tst_QXmppArchiveIq::testArchiveRetrieve()
{
    QFETCH(QByteArray, xml);
    QFETCH(int, max);

    QXmppArchiveRetrieveIq iq;
    parsePacket(iq, xml);
    QCOMPARE(iq.type(), QXmppIq::Get);
    QCOMPARE(iq.id(), QLatin1String("retrieve_1"));
    QCOMPARE(iq.with(), QLatin1String("juliet@capulet.com"));
    QCOMPARE(iq.start(), QDateTime(QDate(1469, 7, 21), QTime(2, 0, 0), TimeZoneUTC));
    QCOMPARE(iq.resultSetQuery().max(), max);
    serializePacket(iq, xml);
}

}  // namespace ArchiveIq

QXMPP_TEST_MAIN(Mam::tst_QXmppMamManager, Carbon::tst_QXmppCarbonManager, Attention::tst_QXmppAttentionManager, MessageReceipt::tst_QXmppMessageReceiptManager, Archive::tst_QXmppArchiveManager, ArchiveIq::tst_QXmppArchiveIq)

#include "ManagersMessages.moc"
