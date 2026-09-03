// SPDX-FileCopyrightText: 2012 Jeremy Lainé <jeremy.laine@m4x.org>
// SPDX-FileCopyrightText: 2023 Melvin Keskin <melvo@olomono.de>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppConfiguration.h"
#include "QXmppConstants_p.h"
#include "QXmppSasl2UserAgent.h"
#include "QXmppSaslManager_p.h"
#include "QXmppSasl_p.h"
#include "QXmppUtils_p.h"

#include "XmppSocket.h"
#include "util.h"

#include <QObject>

using namespace QXmpp::Private;

#define PARSE_SPEC(Type, VarName, Xml)                              \
    std::optional<Type> _opt_##VarName;                             \
    try {                                                           \
        _opt_##VarName = XmlSpecParser::parse<Type>(xmlToDom(Xml)); \
    } catch (ParsingError e) {                                      \
        QFAIL(e.what());                                            \
    }                                                               \
    QVERIFY(_opt_##VarName);                                        \
    Type VarName = std::move(*_opt_##VarName);

// std::array helper
template<class T, std::size_t N, std::size_t... I>
constexpr std::array<std::remove_cv_t<T>, N>
to_array_impl(T (&&a)[N], std::index_sequence<I...>)
{
    return { { std::move(a[I])... } };
}

template<class T, std::size_t N>
constexpr std::array<std::remove_cv_t<T>, N> to_array(T (&&a)[N])
{
    return to_array_impl(std::move(a), std::make_index_sequence<N> {});
}

struct TestSocket : SendDataInterface {
    std::vector<QByteArray> sent;
    bool sendData(const QByteArray &data)
    {
        sent.push_back(data);
        return true;
    }
};

struct SaslManagerTest {
    std::unique_ptr<QXmppLoggable> loggable = std::make_unique<QXmppLoggable>();
    TestSocket socket;
    SaslManager manager = SaslManager { &socket };
};

struct Sasl2ManagerTest {
    std::unique_ptr<QXmppLoggable> loggable = std::make_unique<QXmppLoggable>();
    TestSocket socket;
    Sasl2Manager manager = Sasl2Manager { &socket };
};

class tst_QXmppSasl : public QObject
{
    Q_OBJECT

private:
    // SASL 1 parsing
    Q_SLOT void testParsing();
    Q_SLOT void testAuth_data();
    Q_SLOT void testAuth();
    Q_SLOT void testChallenge_data();
    Q_SLOT void testChallenge();
    Q_SLOT void testFailure();
    Q_SLOT void testResponse_data();
    Q_SLOT void testResponse();
    Q_SLOT void testSuccess();

    // SASL 2 parsing
    Q_SLOT void sasl2StreamFeature();
    Q_SLOT void sasl2UserAgent();
    Q_SLOT void sasl2Authenticate();
    Q_SLOT void sasl2Challenge();
    Q_SLOT void sasl2Response();
    Q_SLOT void sasl2Success();
    Q_SLOT void sasl2Failure();
    Q_SLOT void sasl2ContinueElement();
    Q_SLOT void sasl2Abort();

    Q_SLOT void bind2Feature_data();
    Q_SLOT void bind2Feature();
    Q_SLOT void bind2Request();

    Q_SLOT void htAlgorithmParsing();

    // client
    Q_SLOT void testClientAvailableMechanisms();
    Q_SLOT void testClientBadMechanism();
    Q_SLOT void testClientAnonymous();
    Q_SLOT void testClientDigestMd5();
    Q_SLOT void testClientDigestMd5_data();
    Q_SLOT void testDigestMd5ParseMessage();
    Q_SLOT void testClientFacebook();
    Q_SLOT void testClientGoogle();
    Q_SLOT void testClientPlain();
    Q_SLOT void testClientScramSha1();
    Q_SLOT void testClientScramSha1_bad();
    Q_SLOT void testClientScramSha256();
    Q_SLOT void testClientWindowsLive();
    Q_SLOT void clientHtSha256();

    // server
    Q_SLOT void testServerBadMechanism();
    Q_SLOT void testServerAnonymous();
    Q_SLOT void testServerDigestMd5();
    Q_SLOT void testServerPlain();
    Q_SLOT void testServerPlainChallenge();

    // SASL 1 client manager
    Q_SLOT void saslManagerNoMechanisms();

    // SASL 2 client manager
    Q_SLOT void saslManagerScramServerSignature_data();
    Q_SLOT void saslManagerScramServerSignature();
    Q_SLOT void sasl2ManagerScramServerSignature();
    Q_SLOT void saslManagerPlainOnlyEncrypted();
    Q_SLOT void sasl2ManagerPlain();
    Q_SLOT void sasl2ManagerFailure();
    Q_SLOT void sasl2ManagerUnsupportedTasks();

    // SASL 2 + FAST
    Q_SLOT void sasl2Fast();
    Q_SLOT void sasl2FastTokenRejected();
    Q_SLOT void sasl2FastTokenRejectedNoPassword();
};

void tst_QXmppSasl::testParsing()
{
    // empty
    QMap<QByteArray, QByteArray> empty = QXmppSaslDigestMd5::parseMessage(QByteArray());
    QCOMPARE(empty.size(), 0);
    QCOMPARE(QXmppSaslDigestMd5::serializeMessage(empty), QByteArray());

    // non-empty
    const QByteArray bytes("number=12345,quoted_plain=\"quoted string\",quoted_quote=\"quoted\\\\slash\\\"quote\",string=string");

    QMap<QByteArray, QByteArray> map = QXmppSaslDigestMd5::parseMessage(bytes);
    QCOMPARE(map.size(), 4);
    QCOMPARE(map["number"], QByteArray("12345"));
    QCOMPARE(map["quoted_plain"], QByteArray("quoted string"));
    QCOMPARE(map["quoted_quote"], QByteArray("quoted\\slash\"quote"));
    QCOMPARE(map["string"], QByteArray("string"));
    QCOMPARE(QXmppSaslDigestMd5::serializeMessage(map), bytes);
}

void tst_QXmppSasl::testAuth_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<QString>("mechanism");
    QTest::addColumn<QByteArray>("value");

    QTest::newRow("plain")
        << QByteArray("<auth xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\" mechanism=\"PLAIN\">AGZvbwBiYXI=</auth>")
        << "PLAIN" << QByteArray("\0foo\0bar", 8);

    QTest::newRow("digest-md5")
        << QByteArray("<auth xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\" mechanism=\"DIGEST-MD5\"/>")
        << "DIGEST-MD5" << QByteArray();
}

void tst_QXmppSasl::testAuth()
{
    QFETCH(QByteArray, xml);
    QFETCH(QString, mechanism);
    QFETCH(QByteArray, value);

    PARSE_SPEC(Sasl::Auth, auth, xml)
    QCOMPARE(auth.mechanism, mechanism);
    QCOMPARE(auth.value, value);
    serializePacket(auth, xml);
}

void tst_QXmppSasl::testChallenge_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<QByteArray>("value");

    QTest::newRow("empty")
        << QByteArray("<challenge xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\"/>")
        << QByteArray();

    QTest::newRow("value")
        << QByteArray("<challenge xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\">AGZvbwBiYXI=</challenge>")
        << QByteArray("\0foo\0bar", 8);
}

void tst_QXmppSasl::testChallenge()
{
    QFETCH(QByteArray, xml);
    QFETCH(QByteArray, value);

    PARSE_SPEC(Sasl::Challenge, challenge, xml)
    QCOMPARE(challenge.value, value);
    serializePacket(challenge, xml);
}

void tst_QXmppSasl::testFailure()
{
    // no condition
    const QByteArray xml = "<failure xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\"/>";
    PARSE_SPEC(Sasl::Failure, failure, xml)
    QVERIFY(!failure.condition.has_value());
    QVERIFY(failure.text.isEmpty());
    serializePacket(failure, xml);

    // not authorized
    const QByteArray xml2 = "<failure xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\"><not-authorized/></failure>";
    PARSE_SPEC(Sasl::Failure, failure2, xml2)
    QCOMPARE(failure2.condition, Sasl::ErrorCondition::NotAuthorized);
    serializePacket(failure2, xml2);

    // email verification required
    const QByteArray xml3 = "<failure xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\">"
                            "<account-disabled/>"
                            "<text>Your account has not been activated yet. Please check your email inbox for an activation link</text>"
                            "</failure>";

    PARSE_SPEC(Sasl::Failure, failure3, xml3)
    QCOMPARE(failure3.condition, Sasl::ErrorCondition::AccountDisabled);
    QCOMPARE(failure3.text, "Your account has not been activated yet. Please check your email inbox for an activation link");
    serializePacket(failure3, xml3);
}

void tst_QXmppSasl::testResponse_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<QByteArray>("value");

    QTest::newRow("empty")
        << QByteArray("<response xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\"/>")
        << QByteArray();

    QTest::newRow("value")
        << QByteArray("<response xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\">AGZvbwBiYXI=</response>")
        << QByteArray("\0foo\0bar", 8);
}

void tst_QXmppSasl::testResponse()
{
    QFETCH(QByteArray, xml);
    QFETCH(QByteArray, value);

    PARSE_SPEC(Sasl::Response, response, xml)
    QCOMPARE(response.value, value);
    serializePacket(response, xml);
}

void tst_QXmppSasl::testSuccess()
{
    const QByteArray xml = "<success xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\"/>";
    PARSE_SPEC(Sasl::Success, success, xml)
    QVERIFY(!success.additionalData);
    serializePacket(success, xml);

    // additional data of zero length
    const QByteArray xmlEmpty = "<success xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\">=</success>";
    PARSE_SPEC(Sasl::Success, successEmpty, xmlEmpty)
    QCOMPARE(successEmpty.additionalData, QByteArray());
    QVERIFY(successEmpty.additionalData.has_value());
    serializePacket(successEmpty, xmlEmpty);

    const QByteArray xmlData = "<success xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\">dj1tc1ZIcy9CeklPSERxWGVWSDdFbW1EdTlpZDg9</success>";
    PARSE_SPEC(Sasl::Success, successData, xmlData)
    QCOMPARE(successData.additionalData, QByteArrayLiteral("v=msVHs/BzIOHDqXeVH7EmmDu9id8="));
    serializePacket(successData, xmlData);
}

void tst_QXmppSasl::sasl2StreamFeature()
{
    auto xml =
        "<authentication xmlns='urn:xmpp:sasl:2'>"
        "<mechanism>SCRAM-SHA-1</mechanism>"
        "<mechanism>SCRAM-SHA-1-PLUS</mechanism>"
        "<inline>"
        "<bind xmlns='urn:xmpp:bind:0'>"
        "<inline>"
        "<feature var='urn:xmpp:carbons:2'/>"
        "<feature var='urn:xmpp:csi:0'/>"
        "<feature var='urn:xmpp:sm:3'/>"
        "</inline>"
        "</bind>"
        "<sm xmlns='urn:xmpp:sm:3'/>"
        "</inline>"
        "</authentication>";

    PARSE_SPEC(Sasl2::StreamFeature, feature, xml)
    QCOMPARE(feature.mechanisms.size(), 2);
    QCOMPARE(feature.mechanisms, (QList<QString> { "SCRAM-SHA-1", "SCRAM-SHA-1-PLUS" }));
    QCOMPARE(feature.streamResumptionAvailable, true);
    QVERIFY(feature.bind2Feature.has_value());
    QCOMPARE(feature.bind2Feature->features, (std::vector<QString> { "urn:xmpp:carbons:2", "urn:xmpp:csi:0", "urn:xmpp:sm:3" }));
    serializePacket(feature, xml);
}

void tst_QXmppSasl::sasl2UserAgent()
{
    auto xml =
        "<user-agent xmlns='urn:xmpp:sasl:2' id='d4565fa7-4d72-4749-b3d3-740edbf87770'>"
        "<software>AwesomeXMPP</software>"
        "<device>Kiva&apos;s Phone</device>"
        "</user-agent>";

    PARSE_SPEC(Sasl2::UserAgent, userAgent, xml)
    QCOMPARE(userAgent.id, QUuid::fromString(u"d4565fa7-4d72-4749-b3d3-740edbf87770"_s));
    QVERIFY(!userAgent.id.isNull());
    QCOMPARE(userAgent.software, "AwesomeXMPP");
    QCOMPARE(userAgent.device, "Kiva's Phone");

    serializePacket(userAgent, xml);
}

void tst_QXmppSasl::sasl2Authenticate()
{
    auto xml =
        "<authenticate xmlns='urn:xmpp:sasl:2' mechanism='SCRAM-SHA-1-PLUS'>"
        "<initial-response>cD10bHMtZXhwb3J0ZXIsLG49dXNlcixyPTEyQzRDRDVDLUUzOEUtNEE5OC04RjZELTE1QzM4RjUxQ0NDNg==</initial-response>"
        "<user-agent id='d4565fa7-4d72-4749-b3d3-740edbf87770'>"
        "<software>AwesomeXMPP</software>"
        "<device>Kiva&apos;s Phone</device>"
        "</user-agent>"
        "<bind xmlns='urn:xmpp:bind:0'>"
        "<tag>AwesomeXMPP</tag>"
        "</bind>"
        "</authenticate>";

    PARSE_SPEC(Sasl2::Authenticate, auth, xml)
    QCOMPARE(auth.mechanism, "SCRAM-SHA-1-PLUS");
    QCOMPARE(auth.initialResponse, "p=tls-exporter,,n=user,r=12C4CD5C-E38E-4A98-8F6D-15C38F51CCC6");
    QVERIFY(auth.userAgent);
    QCOMPARE(auth.userAgent->id, QUuid::fromString(u"d4565fa7-4d72-4749-b3d3-740edbf87770"_s));
    QCOMPARE(auth.userAgent->software, "AwesomeXMPP");
    QCOMPARE(auth.userAgent->device, "Kiva's Phone");
    QVERIFY(auth.bindRequest);
    QCOMPARE(auth.bindRequest->tag, "AwesomeXMPP");
    serializePacket(auth, xml);
}

void tst_QXmppSasl::sasl2Challenge()
{
    auto xml =
        "<challenge xmlns='urn:xmpp:sasl:2'>"
        "cj0xMkM0Q0Q1Qy1FMzhFLTRBOTgtOEY2RC0xNUMzOEY1MUNDQzZhMDkxMTdhNi1hYzUwLTRmMmYtOTNmMS05Mzc5OWMyYmRkZjYscz1RU1hDUitRNnNlazhiZjkyLGk9NDA5Ng=="
        "</challenge>";

    PARSE_SPEC(Sasl2::Challenge, challenge, xml)
    QCOMPARE(challenge.data, "r=12C4CD5C-E38E-4A98-8F6D-15C38F51CCC6a09117a6-ac50-4f2f-93f1-93799c2bddf6,s=QSXCR+Q6sek8bf92,i=4096");
    serializePacket(challenge, xml);
}

void tst_QXmppSasl::sasl2Response()
{
    auto xml =
        "<response xmlns='urn:xmpp:sasl:2'>"
        "Yz1jRDEwYkhNdFpYaHdiM0owWlhJc0xNY29Rdk9kQkRlUGQ0T3N3bG1BV1YzZGcxYTFXaDF0WVBUQndWaWQxMFZVLHI9MTJDNENENUMtRTM4RS00QTk4LThGNkQtMTVDMzhGNTFDQ0M2YTA5MTE3YTYtYWM1MC00ZjJmLTkzZjEtOTM3OTljMmJkZGY2LHA9VUFwbzd4bzZQYTlKK1ZhZWpmei9kRzdCb21VPQ=="
        "</response>";

    PARSE_SPEC(Sasl2::Response, response, xml)
    QCOMPARE(response.data, "c=cD10bHMtZXhwb3J0ZXIsLMcoQvOdBDePd4OswlmAWV3dg1a1Wh1tYPTBwVid10VU,r=12C4CD5C-E38E-4A98-8F6D-15C38F51CCC6a09117a6-ac50-4f2f-93f1-93799c2bddf6,p=UApo7xo6Pa9J+Vaejfz/dG7BomU=");
    serializePacket(response, xml);
}

void tst_QXmppSasl::sasl2Success()
{
    auto xml =
        "<success xmlns='urn:xmpp:sasl:2'>"
        "<additional-data>"
        "dj1tc1ZIcy9CeklPSERxWGVWSDdFbW1EdTlpZDg9"
        "</additional-data>"
        "<authorization-identifier>user@example.org/abc</authorization-identifier>"
        "<bound xmlns='urn:xmpp:bind:0'/>"
        "</success>";

    PARSE_SPEC(Sasl2::Success, success, xml)
    QCOMPARE(success.additionalData, "v=msVHs/BzIOHDqXeVH7EmmDu9id8=");
    QCOMPARE(success.authorizationIdentifier, "user@example.org/abc");
    QVERIFY(success.bound);
    serializePacket(success, xml);
}

void tst_QXmppSasl::sasl2Failure()
{
    auto xml =
        "<failure xmlns='urn:xmpp:sasl:2'>"
        "<aborted xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>"
        "<text>This is a terrible example.</text>"
        "</failure>";

    PARSE_SPEC(Sasl2::Failure, failure, xml)
    QCOMPARE(failure.condition, Sasl::ErrorCondition::Aborted);
    QCOMPARE(failure.text, "This is a terrible example.");
    serializePacket(failure, xml);
}

void tst_QXmppSasl::sasl2ContinueElement()
{
    auto xml =
        "<continue xmlns='urn:xmpp:sasl:2'>"
        "<additional-data>"
        "SSdtIGJvcmVkIG5vdy4="
        "</additional-data>"
        "<tasks>"
        "<task>HOTP-EXAMPLE</task>"
        "<task>TOTP-EXAMPLE</task>"
        "</tasks>"
        "<text>This account requires 2FA</text>"
        "</continue>";

    PARSE_SPEC(Sasl2::Continue, cont, xml)
    QCOMPARE(cont.additionalData, "I'm bored now.");
    QCOMPARE(cont.tasks, (std::vector<QString> { "HOTP-EXAMPLE", "TOTP-EXAMPLE" }));
    QCOMPARE(cont.text, "This account requires 2FA");
    serializePacket(cont, xml);
}

void tst_QXmppSasl::sasl2Abort()
{
    auto xml = "<abort xmlns='urn:xmpp:sasl:2'><text>I changed my mind.</text></abort>";

    PARSE_SPEC(Sasl2::Abort, abort, xml)
    QCOMPARE(abort.text, "I changed my mind.");
    serializePacket(abort, xml);
}

void tst_QXmppSasl::bind2Feature_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<std::vector<QString>>("features");

    QTest::newRow("empty")
        << QByteArray("<bind xmlns='urn:xmpp:bind:0'/>")
        << std::vector<QString> {};

    QTest::newRow("inline features")
        << QByteArray("<bind xmlns='urn:xmpp:bind:0'>"
                      "<inline>"
                      "<feature var='urn:xmpp:carbons:2'/>"
                      "<feature var='urn:xmpp:csi:0'/>"
                      "<feature var='urn:xmpp:sm:3'/>"
                      "</inline>"
                      "</bind>")
        << std::vector { u"urn:xmpp:carbons:2"_s, u"urn:xmpp:csi:0"_s, u"urn:xmpp:sm:3"_s };
}

void tst_QXmppSasl::bind2Feature()
{
    QFETCH(QByteArray, xml);
    QFETCH(std::vector<QString>, features);

    PARSE_SPEC(Bind2Feature, feature, xml)
    QCOMPARE(feature.features, features);
    serializePacket(feature, xml);
}

void tst_QXmppSasl::bind2Request()
{
    auto xml =
        "<bind xmlns='urn:xmpp:bind:0'>"
        "<tag>AwesomeXMPP</tag>"
        "</bind>";

    PARSE_SPEC(Bind2Request, bind, xml)
    QCOMPARE(bind.tag, u"AwesomeXMPP");
}

void tst_QXmppSasl::htAlgorithmParsing()
{
    constexpr auto testValues = to_array<std::tuple<QStringView, SaslHtMechanism>>({
        { u"HT-SHA-256-ENDP", { IanaHashAlgorithm::Sha256, SaslHtMechanism::TlsServerEndpoint } },
        { u"HT-SHA-256-EXPR", { IanaHashAlgorithm::Sha256, SaslHtMechanism::TlsExporter } },
        { u"HT-SHA-256-UNIQ", { IanaHashAlgorithm::Sha256, SaslHtMechanism::TlsUnique } },
        { u"HT-SHA-256-NONE", { IanaHashAlgorithm::Sha256, SaslHtMechanism::None } },
        { u"HT-SHA3-256-ENDP", { IanaHashAlgorithm::Sha3_256, SaslHtMechanism::TlsServerEndpoint } },
        { u"HT-SHA3-512-EXPR", { IanaHashAlgorithm::Sha3_512, SaslHtMechanism::TlsExporter } },
        { u"HT-SHA-512-UNIQ", { IanaHashAlgorithm::Sha512, SaslHtMechanism::TlsUnique } },
        { u"HT-BLAKE2B-256-NONE", { IanaHashAlgorithm::Blake2b_256, SaslHtMechanism::None } },
    });

    for (const auto &[string, htAlg] : testValues) {
        QCOMPARE(htAlg.toString(), string);
        QCOMPARE(unwrap(SaslHtMechanism::fromString(string)), htAlg);
    }
}

void tst_QXmppSasl::testClientAvailableMechanisms()
{
    QObject context;
    const QStringList expectedMechanisms = {
        "SCRAM-SHA3-512",
        "SCRAM-SHA-512",
        "SCRAM-SHA-256",
        "SCRAM-SHA-1",
        "DIGEST-MD5",
        "PLAIN",
        "ANONYMOUS",
        "X-FACEBOOK-PLATFORM",
        "X-MESSENGER-OAUTH2",
        "X-OAUTH2"
    };

    for (const auto &mechanism : expectedMechanisms) {
        auto parsed = SaslMechanism::fromString(mechanism);
        if (!parsed) {
            qDebug() << "Parsing algorithm failed:" << mechanism;
            QFAIL("Parsing algorithm failed");
        }
        QVERIFY(QXmppSaslClient::create(*parsed, &context) != nullptr);
    }
}

void tst_QXmppSasl::testClientBadMechanism()
{
    QVERIFY(!QXmppSaslClient::create("BAD-MECH"));
}

void tst_QXmppSasl::testClientAnonymous()
{
    auto client = QXmppSaslClient::create("ANONYMOUS");
    QVERIFY(client);
    QCOMPARE(client->mechanism().toString(), u"ANONYMOUS");

    // initial step returns nothing
    QCOMPARE(client->respond(QByteArray()), QByteArray());

    // any further step is an error
    QVERIFY(!client->respond(QByteArray()));
}

void tst_QXmppSasl::testClientDigestMd5_data()
{
    QTest::addColumn<QByteArray>("qop");
    QTest::newRow("qop-none") << QByteArray();
    QTest::newRow("qop-auth") << QByteArray(",qop=\"auth\"");
    QTest::newRow("qop-multi") << QByteArray(",qop=\"auth,auth-int\"");
}

void tst_QXmppSasl::testDigestMd5ParseMessage()
{
    auto result = QXmppSaslDigestMd5::parseMessage("charset=utf-8,digest-uri=\"xmpp/0.0.0.0\",nc=00000001,qop=auth,realm=0.0.0.0,response=9c3ee0a919d714c9d72853ff51c0a4f3,username=");
    QCOMPARE(result["username"], QByteArray());

    result = QXmppSaslDigestMd5::parseMessage("nc=00000001,username=,qop=auth,realm=0.0.0.0,response=9c3ee0a919d714c9d72853ff51c0a4f3");
    QCOMPARE(result["username"], QByteArray());
}

void tst_QXmppSasl::testClientDigestMd5()
{
    QFETCH(QByteArray, qop);

    QXmppSaslDigestMd5::setNonce("AMzVG8Oibf+sVUCPPlWLR8lZQvbbJtJB9vJd+u3c6dw=");

    auto client = QXmppSaslClient::create("DIGEST-MD5");
    QVERIFY(client);
    QCOMPARE(client->mechanism().toString(), "DIGEST-MD5");

    client->setUsername("qxmpp1");
    client->setCredentials(Credentials { .password = "qxmpp123" });
    client->setHost("jabber.ru");
    client->setServiceType("xmpp");

    // initial step returns nothing
    QCOMPARE(client->respond(QByteArray()), QByteArray());

    QCOMPARE(client->respond(QByteArray("nonce=\"2530347127\"") + qop + QByteArray("charset=utf-8,algorithm=md5-sess")),
             QByteArray("charset=utf-8,cnonce=\"AMzVG8Oibf+sVUCPPlWLR8lZQvbbJtJB9vJd+u3c6dw=\",digest-uri=\"xmpp/jabber.ru\",nc=00000001,nonce=2530347127,qop=auth,response=a61fbf4320577d74038b71a8546bc7ae,username=qxmpp1"));

    QCOMPARE(client->respond(QByteArray("rspauth=d92bf7f4331700c24799cbab364a14b7")), QByteArray());

    // any further step is an error
    QVERIFY(!client->respond(QByteArray()));
}

void tst_QXmppSasl::testClientFacebook()
{
    auto client = QXmppSaslClient::create("X-FACEBOOK-PLATFORM");
    QVERIFY(client);
    QCOMPARE(client->mechanism().toString(), u"X-FACEBOOK-PLATFORM");

    client->setCredentials(Credentials {
        .facebookAccessToken = "abcdefghijlkmno",
        .facebookAppId = "123456789012345",
    });

    // initial step returns nothing
    QCOMPARE(client->respond(QByteArray()), QByteArray());

    // challenge response
    QCOMPARE(client->respond(QByteArray("version=1&method=auth.xmpp_login&nonce=AA4EFEE16F2AB64B131EEFFE6EACDDB8")),
             QByteArray("access_token=abcdefghijlkmno&api_key=123456789012345&call_id&method=auth.xmpp_login&nonce=AA4EFEE16F2AB64B131EEFFE6EACDDB8&v=1.0"));

    // any further step is an error
    QVERIFY(!client->respond(QByteArray()));
}

void tst_QXmppSasl::testClientGoogle()
{
    auto client = QXmppSaslClient::create("X-OAUTH2");
    QVERIFY(client);
    QCOMPARE(client->mechanism().toString(), u"X-OAUTH2");

    client->setUsername("foo");
    client->setCredentials(Credentials { .googleAccessToken = "bar" });

    // initial step returns data
    QCOMPARE(client->respond(QByteArray()), QByteArray("\0foo\0bar", 8));

    // any further step is an error
    QVERIFY(!client->respond(QByteArray()));
}

void tst_QXmppSasl::testClientPlain()
{
    auto client = QXmppSaslClient::create("PLAIN");
    QVERIFY(client);
    QCOMPARE(client->mechanism().toString(), u"PLAIN");

    client->setUsername("foo");
    client->setCredentials(Credentials { .password = "bar" });

    // initial step returns data
    QCOMPARE(client->respond(QByteArray()), QByteArray("\0foo\0bar", 8));

    // any further step is an error
    QVERIFY(!client->respond(QByteArray()));
}

void tst_QXmppSasl::testClientScramSha1()
{
    QXmppSaslDigestMd5::setNonce("fyko+d2lbbFgONRv9qkxdawL");

    auto client = QXmppSaslClient::create("SCRAM-SHA-1");
    QCOMPARE(client->mechanism().toString(), u"SCRAM-SHA-1");

    client->setUsername("user");
    client->setCredentials(Credentials { .password = "pencil" });

    // first step
    QCOMPARE(client->respond(QByteArray()), QByteArray("n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL"));

    // second step
    QCOMPARE(client->respond(QByteArray("r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096")),
             QByteArray("c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts="));

    // third step
    QCOMPARE(client->respond(QByteArray("v=rmF9pqV8S7suAoZWja4dJRkFsKQ")), QByteArray());

    // any further step is an error
    QVERIFY(!client->respond(QByteArray()));
}

void tst_QXmppSasl::testClientScramSha1_bad()
{
    QXmppSaslDigestMd5::setNonce("fyko+d2lbbFgONRv9qkxdawL");

    auto client = QXmppSaslClient::create("SCRAM-SHA-1");
    QCOMPARE(client->mechanism().toString(), u"SCRAM-SHA-1");

    client->setUsername("user");
    client->setCredentials(Credentials { .password = "pencil" });

    // first step
    QCOMPARE(client->respond(QByteArray()), QByteArray("n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL"));

    // no nonce
    QVERIFY(!client->respond(QByteArray("s=QSXCR+Q6sek8bf92,i=4096")));

    // no salt
    QVERIFY(!client->respond(QByteArray("r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,i=4096")));

    // no iterations
    QVERIFY(!client->respond(QByteArray("r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92")));
}

void tst_QXmppSasl::testClientScramSha256()
{
    QXmppSaslDigestMd5::setNonce("rOprNGfwEbeRWgbNEkqO");

    auto client = QXmppSaslClient::create("SCRAM-SHA-256");
    QVERIFY(client != 0);
    QCOMPARE(client->mechanism().toString(), u"SCRAM-SHA-256");

    client->setUsername("user");
    client->setCredentials(Credentials { .password = "pencil" });

    // first step
    QCOMPARE(client->respond(QByteArray()), QByteArray("n,,n=user,r=rOprNGfwEbeRWgbNEkqO"));

    // second step
    QCOMPARE(client->respond(QByteArray("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")),
             QByteArray("c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="));

    // third step
    QCOMPARE(client->respond(QByteArray("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")), QByteArray());

    // any further step is an error
    QVERIFY(!client->respond(QByteArray()));
}

void tst_QXmppSasl::testClientWindowsLive()
{
    auto client = QXmppSaslClient::create("X-MESSENGER-OAUTH2");
    QVERIFY(client != 0);
    QCOMPARE(client->mechanism().toString(), u"X-MESSENGER-OAUTH2");

    client->setCredentials(Credentials {
        .windowsLiveAccessToken = QByteArray("footoken").toBase64(),
    });

    // initial step returns data
    QCOMPARE(client->respond(QByteArray()), QByteArray("footoken", 8));

    // any further step is an error
    QVERIFY(!client->respond(QByteArray()));
}

void tst_QXmppSasl::clientHtSha256()
{
    auto client = QXmppSaslClient::create({ SaslHtMechanism(IanaHashAlgorithm::Sha256, SaslHtMechanism::None) });
    QVERIFY(client != nullptr);
    QCOMPARE(client->mechanism().toString(), u"HT-SHA-256-NONE"_s);

    client->setUsername(u"lnj"_s);
    client->setCredentials(Credentials {
        .htToken = HtToken {
            SaslHtMechanism(IanaHashAlgorithm::Sha256, SaslHtMechanism::None),
            u"secret-token:fast-Oeie4nmlUoLHXca_YhkjwkEBgCEKKHKCArT8"_s,
            QDateTime(),
        },
    });

    auto response = client->respond({});
    QVERIFY(response.has_value());
    QCOMPARE(response->toBase64(), "bG5qAKq/BuI7mZiZ6fByiqP1ARkYUI/WyFSh7tsYik1uUiB5");

    // any further step is an error
    QVERIFY(!client->respond({}));
}

void tst_QXmppSasl::testServerBadMechanism()
{
    QVERIFY(!QXmppSaslServer::create("BAD-MECH"));
}

void tst_QXmppSasl::testServerAnonymous()
{
    auto server = QXmppSaslServer::create("ANONYMOUS");
    QVERIFY(server);
    QCOMPARE(server->mechanism(), "ANONYMOUS");

    // initial step returns success
    QByteArray response;
    QCOMPARE(server->respond(QByteArray(), response), QXmppSaslServer::Succeeded);
    QCOMPARE(response, QByteArray());

    // any further step is an error
    QCOMPARE(server->respond(QByteArray(), response), QXmppSaslServer::Failed);
}

void tst_QXmppSasl::testServerDigestMd5()
{
    QXmppSaslDigestMd5::setNonce("OI08/m+QRm6Ma+fKOjuqVXtz40sR5u9/u5GN6sSW0rs=");

    auto server = QXmppSaslServer::create("DIGEST-MD5");
    QVERIFY(server);
    QCOMPARE(server->mechanism(), "DIGEST-MD5");

    // initial step returns challenge
    QByteArray response;
    QCOMPARE(server->respond(QByteArray(), response), QXmppSaslServer::Challenge);
    QCOMPARE(response, QByteArray("algorithm=md5-sess,charset=utf-8,nonce=\"OI08/m+QRm6Ma+fKOjuqVXtz40sR5u9/u5GN6sSW0rs=\",qop=auth"));

    // password needed
    const QByteArray request = QByteArray("charset=utf-8,cnonce=\"AMzVG8Oibf+sVUCPPlWLR8lZQvbbJtJB9vJd+u3c6dw=\",digest-uri=\"xmpp/jabber.ru\",nc=00000001,nonce=\"OI08/m+QRm6Ma+fKOjuqVXtz40sR5u9/u5GN6sSW0rs=\",qop=auth,response=70e9063257ee2bf6bfd108975b917410,username=qxmpp1");
    QCOMPARE(server->respond(request, response), QXmppSaslServer::InputNeeded);
    QCOMPARE(server->username(), QLatin1String("qxmpp1"));
    server->setPassword("qxmpp123");

    // second challenge
    QCOMPARE(server->respond(request, response), QXmppSaslServer::Challenge);
    QCOMPARE(response, QByteArray("rspauth=2821a3add271b9ae02b813bed57ec878"));

    // success
    QCOMPARE(server->respond(QByteArray(), response), QXmppSaslServer::Succeeded);
    QCOMPARE(response, QByteArray());

    // any further step is an error
    QCOMPARE(server->respond(QByteArray(), response), QXmppSaslServer::Failed);
}

void tst_QXmppSasl::testServerPlain()
{
    auto server = QXmppSaslServer::create("PLAIN");
    QVERIFY(server);
    QCOMPARE(server->mechanism(), "PLAIN");

    // initial step returns success
    QByteArray response;
    QCOMPARE(server->respond(QByteArray("\0foo\0bar", 8), response), QXmppSaslServer::InputNeeded);
    QCOMPARE(response, QByteArray());
    QCOMPARE(server->username(), QLatin1String("foo"));
    QCOMPARE(server->password(), QLatin1String("bar"));

    // any further step is an error
    QCOMPARE(server->respond(QByteArray(), response), QXmppSaslServer::Failed);
}

void tst_QXmppSasl::testServerPlainChallenge()
{
    auto server = QXmppSaslServer::create("PLAIN");
    QVERIFY(server);
    QCOMPARE(server->mechanism(), "PLAIN");

    // initial step returns challenge
    QByteArray response;
    QCOMPARE(server->respond(QByteArray(), response), QXmppSaslServer::Challenge);
    QCOMPARE(response, QByteArray());

    // initial step returns success
    QCOMPARE(server->respond(QByteArray("\0foo\0bar", 8), response), QXmppSaslServer::InputNeeded);
    QCOMPARE(response, QByteArray());
    QCOMPARE(server->username(), QLatin1String("foo"));
    QCOMPARE(server->password(), QLatin1String("bar"));

    // any further step is an error
    QCOMPARE(server->respond(QByteArray(), response), QXmppSaslServer::Failed);
}

void tst_QXmppSasl::saslManagerNoMechanisms()
{
    SaslManagerTest test;
    auto &sent = test.socket.sent;

    QXmppConfiguration config;
    config.setUser("marc");
    config.setPassword("1234");
    config.setDisabledSaslMechanisms({ "SCRAM-SHA-1" });

    QVERIFY(QXmppSaslClient::isMechanismAvailable({ SaslScramMechanism(SaslScramMechanism::Sha1) }, config.credentialData()));

    auto task = test.manager.authenticate(config, { "SCRAM-SHA-1" }, true, test.loggable.get());

    auto [text, error] = expectFutureVariant<SaslManager::AuthError>(task);
    QCOMPARE(error.type, QXmpp::AuthenticationError::MechanismMismatch);
}

void tst_QXmppSasl::saslManagerScramServerSignature_data()
{
    QTest::addColumn<QList<QByteArray>>("serverElements");
    QTest::addColumn<bool>("success");

    // RFC 5802, section 5
    const QByteArray serverFirst = "<challenge xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>cj1meWtvK2QybGJiRmdPTlJ2OXFreGRhd0wzcmZjTkhZSlkxWlZ2V1ZzN2oscz1RU1hDUitRNnNlazhiZjkyLGk9NDA5Ng==</challenge>";
    QTest::newRow("success-with-signature")
        << QList<QByteArray> { serverFirst, "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>dj1ybUY5cHFWOFM3c3VBb1pXamE0ZEpSa0ZzS1E9</success>" }
        << true;
    QTest::newRow("challenge-with-signature")
        << QList<QByteArray> { serverFirst, "<challenge xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>dj1ybUY5cHFWOFM3c3VBb1pXamE0ZEpSa0ZzS1E9</challenge>", "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>" }
        << true;
    QTest::newRow("success-without-signature")
        << QList<QByteArray> { serverFirst, "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>" }
        << false;
    QTest::newRow("success-with-wrong-signature")
        << QList<QByteArray> { serverFirst, "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>dj1BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE9</success>" }
        << false;
    QTest::newRow("success-before-proof")
        << QList<QByteArray> { "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>" }
        << false;
}

void tst_QXmppSasl::saslManagerScramServerSignature()
{
    QFETCH(QList<QByteArray>, serverElements);
    QFETCH(bool, success);

    QXmppSaslDigestMd5::setNonce("fyko+d2lbbFgONRv9qkxdawL");
    SaslManagerTest test;

    QXmppConfiguration config;
    config.setUser("user");
    config.setPassword("pencil");

    auto task = test.manager.authenticate(config, { "SCRAM-SHA-1" }, false, test.loggable.get());
    for (const auto &element : std::as_const(serverElements)) {
        QVERIFY(!task.isFinished());
        test.manager.handleElement(xmlToDom(element));
    }

    QVERIFY(task.isFinished());
    if (success) {
        expectFutureVariant<QXmpp::Success>(task);
    } else {
        auto [text, error] = expectFutureVariant<SaslManager::AuthError>(task);
        QCOMPARE(error.type, QXmpp::AuthenticationError::ProcessingError);
    }
}

void tst_QXmppSasl::sasl2ManagerScramServerSignature()
{
    for (const auto &[additionalData, success] : { std::pair { QByteArray("dj1ybUY5cHFWOFM3c3VBb1pXamE0ZEpSa0ZzS1E9"), true },
                                                   std::pair { QByteArray("dj1BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE9"), false },
                                                   std::pair { QByteArray(), false } }) {
        QXmppSaslDigestMd5::setNonce("fyko+d2lbbFgONRv9qkxdawL");
        Sasl2ManagerTest test;

        QXmppConfiguration config;
        config.setUser("user");
        config.setPassword("pencil");

        auto task = test.manager.authenticate(Sasl2::Authenticate(), config, Sasl2::StreamFeature { { "SCRAM-SHA-1" }, {}, {}, false }, true, test.loggable.get());
        test.manager.handleElement(xmlToDom(QByteArray("<challenge xmlns='urn:xmpp:sasl:2'>cj1meWtvK2QybGJiRmdPTlJ2OXFreGRhd0wzcmZjTkhZSlkxWlZ2V1ZzN2oscz1RU1hDUitRNnNlazhiZjkyLGk9NDA5Ng==</challenge>")));
        QVERIFY(!task.isFinished());

        const auto additionalDataElement = additionalData.isEmpty() ? QByteArray() : "<additional-data>" + additionalData + "</additional-data>";
        test.manager.handleElement(xmlToDom(
            QByteArray("<success xmlns='urn:xmpp:sasl:2'>") + additionalDataElement +
            "<authorization-identifier>user@example.org</authorization-identifier></success>"));

        QVERIFY(task.isFinished());
        if (success) {
            expectFutureVariant<Sasl2::Success>(task);
        } else {
            expectFutureVariant<Sasl2Manager::AuthError>(task);
        }
    }
}

void tst_QXmppSasl::saslManagerPlainOnlyEncrypted()
{
    QXmppConfiguration config;
    config.setUser("marc");
    config.setPassword("1234");
    config.setDisabledSaslMechanisms({});

    // not on streams that are not encrypted
    {
        SaslManagerTest test;
        auto task = test.manager.authenticate(config, { "PLAIN" }, false, test.loggable.get());
        auto [text, error] = expectFutureVariant<SaslManager::AuthError>(task);
        QCOMPARE(error.type, QXmpp::AuthenticationError::MechanismMismatch);
        QCOMPARE(text, u"No supported SASL mechanism available (PLAIN is not used on unencrypted streams)"_s);
        QVERIFY(test.socket.sent.empty());
    }
    // both reasons are reported
    {
        SaslManagerTest test;
        auto disabledConfig = config;
        disabledConfig.setDisabledSaslMechanisms({ u"DIGEST-MD5"_s });
        auto task = test.manager.authenticate(disabledConfig, { "PLAIN", "DIGEST-MD5" }, false, test.loggable.get());
        auto [text, error] = expectFutureVariant<SaslManager::AuthError>(task);
        QCOMPARE(text, u"No supported SASL mechanism available (DIGEST-MD5 is disabled; PLAIN is not used on unencrypted streams)"_s);
    }
    // SCRAM is used instead
    {
        SaslManagerTest test;
        auto task = test.manager.authenticate(config, { "PLAIN", "SCRAM-SHA-1" }, false, test.loggable.get());
        QVERIFY(!task.isFinished());
        QCOMPARE(test.socket.sent.size(), 1);
        QVERIFY(test.socket.sent.at(0).contains("mechanism=\"SCRAM-SHA-1\""));
    }
    // on encrypted streams
    {
        SaslManagerTest test;
        auto task = test.manager.authenticate(config, { "PLAIN" }, true, test.loggable.get());
        QVERIFY(!task.isFinished());
        QCOMPARE(test.socket.sent.size(), 1);
        QVERIFY(test.socket.sent.at(0).contains("mechanism=\"PLAIN\""));
    }
    // not with TLS disabled
    {
        SaslManagerTest test;
        config.setStreamSecurityMode(QXmppConfiguration::TLSDisabled);
        auto task = test.manager.authenticate(config, { "PLAIN" }, false, test.loggable.get());
        QVERIFY(task.isFinished());
        QVERIFY(test.socket.sent.empty());
    }
    // only if allowed explicitly
    {
        SaslManagerTest test;
        config.setAllowInsecureAuthentication(true);
        auto task = test.manager.authenticate(config, { "PLAIN" }, false, test.loggable.get());
        QVERIFY(!task.isFinished());
        QCOMPARE(test.socket.sent.size(), 1);
    }
}

void tst_QXmppSasl::sasl2ManagerPlain()
{
    Sasl2ManagerTest test;
    auto &sent = test.socket.sent;

    QXmppConfiguration config;
    config.setUser("bowman");
    config.setPassword("1234");
    // use PLAIN
    config.setSaslAuthMechanism("PLAIN");
    config.setDisabledSaslMechanisms({});
    config.setSasl2UserAgent(QXmppSasl2UserAgent {
        QUuid::fromString(u"d4565fa7-4d72-4749-b3d3-740edbf87770"_s),
        "QXmpp",
        "HAL 9000",
    });

    auto task = test.manager.authenticate(
        Sasl2::Authenticate(),
        config,
        Sasl2::StreamFeature { { "PLAIN", "SCRAM-SHA-1" }, {}, {}, false },
        true,
        test.loggable.get());

    QVERIFY(!task.isFinished());
    QCOMPARE(sent.size(), 1);
    QCOMPARE(sent.at(0), "<authenticate xmlns=\"urn:xmpp:sasl:2\" mechanism=\"PLAIN\"><initial-response>AGJvd21hbgAxMjM0</initial-response><user-agent id=\"d4565fa7-4d72-4749-b3d3-740edbf87770\"><software>QXmpp</software><device>HAL 9000</device></user-agent></authenticate>");

    test.manager.handleElement(xmlToDom("<success xmlns='urn:xmpp:sasl:2'><authorization-identifier>bowman@example.org</authorization-identifier></success>"));

    QVERIFY(task.isFinished());
    if (std::holds_alternative<Sasl2Manager::AuthError>(task.result())) {
        QFAIL(std::get<Sasl2Manager::AuthError>(task.result()).first.toStdString().data());
    }
    auto success = expectFutureVariant<Sasl2::Success>(task);

    QCOMPARE(success.additionalData, std::nullopt);
    QCOMPARE(success.authorizationIdentifier, "bowman@example.org");
}

void tst_QXmppSasl::sasl2ManagerFailure()
{
    QXmppSaslDigestMd5::setNonce("OI08/m+QRm6Ma+fKOjuqVXtz40sR5u9/u5GN6sSW0rs=");
    Sasl2ManagerTest test;
    auto &sent = test.socket.sent;

    QXmppConfiguration config;
    config.setUser("bowman");
    config.setPassword("1234");

    auto task = test.manager.authenticate(
        Sasl2::Authenticate(),
        config,
        Sasl2::StreamFeature { { "SCRAM-SHA-1" }, {}, {}, false },
        true,
        test.loggable.get());

    QVERIFY(!task.isFinished());
    QCOMPARE(sent.size(), 1);
    QCOMPARE(sent.at(0), "<authenticate xmlns=\"urn:xmpp:sasl:2\" mechanism=\"SCRAM-SHA-1\"><initial-response>biwsbj1ib3dtYW4scj1PSTA4L20rUVJtNk1hK2ZLT2p1cVZYdHo0MHNSNXU5L3U1R042c1NXMHJzPQ==</initial-response></authenticate>");

    auto handled = test.manager.handleElement(xmlToDom(
        "<failure xmlns='urn:xmpp:sasl:2'>"
        "<aborted xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>"
        "<optional-application-specific xmlns='urn:something:else'/>"
        "<text>This is a terrible example.</text>"
        "</failure>"));
    QCOMPARE(handled, Finished);

    auto [text, err] = expectFutureVariant<Sasl2Manager::AuthError>(task);
    QCOMPARE(err.type, QXmpp::AuthenticationError::NotAuthorized);
    QCOMPARE(err.text, "This is a terrible example.");
}

void tst_QXmppSasl::sasl2ManagerUnsupportedTasks()
{
    Sasl2ManagerTest test;
    auto &sent = test.socket.sent;

    QXmppConfiguration config;
    config.setUser("bowman");
    config.setPassword("1234");

    auto task = test.manager.authenticate(
        Sasl2::Authenticate(),
        config,
        Sasl2::StreamFeature { { "SCRAM-SHA-1" }, {}, {}, false },
        true,
        test.loggable.get());

    auto handled = test.manager.handleElement(xmlToDom(
        "<continue xmlns='urn:xmpp:sasl:2'>"
        "<additional-data>SSdtIGJvcmVkIG5vdy4=</additional-data>"
        "<tasks>"
        "<task>HOTP-EXAMPLE</task>"
        "<task>TOTP-EXAMPLE</task>"
        "</tasks>"
        "<text>This account requires 2FA</text>"
        "</continue>"));
    QCOMPARE(handled, Accepted);

    QCOMPARE(sent.size(), 2);
    QCOMPARE(sent.at(1), "<abort xmlns=\"urn:xmpp:sasl:2\"><text>SASL 2 tasks are not supported.</text></abort>");

    handled = test.manager.handleElement(xmlToDom(
        "<failure xmlns='urn:xmpp:sasl:2'>"
        "<aborted xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>"
        "<text>Aborted as you said</text>"
        "</failure>"));
    QCOMPARE(handled, Finished);

    auto [text, err] = expectFutureVariant<Sasl2Manager::AuthError>(task);
    QCOMPARE(err.type, QXmpp::AuthenticationError::RequiredTasks);
    QCOMPARE(err.text, "This account requires 2FA");
}

void tst_QXmppSasl::sasl2Fast()
{
    Sasl2ManagerTest test;
    auto &sent = test.socket.sent;

    QXmppConfiguration config;
    config.setUser("bowman");
    config.setPassword("1234");
    config.setDisabledSaslMechanisms({});
    config.setSasl2UserAgent(QXmppSasl2UserAgent {
        QUuid::fromString(u"d4565fa7-4d72-4749-b3d3-740edbf87770"_s),
        "QXmpp",
        "HAL 9000",
    });

    Sasl2::StreamFeature sasl2Feature {
        { "PLAIN" },
        {},
        FastFeature { { "HT-SHA-256-NONE", "HT-SHA3-512-NONE" }, false },
        false
    };

    Sasl2::Authenticate auth;

    FastTokenManager fast(config);
    fast.onSasl2Authenticate(auth, sasl2Feature);

    // first: authenticate without fast, but request token
    auto task = test.manager.authenticate(std::move(auth), config, sasl2Feature, true, test.loggable.get());

    QVERIFY(!task.isFinished());
    QCOMPARE(sent.size(), 1);
    QByteArray authenticateXml =
        "<authenticate xmlns=\"urn:xmpp:sasl:2\" mechanism=\"PLAIN\">"
        "<initial-response>AGJvd21hbgAxMjM0</initial-response>"
        "<user-agent id=\"d4565fa7-4d72-4749-b3d3-740edbf87770\"><software>QXmpp</software><device>HAL 9000</device></user-agent>"
        "<request-token xmlns=\"urn:xmpp:fast:0\" mechanism=\"HT-SHA3-512-NONE\"/>"
        "</authenticate>";
    QCOMPARE(sent.at(0), authenticateXml);

    test.manager.handleElement(xmlToDom("<success xmlns='urn:xmpp:sasl:2'><authorization-identifier>bowman@example.org</authorization-identifier><token xmlns='urn:xmpp:fast:0' token='s3cr3tt0k3n' expiry='2024-07-11T14:00:00Z'/></success>"));

    QVERIFY(task.isFinished());
    auto success = expectFutureVariant<Sasl2::Success>(task);
    fast.onSasl2Success(success);
    QVERIFY(fast.tokenChanged());

    QVERIFY(config.credentialData().htToken.has_value());
    auto token = unwrap(config.credentialData().htToken);
    QCOMPARE(token.secret, u"s3cr3tt0k3n");
    QCOMPARE(token.mechanism, SaslHtMechanism(IanaHashAlgorithm::Sha3_512, SaslHtMechanism::None));

    // Now authenticate with FAST token
    auth = Sasl2::Authenticate();
    fast.onSasl2Authenticate(auth, sasl2Feature);
    task = test.manager.authenticate(std::move(auth), config, sasl2Feature, true, test.loggable.get());
    QVERIFY(!task.isFinished());
    QCOMPARE(sent.size(), 2);
    authenticateXml =
        "<authenticate xmlns=\"urn:xmpp:sasl:2\" mechanism=\"HT-SHA3-512-NONE\">"
        "<initial-response>Ym93bWFuAJvHQZJynTMTHwKpXP0AYsGYWSIJMiQn/esiN1G6daGDry+2Fruyr11JLvyWPEmP1VxEZ6qBdNd/es7G1pRpmDg=</initial-response>"
        "<user-agent id=\"d4565fa7-4d72-4749-b3d3-740edbf87770\"><software>QXmpp</software><device>HAL 9000</device></user-agent>"
        "<fast xmlns=\"urn:xmpp:fast:0\"/>"
        "</authenticate>";
    if (sent.at(1) != authenticateXml) {
        qDebug() << "actual:";
        qDebug().noquote() << "\t" << sent.at(1);
        qDebug() << "expected:";
        qDebug().noquote() << "\t" << authenticateXml;
    }
    QCOMPARE(sent.at(1), authenticateXml);
    test.manager.handleElement(xmlToDom("<success xmlns='urn:xmpp:sasl:2'><authorization-identifier>bowman@example.org</authorization-identifier><token xmlns='urn:xmpp:fast:0' token='t0k3n-rotation-token' expiry='2024-07-30T14:00:00Z'/></success>"));

    QVERIFY(task.isFinished());
    success = expectFutureVariant<Sasl2::Success>(task);
    fast.onSasl2Success(success);
    QVERIFY(fast.tokenChanged());
    token = unwrap(config.credentialData().htToken);
    QCOMPARE(token.secret, u"t0k3n-rotation-token");
    QCOMPARE(token.mechanism, SaslHtMechanism(IanaHashAlgorithm::Sha3_512, SaslHtMechanism::None));
}

void tst_QXmppSasl::sasl2FastTokenRejected()
{
    Sasl2ManagerTest test;
    auto &sent = test.socket.sent;

    QXmppConfiguration config;
    config.setUser("bowman");
    config.setPassword("1234");
    config.setDisabledSaslMechanisms({});
    config.setSasl2UserAgent(QXmppSasl2UserAgent {
        QUuid::fromString(u"d4565fa7-4d72-4749-b3d3-740edbf87770"_s),
        "QXmpp",
        "HAL 9000",
    });

    // Pre-populate a FAST token (as if from a previous session)
    config.credentialData().htToken = HtToken {
        SaslHtMechanism { IanaHashAlgorithm::Sha3_512, SaslHtMechanism::None },
        u"old-invalid-token"_s,
        QDateTime::fromString(u"2024-07-11T14:00:00Z"_s, Qt::ISODate),
    };

    Sasl2::StreamFeature sasl2Feature {
        { "PLAIN" },
        {},
        FastFeature { { "HT-SHA3-512-NONE" }, false },
        false
    };

    // First attempt: should use FAST token (HT mechanism)
    Sasl2::Authenticate auth;
    FastTokenManager fast(config);
    QVERIFY(!fast.fastFailed());
    fast.onSasl2Authenticate(auth, sasl2Feature);

    auto task = test.manager.authenticate(std::move(auth), config, sasl2Feature, true, test.loggable.get());

    QVERIFY(!task.isFinished());
    QCOMPARE(sent.size(), 1);
    // Verify HT mechanism was selected with FAST indication
    QVERIFY(sent.at(0).contains("mechanism=\"HT-SHA3-512-NONE\""));
    QVERIFY(sent.at(0).contains("<fast xmlns=\"urn:xmpp:fast:0\"/>"));
    QVERIFY(test.manager.fastUsed());

    // Server rejects the token
    test.manager.handleElement(xmlToDom(
        "<failure xmlns='urn:xmpp:sasl:2'>"
        "<not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>"
        "</failure>"));

    QVERIFY(task.isFinished());
    auto [text, err] = expectFutureVariant<Sasl2Manager::AuthError>(task);
    QCOMPARE(err.type, QXmpp::AuthenticationError::NotAuthorized);

    // Token should still be present (not cleared — server may have been temporarily misconfigured)
    QVERIFY(config.credentialData().htToken.has_value());
    QCOMPARE(config.credentialData().htToken->secret, u"old-invalid-token");

    // Mark FAST to be skipped on next attempt
    fast.onSasl2Failure();
    QVERIFY(fast.fastFailed());

    // Second attempt: should fall back to PLAIN, skip FAST, but request a new token
    Sasl2ManagerTest test2;
    auto &sent2 = test2.socket.sent;

    // Strip FAST mechanisms from feature (as OutgoingClient does when fastFailed())
    auto effectiveFeature = sasl2Feature;
    effectiveFeature.fast.reset();

    auth = Sasl2::Authenticate();
    fast.onSasl2Authenticate(auth, sasl2Feature);
    QVERIFY(!fast.fastFailed());

    task = test2.manager.authenticate(std::move(auth), config, effectiveFeature, true, test2.loggable.get());

    QVERIFY(!task.isFinished());
    QCOMPARE(sent2.size(), 1);
    // Verify PLAIN mechanism was selected (not HT), no <fast/>, but token request present
    QVERIFY(sent2.at(0).contains("mechanism=\"PLAIN\""));
    QVERIFY(!sent2.at(0).contains("<fast xmlns=\"urn:xmpp:fast:0\"/>"));
    QVERIFY(sent2.at(0).contains("<request-token xmlns=\"urn:xmpp:fast:0\" mechanism=\"HT-SHA3-512-NONE\"/>"));

    // Server accepts password auth and provides a new token
    test2.manager.handleElement(xmlToDom(
        "<success xmlns='urn:xmpp:sasl:2'>"
        "<authorization-identifier>bowman@example.org</authorization-identifier>"
        "<token xmlns='urn:xmpp:fast:0' token='new-valid-token' expiry='2024-08-01T14:00:00Z'/>"
        "</success>"));

    QVERIFY(task.isFinished());
    auto success = expectFutureVariant<Sasl2::Success>(task);
    fast.onSasl2Success(success);
    QVERIFY(fast.tokenChanged());
    QVERIFY(config.credentialData().htToken.has_value());
    QCOMPARE(config.credentialData().htToken->secret, u"new-valid-token");
}

void tst_QXmppSasl::sasl2FastTokenRejectedNoPassword()
{
    Sasl2ManagerTest test;
    auto &sent = test.socket.sent;

    QXmppConfiguration config;
    config.setUser("bowman");
    // No password set — token-only authentication
    config.setDisabledSaslMechanisms({});
    config.setSasl2UserAgent(QXmppSasl2UserAgent {
        QUuid::fromString(u"d4565fa7-4d72-4749-b3d3-740edbf87770"_s),
        "QXmpp",
        "HAL 9000",
    });

    config.credentialData().htToken = HtToken {
        SaslHtMechanism { IanaHashAlgorithm::Sha3_512, SaslHtMechanism::None },
        u"old-invalid-token"_s,
        QDateTime::fromString(u"2024-07-11T14:00:00Z"_s, Qt::ISODate),
    };

    Sasl2::StreamFeature sasl2Feature {
        { "PLAIN" },
        {},
        FastFeature { { "HT-SHA3-512-NONE" }, false },
        false
    };

    // Authenticate with FAST token
    Sasl2::Authenticate auth;
    FastTokenManager fast(config);
    fast.onSasl2Authenticate(auth, sasl2Feature);

    auto task = test.manager.authenticate(std::move(auth), config, sasl2Feature, true, test.loggable.get());
    QVERIFY(test.manager.fastUsed());

    // Server rejects the token
    test.manager.handleElement(xmlToDom(
        "<failure xmlns='urn:xmpp:sasl:2'>"
        "<not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>"
        "</failure>"));

    QVERIFY(task.isFinished());
    auto [text, err] = expectFutureVariant<Sasl2Manager::AuthError>(task);
    QCOMPARE(err.type, QXmpp::AuthenticationError::NotAuthorized);

    // No password-based fallback available
    QVERIFY(!Sasl2Manager::hasAvailableMechanism(config, sasl2Feature.mechanisms, true));

    // Token should still be present
    QVERIFY(config.credentialData().htToken.has_value());
    QCOMPARE(config.credentialData().htToken->secret, u"old-invalid-token");
}

QTEST_MAIN(tst_QXmppSasl)
#include "Sasl.moc"
