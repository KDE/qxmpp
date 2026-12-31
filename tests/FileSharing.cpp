// SPDX-FileCopyrightText: 2015 Jeremy Lainé <jeremy.laine@m4x.org>
// SPDX-FileCopyrightText: 2019 Yury Gubich <blue@macaw.me>
// SPDX-FileCopyrightText: 2020 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

// Combined test binary for the file sharing tests. Merging the HTTP upload,
// transfer manager and file encryption tests into one translation unit parses
// the shared Qt/QXmpp headers once instead of once per file. Each original
// test keeps its own namespace; main() runs them in turn.
//
// Encrypted file sharing requires OpenSSL, so those tests are guarded by
// WITH_ENCRYPTION.

#include "QXmppBitsOfBinaryContentId.h"
#include "QXmppClient.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppE2eeMetadata.h"
#include "QXmppE2eeProvider.h"
#include "QXmppEncryptedFileSharingProvider.h"
#include "QXmppEncryptedFileSource.h"
#include "QXmppFallback.h"
#include "QXmppFileMetadata.h"
#include "QXmppFileShare.h"
#include "QXmppFileShare_p.h"
#include "QXmppFileSharingManager.h"
#include "QXmppFileSharingProvider.h"
#include "QXmppHash.h"
#include "QXmppHttpFileSharingProvider.h"
#include "QXmppHttpFileSource.h"
#include "QXmppHttpUploadIq.h"
#include "QXmppHttpUploadManager.h"
#include "QXmppMessageContext.h"
#include "QXmppMessageContext_p.h"
#include "QXmppMessages.h"
#include "QXmppOutOfBandUrl.h"
#include "QXmppServer.h"
#include "QXmppThumbnail.h"
#include "QXmppTransferManager.h"
#include "QXmppUploadRequestManager.h"

#ifdef WITH_ENCRYPTION
#include "QXmppEncryptedFileSharingProvider.h"
#include "QXmppFileEncryption.h"
#include "QXmppFileSharingManager.h"

#include <openssl/err.h>
#endif

#include "QXmppAsync_p.h"
#include "QXmppFileSharingManager_p.h"
#include "QXmppHashing_p.h"
#include "QXmppHttpTransfers_p.h"
#include "QXmppLocalNetwork_p.h"
#include "QXmppStreamInitiationIq_p.h"

#include "Algorithms.h"
#include "IntegrationTesting.h"
#include "TestClient.h"
#include "TestPasswordChecker.h"
#include "util.h"

#include <QBuffer>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFile>
#include <QMimeDatabase>
#include <QNetworkAccessManager>
#include <QNetworkCookie>
#include <QNetworkCookieJar>
#include <QNetworkDiskCache>
#include <QNetworkReply>
#include <QObject>
#include <QSignalSpy>
#include <QSslKey>
#include <QSslServer>
#include <QSslSocket>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QTimer>
#include <QUrl>

#ifdef Q_OS_MACOS
#include <sys/xattr.h>
#endif

// tests also of the deprecated QXmppUploadRequestManager
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED

namespace HttpUpload {

using namespace QXmpp;
using namespace QXmpp::Private;

static const auto UPLOAD_SERVICE_NAME = u"upload.montague.tld"_s;
constexpr quint64 MAX_FILE_SIZE = 500UL * 1024UL * 1024UL;

static void addUploadService(QXmppClient &client)
{
    QVERIFY(client.findExtension<QXmppUploadRequestManager>());
    QVERIFY(client.findExtension<QXmppDiscoveryManager>());

    QByteArray xml =
        "<iq from='" +
        UPLOAD_SERVICE_NAME.toUtf8() +
        "' id='step_02' to='romeo@montague.tld/garden' type='result'>"
        "<query xmlns='http://jabber.org/protocol/disco#info'>"
        "<identity category='store' type='file' name='HTTP File Upload' />"
        "<feature var='urn:xmpp:http:upload:0' />"
        "<x type='result' xmlns='jabber:x:data'>"
        "<field var='FORM_TYPE' type='hidden'>"
        "<value>urn:xmpp:http:upload:0</value>"
        "</field>"
        "<field var='max-file-size'>"
        "<value>" +
        QByteArray::number(MAX_FILE_SIZE) +
        "</value>"
        "</field>"
        "</x>"
        "</query>"
        "</iq>";
    auto *discovery = client.findExtension<QXmppDiscoveryManager>();
    QVERIFY(TestClient::handleStanza(discovery, xmlToDom(xml)));
}

class tst_QXmppHttpUploadManager : public QObject
{
    Q_OBJECT
private:
    // UploadRequestManager
    Q_SLOT void testDiscoveryService_data();
    Q_SLOT void testDiscoveryService();
    Q_SLOT void testHandleStanza_data();
    Q_SLOT void testHandleStanza();
    Q_SLOT void testSending_data();
    Q_SLOT void testSending();
    Q_SLOT void testSendingFuture_data();
    Q_SLOT void testSendingFuture();
    Q_SLOT void testUploadService();

    // HttpUploadManager
    Q_SLOT void testUpload();
    Q_SLOT void testUploadServices();
    Q_SLOT void testUploadWaitsForDiscovery();
    Q_SLOT void testUploadSizeLimit();
    Q_SLOT void testUploadCancel();
    Q_SLOT void testUploadInsecureSlot();
    Q_SLOT void testUploadErrors_data();
    Q_SLOT void testUploadErrors();
    Q_SLOT void testUploadEncrypted_data();
    Q_SLOT void testUploadEncrypted();
};

void tst_QXmppHttpUploadManager::testUploadServices()
{
    using State = QXmppDiscoInfoWatch::State;

    TestClient test;
    test.configuration().setJid(u"juliet@capulet.example"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *manager = test.addNewExtension<QXmppHttpUploadManager>();

    auto watch = manager->watchServices();
    QCOMPARE(watch.state().value(), State::Unknown);
    QVERIFY(watch.services().value().isEmpty());

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    QCOMPARE(watch.state().value(), State::Loading);

    auto itemsId = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='" + itemsId + u"' from='capulet.example' type='result'>"
                                        "<query xmlns='http://jabber.org/protocol/disco#items'>"
                                        "<item jid='upload.capulet.example'/>"
                                        "<item jid='slow.capulet.example'/>"
                                        "</query></iq>");

    auto uploadId = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='upload.capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    auto slowId = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='slow.capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='" + uploadId + u"' from='upload.capulet.example' type='result'>"
                                         "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                         "<identity category='store' type='file'/>"
                                         "<feature var='urn:xmpp:http:upload:0'/>"
                                         "<x xmlns='jabber:x:data' type='result'>"
                                         "<field var='FORM_TYPE' type='hidden'><value>urn:xmpp:http:upload:0</value></field>"
                                         "<field var='max-file-size'><value>5242880</value></field>"
                                         "</x>"
                                         "</query></iq>");

    // available before the discovery of the other service has finished
    QCOMPARE(watch.state().value(), State::Loading);
    QCOMPARE(watch.services().value().size(), 1);
    QCOMPARE(watch.services().value().at(0).jid(), u"upload.capulet.example"_s);
    QCOMPARE(watch.services().value().at(0).sizeLimit(), 5242880);

    test.inject(u"<iq id='" + slowId + u"' from='slow.capulet.example' type='result'>"
                                       "<query xmlns='http://jabber.org/protocol/disco#info'/>"
                                       "</iq>");
    QCOMPARE(watch.state().value(), State::Loaded);
    QCOMPARE(watch.services().value().size(), 1);

#if QXMPP_DEPRECATED_SINCE(1, 18)
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    QCOMPARE(manager->support(), QXmppHttpUploadManager::Support::Supported);
    QCOMPARE(manager->services().size(), 1);
    QT_WARNING_POP
#endif
}

void tst_QXmppHttpUploadManager::testUploadWaitsForDiscovery()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.example"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *manager = test.addNewExtension<QXmppHttpUploadManager>();

    // fails immediately without discovery
    auto buffer = std::make_unique<QBuffer>();
    buffer->setData("data");
    buffer->open(QIODevice::ReadOnly);
    auto failed = manager->uploadFile(std::move(buffer), u"a.txt"_s, QMimeDatabase().mimeTypeForName(u"text/plain"_s));
    QVERIFY(failed->isFinished());
    test.expectNoPacket();

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    auto itemsId = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);

    // waits for the running discovery
    buffer = std::make_unique<QBuffer>();
    buffer->setData("data");
    buffer->open(QIODevice::ReadOnly);
    auto upload = manager->uploadFile(std::move(buffer), u"a.txt"_s, QMimeDatabase().mimeTypeForName(u"text/plain"_s));
    QVERIFY(!upload->isFinished());
    test.expectNoPacket();

    test.inject(u"<iq id='" + itemsId + u"' from='capulet.example' type='result'>"
                                        "<query xmlns='http://jabber.org/protocol/disco#items'><item jid='upload.capulet.example'/></query>"
                                        "</iq>");
    auto infoId = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='upload.capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='" + infoId + u"' from='upload.capulet.example' type='result'>"
                                       "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                       "<identity category='store' type='file'/>"
                                       "<feature var='urn:xmpp:http:upload:0'/>"
                                       "</query></iq>");

    test.expectPacketRandomOrder(u"<iq id='qx1' to='upload.capulet.example' type='get'>"
                                 "<request xmlns='urn:xmpp:http:upload:0' filename='a.txt' size='4' content-type='text/plain'/>"
                                 "</iq>"_s);
}

void tst_QXmppHttpUploadManager::testUploadSizeLimit()
{
    TestClient test;
    test.configuration().setJid(u"juliet@capulet.example"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *manager = test.addNewExtension<QXmppHttpUploadManager>();

    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    auto itemsId = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='" + itemsId + u"' from='capulet.example' type='result'>"
                                        "<query xmlns='http://jabber.org/protocol/disco#items'><item jid='upload.capulet.example'/></query>"
                                        "</iq>");
    auto infoId = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='upload.capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='" + infoId + u"' from='upload.capulet.example' type='result'>"
                                       "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                       "<identity category='store' type='file'/>"
                                       "<feature var='urn:xmpp:http:upload:0'/>"
                                       "<x xmlns='jabber:x:data' type='result'>"
                                       "<field var='FORM_TYPE' type='hidden'><value>urn:xmpp:http:upload:0</value></field>"
                                       "<field var='max-file-size'><value>4</value></field>"
                                       "</x>"
                                       "</query></iq>");

    const auto upload = [&](QByteArray data, const QString &service = {}) {
        auto buffer = std::make_unique<QBuffer>();
        buffer->setData(data);
        buffer->open(QIODevice::ReadOnly);
        return manager->uploadFile(std::move(buffer), u"a.txt"_s, QMimeDatabase().mimeTypeForName(u"text/plain"_s), -1, service);
    };
    for (const auto &service : { QString(), u"upload.capulet.example"_s }) {
        auto tooLarge = upload("12345"_ba, service);
        QVERIFY(tooLarge->isFinished());
        const auto error = unwrap(std::get<QXmppError>(unwrap(tooLarge->result())).value<QXmpp::HttpUpload::Error>());
        QCOMPARE(error.type, QXmpp::HttpUpload::Error::Type::FileTooLarge);
        QCOMPARE(error.sizeLimit, 4);
        test.expectNoPacket();
    }

    // services without a known limit are asked anyway
    auto other = upload("12345"_ba, u"other.capulet.example"_s);
    test.expectPacketRandomOrder(u"<iq id='qx1' to='other.capulet.example' type='get'>"
                                 "<request xmlns='urn:xmpp:http:upload:0' filename='a.txt' size='5' content-type='text/plain'/>"
                                 "</iq>"_s);

    auto fitting = upload("1234"_ba);
    test.expectPacketRandomOrder(u"<iq id='qx1' to='upload.capulet.example' type='get'>"
                                 "<request xmlns='urn:xmpp:http:upload:0' filename='a.txt' size='4' content-type='text/plain'/>"
                                 "</iq>"_s);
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

// HTTPS server accepting uploads without responding
class SilentHttpsServer : public QTcpServer
{
public:
    QByteArray received;

protected:
    void incomingConnection(qintptr socketDescriptor) override
    {
        auto *socket = new QSslSocket(this);
        socket->setSocketDescriptor(socketDescriptor);
        socket->setLocalCertificate(QSslCertificate(UntrustedCertificate.toByteArray()));
        socket->setPrivateKey(QSslKey(UntrustedCertificateKey.toByteArray(), QSsl::Ec));
        connect(socket, &QSslSocket::readyRead, this, [this, socket] { received += socket->readAll(); });
        socket->startServerEncryption();
    }
};

// HTTPS server answering uploads with a status once the body has been received
class RespondingHttpsServer : public QTcpServer
{
public:
    int status = 201;
    // the connection is closed after receiving this many bytes of the body if not negative
    qsizetype closeAfter = -1;
    // number of connections closed without a response after receiving the whole body
    int closeWithoutResponse = 0;
    // headers and bodies of the received requests
    QList<std::pair<QByteArray, QByteArray>> requests;

protected:
    void incomingConnection(qintptr socketDescriptor) override
    {
        auto *socket = new QSslSocket(this);
        socket->setSocketDescriptor(socketDescriptor);
        socket->setLocalCertificate(QSslCertificate(UntrustedCertificate.toByteArray()));
        socket->setPrivateKey(QSslKey(UntrustedCertificateKey.toByteArray(), QSsl::Ec));
        connect(socket, &QSslSocket::readyRead, this, [this, socket] {
            auto &buffer = buffers[socket];
            buffer += socket->readAll();
            const auto end = buffer.indexOf("\r\n\r\n");
            if (end < 0) {
                return;
            }
            static const QRegularExpression lengthHeader(u"content-length: *(\\d+)"_s, QRegularExpression::CaseInsensitiveOption);
            const auto match = lengthHeader.match(QString::fromLatin1(buffer.first(end)));
            const auto length = match.hasMatch() ? match.captured(1).toLongLong() : 0;
            const auto bodySize = buffer.size() - end - 4;
            if (closeAfter >= 0 && bodySize >= closeAfter) {
                buffers.remove(socket);
                socket->disconnectFromHost();
            } else if (bodySize >= length) {
                requests.append({ buffer.first(end), buffer.mid(end + 4) });
                buffers.remove(socket);
                if (closeWithoutResponse > 0) {
                    closeWithoutResponse--;
                    socket->disconnectFromHost();
                    return;
                }
                socket->write("HTTP/1.1 " + QByteArray::number(status) + " Status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                socket->disconnectFromHost();
            }
        });
        socket->startServerEncryption();
    }

private:
    QHash<QSslSocket *, QByteArray> buffers;
};

// Adds an HTTP File Upload manager with a discovered upload service to the client.
static QXmppHttpUploadManager *addUploadService(TestClient &test, QNetworkAccessManager *netManager)
{
    test.configuration().setJid(u"juliet@capulet.example"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    QObject::connect(netManager, &QNetworkAccessManager::sslErrors, netManager, [](QNetworkReply *reply, const QList<QSslError> &) {
        reply->ignoreSslErrors();
    });
    auto *manager = test.addNewExtension<QXmppHttpUploadManager>(netManager);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    auto itemsId = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='" + itemsId + u"' from='capulet.example' type='result'>"
                                        "<query xmlns='http://jabber.org/protocol/disco#items'><item jid='upload.capulet.example'/></query>"
                                        "</iq>");
    auto infoId = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='upload.capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='" + infoId + u"' from='upload.capulet.example' type='result'>"
                                       "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                       "<identity category='store' type='file'/>"
                                       "<feature var='urn:xmpp:http:upload:0'/>"
                                       "</query></iq>");
    return manager;
}

// Answers the next slot request with a slot on the server.
static void answerSlotRequest(TestClient &test, const QTcpServer &server)
{
    QTRY_VERIFY(test.hasPacket());
    const auto request = test.takePacket();
    static const QRegularExpression idAttribute(u"id=['\"]([^'\"]+)['\"]"_s);
    const auto id = idAttribute.match(request).captured(1);
    const auto url = u"https://127.0.0.1:%1/file"_s.arg(server.serverPort());
    test.inject(u"<iq id='" + id + u"' from='upload.capulet.example' type='result'>"
                                   "<slot xmlns='urn:xmpp:http:upload:0'><put url='" +
                url + u"'/><get url='" + url + u"'/></slot></iq>");
}

// Uploads to the HTTPS server of the test, returns the result of the upload.
static QXmppHttpUpload::Result uploadToServer(QTcpServer &server, const QByteArray &data, const QString &scheme = u"https"_s)
{
    TestClient test;
    auto *manager = addUploadService(test, new QNetworkAccessManager(&test));

    auto buffer = std::make_unique<QBuffer>();
    buffer->setData(data);
    buffer->open(QIODevice::ReadOnly);
    auto upload = manager->uploadFile(std::move(buffer), u"a.txt"_s, QMimeDatabase().mimeTypeForName(u"text/plain"_s));
    auto requestId = test.expectPacketRandomOrder(u"<iq id='qx1' to='upload.capulet.example' type='get'>"
                                                  "<request xmlns='urn:xmpp:http:upload:0' filename='a.txt' size='%1' content-type='text/plain'/>"
                                                  "</iq>"_s.arg(data.size()));
    const auto url = u"%1://127.0.0.1:%2/a.txt"_s.arg(scheme).arg(server.serverPort());
    test.inject(u"<iq id='" + requestId + u"' from='upload.capulet.example' type='result'>"
                                          "<slot xmlns='urn:xmpp:http:upload:0'><put url='" +
                url + u"'/><get url='" + url + u"'/></slot></iq>");
    [&] { QTRY_VERIFY_WITH_TIMEOUT(upload->isFinished(), 10000); }();
    return upload->isFinished() ? unwrap(upload->result()) : QXmppHttpUpload::Result(QXmppError { u"No result"_s, {} });
}

void tst_QXmppHttpUploadManager::testUploadErrors_data()
{
    QTest::addColumn<int>("status");
    QTest::addColumn<qsizetype>("closeAfter");
    QTest::addColumn<int>("networkError");
    QTest::addColumn<int>("uploadErrorType");

    using Type = QXmpp::HttpUpload::Error::Type;
    static_assert(std::is_same_v<QXmppHttpUpload::Error, QXmpp::HttpUpload::Error>);
    QTest::newRow("created") << 201 << qsizetype(-1) << int(QNetworkReply::NoError) << -1;
    QTest::newRow("ok") << 200 << qsizetype(-1) << int(QNetworkReply::NoError) << -1;
    QTest::newRow("forbidden") << 403 << qsizetype(-1) << int(QNetworkReply::ContentAccessDenied) << -1;
    QTest::newRow("too-large") << 413 << qsizetype(-1) << -1 << int(Type::FileTooLarge);
    QTest::newRow("server-error") << 500 << qsizetype(-1) << int(QNetworkReply::InternalServerError) << -1;
    QTest::newRow("unavailable") << 503 << qsizetype(-1) << int(QNetworkReply::ServiceUnavailableError) << -1;
    QTest::newRow("closed") << 201 << qsizetype(1000) << int(QNetworkReply::RemoteHostClosedError) << -1;
}

void tst_QXmppHttpUploadManager::testUploadErrors()
{
    QFETCH(int, status);
    QFETCH(qsizetype, closeAfter);
    QFETCH(int, networkError);
    QFETCH(int, uploadErrorType);

    if (!QSslSocket::supportsSsl()) {
        QSKIP("TLS is not supported");
    }
    RespondingHttpsServer server;
    server.status = status;
    server.closeAfter = closeAfter;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    const auto result = uploadToServer(server, QByteArray(100'000, 'a'));
    if (networkError == int(QNetworkReply::NoError)) {
        QVERIFY(std::holds_alternative<QUrl>(result));
        return;
    }
    QVERIFY(std::holds_alternative<QXmppError>(result));
    const auto &error = std::get<QXmppError>(result);
    if (uploadErrorType >= 0) {
        QCOMPARE(int(unwrap(error.value<QXmpp::HttpUpload::Error>()).type), uploadErrorType);
    } else if (networkError == QNetworkReply::RemoteHostClosedError) {
        // depending on the timing, Windows reports the closed connection as reset
        const auto reported = unwrap(error.value<QNetworkReply::NetworkError>());
        QVERIFY2(reported == QNetworkReply::RemoteHostClosedError || reported == QNetworkReply::UnknownNetworkError,
                 QByteArray::number(int(reported)).constData());
    } else {
        QCOMPARE(int(unwrap(error.value<QNetworkReply::NetworkError>())), networkError);
    }
}

// XEP-0363, 4. Requesting a slot: the URLs of slots must use HTTPS.
void tst_QXmppHttpUploadManager::testUploadInsecureSlot()
{
    RespondingHttpsServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    const auto result = uploadToServer(server, "data"_ba, u"http"_s);
    QVERIFY(std::holds_alternative<QXmppError>(result));
    QVERIFY(server.requests.isEmpty());
}

void tst_QXmppHttpUploadManager::testUploadEncrypted_data()
{
    QTest::addColumn<int>("closeWithoutResponse");

    QTest::newRow("uploaded") << 0;
    // Qt sends the request again, reading the file from the start
    QTest::newRow("resent") << 1;
}

// A file is encrypted and uploaded via HTTPS by the file sharing manager.
void tst_QXmppHttpUploadManager::testUploadEncrypted()
{
    QFETCH(int, closeWithoutResponse);

    if (!QSslSocket::supportsSsl()) {
        QSKIP("TLS is not supported");
    }
    RespondingHttpsServer server;
    server.closeWithoutResponse = closeWithoutResponse;
    QVERIFY(server.listen(QHostAddress::LocalHost));

    TestClient test;
    auto *netManager = new QNetworkAccessManager(&test);
    auto *uploadManager = addUploadService(test, netManager);
    auto *manager = test.addNewExtension<QXmppFileSharingManager>();
    auto httpProvider = std::make_shared<QXmppHttpFileSharingProvider>(uploadManager, netManager);
    manager->registerProvider(httpProvider);
    manager->registerProvider(std::make_shared<QXmppEncryptedFileSharingProvider>(manager, httpProvider));

    QByteArray data;
    for (int i = 0; i < 100'000; i++) {
        data += char(i);
    }
    QTemporaryDir directory;
    const auto path = directory.filePath(u"file.bin"_s);
    QFile file(path);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write(data);
    file.close();

    auto upload = manager->uploadFile(path, QXmpp::FileSharing::UploadEncryption::Encrypted);
    answerSlotRequest(test, server);
    auto task = upload.result();
    QTRY_VERIFY_WITH_TIMEOUT(task.isFinished(), 10000);
    const auto uploaded = expectFutureVariant<QXmpp::FileSharing::Uploaded>(task);
    QCOMPARE(upload.bytesTransferred().value(), upload.bytesTotal().value());

    QCOMPARE(server.requests.size(), closeWithoutResponse + 1);
    const auto &[head, body] = server.requests.constLast();
    QVERIFY(head.startsWith("PUT /file"));
    // the data and the authentication tag of AES-GCM
    QVERIFY(head.toLower().contains(QByteArray("content-length: " + QByteArray::number(data.size() + 16))));
    QCOMPARE(body.size(), data.size() + 16);
    if (closeWithoutResponse) {
        // encrypted again with another IV
        QCOMPARE(server.requests.constFirst().second.size(), body.size());
        QVERIFY(server.requests.constFirst().second != body);
    }

    QCOMPARE(uploaded.fileShare.encryptedSources().size(), 1);
    const auto &source = uploaded.fileShare.encryptedSources().constFirst();
    QCOMPARE(source.cipher(), Aes256GcmNoPad);
    QCOMPARE(Encryption::process(body, source.cipher(), Encryption::Decode, source.key(), source.iv()), data);
}

// A cancelled upload is reported as cancelled, although the aborted request fails.
void tst_QXmppHttpUploadManager::testUploadCancel()
{
    if (!QSslSocket::supportsSsl()) {
        QSKIP("TLS is not supported");
    }
    SilentHttpsServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost));
    const auto &received = server.received;

    TestClient test;
    test.configuration().setJid(u"juliet@capulet.example"_s);
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *netManager = new QNetworkAccessManager(&test);
    connect(netManager, &QNetworkAccessManager::sslErrors, netManager, [](QNetworkReply *reply, const QList<QSslError> &) {
        reply->ignoreSslErrors();
    });
    auto *manager = test.addNewExtension<QXmppHttpUploadManager>(netManager);
    test.setStreamManagementState(QXmppClient::NewStream);
    test.simulateConnected();
    auto itemsId = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"_s);
    test.inject(u"<iq id='" + itemsId + u"' from='capulet.example' type='result'>"
                                        "<query xmlns='http://jabber.org/protocol/disco#items'><item jid='upload.capulet.example'/></query>"
                                        "</iq>");
    auto infoId = test.expectPacketRandomOrder(
        u"<iq id='qx1' to='upload.capulet.example' type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"_s);
    test.inject(u"<iq id='" + infoId + u"' from='upload.capulet.example' type='result'>"
                                       "<query xmlns='http://jabber.org/protocol/disco#info'>"
                                       "<identity category='store' type='file'/>"
                                       "<feature var='urn:xmpp:http:upload:0'/>"
                                       "</query></iq>");

    auto buffer = std::make_unique<QBuffer>();
    buffer->setData("data");
    buffer->open(QIODevice::ReadOnly);
    auto upload = manager->uploadFile(std::move(buffer), u"a.txt"_s, QMimeDatabase().mimeTypeForName(u"text/plain"_s));
    auto requestId = test.expectPacketRandomOrder(u"<iq id='qx1' to='upload.capulet.example' type='get'>"
                                                  "<request xmlns='urn:xmpp:http:upload:0' filename='a.txt' size='4' content-type='text/plain'/>"
                                                  "</iq>"_s);
    const auto url = u"https://127.0.0.1:%1/a.txt"_s.arg(server.serverPort());
    test.inject(u"<iq id='" + requestId + u"' from='upload.capulet.example' type='result'>"
                                          "<slot xmlns='urn:xmpp:http:upload:0'><put url='" +
                url + u"'/><get url='" + url + u"'/></slot></iq>");

    QTRY_VERIFY(received.contains("PUT /a.txt"));
    QVERIFY(!upload->isFinished());
    upload->cancel();
    QTRY_VERIFY(upload->isFinished());
    QVERIFY(std::holds_alternative<Cancelled>(unwrap(upload->result())));
}

void tst_QXmppHttpUploadManager::testHandleStanza_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<bool>("accepted");
    QTest::addColumn<bool>("event");
    QTest::addColumn<bool>("error");

    QTest::newRow("notAccepted")
        << QByteArray("<message xmlns='jabber:client' "
                      "from='romeo@montague.example' "
                      "to='romeo@montague.example/home' "
                      "type='chat'>"
                      "<received xmlns='urn:xmpp:carbons:2'>"
                      "<forwarded xmlns='urn:xmpp:forward:0'>"
                      "<message xmlns='jabber:client' "
                      "from='juliet@capulet.example/balcony' "
                      "to='romeo@montague.example/garden' "
                      "type='chat'>"
                      "<body>What man art thou that, thus bescreen'd in night, so stumblest on my counsel?</body>"
                      "<thread>0e3141cd80894871a68e6fe6b1ec56fa</thread>"
                      "</message>"
                      "</forwarded>"
                      "</received>"
                      "</message>")
        << false << false << false;

    QTest::newRow("slotReceived")
        << QByteArray("<iq from='upload.montague.tld' id='step_03' to='romeo@montague.tld/garden' type='result'>"
                      "<slot xmlns='urn:xmpp:http:upload:0'>"
                      "<put url='https://upload.montague.tld/4a771ac1-f0b2-4a4a-9700-f2a26fa2bb67/tr%C3%A8s%20cool.jpg'>"
                      "<header name='Authorization'>Basic Base64String==</header>"
                      "<header name='Cookie'>foo=bar; user=romeo</header>"
                      "</put>"
                      "<get url='https://download.montague.tld/4a771ac1-f0b2-4a4a-9700-f2a26fa2bb67/tr%C3%A8s%20cool.jpg' />"
                      "</slot>"
                      "</iq>")
        << true << true << false;

    QTest::newRow("tooLargeError")
        << QByteArray("<iq from='upload.montague.tld' id='step_03' to='romeo@montague.tld/garden' type='error'>"
                      "<request xmlns='urn:xmpp:http:upload:0' filename='très cool.jpg' size='23456' content-type='image/jpeg' />"
                      "<error type='modify'>"
                      "<not-acceptable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas' />"
                      "<text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>File too large. The maximum file size is 20000 bytes</text>"
                      "<file-too-large xmlns='urn:xmpp:http:upload:0'>"
                      "<max-file-size>20000</max-file-size>"
                      "</file-too-large>"
                      "</error>"
                      "</iq>")
        << true << true << true;

    QTest::newRow("quotaReachedError")
        << QByteArray("<iq from='upload.montague.tld' id='step_03' to='romeo@montague.tld/garden' type='error'>"
                      "<request xmlns='urn:xmpp:http:upload:0' filename='très cool.jpg' size='23456' content-type='image/jpeg' />"
                      "<error type='wait'>"
                      "<resource-constraint xmlns='urn:ietf:params:xml:ns:xmpp-stanzas' />"
                      "<text xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'>Quota reached. You can only upload 5 files in 5 minutes</text>"
                      "<retry xmlns='urn:xmpp:http:upload:0' stamp='2017-12-03T23:42:05Z' />"
                      "</error>"
                      "</iq>")
        << true << true << true;
}

void tst_QXmppHttpUploadManager::testHandleStanza()
{
    QFETCH(QByteArray, xml);
    QFETCH(bool, accepted);
    QFETCH(bool, event);
    QFETCH(bool, error);

    TestClient test;
    auto *manager = test.addNewExtension<QXmppUploadRequestManager>();

    bool eventReceived = false;
    bool errorReceived = false;

    QObject context;
    connect(manager, &QXmppUploadRequestManager::slotReceived, &context, [&](const auto &) {
        eventReceived = true;
        errorReceived = false;
    });
    connect(manager, &QXmppUploadRequestManager::requestFailed, &context, [&](const auto &) {
        eventReceived = true;
        errorReceived = true;
    });

    bool realAccepted = TestClient::handleStanza(manager, xmlToDom(xml));

    QCOMPARE(realAccepted, accepted);
    QCOMPARE(eventReceived, event);
    QCOMPARE(errorReceived, error);
}

void tst_QXmppHttpUploadManager::testDiscoveryService_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<bool>("discovered");

    QTest::newRow("mixDiscoveryStanzaIq")
        << QByteArray("<iq from='mix.shakespeare.example' id='lx09df27' to='hag66@shakespeare.example/UUID-c8y/1573' type='result'>"
                      "<query xmlns='http://jabber.org/protocol/disco#info'>"
                      "<identity category='conference' name='Shakespearean Chat Service' type='mix '/>"
                      "<feature var='urn:xmpp:mix:core:1' />"
                      "<feature var='urn:xmpp:mix:core:1#searchable' />"
                      "</query>"
                      "</iq>")
        << false;

    QTest::newRow("HTTPUploadDiscoveryStanzaIq")
        << "<iq from='" +
            UPLOAD_SERVICE_NAME.toUtf8() +
            "' id='step_02' to='romeo@montague.tld/garden' type='result'>"
            "<query xmlns='http://jabber.org/protocol/disco#info'>"
            "<identity category='store' type='file' name='HTTP File Upload' />"
            "<feature var='urn:xmpp:http:upload:0' />"
            "<x type='result' xmlns='jabber:x:data'>"
            "<field var='FORM_TYPE' type='hidden'>"
            "<value>urn:xmpp:http:upload:0</value>"
            "</field>"
            "<field var='max-file-size'>"
            "<value>" +
            QByteArray::number(MAX_FILE_SIZE) +
            "</value>"
            "</field>"
            "</x>"
            "</query>"
            "</iq>"
        << true;

    QTest::newRow("correct disco info with multiple forms")
        << "<iq from='" +
            UPLOAD_SERVICE_NAME.toUtf8() +
            "' id='step_02' to='romeo@montague.tld/garden' type='result'>"
            "<query xmlns='http://jabber.org/protocol/disco#info'>"
            "<identity category='store' type='file' name='HTTP File Upload' />"
            "<feature var='urn:xmpp:http:upload:0' />"
            "<x type='result' xmlns='jabber:x:data'>"
            "<field var='FORM_TYPE' type='hidden'>"
            "<value>urn:xmpp:http:upload:2</value>"
            "</field>"
            "</x>"
            "<x type='result' xmlns='jabber:x:data'>"
            "<field var='FORM_TYPE' type='hidden'>"
            "<value>urn:xmpp:http:upload:0</value>"
            "</field>"
            "<field var='max-file-size'>"
            "<value>" +
            QByteArray::number(MAX_FILE_SIZE) +
            "</value>"
            "</field>"
            "</x>"
            "<x type='result' xmlns='jabber:x:data'>"
            "<field var='FORM_TYPE' type='hidden'>"
            "<value>urn:xmpp:http:new-fancy-upload:0</value>"
            "</field>"
            "</x>"
            "</query>"
            "</iq>"
        << true;
}

void tst_QXmppHttpUploadManager::testDiscoveryService()
{
    QFETCH(QByteArray, xml);
    QFETCH(bool, discovered);

    TestClient test;
    auto *discovery = test.addNewExtension<QXmppDiscoveryManager>();
    auto *manager = test.addNewExtension<QXmppUploadRequestManager>();

    bool accepted = TestClient::handleStanza(discovery, xmlToDom(xml));
    QCOMPARE(accepted, true);
    QCOMPARE(manager->serviceFound(), discovered);

    if (manager->serviceFound()) {
        QCOMPARE(manager->uploadServices().at(0).jid(), UPLOAD_SERVICE_NAME);
        QCOMPARE(manager->uploadServices().at(0).sizeLimit(), qint64(MAX_FILE_SIZE));
    }
}

void tst_QXmppHttpUploadManager::testSending_data()
{
    QTest::addColumn<QFileInfo>("fileInfo");
    QTest::addColumn<QString>("fileName");
    QTest::addColumn<qint64>("fileSize");
    QTest::addColumn<QString>("fileType");

    QTest::newRow("fileInfo")
        << QFileInfo(":/test.svg")
        << "test.svg"
        << 2280LL
        << "image/svg+xml";

    QTest::newRow("fileWithSizeBelowLimit")
        << QFileInfo()
        << "whatever.jpeg"
        << 698547LL
        << "image/jpeg";

    QTest::newRow("fileWithSizeAboveLimit")
        << QFileInfo()
        << "some.pdf"
        << 65896498547LL
        << "application/pdf";

    // there is no size above limit handling in request manager
    // there is also no code that selects an upload service with proper
    // size limit above requesting file size.
    // Is it something to worry about?
}

void tst_QXmppHttpUploadManager::testSending()
{
    QFETCH(QFileInfo, fileInfo);
    QFETCH(QString, fileName);
    QFETCH(qint64, fileSize);
    QFETCH(QString, fileType);

    auto expectedMimeType = QMimeDatabase().mimeTypeForName(fileType);

    TestClient test;
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *manager = test.addNewExtension<QXmppUploadRequestManager>();

    addUploadService(test);

    QString returnId;
    if (!fileInfo.baseName().isEmpty()) {
        returnId = manager->requestUploadSlot(fileInfo);
    } else {
        returnId = manager->requestUploadSlot(fileName, fileSize, expectedMimeType);
    }

    QXmppHttpUploadRequestIq iq;
    parsePacket(iq, test.takePacket().toUtf8());

    QCOMPARE(iq.type(), QXmppIq::Get);
    QCOMPARE(iq.to(), UPLOAD_SERVICE_NAME);
    QCOMPARE(iq.fileName(), fileName);
    QCOMPARE(iq.size(), fileSize);
    QCOMPARE(iq.contentType(), expectedMimeType);

    // The client is not connected, so we never get an ID back (the packet was not sent).
    QVERIFY(returnId.isNull());
}

void tst_QXmppHttpUploadManager::testSendingFuture_data()
{
    testSending_data();
}

void tst_QXmppHttpUploadManager::testSendingFuture()
{
    QFETCH(QFileInfo, fileInfo);
    QFETCH(QString, fileName);
    QFETCH(qint64, fileSize);
    QFETCH(QString, fileType);

    auto expectedMimeType = QMimeDatabase().mimeTypeForName(fileType);

    TestClient test;
    test.addNewExtension<QXmppDiscoveryManager>();
    auto *manager = test.addNewExtension<QXmppUploadRequestManager>();

    addUploadService(test);

    auto future = [=]() {
        if (!fileInfo.baseName().isEmpty()) {
            return manager->requestSlot(fileInfo);
        } else {
            return manager->requestSlot(fileName, fileSize, expectedMimeType);
        }
    }();

    QVERIFY(!future.isFinished());

    // check sent packet
    QXmppHttpUploadRequestIq iq;
    parsePacket(iq, test.takePacket().toUtf8());

    QCOMPARE(iq.type(), QXmppIq::Get);
    QCOMPARE(iq.to(), UPLOAD_SERVICE_NAME);
    QCOMPARE(iq.fileName(), fileName);
    QCOMPARE(iq.size(), fileSize);
    QCOMPARE(iq.contentType(), expectedMimeType);

    // inject reply
    QByteArray reply =
        "<iq from='" + iq.to().toUtf8() + "' id='" + iq.id().toUtf8() + "' to='" + iq.from().toUtf8() +
        "' type='result'>"
        "<slot xmlns='urn:xmpp:http:upload:0'>"
        "<put url='https://upload.montague.tld/4a771ac1-f0b2-4a4a-9700-f2a26fa2bb67/tr%C3%A8s%20cool.jpg'>"
        "<header name='Authorization'>Basic Base64String==</header>"
        "<header name='Content-type'>application/json</header>"
        "<header name='Cookie'>foo=bar; user=romeo</header>"
        "</put>"
        "<get url='https://download.montague.tld/4a771ac1-f0b2-4a4a-9700-f2a26fa2bb67/tr%C3%A8s%20cool.jpg' />"
        "</slot>"
        "</iq>";
    test.inject(reply);
    auto slot = expectFutureVariant<QXmppHttpUploadSlotIq>(future);

    QCOMPARE(slot.getUrl(), QUrl("https://download.montague.tld/4a771ac1-f0b2-4a4a-9700-f2a26fa2bb67/tr%C3%A8s%20cool.jpg"));
    QCOMPARE(slot.putUrl(), QUrl("https://upload.montague.tld/4a771ac1-f0b2-4a4a-9700-f2a26fa2bb67/tr%C3%A8s%20cool.jpg"));
    // checks that the disallowed 'Content-type' header is not set
    QCOMPARE(slot.putHeaders().size(), 2);
    QCOMPARE(slot.putHeaders().keys()[0], u"Authorization"_s);
    QCOMPARE(slot.putHeaders().keys()[1], u"Cookie"_s);
}

void tst_QXmppHttpUploadManager::testUploadService()
{
    QXmppUploadService service;
    QCOMPARE(service.sizeLimit(), -1LL);
    QVERIFY(service.jid().isNull());

    service.setSizeLimit(256LL * 1024LL * 1024LL);
    QCOMPARE(service.sizeLimit(), 256LL * 1024LL * 1024LL);

    service.setJid(u"upload.shakespeare.lit"_s);
    QCOMPARE(service.jid(), u"upload.shakespeare.lit"_s);
}

void tst_QXmppHttpUploadManager::testUpload()
{
    using DiscoInfoResult = std::variant<QXmppDiscoveryIq, QXmppError>;

    SKIP_IF_INTEGRATION_TESTS_DISABLED()

    TestClient test;
    auto *disco = test.addNewExtension<QXmppDiscoveryManager>();
    test.addNewExtension<QXmppUploadRequestManager>();
    auto *netManager = new QNetworkAccessManager(&test);
    if (IntegrationTests::ignoreSslErrors()) {
        connect(netManager, &QNetworkAccessManager::sslErrors, netManager, [](QNetworkReply *reply, const QList<QSslError> &) {
            reply->ignoreSslErrors();
        });
    }
    auto *uploadManager = test.addNewExtension<QXmppHttpUploadManager>(netManager);

    test.connectToServer(IntegrationTests::clientConfiguration());
    QSignalSpy(&test, &QXmppClient::connected).wait();
    QVERIFY(test.isConnected());

    // get server items
    auto items = expectVariant<QList<QXmppDiscoItem>>(wait(disco->items(test.configuration().domain()).toFuture(this)));
    // request disco info for each item
    auto infoFutures = transform<std::vector<std::tuple<QString, QXmppTask<Result<QXmppDiscoInfo>>>>>(items, [disco](const auto &item) {
        return std::tuple { item.jid(), disco->info(item.jid(), item.node()) };
    });
    auto uploadServiceJid = [&]() {
        for (auto &[jid, task] : infoFutures) {
            auto result = expectVariant<QXmppDiscoInfo>(wait(task.toFuture(this)));
            for (const auto &identity : result.identities()) {
                if (identity.category() == u"store" &&
                    identity.type() == u"file" &&
                    result.features().contains("urn:xmpp:http:upload:0")) {
                    return jid;
                }
            }
        }
        return QString();
    }();

    // check whether the server supports HTTP File Upload
    if (uploadServiceJid.isEmpty()) {
        QSKIP("The server does not support HTTP File Upload.");
    }

    auto upload = uploadManager->uploadFile(QFileInfo(":/test.svg"), "test_renamed.png", uploadServiceJid);
    QVERIFY2(!upload->isFinished(), "Uploading resulted instantly in an error");

    {
        // check sent request
        QXmppHttpUploadRequestIq iq;
        parsePacket(iq, test.takeLastPacket().toUtf8());

        QCOMPARE(iq.contentType().name(), u"image/svg+xml"_s);
        QCOMPARE(iq.fileName(), u"test_renamed.png"_s);
        QCOMPARE(iq.size(), 2280LL);
    }

    // test signals
    QSignalSpy finishedSpy(upload.get(), &QXmppHttpUpload::finished);
    QSignalSpy progressSpy(upload.get(), &QXmppHttpUpload::progressChanged);
    QTRY_COMPARE(finishedSpy.size(), 1);

    // test result
    auto result = upload->result().value();
    if (std::holds_alternative<QXmppError>(result)) {
        qDebug() << "Upload failed:" << std::get<QXmppError>(result).description;
        QVERIFY2(false, "Uploading the file failed");
    }
    QVERIFY(!progressSpy.empty());

    auto url = expectVariant<QUrl>(std::move(result));
    QCOMPARE(upload->bytesSent(), 2280ULL);
    QCOMPARE(upload->bytesTotal(), 2280ULL);
    QCOMPARE(upload->progress(), 1.0);

    qDebug() << "Uploaded file to" << url.toDisplayString();
}

}  // namespace HttpUpload

QT_WARNING_POP

// ============================================================

namespace Transfer {

class tst_QXmppTransferManager : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void init();
    Q_SLOT void testSendFile_data();
    Q_SLOT void testSendFile();

    Q_SLOT void acceptFile(QXmppTransferJob *job);

    QBuffer receiverBuffer;
    QXmppTransferJob *receiverJob;
};

void tst_QXmppTransferManager::init()
{
    receiverBuffer.close();
    receiverBuffer.setData(QByteArray());
    receiverJob = nullptr;
}

void tst_QXmppTransferManager::acceptFile(QXmppTransferJob *job)
{
    receiverJob = job;
    receiverBuffer.open(QIODevice::WriteOnly);
    job->accept(&receiverBuffer);
}

void tst_QXmppTransferManager::testSendFile_data()
{
    QTest::addColumn<QXmppTransferJob::Method>("senderMethods");
    QTest::addColumn<QXmppTransferJob::Method>("receiverMethods");
    QTest::addColumn<bool>("works");

#ifdef Q_OS_WIN
    // On Windows CI, SOCKS transfers fail due to network interface issues in VM environments.
    // The discovered IP addresses may not be reachable from within the same machine.
    // Only test InBand transfers on Windows.
    QTest::newRow("inband - any") << QXmppTransferJob::InBandMethod << QXmppTransferJob::AnyMethod << true;
    QTest::newRow("inband - inband") << QXmppTransferJob::InBandMethod << QXmppTransferJob::InBandMethod << true;
    QTest::newRow("inband - socks") << QXmppTransferJob::InBandMethod << QXmppTransferJob::SocksMethod << false;
#else
    QTest::newRow("any - any") << QXmppTransferJob::AnyMethod << QXmppTransferJob::AnyMethod << true;
    QTest::newRow("any - inband") << QXmppTransferJob::AnyMethod << QXmppTransferJob::InBandMethod << true;
    QTest::newRow("any - socks") << QXmppTransferJob::AnyMethod << QXmppTransferJob::SocksMethod << true;

    QTest::newRow("inband - any") << QXmppTransferJob::InBandMethod << QXmppTransferJob::AnyMethod << true;
    QTest::newRow("inband - inband") << QXmppTransferJob::InBandMethod << QXmppTransferJob::InBandMethod << true;
    QTest::newRow("inband - socks") << QXmppTransferJob::InBandMethod << QXmppTransferJob::SocksMethod << false;

    QTest::newRow("socks - any") << QXmppTransferJob::SocksMethod << QXmppTransferJob::AnyMethod << true;
    QTest::newRow("socks - inband") << QXmppTransferJob::SocksMethod << QXmppTransferJob::InBandMethod << false;
    QTest::newRow("socks - socks") << QXmppTransferJob::SocksMethod << QXmppTransferJob::SocksMethod << true;
#endif
}

void tst_QXmppTransferManager::testSendFile()
{
    QFETCH(QXmppTransferJob::Method, senderMethods);
    QFETCH(QXmppTransferJob::Method, receiverMethods);
    QFETCH(bool, works);

    const QString testDomain("localhost");
    const QHostAddress testHost(QHostAddress::LocalHost);
    // a free port, so tests can run at the same time
    const quint16 testPort = [&] {
        QTcpServer server;
        server.listen(testHost);
        return server.serverPort();
    }();

    QXmppLogger logger;
    logger.setLoggingType(QXmppLogger::StdoutLogging);

    // prepare server
    TestPasswordChecker passwordChecker;
    passwordChecker.addCredentials("sender", "testpwd");
    passwordChecker.addCredentials("receiver", "testpwd");

    QXmppServer server;
    server.setDomain(testDomain);
    server.setLogger(&logger);
    server.setPasswordChecker(&passwordChecker);
    server.listenForClients(testHost, testPort);

    // prepare sender
    TestClient sender;
    auto *senderManager = new QXmppTransferManager;
    senderManager->setSupportedMethods(senderMethods);
    sender.addExtension(senderManager);
    sender.setLogger(&logger);

    QXmppConfiguration config;
    config.setDomain(testDomain);
    config.setHost(testHost.toString());
    config.setPort(testPort);
    config.setUser("sender");
    config.setPassword("testpwd");
    // the test server does not support TLS
    config.setStreamSecurityMode(QXmppConfiguration::TLSDisabled);
    sender.connectToServer(config);
    sender.waitForConnect();
    QCOMPARE(sender.isConnected(), true);

    // prepare receiver
    TestClient receiver;
    auto *receiverManager = new QXmppTransferManager;
    receiverManager->setSupportedMethods(receiverMethods);
    connect(receiverManager, &QXmppTransferManager::fileReceived,
            this, &tst_QXmppTransferManager::acceptFile);
    receiver.addExtension(receiverManager);
    receiver.setLogger(&logger);

    config.setUser("receiver");
    config.setPassword("testpwd");
    receiver.connectToServer(config);
    receiver.waitForConnect();
    QCOMPARE(receiver.isConnected(), true);

    // send file
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);

    QXmppTransferJob *senderJob = senderManager->sendFile(receiver.configuration().jid(), ":/test.svg");
    QVERIFY(senderJob);
    QCOMPARE(senderJob->localFileUrl(), QUrl::fromLocalFile(":/test.svg"));
    connect(senderJob, &QXmppTransferJob::finished, &loop, &QEventLoop::quit);
    timeout.start(10000);
    loop.exec();
    QVERIFY2(senderJob->state() == QXmppTransferJob::FinishedState, "Sender job timed out");

    if (works) {
        QCOMPARE(senderJob->error(), QXmppTransferJob::NoError);

        // finish receiving file
        QVERIFY(receiverJob);
        connect(receiverJob, &QXmppTransferJob::finished, &loop, &QEventLoop::quit);
        timeout.start(10000);
        loop.exec();
        QVERIFY2(receiverJob->state() == QXmppTransferJob::FinishedState, "Receiver job timed out");

        QCOMPARE(receiverJob->error(), QXmppTransferJob::NoError);

        // check received file
        QFile expectedFile(":/test.svg");
        QVERIFY(expectedFile.open(QIODevice::ReadOnly));
        const QByteArray expectedData = expectedFile.readAll();
        QCOMPARE(receiverBuffer.data(), expectedData);
    } else {
        QCOMPARE(senderJob->error(), QXmppTransferJob::AbortError);

        QVERIFY(!receiverJob);

        QCOMPARE(receiverBuffer.data(), QByteArray());
    }
}

}  // namespace Transfer

// ============================================================

// tests the deprecated uploadFile() taking a provider
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED

namespace FileHashing {

using namespace QXmpp;
using namespace QXmpp::Private;

// as many files are hashed at the same time
constexpr int THREAD_COUNT = 2;

// Transfers are finished by the tests.
class TestProvider : public QXmppFileSharingProvider
{
public:
    using SourceType = QXmppHttpFileSource;

    struct TestUpload : Upload {
        void cancel() override { }
    };
    struct TestDownload : Download {
        void cancel() override { }
    };

    std::shared_ptr<Download> downloadFile(const std::any &, std::unique_ptr<QIODevice>, std::function<void(quint64, quint64)>, std::function<void(DownloadResult)> reportFinished) override
    {
        finishDownload = std::move(reportFinished);
        return std::make_shared<TestDownload>();
    }
    std::shared_ptr<Upload> uploadFile(std::unique_ptr<QIODevice>, const QXmppFileMetadata &, std::function<void(quint64, quint64)>, std::function<void(UploadResult)> reportFinished) override
    {
        finishUpload = std::move(reportFinished);
        return std::make_shared<TestUpload>();
    }

    std::function<void(DownloadResult)> finishDownload;
    std::function<void(UploadResult)> finishUpload;
};

// Runs something for as many endless files as are hashed at the same time and checks that they do
// not block hashing other files.
template<typename Function>
static void testNotBlocked(Function startAndStop)
{
    if (!QFile::exists(u"/dev/zero"_s)) {
        QSKIP("Requires an endless file");
    }
    for (int i = 0; i < THREAD_COUNT; i++) {
        startAndStop();
        if (QTest::currentTestFailed()) {
            return;
        }
    }
    auto buffer = std::make_unique<QBuffer>();
    buffer->setData("abc");
    QVERIFY(buffer->open(QIODevice::ReadOnly));
    auto future = calculateHashes(std::move(buffer), { HashAlgorithm::Sha256 });
    QTRY_VERIFY(future.isFinished());
    expectVariant<std::vector<QXmppHash>>(future.result()->result);
}

class tst_FileHashing : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void uploadSuccess();
    Q_SLOT void uploadDestroyed();
    Q_SLOT void uploadFailed();
    Q_SLOT void uploadManagerDestroyed();
    Q_SLOT void uploadCancelledWhileHashing();
};

void tst_FileHashing::uploadSuccess()
{
    QTemporaryDir directory;
    const auto path = directory.filePath(u"file"_s);
    QFile file(path);
    QVERIFY(file.open(QIODevice::WriteOnly));
    const auto data = QByteArray(500000, 'x');
    QCOMPARE(file.write(data), data.size());
    file.close();

    QXmppClient client;
    auto *manager = client.addNewExtension<QXmppFileSharingManager>();
    auto provider = std::make_shared<TestProvider>();
    auto upload = manager->uploadFile(provider, path);
    provider->finishUpload(std::any(QXmppHttpFileSource(QUrl(u"https://example.org/file"_s))));
    QTRY_VERIFY(upload->isFinished());

    const auto hashes = expectVariant<QXmppFileUpload::FileResult>(upload->result()).fileShare.metadata().hashes();
    QCOMPARE(hashes.size(), 2);
    QCOMPARE(hashes.at(0).hash(), QCryptographicHash::hash(data, QCryptographicHash::Sha256));
    QCOMPARE(hashes.at(1).hash(), QCryptographicHash::hash(data, QCryptographicHash::Blake2b_256));
}

void tst_FileHashing::uploadDestroyed()
{
    QXmppClient client;
    auto *manager = client.addNewExtension<QXmppFileSharingManager>();
    testNotBlocked([&] {
        auto provider = std::make_shared<TestProvider>();
        auto upload = manager->uploadFile(provider, u"/dev/zero"_s);
        QVERIFY(!upload->isFinished());
    });
}

void tst_FileHashing::uploadFailed()
{
    QXmppClient client;
    auto *manager = client.addNewExtension<QXmppFileSharingManager>();
    std::vector<std::shared_ptr<QXmppFileUpload>> uploads;
    testNotBlocked([&] {
        auto provider = std::make_shared<TestProvider>();
        auto upload = manager->uploadFile(provider, u"/dev/zero"_s);
        provider->finishUpload(QXmppError { u"Upload failed"_s, {} });
        QVERIFY(upload->isFinished());
        expectVariant<QXmppError>(upload->result());
        uploads.push_back(std::move(upload));
    });
}

void tst_FileHashing::uploadManagerDestroyed()
{
    std::vector<std::shared_ptr<QXmppFileUpload>> uploads;
    testNotBlocked([&] {
        QXmppClient client;
        auto *manager = client.addNewExtension<QXmppFileSharingManager>();
        uploads.push_back(manager->uploadFile(std::make_shared<TestProvider>(), u"/dev/zero"_s));
        QVERIFY(!uploads.back()->isFinished());
    });
}

void tst_FileHashing::uploadCancelledWhileHashing()
{
    if (!QFile::exists(u"/dev/zero"_s)) {
        QSKIP("Requires an endless file");
    }
    QXmppClient client;
    auto *manager = client.addNewExtension<QXmppFileSharingManager>();
    auto provider = std::make_shared<TestProvider>();
    auto upload = manager->uploadFile(provider, u"/dev/zero"_s);
    provider->finishUpload(std::any(QXmppHttpFileSource(QUrl(u"https://example.org/file"_s))));
    QCoreApplication::processEvents();
    QVERIFY(!upload->isFinished());

    QSignalSpy finished(upload.get(), &QXmppFileUpload::finished);
    upload->cancel();
    QVERIFY(upload->isFinished());
    expectVariant<Cancelled>(upload->result());
    QTest::qWait(50);
    QCOMPARE(finished.size(), 1);
}

}  // namespace FileHashing

QT_WARNING_POP

// ============================================================

namespace OmemoMediaSharing {

using namespace QXmpp;
using namespace QXmpp::Private::OmemoMediaSharing;

class tst_OmemoMediaSharing : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void aesGcmUrl_data();
    Q_SLOT void aesGcmUrl();
    Q_SLOT void parseBody_data();
    Q_SLOT void parseBody();
    Q_SLOT void parseBodyUrls_data();
    Q_SLOT void parseBodyUrls();
};

// example of XEP-0454
constexpr auto EXAMPLE_URL = u"https://download.montague.tld/4a771ac1-f0b2-4a4a-9700-f2a26fa2bb67/tr%C3%A8s%20cool.jpg";
constexpr auto EXAMPLE_IV = "8c3d050e9386ec173861778f";
constexpr auto EXAMPLE_KEY = "68e9af38a97aaf82faa4063b4d0878a61261534410c8a84331eaac851759f587";
constexpr auto EXAMPLE_AESGCM_URL = u"aesgcm://download.montague.tld/4a771ac1-f0b2-4a4a-9700-f2a26fa2bb67/tr%C3%A8s%20cool.jpg#8c3d050e9386ec173861778f68e9af38a97aaf82faa4063b4d0878a61261534410c8a84331eaac851759f587";

static QXmppEncryptedFileSource exampleSource()
{
    QXmppEncryptedFileSource source;
    source.setCipher(Aes256GcmNoPad);
    source.setIv(QByteArray::fromHex(EXAMPLE_IV));
    source.setKey(QByteArray::fromHex(EXAMPLE_KEY));
    source.setHttpSources({ QXmppHttpFileSource(QUrl(QString(EXAMPLE_URL))) });
    return source;
}

void tst_OmemoMediaSharing::aesGcmUrl_data()
{
    QTest::addColumn<QXmppEncryptedFileSource>("source");
    QTest::addColumn<std::optional<QString>>("url");

    QTest::newRow("example") << exampleSource() << std::optional<QString>(EXAMPLE_AESGCM_URL);

    auto source = exampleSource();
    source.setCipher(Aes256CbcPkcs7);
    QTest::newRow("cbc") << source << std::optional<QString>();

    source = exampleSource();
    source.setCipher(Aes128GcmNoPad);
    source.setKey(QByteArray(16, 'k'));
    QTest::newRow("aes128") << source << std::optional<QString>();

    source = exampleSource();
    source.setIv(QByteArray(32, 'i'));
    QTest::newRow("iv-size") << source << std::optional<QString>();

    // XEP-0454: 12 bytes, the 16 bytes of early implementations are only accepted when receiving
    source = exampleSource();
    source.setIv(QByteArray(16, 'i'));
    QTest::newRow("legacy-iv-size") << source << std::optional<QString>();

    source = exampleSource();
    source.setHttpSources({ QXmppHttpFileSource(QUrl(u"http://download.montague.tld/file.jpg"_s)) });
    QTest::newRow("http") << source << std::optional<QString>();

    source.setHttpSources({ QXmppHttpFileSource(QUrl(u"http://download.montague.tld/file.jpg"_s)), QXmppHttpFileSource(QUrl(QString(EXAMPLE_URL))) });
    QTest::newRow("https-second") << source << std::optional<QString>(EXAMPLE_AESGCM_URL);
}

void tst_OmemoMediaSharing::aesGcmUrl()
{
    QFETCH(QXmppEncryptedFileSource, source);
    QFETCH(std::optional<QString>, url);

    QCOMPARE(OmemoMediaSharing::aesGcmUrl(source), url);
}

void tst_OmemoMediaSharing::parseBody_data()
{
    QTest::addColumn<QString>("body");
    QTest::addColumn<bool>("valid");

    const auto url = QString(EXAMPLE_AESGCM_URL);
    QTest::newRow("example") << url << true;
    QTest::newRow("trailing-newline") << url + u"\n"_s << true;
    QTest::newRow("thumbnail") << url + u"\ndata:image/jpeg;base64,/9j/4AAQSkZJRgABAQ=="_s << true;
    QTest::newRow("thumbnail-xep") << url + u"\ndata:image/jpeg,/9j/4AAQSkZJRgABAQ=="_s << true;
    QTest::newRow("thumbnail-png") << url + u"\ndata:image/png;base64,iVBORw0KGgo="_s << false;
    QTest::newRow("thumbnail-invalid") << url + u"\ndata:image/jpeg;base64,%%%"_s << false;
    QTest::newRow("text-before") << u"Look: "_s + url << false;
    QTest::newRow("text-after") << url + u" nice"_s << false;
    QTest::newRow("two-urls") << url + u"\n"_s + url << false;
    QTest::newRow("https") << QString(EXAMPLE_URL) + u"#8c3d050e9386ec173861778f68e9af38a97aaf82faa4063b4d0878a61261534410c8a84331eaac851759f587"_s << false;
    QTest::newRow("no-fragment") << url.left(url.indexOf(u'#')) << false;
    QTest::newRow("short-fragment") << url.chopped(2) << false;
    QTest::newRow("no-hex") << url.chopped(1) + u"x"_s << false;
    QTest::newRow("percent-encoded") << url.chopped(2) + u"%41"_s << false;
    QTest::newRow("legacy-iv") << url.left(url.indexOf(u'#') + 1) + u"8c3d050e9386ec173861778f00000000"_s + QString::fromLatin1(EXAMPLE_KEY) << true;
}

// URLs as sent by different clients
void tst_OmemoMediaSharing::parseBodyUrls_data()
{
    QTest::addColumn<QString>("body");
    QTest::addColumn<QString>("url");
    QTest::addColumn<int>("ivSize");

    const auto ivAndKey = QString::fromLatin1(EXAMPLE_IV) + QString::fromLatin1(EXAMPLE_KEY);
    QTest::newRow("uppercase-hex") << u"aesgcm://upload.example.org/a.jpg#"_s + ivAndKey.toUpper() << u"https://upload.example.org/a.jpg"_s << 12;
    QTest::newRow("uppercase-scheme") << u"AESGCM://upload.example.org/a.jpg#"_s + ivAndKey << u"https://upload.example.org/a.jpg"_s << 12;
    QTest::newRow("port") << u"aesgcm://upload.example.org:5443/a.jpg#"_s + ivAndKey << u"https://upload.example.org:5443/a.jpg"_s << 12;
    QTest::newRow("query") << u"aesgcm://upload.example.org/a.jpg?token=x#"_s + ivAndKey << u"https://upload.example.org/a.jpg?token=x"_s << 12;
    QTest::newRow("ipv6") << u"aesgcm://[2001:db8::1]/a.jpg#"_s + ivAndKey << u"https://[2001:db8::1]/a.jpg"_s << 12;
    QTest::newRow("legacy-iv") << u"aesgcm://upload.example.org/a.jpg#00000000"_s + ivAndKey << u"https://upload.example.org/a.jpg"_s << 16;
}

void tst_OmemoMediaSharing::parseBodyUrls()
{
    QFETCH(QString, body);
    QFETCH(QString, url);
    QFETCH(int, ivSize);

    const auto parsed = OmemoMediaSharing::parseBody(body);
    QVERIFY(parsed);
    QCOMPARE(parsed->encryptedSources().size(), 1);
    const auto &source = parsed->encryptedSources().constFirst();
    QCOMPARE(source.httpSources().constFirst().url(), QUrl(url));
    QCOMPARE(source.iv().size(), ivSize);
    QCOMPARE(source.key(), QByteArray::fromHex(EXAMPLE_KEY));
}

void tst_OmemoMediaSharing::parseBody()
{
    QFETCH(QString, body);
    QFETCH(bool, valid);

    auto parsed = OmemoMediaSharing::parseBody(body);
    QCOMPARE(parsed.has_value(), valid);
    if (!parsed) {
        return;
    }

    const auto &file = *parsed;
    QCOMPARE(file.metadata().filename(), u"très cool.jpg"_s);
    QCOMPARE(file.metadata().mediaType()->name(), u"image/jpeg"_s);
    QCOMPARE(file.encryptedSources().size(), 1);
    const auto &source = file.encryptedSources().constFirst();
    const auto url = body.trimmed().section(u'\n', 0, 0);
    QCOMPARE(source.cipher(), Aes256GcmNoPad);
    QCOMPARE(source.iv(), QByteArray::fromHex(url.section(u'#', 1).toLatin1()).chopped(32));
    QCOMPARE(source.key(), QByteArray::fromHex(EXAMPLE_KEY));
    QCOMPARE(source.httpSources().size(), 1);
    QCOMPARE(source.httpSources().constFirst().url(), QUrl(QString(EXAMPLE_URL)));
    // not sent with a legacy IV
    QCOMPARE(OmemoMediaSharing::aesGcmUrl(source), source.iv().size() == 12 ? std::optional(url) : std::nullopt);

    const bool hasThumbnail = body.contains(u"data:");
    QCOMPARE(file.metadata().thumbnails().size(), hasThumbnail ? 1 : 0);
    QCOMPARE(file.thumbnailData({}).has_value(), hasThumbnail);
    if (hasThumbnail) {
        QCOMPARE(unwrap(file.thumbnailData({})), QByteArray::fromBase64("/9j/4AAQSkZJRgABAQ=="));
        QCOMPARE(file.metadata().thumbnails().constFirst().mediaType().name(), u"image/jpeg"_s);
        QCOMPARE(file.metadata().thumbnails().constFirst().uri(), u"data:image/jpeg;base64,/9j/4AAQSkZJRgABAQ=="_s);
    }
}

}  // namespace OmemoMediaSharing

// ============================================================

#ifdef WITH_ENCRYPTION

namespace FileEncryption {

using namespace QXmpp;
using namespace QXmpp::Private;
using namespace QXmpp::Private::Encryption;

class tst_QXmppFileEncryption : public QObject
{
    Q_OBJECT

private:
    // host names are on the internet, without resolving them
    Q_SLOT void init()
    {
        setHostLookup([](const QString &) { return QList { QHostAddress(u"1.1.1.1"_s) }; });
    }
    Q_SLOT void cleanup() { setHostLookup({}); }
    Q_SLOT void basic();
    Q_SLOT void invalidSources();
    Q_SLOT void deviceEncrypt();
    Q_SLOT void deviceDecrypt_data();
    Q_SLOT void deviceDecrypt();
    Q_SLOT void deviceEncryptChangedFile();
    Q_SLOT void paddingSize();
    Q_SLOT void deviceEncryptReadAfterEnd();
    Q_SLOT void deviceDecryptFinishTwice();
    Q_SLOT void deviceDecryptWriteError();
    Q_SLOT void errorQueueCleared();
    Q_SLOT void invalidKeyOrIv();
    Q_SLOT void processInvalid();
    Q_SLOT void gcmKnownVector();
    Q_SLOT void gcmTag();
    Q_SLOT void gcmTagMismatch_data();
    Q_SLOT void gcmTagMismatch();
    Q_SLOT void gcmWithoutTag();
    Q_SLOT void gcmChunked();
    Q_SLOT void downloadAesGcm_data();
    Q_SLOT void downloadAesGcm();
    Q_SLOT void downloadAesGcmHash_data();
    Q_SLOT void downloadAesGcmHash();
    Q_SLOT void downloadCutOff_data();
    Q_SLOT void downloadCutOff();
    Q_SLOT void downloadCutOffLarge_data();
    Q_SLOT void downloadCutOffLarge();
    Q_SLOT void downloadAbortTooLarge_data();
    Q_SLOT void downloadAbortTooLarge();
    Q_SLOT void downloadUnencryptedNotCutOff();
    Q_SLOT void metadataSize_data();
    Q_SLOT void metadataSize();
    Q_SLOT void uploadDefaultCipher();
    Q_SLOT void uploadSentAgain_data();
    Q_SLOT void uploadSentAgain();
};

// also tests the deprecated downloadFile() writing into a QIODevice
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED

void tst_QXmppFileEncryption::basic()
{
    QByteArray data =
        "This is an example text message";
    QByteArray key = "12345678901234567890123456789012";
    QByteArray iv = "1234567890123456";

    auto encrypted = process(data, Aes256CbcPkcs7, Encode, key, iv);
    qDebug() << data.size() << "->" << encrypted.size();
    auto decrypted = process(encrypted, Aes256CbcPkcs7, Decode, key, iv);
    QCOMPARE(decrypted, data);
}

// Keys, IVs and sources of received files may be invalid.
void tst_QXmppFileEncryption::invalidSources()
{
    QByteArray data = "This is an example text message";
    QByteArray key = "12345678901234567890123456789012";
    QByteArray iv = "1234567890123456";

    QXmppEncryptedFileSharingProvider provider(nullptr, nullptr);
    bool failed = false;
    auto buffer = std::make_unique<QBuffer>();
    buffer->open(QIODevice::WriteOnly);
    provider.downloadFile(std::any(QXmppEncryptedFileSource()), std::move(buffer), [](quint64, quint64) {}, [&](QXmppFileSharingProvider::DownloadResult &&result) { failed = std::holds_alternative<QXmppError>(result); });
    QVERIFY(failed);

    // too short keys and IVs are not read beyond their end
    QVERIFY(process(data, Aes256CbcPkcs7, Encode, key, "short").isEmpty());
    QVERIFY(process(data, Aes256CbcPkcs7, Encode, "short", iv).isEmpty());
    for (auto cipher : { Aes128GcmNoPad, Aes256GcmNoPad, Aes256CbcPkcs7 }) {
        for (const auto &[shortKey, shortIv] : { std::pair { QByteArray("short"), iv }, std::pair { key, QByteArray() } }) {
            QByteArray output;
            auto buffer = std::make_unique<QBuffer>(&output);
            buffer->open(QIODevice::WriteOnly);
            DecryptionDevice device(std::move(buffer), cipher, shortKey, shortIv);
            device.write(data);
            QVERIFY(device.finish() != DecryptionDevice::Success);
            QVERIFY(output.isEmpty());
        }
    }
}

void tst_QXmppFileEncryption::deviceEncrypt()
{
    QByteArray data =
        "v2qtI8tx5DxM6axUAZ+xsEwrtb0VYafAPlMWqpVMG+5PBE5wbZ7MZhDUEIdFkxchOIJqt";
    QByteArray key = "12345678901234567890123456789012";
    QByteArray iv = "12345678901234567890123456789012";

    auto buffer = std::make_unique<QBuffer>(&data);
    buffer->open(QIODevice::ReadOnly);

    EncryptionDevice encDev(std::move(buffer), Aes256CbcPkcs7, key, iv);

    auto encrypted = encDev.readAll();

    auto decrypted = process(encrypted, Aes256CbcPkcs7, Decode, key, iv);
    QCOMPARE(decrypted, data);
}

void tst_QXmppFileEncryption::deviceDecrypt_data()
{
    QTest::addColumn<int>("cipherId");
    QTest::addColumn<QByteArray>("key");

    QTest::newRow("aes128-gcm")
        << int(Aes128GcmNoPad)
        << QByteArray("1234567890123456");
    QTest::newRow("aes256-gcm")
        << int(Aes256GcmNoPad)
        << QByteArray("12345678901234567890123456789012");
    QTest::newRow("aes256-cbc-pkcs7")
        << int(Aes256CbcPkcs7)
        << QByteArray("12345678901234567890123456789012");
}

// A changed file must not be uploaded with the metadata of the old one.
void tst_QXmppFileEncryption::deviceEncryptChangedFile()
{
    QTemporaryFile file;
    QVERIFY(file.open());
    file.write("data");
    file.close();

    auto input = std::make_unique<QFile>(file.fileName());
    QVERIFY(input->open(QIODevice::ReadOnly));
    EncryptionDevice device(std::move(input), Aes256GcmNoPad, QByteArray(32, 'k'), QByteArray(12, 'i'));
    const auto encrypted = device.readAll();
    QVERIFY(device.seek(0));
    QCOMPARE(device.readAll().size(), encrypted.size());

    QVERIFY(file.open());
    file.write("other");
    QVERIFY(file.setFileTime(QDateTime::currentDateTime().addSecs(10), QFileDevice::FileModificationTime));
    file.close();
    QVERIFY(!device.seek(0));
    QVERIFY(device.errorString().contains(u"changed"));
}

void tst_QXmppFileEncryption::deviceDecrypt()
{
    QFETCH(int, cipherId);
    QFETCH(QByteArray, key);
    auto cipher = Cipher(cipherId);

    QByteArray data =
        "v2qtI8tx5DxM6axUAZ+xsEwrtb0VYafAPlMWqpVMG+5PBE5wbZ7MZhDUEIdFkxchOIJqt";
    QByteArray iv = "12345678901234567890123456789012";

    // setup input io device
    auto buffer = std::make_unique<QBuffer>(&data);
    buffer->open(QIODevice::ReadOnly);

    // encrypt data
    EncryptionDevice encDevice(std::move(buffer), cipher, key, iv);
    auto encrypted = encDevice.readAll();
    QVERIFY(!encrypted.isEmpty());

    // compare with process() function
    QCOMPARE(encrypted, process(data, cipher, Encode, key, iv));

    // read again from the start, e.g. when a request is sent again
    const auto usedIv = encDevice.iv();
    QCOMPARE(*usedIv, iv);
    QVERIFY(encDevice.seek(0));
    // the IV is never used twice
    const auto secondIv = *usedIv;
    QVERIFY(secondIv != iv);
    const auto encryptedAgain = encDevice.readAll();
    QVERIFY(encryptedAgain != encrypted);
    QCOMPARE(encryptedAgain, process(data, cipher, Encode, key, secondIv));
    QVERIFY(encDevice.seek(0));
    QCOMPARE(encDevice.read(10).size(), 10);
    QVERIFY(!encDevice.seek(5));
    QVERIFY(encDevice.reset());
    QVERIFY(*usedIv != secondIv);
    QCOMPARE(encDevice.readAll(), process(data, cipher, Encode, key, *usedIv));

    qDebug() << "Encrypted:" << data.size() << "->" << encrypted.size();

    // decrypt data with decryption device
    QByteArray decrypted;
    buffer = std::make_unique<QBuffer>(&decrypted);
    buffer->open(QIODevice::WriteOnly);

    DecryptionDevice decDev(std::move(buffer), cipher, key, iv);
    decDev.write(encrypted);
    decDev.close();

    qDebug() << "Decrypted:" << encrypted.size() << "->" << decrypted.size();
    QCOMPARE(decrypted, process(encrypted, cipher, Decode, key, iv));
    QCOMPARE(decrypted, data);
}

void tst_QXmppFileEncryption::paddingSize()
{
    constexpr auto MAX_BYTES_TEST = 1024;

    QByteArray key = "12345678901234567890123456789012";
    QByteArray iv = "12345678901234567890123456789012";

    for (int i = 1; i <= MAX_BYTES_TEST; i++) {
        QByteArray data(i, 'a');
        auto buffer = std::make_unique<QBuffer>(&data);
        buffer->open(QIODevice::ReadOnly);

        EncryptionDevice encDev(std::move(buffer), Aes256CbcPkcs7, key, iv);
        auto reportedSize = encDev.size();
        auto encryptedData = encDev.readAll();

        QCOMPARE(reportedSize, encryptedData.size());

        auto decryptedData = process(encryptedData, Aes256CbcPkcs7, Decode, key, iv);
        QCOMPARE(decryptedData, data);
    }
}

void tst_QXmppFileEncryption::deviceEncryptReadAfterEnd()
{
    QByteArray data = "This is an example text message";
    QByteArray key = "12345678901234567890123456789012";
    QByteArray iv = "12345678901234567890123456789012";

    auto buffer = std::make_unique<QBuffer>(&data);
    buffer->open(QIODevice::ReadOnly);

    EncryptionDevice encDev(std::move(buffer), Aes256CbcPkcs7, key, iv);
    auto encrypted = encDev.readAll();
    QCOMPARE(encrypted, process(data, Aes256CbcPkcs7, Encode, key, iv));

    // reading again must not finalize the cipher a second time (i.e. append another padding block)
    QVERIFY(encDev.read(16).isEmpty());
}

void tst_QXmppFileEncryption::deviceDecryptFinishTwice()
{
    QByteArray data = "This is an example text message";
    QByteArray key = "12345678901234567890123456789012";
    QByteArray iv = "12345678901234567890123456789012";
    auto encrypted = process(data, Aes256CbcPkcs7, Encode, key, iv);

    QByteArray decrypted;
    auto buffer = std::make_unique<QBuffer>(&decrypted);
    buffer->open(QIODevice::WriteOnly);

    // QXmppEncryptedFileSharingProvider calls finish() after the device has been closed
    DecryptionDevice decDev(std::move(buffer), Aes256CbcPkcs7, key, iv);
    decDev.write(encrypted);
    decDev.close();
    decDev.finish();

    QCOMPARE(decrypted, data);
    QCOMPARE(ERR_peek_error(), 0UL);
}

// Errors of writing the decrypted data, e.g. because the disk is full, are reported.
void tst_QXmppFileEncryption::deviceDecryptWriteError()
{
    class FailingDevice : public QIODevice
    {
    public:
        FailingDevice() { open(QIODevice::WriteOnly); }
        qint64 readData(char *, qint64) override { return -1; }
        qint64 writeData(const char *, qint64) override
        {
            setErrorString(u"No space left on device"_s);
            return -1;
        }
    };

    QByteArray data = "This is an example text message";
    QByteArray key = "12345678901234567890123456789012";
    QByteArray iv = "1234567890123456";
    auto encrypted = process(data, Aes256CbcPkcs7, Encode, key, iv);

    DecryptionDevice device(std::make_unique<FailingDevice>(), Aes256CbcPkcs7, key, iv);
    QCOMPARE(device.write(encrypted), -1);
    QCOMPARE(device.errorString(), u"No space left on device"_s);
    QCOMPARE(device.finish(), DecryptionDevice::WriteError);
}

void tst_QXmppFileEncryption::errorQueueCleared()
{
    QByteArray key = "12345678901234567890123456789012";
    QByteArray iv = "12345678901234567890123456789012";

    // not a multiple of the block size
    QVERIFY(process(QByteArray(17, 'a'), Aes256CbcPkcs7, Decode, key, iv).isEmpty());

    // errors must not be left in the thread's error queue (would break QSslSocket)
    QCOMPARE(ERR_peek_error(), 0UL);
}

void tst_QXmppFileEncryption::invalidKeyOrIv()
{
    const QByteArray data = "This is an example text message";
    const QByteArray key(32, 'k');
    const QByteArray shortIv(8, 'i');

    // received keys and IVs may have any length, OpenSSL must never read beyond them
    QVERIFY(process(data, Aes256CbcPkcs7, Decode, QByteArray(5, 'k'), QByteArray(16, 'i')).isEmpty());
    QVERIFY(process(data, Aes256CbcPkcs7, Decode, key, shortIv).isEmpty());
    QVERIFY(process(data, Aes256GcmNoPad, Decode, QByteArray(20, 'k'), QByteArray(12, 'i')).isEmpty());
    QVERIFY(process(data, Aes128GcmNoPad, Decode, key, QByteArray(12, 'i')).isEmpty());

    QByteArray decrypted;
    auto output = std::make_unique<QBuffer>(&decrypted);
    output->open(QIODevice::WriteOnly);
    DecryptionDevice decDev(std::move(output), Aes256CbcPkcs7, key, shortIv);
    QCOMPARE(decDev.write(data), -1);
    QVERIFY(decrypted.isEmpty());

    auto input = std::make_unique<QBuffer>();
    input->setData(data);
    input->open(QIODevice::ReadOnly);
    EncryptionDevice encDev(std::move(input), Aes256CbcPkcs7, QByteArray(5, 'k'), QByteArray(16, 'i'));
    QCOMPARE(encDev.read(1024), QByteArray());
    QVERIFY(!encDev.errorString().isEmpty());

    QCOMPARE(ERR_peek_error(), 0UL);
}

void tst_QXmppFileEncryption::processInvalid()
{
    const auto key = generateKey(Aes256GcmNoPad);
    const auto iv = generateInitializationVector(Aes256GcmNoPad);
    const auto encrypted = process("data"_ba, Aes256GcmNoPad, Encode, key, iv);
    QCOMPARE(encrypted.size(), 4 + 16);
    QCOMPARE(process(encrypted, Aes256GcmNoPad, Decode, key, iv), "data"_ba);

    // keys and IVs too short for the cipher
    QVERIFY(process("data"_ba, Aes256GcmNoPad, Encode, key.left(24), iv).isEmpty());
    QVERIFY(process(encrypted, Aes256GcmNoPad, Decode, key.left(24), iv).isEmpty());
    QVERIFY(process("data"_ba, Aes256CbcPkcs7, Encode, key, iv.left(8)).isEmpty());
    // shorter than the tag
    QVERIFY(process(encrypted.left(15), Aes256GcmNoPad, Decode, key, iv).isEmpty());
    QVERIFY(process({}, Aes256GcmNoPad, Decode, key, iv).isEmpty());
    QCOMPARE(ERR_peek_error(), 0UL);
}

// Test case 14 of "The Galois/Counter Mode of Operation (GCM)" by McGrew and Viega, as other
// implementations of OMEMO Media Sharing produce it.
void tst_QXmppFileEncryption::gcmKnownVector()
{
    const QByteArray key(32, '\0');
    const QByteArray iv(12, '\0');
    const QByteArray data(16, '\0');
    const auto expected = QByteArray::fromHex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919");
    QCOMPARE(process(data, Aes256GcmNoPad, Encode, key, iv), expected);
    QCOMPARE(process(expected, Aes256GcmNoPad, Decode, key, iv), data);
}

static QByteArray encryptWithDevice(const QByteArray &data, Cipher cipher, const QByteArray &key, const QByteArray &iv)
{
    auto input = data;
    auto buffer = std::make_unique<QBuffer>(&input);
    buffer->open(QIODevice::ReadOnly);
    EncryptionDevice device(std::move(buffer), cipher, key, iv);
    auto size = device.size();
    auto encrypted = device.readAll();
    [&] { QCOMPARE(encrypted.size(), size); }();
    return encrypted;
}

static std::optional<QByteArray> decryptWithDevice(const QByteArray &data, Cipher cipher, const QByteArray &key, const QByteArray &iv, qsizetype chunkSize)
{
    QByteArray decrypted;
    auto buffer = std::make_unique<QBuffer>(&decrypted);
    buffer->open(QIODevice::WriteOnly);
    DecryptionDevice device(std::move(buffer), cipher, key, iv);
    for (qsizetype i = 0; i < data.size(); i += chunkSize) {
        device.write(data.mid(i, chunkSize));
    }
    if (device.finish() != DecryptionDevice::Success) {
        return {};
    }
    return decrypted;
}

void tst_QXmppFileEncryption::gcmTag()
{
    // test case 14 of the GCM specification (McGrew, Viega)
    auto key = QByteArray(32, '\0');
    auto iv = QByteArray(12, '\0');
    auto data = QByteArray(16, '\0');
    auto expected = QByteArray::fromHex("cea7403d4d606b6e074ec5d3baf39d18"
                                        "d0d1c8a799996bf0265b98b5d48ab919");

    QCOMPARE(process(data, Aes256GcmNoPad, Encode, key, iv), expected);
    QCOMPARE(encryptWithDevice(data, Aes256GcmNoPad, key, iv), expected);
    QCOMPARE(process(expected, Aes256GcmNoPad, Decode, key, iv), data);
    QCOMPARE(decryptWithDevice(expected, Aes256GcmNoPad, key, iv, 1024), data);
}

void tst_QXmppFileEncryption::gcmTagMismatch_data()
{
    QTest::addColumn<int>("position");

    QTest::newRow("ciphertext") << 0;
    QTest::newRow("tag") << -1;
}

void tst_QXmppFileEncryption::gcmTagMismatch()
{
    QFETCH(int, position);

    auto key = generateKey(Aes256GcmNoPad);
    auto iv = generateInitializationVector(Aes256GcmNoPad);
    auto encrypted = encryptWithDevice("This is an example text message", Aes256GcmNoPad, key, iv);
    QVERIFY(decryptWithDevice(encrypted, Aes256GcmNoPad, key, iv, 1024));

    auto &byte = encrypted[position < 0 ? encrypted.size() + position : position];
    byte = char(byte ^ 1);
    QVERIFY(!decryptWithDevice(encrypted, Aes256GcmNoPad, key, iv, 1024));
    QVERIFY(process(encrypted, Aes256GcmNoPad, Decode, key, iv).isEmpty());

    // without (complete) tag
    QVERIFY(!decryptWithDevice(encrypted.left(10), Aes256GcmNoPad, key, iv, 1024));
    QVERIFY(!decryptWithDevice({}, Aes256GcmNoPad, key, iv, 1024));
    QCOMPARE(ERR_peek_error(), 0UL);
}

// Without a tag, all data is decrypted but reported as unauthenticated.
void tst_QXmppFileEncryption::gcmWithoutTag()
{
    const auto key = generateKey(Aes256GcmNoPad);
    const auto iv = generateInitializationVector(Aes256GcmNoPad);
    for (auto size : { 0, 1, 15, 16, 17, 1000 }) {
        const QByteArray data(size, 'a');
        const auto encrypted = encryptWithDevice(data, Aes256GcmNoPad, key, iv).chopped(16);

        QByteArray decrypted;
        auto buffer = std::make_unique<QBuffer>(&decrypted);
        buffer->open(QIODevice::WriteOnly);
        DecryptionDevice device(std::move(buffer), Aes256GcmNoPad, key, iv);
        device.write(encrypted);
        device.close();
        QCOMPARE(device.finish(), DecryptionDevice::Unauthenticated);
        QCOMPARE(decrypted, data);
    }
    QCOMPARE(ERR_peek_error(), 0UL);
}

void tst_QXmppFileEncryption::gcmChunked()
{
    QByteArray data;
    for (int i = 0; i < 1000; i++) {
        data.append(char(i));
    }

    // encryption, read like an upload
    for (auto size : { 0, 1, 15, 16, 17, 1000 }) {
        const auto key = generateKey(Aes256GcmNoPad);
        const auto iv = generateInitializationVector(Aes256GcmNoPad);
        auto input = data.left(size);
        const auto expected = encryptWithDevice(input, Aes256GcmNoPad, key, iv);
        QCOMPARE(expected, process(input, Aes256GcmNoPad, Encode, key, iv));
        for (auto chunkSize : { 1, 7, 16, 17, 1000 }) {
            auto buffer = std::make_unique<QBuffer>(&input);
            buffer->open(QIODevice::ReadOnly);
            EncryptionDevice device(std::move(buffer), Aes256GcmNoPad, key, iv);
            QByteArray encrypted;
            for (auto chunk = device.read(chunkSize); !chunk.isEmpty(); chunk = device.read(chunkSize)) {
                encrypted += chunk;
            }
            QCOMPARE(encrypted, expected);
        }
        QCOMPARE(decryptWithDevice(expected, Aes256GcmNoPad, key, iv, 7), data.left(size));
    }

    // legacy IV size of OMEMO Media Sharing
    for (auto ivSize : { 12, 16 }) {
        auto key = generateKey(Aes256GcmNoPad);
        auto iv = QByteArray(ivSize, 'i');
        auto encrypted = encryptWithDevice(data, Aes256GcmNoPad, key, iv);
        QCOMPARE(encrypted.size(), data.size() + 16);
        for (auto chunkSize : { 1, 7, 16, 17, 1000, 1016 }) {
            QCOMPARE(decryptWithDevice(encrypted, Aes256GcmNoPad, key, iv, chunkSize), data);
        }
    }
}

// serves fixed data for all HTTP sources
class FakeHttpProvider : public QXmppFileSharingProvider
{
public:
    using SourceType = QXmppHttpFileSource;

    explicit FakeHttpProvider(QByteArray data) : m_data(std::move(data)) { }

    auto downloadFile(const std::any &, std::unique_ptr<QIODevice> target, std::function<void(quint64, quint64)>, std::function<void(DownloadResult)> reportFinished) -> std::shared_ptr<Download> override
    {
        // in chunks like a network reply
        constexpr qsizetype CHUNK_SIZE = 10'000;
        for (qsizetype i = 0; i < m_data.size(); i += CHUNK_SIZE) {
            const auto chunk = m_data.mid(i, CHUNK_SIZE);
            if (target->write(chunk) != chunk.size()) {
                auto error = QXmppError::fromIoDevice(*target);
                target->close();
                reportFinished(std::move(error));
                return {};
            }
        }
        target->close();
        reportFinished(Success {});
        return {};
    }
    auto uploadFile(std::unique_ptr<QIODevice> source, const QXmppFileMetadata &, std::function<void(quint64, quint64)>, std::function<void(UploadResult)> reportFinished) -> std::shared_ptr<Upload> override
    {
        m_data = source->readAll();
        if (m_sendAgain) {
            source->seek(0);
            m_data = source->readAll();
        }
        reportFinished(std::any(QXmppHttpFileSource(QUrl(u"https://upload.example.org/file"_s))));
        return {};
    }
    const QByteArray &data() const { return m_data; }
    // like QNetworkAccessManager if the connection has been closed before the response
    void setSendAgain(bool sendAgain) { m_sendAgain = sendAgain; }

private:
    QByteArray m_data;
    bool m_sendAgain = false;
};

void tst_QXmppFileEncryption::downloadAesGcm_data()
{
    QTest::addColumn<bool>("modified");

    QTest::newRow("valid") << false;
    QTest::newRow("modified") << true;
}

// A file shared via OMEMO Media Sharing is downloaded and its authentication tag checked.
void tst_QXmppFileEncryption::downloadAesGcm()
{
    QFETCH(bool, modified);

    const QByteArray data(1000, 'a');
    const auto key = generateKey(Aes256GcmNoPad);
    const auto iv = generateInitializationVector(Aes256GcmNoPad);
    auto encrypted = process(data, Aes256GcmNoPad, Encode, key, iv);
    if (modified) {
        encrypted[500] = char(encrypted[500] ^ 1);
    }

    QString body = u"aesgcm://upload.example.org/file.txt#"_s + QString::fromLatin1(QByteArray(iv + key).toHex());
    auto parsed = QXmpp::Private::OmemoMediaSharing::parseBody(body);
    QVERIFY(parsed);

    QXmppFileSharingManager manager;
    auto httpProvider = std::make_shared<FakeHttpProvider>(encrypted);
    manager.registerProvider(httpProvider);
    manager.registerProvider(std::make_shared<QXmppEncryptedFileSharingProvider>(&manager, httpProvider));

    QByteArray output;
    auto buffer = std::make_unique<QBuffer>(&output);
    buffer->open(QIODevice::WriteOnly);
    auto download = manager.downloadFile(*parsed, std::move(buffer));
    QVERIFY(download->isFinished());

    if (modified) {
        QVERIFY(std::holds_alternative<QXmppError>(download->result()));
    } else {
        QVERIFY(std::holds_alternative<QXmppFileDownload::Downloaded>(download->result()));
        QCOMPARE(output, data);
    }
}

void tst_QXmppFileEncryption::downloadAesGcmHash_data()
{
    QTest::addColumn<bool>("tag");
    QTest::addColumn<bool>("modified");
    QTest::addColumn<std::optional<HashAlgorithm>>("hashAlgorithm");
    QTest::addColumn<bool>("success");

    const std::optional<HashAlgorithm> noHash;
    const std::optional strong(HashAlgorithm::Sha256);
    const std::optional weak(HashAlgorithm::Md5);
    QTest::newRow("tag") << true << false << noHash << true;
    QTest::newRow("tag+hash") << true << false << strong << true;
    QTest::newRow("no-tag") << false << false << noHash << false;
    QTest::newRow("no-tag+hash") << false << false << strong << true;
    QTest::newRow("no-tag+weak-hash") << false << false << weak << false;
    QTest::newRow("no-tag+hash+modified") << false << true << strong << false;
    QTest::newRow("tag+hash+modified") << true << true << strong << false;
}

// The authentication tag is not needed if there is a strong hash (XEP-0448).
void tst_QXmppFileEncryption::downloadAesGcmHash()
{
    QFETCH(bool, tag);
    QFETCH(bool, modified);
    QFETCH(std::optional<HashAlgorithm>, hashAlgorithm);
    QFETCH(bool, success);

    const QByteArray data(1000, 'a');
    QXmppEncryptedFileSource source;
    source.setCipher(Aes256GcmNoPad);
    source.setKey(generateKey(Aes256GcmNoPad));
    source.setIv(generateInitializationVector(Aes256GcmNoPad));
    source.setHttpSources({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/file"_s)) });

    QXmppFileMetadata metadata;
    if (hashAlgorithm) {
        QXmppHash hash;
        hash.setAlgorithm(*hashAlgorithm);
        hash.setHash(QCryptographicHash::hash(data, *hashAlgorithm == HashAlgorithm::Md5 ? QCryptographicHash::Md5 : QCryptographicHash::Sha256));
        metadata.setHashes({ hash });
    }
    QXmppFileShare file;
    file.setMetadata(metadata);
    file.setEncryptedSources({ source });

    auto encrypted = process(data, Aes256GcmNoPad, Encode, source.key(), source.iv());
    if (!tag) {
        encrypted.chop(16);
    }
    if (modified) {
        encrypted[500] = char(encrypted[500] ^ 1);
    }

    QXmppFileSharingManager manager;
    auto httpProvider = std::make_shared<FakeHttpProvider>(encrypted);
    manager.registerProvider(httpProvider);
    manager.registerProvider(std::make_shared<QXmppEncryptedFileSharingProvider>(&manager, httpProvider));

    QTemporaryDir dir;
    const auto path = dir.filePath(u"file"_s);
    auto output = std::make_unique<QFile>(path);
    QVERIFY(output->open(QIODevice::WriteOnly));
    auto download = manager.downloadFile(file, std::move(output));
    QTRY_VERIFY(download->isFinished());

    QCOMPARE(std::holds_alternative<QXmppFileDownload::Downloaded>(download->result()), success);
    if (success) {
        QFile result(path);
        QVERIFY(result.open(QIODevice::ReadOnly));
        QCOMPARE(result.readAll(), data);
    }

    // downloading into a directory reports why the data is rejected
    auto task = manager.downloadFile(file, dir.filePath(u"directory"_s)).result();
    QTRY_VERIFY(task.isFinished());
    if (success) {
        // the hash binds the sender to the content, the tag only authenticates the data
        const auto expected = hashAlgorithm == HashAlgorithm::Sha256 ? QXmpp::FileSharing::Integrity::HashVerified : QXmpp::FileSharing::Integrity::Authenticated;
        QCOMPARE(expectFutureVariant<QXmpp::FileSharing::Downloaded>(task).integrity, expected);
    } else {
        QCOMPARE(expectFutureVariant<QXmpp::FileSharing::TransferError>(task).type, QXmpp::FileSharing::TransferError::Type::IntegrityError);
    }
}

void tst_QXmppFileEncryption::downloadCutOff_data()
{
    QTest::addColumn<int>("cipherId");
    QTest::addColumn<bool>("tag");
    QTest::addColumn<int>("padding");
    QTest::addColumn<std::optional<uint64_t>>("size");
    QTest::addColumn<bool>("success");
    QTest::addColumn<int>("outputSize");

    const std::optional<uint64_t> noSize;
    const std::optional<uint64_t> size(1000);
    QTest::newRow("gcm") << int(Aes256GcmNoPad) << true << 0 << size << true << 1000;
    QTest::newRow("gcm-padding") << int(Aes256GcmNoPad) << true << 300 << size << true << 1000;
    QTest::newRow("gcm-no-tag") << int(Aes256GcmNoPad) << false << 0 << size << true << 1000;
    QTest::newRow("gcm-no-tag-padding") << int(Aes256GcmNoPad) << false << 300 << size << true << 1000;
    // padding smaller than the tag
    QTest::newRow("gcm-no-tag-small-padding") << int(Aes256GcmNoPad) << false << 7 << size << true << 1000;
    QTest::newRow("cbc") << int(Aes256CbcPkcs7) << true << 0 << size << true << 1000;
    QTest::newRow("cbc-padding") << int(Aes256CbcPkcs7) << true << 300 << size << true << 1000;
    // up to 1 MiB is tolerated for small files
    QTest::newRow("gcm-max-padding") << int(Aes256GcmNoPad) << true << 1024 * 1024 << size << true << 1000;
    // unverified data does not stay in the file
    QTest::newRow("gcm-too-large") << int(Aes256GcmNoPad) << true << 1024 * 1024 + 1 << size << false << 0;
    QTest::newRow("cbc-too-large") << int(Aes256CbcPkcs7) << true << 2 * 1024 * 1024 << size << false << 0;
    // the size is unknown: the padding is kept and the hash does not match
    QTest::newRow("gcm-no-size") << int(Aes256GcmNoPad) << true << 0 << noSize << true << 1000;
    QTest::newRow("gcm-padding-no-size") << int(Aes256GcmNoPad) << true << 300 << noSize << false << 0;
    // wrong size: the hash does not match
    QTest::newRow("gcm-size-too-small") << int(Aes256GcmNoPad) << true << 0 << std::optional<uint64_t>(999) << false << 0;
    QTest::newRow("gcm-size-too-large") << int(Aes256GcmNoPad) << true << 0 << std::optional<uint64_t>(2000) << true << 1000;
}

// Additional bytes of decrypted files are cut off (XEP-0448).
void tst_QXmppFileEncryption::downloadCutOff()
{
    QFETCH(int, cipherId);
    QFETCH(bool, tag);
    QFETCH(int, padding);
    QFETCH(std::optional<uint64_t>, size);
    QFETCH(bool, success);
    QFETCH(int, outputSize);
    const auto cipher = Cipher(cipherId);

    const QByteArray data(1000, 'a');
    QXmppEncryptedFileSource source;
    source.setCipher(cipher);
    source.setKey(generateKey(cipher));
    source.setIv(generateInitializationVector(cipher));
    source.setHttpSources({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/file"_s)) });

    QXmppHash hash;
    hash.setAlgorithm(HashAlgorithm::Sha256);
    hash.setHash(QCryptographicHash::hash(data, QCryptographicHash::Sha256));
    QXmppFileMetadata metadata;
    metadata.setSize(size);
    metadata.setHashes({ hash });
    QXmppFileShare file;
    file.setMetadata(metadata);
    file.setEncryptedSources({ source });

    auto encrypted = process(data + QByteArray(padding, '\0'), cipher, Encode, source.key(), source.iv());
    if (!tag) {
        encrypted.chop(16);
    }

    QXmppFileSharingManager manager;
    auto httpProvider = std::make_shared<FakeHttpProvider>(encrypted);
    manager.registerProvider(httpProvider);
    manager.registerProvider(std::make_shared<QXmppEncryptedFileSharingProvider>(&manager, httpProvider));

    QTemporaryDir dir;
    const auto path = dir.filePath(u"file"_s);
    auto output = std::make_unique<QFile>(path);
    QVERIFY(output->open(QIODevice::WriteOnly));
    auto download = manager.downloadFile(file, std::move(output));
    QTRY_VERIFY(download->isFinished());

    QCOMPARE(std::holds_alternative<QXmppFileDownload::Downloaded>(download->result()), success);
    QCOMPARE(QFileInfo(path).size(), outputSize);
}

// For large files, the tolerance is 10 % of their size. Without a hash, the size is exact.
void tst_QXmppFileEncryption::downloadCutOffLarge_data()
{
    QTest::addColumn<int>("padding");
    QTest::addColumn<bool>("hashed");
    QTest::addColumn<bool>("success");

    QTest::newRow("max-padding") << 2 * 1024 * 1024 << true << true;
    QTest::newRow("too-large") << 2 * 1024 * 1024 + 1 << true << false;
    QTest::newRow("no-hash") << 0 << false << true;
    QTest::newRow("no-hash-padding") << 1 << false << false;
}

void tst_QXmppFileEncryption::downloadCutOffLarge()
{
    QFETCH(int, padding);
    QFETCH(bool, hashed);
    QFETCH(bool, success);

    const QByteArray data(20 * 1024 * 1024, 'a');
    QXmppEncryptedFileSource source;
    source.setCipher(Aes256GcmNoPad);
    source.setKey(generateKey(Aes256GcmNoPad));
    source.setIv(generateInitializationVector(Aes256GcmNoPad));
    source.setHttpSources({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/file"_s)) });
    QXmppFileMetadata metadata;
    metadata.setSize(data.size());
    if (hashed) {
        QXmppHash hash;
        hash.setAlgorithm(HashAlgorithm::Sha256);
        hash.setHash(QCryptographicHash::hash(data, QCryptographicHash::Sha256));
        metadata.setHashes({ hash });
    }
    QXmppFileShare file;
    file.setMetadata(metadata);
    file.setEncryptedSources({ source });

    QXmppFileSharingManager manager;
    auto httpProvider = std::make_shared<FakeHttpProvider>(process(data + QByteArray(padding, '\0'), Aes256GcmNoPad, Encode, source.key(), source.iv()));
    manager.registerProvider(httpProvider);
    manager.registerProvider(std::make_shared<QXmppEncryptedFileSharingProvider>(&manager, httpProvider));

    QByteArray output;
    auto buffer = std::make_unique<QBuffer>(&output);
    buffer->open(QIODevice::WriteOnly);
    auto download = manager.downloadFile(file, std::move(buffer));
    QVERIFY(download->isFinished());
    QCOMPARE(std::holds_alternative<QXmppFileDownload::Downloaded>(download->result()), success);
    if (success) {
        QCOMPARE(output, data);
    }
}

void tst_QXmppFileEncryption::downloadAbortTooLarge_data()
{
    QTest::addColumn<bool>("hashed");
    QTest::addColumn<qint64>("maxReceived");

    // additional bytes are only allowed with a hash verifying the file
    QTest::newRow("hash") << true << qint64(1000 + 1024 * 1024);
    QTest::newRow("no-hash") << false << qint64(1000);
}

// The HTTP download is aborted if the file is larger than its size allows.
void tst_QXmppFileEncryption::downloadAbortTooLarge()
{
    QFETCH(bool, hashed);
    QFETCH(qint64, maxReceived);

    if (!QSslSocket::supportsSsl()) {
        QSKIP("TLS is not supported");
    }
    // HTTPS, since sources without TLS are ignored for files without a hash
    QSslServer server;
    auto tlsConfig = QSslConfiguration::defaultConfiguration();
    tlsConfig.setLocalCertificate(QSslCertificate(::HttpUpload::UntrustedCertificate.toByteArray()));
    tlsConfig.setPrivateKey(QSslKey(::HttpUpload::UntrustedCertificateKey.toByteArray(), QSsl::Ec));
    server.setSslConfiguration(tlsConfig);
    QVERIFY(server.listen(QHostAddress::LocalHost));
    bool disconnected = false;
    qint64 sent = 0;
    // at most this much, so the test ends also if the download is not aborted
    constexpr qint64 MaxSent = 32 * 1024 * 1024;
    connect(&server, &QSslServer::pendingConnectionAvailable, this, [&] {
        auto *socket = qobject_cast<QSslSocket *>(server.nextPendingConnection());
        QVERIFY(socket);
        connect(socket, &QTcpSocket::disconnected, &server, [&] { disconnected = true; });
        // endless response, written only once the previous data has been sent, since QSslSocket
        // reports written bytes once they are encrypted
        auto responding = std::make_shared<bool>(false);
        auto writeMore = [&, socket, responding] {
            if (*responding && socket->state() == QAbstractSocket::ConnectedState && socket->encryptedBytesToWrite() == 0 && sent < MaxSent) {
                sent += socket->write(QByteArray(65536, 'x'));
            }
        };
        connect(socket, &QTcpSocket::readyRead, socket, [socket, responding, writeMore] {
            socket->readAll();
            if (!std::exchange(*responding, true)) {
                socket->write("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n");
            }
            writeMore();
        });
        connect(socket, &QSslSocket::encryptedBytesWritten, socket, writeMore);
    });

    QXmppEncryptedFileSource source;
    source.setCipher(Aes256GcmNoPad);
    source.setKey(generateKey(Aes256GcmNoPad));
    source.setIv(generateInitializationVector(Aes256GcmNoPad));
    source.setHttpSources({ QXmppHttpFileSource(QUrl(u"https://127.0.0.1:%1/file"_s.arg(server.serverPort()))) });
    QXmppFileMetadata metadata;
    metadata.setSize(1000);
    if (hashed) {
        QXmppHash hash;
        hash.setAlgorithm(HashAlgorithm::Sha256);
        hash.setHash(QByteArray(32, 'h'));
        metadata.setHashes({ hash });
    }
    QXmppFileShare file;
    file.setMetadata(metadata);
    file.setEncryptedSources({ source });

    QNetworkAccessManager network;
    connect(&network, &QNetworkAccessManager::sslErrors, &network, [](QNetworkReply *reply, const QList<QSslError> &) {
        reply->ignoreSslErrors();
    });
    QXmppFileSharingManager manager;
    QXmppHttpUploadManager uploadManager(&network);
    auto httpProvider = std::make_shared<QXmppHttpFileSharingProvider>(&uploadManager, &network);
    manager.registerProvider(httpProvider);
    manager.registerProvider(std::make_shared<QXmppEncryptedFileSharingProvider>(&manager, httpProvider));

    QByteArray output;
    auto buffer = std::make_unique<QBuffer>(&output);
    buffer->open(QIODevice::WriteOnly);
    qint64 received = 0;
    auto download = manager.downloadFile(file, std::move(buffer));
    connect(download.get(), &QXmppFileDownload::progressChanged, this, [&] { received = qint64(download->bytesTransferred()); });
    QTRY_VERIFY(download->isFinished());
    const auto result = download->result();
    QVERIFY(std::holds_alternative<QXmppError>(result));
    QCOMPARE(std::get<QXmppError>(result).description, u"The file is larger than its specified size."_s);
    QVERIFY(output.size() <= 1000);
    // the progress may lag behind by a few chunks
    QVERIFY(received <= maxReceived + 256 * 1024);
    QCOMPARE(std::get<QXmppError>(result).value<QXmpp::FileSharing::TransferError>()->type, QXmpp::FileSharing::TransferError::Type::IntegrityError);
    QTRY_VERIFY(disconnected);
    QVERIFY(sent < 20 * 1024 * 1024);
}

void tst_QXmppFileEncryption::downloadUnencryptedNotCutOff()
{
    const QByteArray data(1000, 'a');
    QXmppFileMetadata metadata;
    metadata.setSize(900);
    QXmppFileShare file;
    file.setMetadata(metadata);
    file.setHttpSources({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/file"_s)) });

    QXmppFileSharingManager manager;
    manager.registerProvider(std::make_shared<FakeHttpProvider>(data));

    QByteArray output;
    auto buffer = std::make_unique<QBuffer>(&output);
    buffer->open(QIODevice::WriteOnly);
    auto download = manager.downloadFile(file, std::move(buffer));
    QVERIFY(download->isFinished());
    // unencrypted files have no padding
    QCOMPARE(std::get<QXmppError>(download->result()).value<FileSharing::TransferError>()->type, FileSharing::TransferError::Type::IntegrityError);
    QVERIFY(output.isEmpty());
}

void tst_QXmppFileEncryption::metadataSize_data()
{
    QTest::addColumn<QString>("text");
    QTest::addColumn<std::optional<uint64_t>>("size");

    QTest::newRow("zero") << u"0"_s << std::optional<uint64_t>(0);
    QTest::newRow("large") << u"5000000000"_s << std::optional<uint64_t>(5000000000);
    QTest::newRow("invalid") << u"abc"_s << std::optional<uint64_t>();
    QTest::newRow("negative") << u"-1"_s << std::optional<uint64_t>();
    QTest::newRow("empty") << QString() << std::optional<uint64_t>();
}

// An invalid size must not be parsed as 0, the file would be cut off completely.
void tst_QXmppFileEncryption::metadataSize()
{
    QFETCH(QString, text);
    QFETCH(std::optional<uint64_t>, size);

    QXmppFileMetadata metadata;
    QVERIFY(metadata.parse(xmlToDom(u"<file xmlns='urn:xmpp:file:metadata:0'><size>"_s + text + u"</size></file>"_s)));
    QCOMPARE(metadata.size(), size);
}

// By default, uploaded files can be shared via OMEMO Media Sharing.
void tst_QXmppFileEncryption::uploadDefaultCipher()
{
    QXmppFileSharingManager manager;
    auto httpProvider = std::make_shared<FakeHttpProvider>(QByteArray());
    QXmppEncryptedFileSharingProvider provider(&manager, httpProvider);

    QByteArray data(1000, 'a');
    auto buffer = std::make_unique<QBuffer>(&data);
    buffer->open(QIODevice::ReadOnly);
    std::optional<QXmppFileSharingProvider::UploadResult> result;
    provider.uploadFile(std::move(buffer), {}, {}, [&](auto r) { result = std::move(r); });

    QVERIFY(result && std::holds_alternative<std::any>(*result));
    const auto source = std::any_cast<QXmppEncryptedFileSource>(std::get<std::any>(*result));
    QCOMPARE(source.cipher(), Aes256GcmNoPad);
    QVERIFY(QXmpp::Private::OmemoMediaSharing::aesGcmUrl(source));
    QCOMPARE(process(httpProvider->data(), Aes256GcmNoPad, Decode, source.key(), source.iv()), data);
}

void tst_QXmppFileEncryption::uploadSentAgain_data()
{
    QTest::addColumn<int>("cipherId");

    QTest::newRow("aes256-gcm") << int(Aes256GcmNoPad);
    QTest::newRow("aes256-cbc") << int(Aes256CbcPkcs7);
}

void tst_QXmppFileEncryption::uploadSentAgain()
{
    QFETCH(int, cipherId);
    const auto cipher = Cipher(cipherId);

    QXmppFileSharingManager manager;
    auto httpProvider = std::make_shared<FakeHttpProvider>(QByteArray());
    httpProvider->setSendAgain(true);
    QXmppEncryptedFileSharingProvider provider(&manager, httpProvider);
    provider.setCipher(cipher);
    QCOMPARE(provider.cipher(), cipher);

    QByteArray data(1000, 'a');
    auto buffer = std::make_unique<QBuffer>(&data);
    buffer->open(QIODevice::ReadOnly);
    std::optional<QXmppFileSharingProvider::UploadResult> result;
    provider.uploadFile(std::move(buffer), {}, {}, [&](auto r) { result = std::move(r); });

    QVERIFY(result && std::holds_alternative<std::any>(*result));
    const auto source = std::any_cast<QXmppEncryptedFileSource>(std::get<std::any>(*result));
    QCOMPARE(source.cipher(), cipher);
    QCOMPARE(process(httpProvider->data(), cipher, Decode, source.key(), source.iv()), data);
}

QT_WARNING_POP

}  // namespace FileEncryption

#endif  // WITH_ENCRYPTION

// ============================================================

namespace HttpUploadIq {

class tst_QXmppHttpUploadIq : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void httpUploadRequest();
    Q_SLOT void httpUploadIsRequest_data();
    Q_SLOT void httpUploadIsRequest();
    Q_SLOT void httpUploadSlot();
    Q_SLOT void httpUploadIsSlot_data();
    Q_SLOT void httpUploadIsSlot();
};

void tst_QXmppHttpUploadIq::httpUploadRequest()
{
    const QByteArray xml(
        "<iq id=\"step_03\" "
        "to=\"upload.montague.tld\" "
        "from=\"romeo@montague.tld/garden\" "
        "type=\"get\">"
        "<request xmlns=\"urn:xmpp:http:upload:0\" "
        "filename=\"très cool.jpg\" "
        "size=\"23456\" "
        "content-type=\"image/jpeg\"/>"
        "</iq>");

    QXmppHttpUploadRequestIq iq;
    parsePacket(iq, xml);
    QCOMPARE(iq.fileName(), u"très cool.jpg"_s);
    QCOMPARE(iq.size(), 23456);
    QCOMPARE(iq.contentType().name(), u"image/jpeg"_s);
    serializePacket(iq, xml);

    // test setters
    iq.setFileName("icon.png");
    QCOMPARE(iq.fileName(), u"icon.png"_s);
    iq.setSize(23421337);
    QCOMPARE(iq.size(), 23421337);
    iq.setContentType(QMimeDatabase().mimeTypeForName("image/png"));
    QCOMPARE(iq.contentType().name(), u"image/png"_s);
}

void tst_QXmppHttpUploadIq::httpUploadIsRequest_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<bool>("isRequest");

    QTest::newRow("empty-iq")
        << QByteArray("<iq/>")
        << false;
    QTest::newRow("wrong-ns")
        << QByteArray("<iq><request xmlns=\"some:other:request\"/></iq>")
        << false;
    QTest::newRow("correct")
        << QByteArray("<iq><request xmlns=\"urn:xmpp:http:upload:0\"/></iq>")
        << true;
}

void tst_QXmppHttpUploadIq::httpUploadIsRequest()
{
    QFETCH(QByteArray, xml);
    QFETCH(bool, isRequest);

    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    QCOMPARE(QXmppHttpUploadRequestIq::isHttpUploadRequestIq(xmlToDom(xml)), isRequest);
    QT_WARNING_POP
}

void tst_QXmppHttpUploadIq::httpUploadSlot()
{
    const QByteArray xml(
        "<iq id=\"step_03\" "
        "to=\"romeo@montague.tld/garden\" "
        "from=\"upload.montague.tld\" "
        "type=\"result\">"
        "<slot xmlns=\"urn:xmpp:http:upload:0\">"
        "<put url=\"https://upload.montague.tld/4a771ac1-f0b2-4a4a-970"
        "0-f2a26fa2bb67/tr%C3%A8s%20cool.jpg\">"
        "<header name=\"Authorization\">Basic Base64String==</header>"
        "<header name=\"Cookie\">foo=bar; user=romeo</header>"
        "</put>"
        "<get url=\"https://download.montague.tld/4a771ac1-f0b2-4a4a-9"
        "700-f2a26fa2bb67/tr%C3%A8s%20cool.jpg\"/>"
        "</slot>"
        "</iq>");

    QXmppHttpUploadSlotIq iq;
    parsePacket(iq, xml);
    QCOMPARE(iq.putUrl(), QUrl("https://upload.montague.tld/4a771ac1-f0b2-4a4a"
                               "-9700-f2a26fa2bb67/tr%C3%A8s%20cool.jpg"));
    QCOMPARE(iq.getUrl(), QUrl("https://download.montague.tld/4a771ac1-f0b2-4a"
                               "4a-9700-f2a26fa2bb67/tr%C3%A8s%20cool.jpg"));
    QMap<QString, QString> headers;
    headers["Authorization"] = "Basic Base64String==";
    headers["Cookie"] = "foo=bar; user=romeo";
    QCOMPARE(iq.putHeaders(), headers);
    serializePacket(iq, xml);

    // test setters
    iq.setGetUrl(QUrl("https://dl.example.org/user/file"));
    QCOMPARE(iq.getUrl(), QUrl("https://dl.example.org/user/file"));
    iq.setPutUrl(QUrl("https://ul.example.org/user/file"));
    QCOMPARE(iq.putUrl(), QUrl("https://ul.example.org/user/file"));
    QMap<QString, QString> emptyMap;
    iq.setPutHeaders(emptyMap);
    QCOMPARE(iq.putHeaders(), emptyMap);

    // newlines are stripped (XEP-0363, section 4)
    iq.setPutHeaders({ { u"Cookie"_s, u"a=b\r\nX-Injected: 1\n"_s } });
    QCOMPARE(iq.putHeaders(), (QMap<QString, QString> { { u"Cookie"_s, u"a=bX-Injected: 1"_s } }));
}

void tst_QXmppHttpUploadIq::httpUploadIsSlot_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<bool>("isSlot");

    QTest::newRow("empty-iq")
        << QByteArray("<iq/>")
        << false;
    QTest::newRow("wrong-ns")
        << QByteArray("<iq><slot xmlns=\"some:other:slot\"/></iq>")
        << false;
    QTest::newRow("correct")
        << QByteArray("<iq><slot xmlns=\"urn:xmpp:http:upload:0\"/></iq>")
        << true;
}

void tst_QXmppHttpUploadIq::httpUploadIsSlot()
{
    QFETCH(QByteArray, xml);
    QFETCH(bool, isSlot);

    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    QCOMPARE(QXmppHttpUploadSlotIq::isHttpUploadSlotIq(xmlToDom(xml)), isSlot);
    QT_WARNING_POP
}

}  // namespace HttpUploadIq

// ============================================================

namespace StreamInitiationIq {

class tst_QXmppStreamInitiationIq : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void streamInitiationFileInfo_data();
    Q_SLOT void streamInitiationFileInfo();
    Q_SLOT void streamInitiationOffer();
    Q_SLOT void streamInitiationResult();
};

void tst_QXmppStreamInitiationIq::streamInitiationFileInfo_data()
{
    QTest::addColumn<QByteArray>("xml");
    QTest::addColumn<QDateTime>("date");
    QTest::addColumn<QString>("description");
    QTest::addColumn<QByteArray>("hash");
    QTest::addColumn<QString>("name");
    QTest::addColumn<qint64>("size");

    QTest::newRow("normal")
        << QByteArray("<file xmlns=\"http://jabber.org/protocol/si/profile/file-transfer\" name=\"test.txt\" size=\"1022\"/>")
        << QDateTime().toUTC()
        << QString()
        << QByteArray()
        << u"test.txt"_s
        << qint64(1022);

    QTest::newRow("full")
        << QByteArray("<file xmlns=\"http://jabber.org/protocol/si/profile/file-transfer\" "
                      "date=\"1969-07-21T02:56:15Z\" "
                      "hash=\"552da749930852c69ae5d2141d3766b1\" "
                      "name=\"test.txt\" "
                      "size=\"1022\">"
                      "<desc>This is a test. If this were a real file...</desc>"
                      "</file>")
        << QDateTime(QDate(1969, 7, 21), QTime(2, 56, 15), TimeZoneUTC)
        << u"This is a test. If this were a real file..."_s
        << QByteArray::fromHex("552da749930852c69ae5d2141d3766b1")
        << u"test.txt"_s
        << qint64(1022);
}

void tst_QXmppStreamInitiationIq::streamInitiationFileInfo()
{
    QFETCH(QByteArray, xml);
    QFETCH(QDateTime, date);
    QFETCH(QString, description);
    QFETCH(QByteArray, hash);
    QFETCH(QString, name);
    QFETCH(qint64, size);

    QXmppTransferFileInfo info;
    parsePacket(info, xml);
    QCOMPARE(info.date(), date);
    QCOMPARE(info.description(), description);
    QCOMPARE(info.hash(), hash);
    QCOMPARE(info.name(), name);
    QCOMPARE(info.size(), size);
    serializePacket(info, xml);
}

void tst_QXmppStreamInitiationIq::streamInitiationOffer()
{
    QByteArray xml(
        "<iq id=\"offer1\" to=\"receiver@jabber.org/resource\" type=\"set\">"
        "<si xmlns=\"http://jabber.org/protocol/si\" id=\"a0\" mime-type=\"text/plain\" profile=\"http://jabber.org/protocol/si/profile/file-transfer\">"
        "<file xmlns=\"http://jabber.org/protocol/si/profile/file-transfer\" name=\"test.txt\" size=\"1022\"/>"
        "<feature xmlns=\"http://jabber.org/protocol/feature-neg\">"
        "<x xmlns=\"jabber:x:data\" type=\"form\">"
        "<field type=\"list-single\" var=\"stream-method\">"
        "<option><value>http://jabber.org/protocol/bytestreams</value></option>"
        "<option><value>http://jabber.org/protocol/ibb</value></option>"
        "</field>"
        "</x>"
        "</feature>"
        "</si>"
        "</iq>");

    QXmppStreamInitiationIq iq;
    parsePacket(iq, xml);
    QVERIFY(!iq.featureForm().isNull());
    QVERIFY(!iq.fileInfo().isNull());
    QCOMPARE(iq.fileInfo().name(), u"test.txt"_s);
    QCOMPARE(iq.fileInfo().size(), qint64(1022));
    serializePacket(iq, xml);
}

void tst_QXmppStreamInitiationIq::streamInitiationResult()
{
    QByteArray xml(
        "<iq id=\"offer1\" to=\"sender@jabber.org/resource\" type=\"result\">"
        "<si xmlns=\"http://jabber.org/protocol/si\">"
        "<feature xmlns=\"http://jabber.org/protocol/feature-neg\">"
        "<x xmlns=\"jabber:x:data\" type=\"submit\">"
        "<field type=\"list-single\" var=\"stream-method\">"
        "<value>http://jabber.org/protocol/bytestreams</value>"
        "</field>"
        "</x>"
        "</feature>"
        "</si>"
        "</iq>");

    QXmppStreamInitiationIq iq;
    parsePacket(iq, xml);
    QVERIFY(iq.fileInfo().isNull());
    serializePacket(iq, xml);
}

}  // namespace StreamInitiationIq

// ============================================================

namespace HttpFileSharingProvider {

using namespace QXmpp;
using namespace QXmpp::Private;

class tst_QXmppHttpFileSharingProvider : public QObject
{
    Q_OBJECT
private:
    Q_SLOT void init();
    Q_SLOT void downloadUnsupportedScheme_data();
    Q_SLOT void downloadUnsupportedScheme();
    Q_SLOT void downloadContinued_data();
    Q_SLOT void downloadContinued();
    Q_SLOT void downloadContinuedWithoutRanges();
    Q_SLOT void downloadContinuedFileChanged();
    Q_SLOT void downloadContinuedWeakEtag();
    Q_SLOT void downloadContinuedWithoutValidator();
    Q_SLOT void downloadContinuedLastModified_data();
    Q_SLOT void downloadContinuedLastModified();
    Q_SLOT void downloadNotFound();
    Q_SLOT void downloadEndlessErrorBody();
    Q_SLOT void downloadTemporaryErrors();
    Q_SLOT void downloadRedirectNotFollowed();
    Q_SLOT void localAddresses_data();
    Q_SLOT void localAddresses();
    Q_SLOT void downloadRedirectLocalNetwork_data();
    Q_SLOT void downloadRedirectLocalNetwork();
    Q_SLOT void downloadRetryLocalNetwork_data();
    Q_SLOT void downloadRetryLocalNetwork();
    Q_SLOT void downloadRangeNotSatisfiable_data();
    Q_SLOT void downloadRangeNotSatisfiable();
    Q_SLOT void downloadRetryLimit();
    Q_SLOT void downloadCancelledWhileWaiting();
    Q_SLOT void downloadCancelledWhileWaitingLastReference();
    Q_SLOT void downloadContinuedRanges_data();
    Q_SLOT void downloadContinuedRanges();
    Q_SLOT void downloadCancelRunning();
    Q_SLOT void downloadWriteFails();
};

// HTTP server serving a file, which can close connections before sending the whole file.
class TestHttpServer : public QObject
{
public:
    TestHttpServer()
    {
        server.listen(QHostAddress::LocalHost);
        connect(&server, &QTcpServer::newConnection, this, [this] {
            while (auto *socket = server.nextPendingConnection()) {
                connect(socket, &QTcpSocket::readyRead, this, [this, socket] { handle(socket); });
                connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
            }
        });
    }

    QUrl url(const QString &host = u"127.0.0.1"_s) const { return QUrl(u"http://%1:%2/file"_s.arg(host).arg(server.serverPort())); }

    QByteArray data;
    // not sent if empty
    QByteArray etag = "\"v1\"";
    QByteArray lastModified;
    QByteArray date;
    // the file is changed after the first request if set
    QByteArray changedEtag;
    // sent as a cookie if not empty
    QByteArray cookie;
    bool rangesSupported = true;
    // unit of the Content-Range in responses
    QByteArray rangeUnit = "bytes";
    // bytes of the body sent for each request before closing the connection, all if missing
    QList<qsizetype> dropAfter;
    // status of the response for each request, the file is sent if missing or 0
    QList<int> statuses;
    QByteArray errorBody = "<html>Error</html>";
    // host in the URL of redirections
    QString redirectHost = u"127.0.0.1"_s;
    // whether the connection stays open after sending an error, as if more data follows
    bool endlessErrorBody = false;
    // whether only the headers are sent, as if the file follows later
    bool withholdBody = false;
    // bytes added to the Content-Length of each request if set
    QList<qsizetype> lengthExcess;
    // start of the range sent for each request if set and not negative
    QList<qsizetype> rangeStarts;
    // Content-Range of partial responses for each request if set and not empty
    QList<QByteArray> contentRanges;
    // headers of the received requests
    QList<QByteArray> requests;

private:
    void handle(QTcpSocket *socket)
    {
        auto &buffer = buffers[socket];
        buffer += socket->readAll();
        const auto end = buffer.indexOf("\r\n\r\n");
        if (end < 0) {
            return;
        }
        const auto head = buffer.first(end);
        buffers.remove(socket);
        const auto index = requests.size();
        requests.append(head);
        if (index > 0 && !changedEtag.isEmpty()) {
            etag = changedEtag;
        }

        qsizetype start = 0;
        const auto lines = head.split('\n');
        QByteArray range;
        QByteArray ifRange;
        for (const auto &line : lines) {
            const auto trimmed = line.trimmed();
            if (trimmed.toLower().startsWith("range: bytes=")) {
                range = trimmed.mid(13);
            } else if (trimmed.toLower().startsWith("if-range: ")) {
                ifRange = trimmed.mid(10);
            }
        }
        if (const auto status = index < statuses.size() ? statuses.at(index) : 0; status != 0) {
            QByteArray response = "HTTP/1.1 " + QByteArray::number(status) + " Status\r\n";
            if (!endlessErrorBody) {
                response += "Content-Length: " + QByteArray::number(errorBody.size()) + "\r\n";
            }
            if (status == 416) {
                response += "Content-Range: " + rangeUnit + " */" + QByteArray::number(data.size()) + "\r\n";
            } else if (status >= 300 && status < 400) {
                response += "Location: " + url(redirectHost).toEncoded() + "?redirected\r\n";
            }
            socket->write(response + "Connection: close\r\n\r\n" + errorBody);
            if (!endlessErrorBody) {
                socket->disconnectFromHost();
            }
            return;
        }

        const auto validator = etag.isEmpty() ? lastModified : etag;
        const bool partial = rangesSupported && !range.isEmpty() && (ifRange.isEmpty() || ifRange == validator);
        if (partial) {
            start = range.left(range.indexOf('-')).toLongLong();
            if (index < rangeStarts.size() && rangeStarts.at(index) >= 0) {
                start = rangeStarts.at(index);
            }
        }
        const auto body = data.mid(start);
        QByteArray response = partial ? "HTTP/1.1 206 Partial Content\r\n" : "HTTP/1.1 200 OK\r\n";
        if (partial && index < contentRanges.size() && !contentRanges.at(index).isEmpty()) {
            response += "Content-Range: " + contentRanges.at(index) + "\r\n";
        } else if (partial) {
            response += "Content-Range: " + rangeUnit + ' ' + QByteArray::number(start) + '-' + QByteArray::number(data.size() - 1) + '/' + QByteArray::number(data.size()) + "\r\n";
        }
        const auto excess = index < lengthExcess.size() ? lengthExcess.at(index) : 0;
        response += "Content-Length: " + QByteArray::number(body.size() + excess) + "\r\n";
        if (!etag.isEmpty()) {
            response += "ETag: " + etag + "\r\n";
        }
        if (!lastModified.isEmpty()) {
            response += "Last-Modified: " + lastModified + "\r\n";
        }
        if (!date.isEmpty()) {
            response += "Date: " + date + "\r\n";
        }
        if (!cookie.isEmpty()) {
            response += "Set-Cookie: " + cookie + "\r\n";
        }
        response += "Connection: close\r\n\r\n";
        if (withholdBody) {
            socket->write(response);
            return;
        }
        const auto sent = index < dropAfter.size() ? std::min(dropAfter.at(index), body.size()) : body.size();
        if (!head.startsWith("HEAD ")) {
            response += body.first(sent);
        }
        socket->write(response);
        socket->disconnectFromHost();
    }

    QTcpServer server;
    QHash<QTcpSocket *, QByteArray> buffers;
};

// Downloads the file of the server, returns the result and the data.
static std::pair<QXmppFileSharingProvider::DownloadResult, QByteArray> download(TestHttpServer &server, std::function<void(QXmppFileSharingProvider::Download &)> whileDownloading = {}, QNetworkRequest::RedirectPolicy redirectPolicy = QNetworkRequest::NoLessSafeRedirectPolicy, const QString &host = u"127.0.0.1"_s)
{
    QNetworkAccessManager netManager;
    netManager.setRedirectPolicy(redirectPolicy);
    QXmppHttpFileSharingProvider provider(nullptr, &netManager);
    QByteArray data;
    auto *output = new QBuffer(&data);
    output->open(QIODevice::WriteOnly);
    std::optional<QXmppFileSharingProvider::DownloadResult> result;
    auto download = provider.downloadFile(QXmppHttpFileSource(server.url(host)), std::unique_ptr<QIODevice>(output), [](quint64, quint64) {}, [&](QXmppFileSharingProvider::DownloadResult r) { result = std::move(r); });
    if (whileDownloading) {
        whileDownloading(*download);
    }
    [&] { QTRY_VERIFY_WITH_TIMEOUT(result.has_value(), 10000); }();
    return { result.value_or(QXmppError { u"No result"_s, {} }), data };
}

static QByteArray testData()
{
    QByteArray data;
    for (int i = 0; i < 20000; i++) {
        data += char('a' + i % 26);
    }
    return data;
}

void tst_QXmppHttpFileSharingProvider::init()
{
    setHttpRetryDelay(std::chrono::milliseconds(10));
}

void tst_QXmppHttpFileSharingProvider::downloadUnsupportedScheme_data()
{
    QTest::addColumn<QString>("url");

    QTest::newRow("file") << u"file"_s;
    QTest::newRow("qrc") << u"qrc:/qt-project.org/qmime/freedesktop.org.xml"_s;
    QTest::newRow("data") << u"data:text/plain,secret"_s;
    QTest::newRow("ftp") << u"ftp://example.org/file.txt"_s;
    QTest::newRow("no scheme") << u"/etc/hostname"_s;
}

void tst_QXmppHttpFileSharingProvider::downloadUnsupportedScheme()
{
    QFETCH(QString, url);

    QTemporaryFile localFile;
    QVERIFY(localFile.open());
    localFile.write("secret");
    localFile.flush();
    if (url == u"file") {
        url = QUrl::fromLocalFile(localFile.fileName()).toString();
    }

    QNetworkAccessManager netManager;
    QXmppHttpFileSharingProvider provider(nullptr, &netManager);

    QXmppHttpFileSource source;
    source.setUrl(QUrl(url));

    auto *output = new QBuffer();
    output->open(QIODevice::WriteOnly);

    std::optional<QXmppFileSharingProvider::DownloadResult> result;
    auto download = provider.downloadFile(
        source,
        std::unique_ptr<QIODevice>(output),
        [](quint64, quint64) { QFAIL("Unexpected progress"); },
        [&](QXmppFileSharingProvider::DownloadResult r) { result = std::move(r); });
    QVERIFY(download);

    // reported asynchronously
    QVERIFY(!result);
    QTRY_VERIFY(result.has_value());
    QVERIFY(std::holds_alternative<QXmppError>(*result));
    QVERIFY(std::get<QXmppError>(*result).description.contains(u"Unsupported URL scheme"));
}

// RFC 9110, section 14.1: range units are case-insensitive
static void addRangeUnitRows()
{
    QTest::addColumn<QByteArray>("rangeUnit");
    QTest::newRow("lowercase") << QByteArray("bytes");
    QTest::newRow("uppercase") << QByteArray("BYTES");
}

void tst_QXmppHttpFileSharingProvider::downloadContinued_data()
{
    addRangeUnitRows();
}

void tst_QXmppHttpFileSharingProvider::downloadContinued()
{
    QFETCH(QByteArray, rangeUnit);
    TestHttpServer server;
    server.data = testData();
    server.rangeUnit = rangeUnit;
    server.dropAfter = { 1000, 0, 5000 };
    auto [result, data] = download(server);
    QVERIFY(std::holds_alternative<Success>(result));
    QCOMPARE(data, server.data);
    QCOMPARE(server.requests.size(), 4);
    QVERIFY(!server.requests.at(0).contains("Range"));
    QVERIFY(server.requests.at(0).contains("Accept-Encoding: identity"));
    QVERIFY(server.requests.at(1).contains("Accept-Encoding: identity"));
    QVERIFY(server.requests.at(1).contains("Range: bytes=1000-"));
    QVERIFY(server.requests.at(1).contains("If-Range: \"v1\""));
    QVERIFY(server.requests.at(2).contains("Range: bytes=1000-"));
    QVERIFY(server.requests.at(3).contains("Range: bytes=6000-"));
}

void tst_QXmppHttpFileSharingProvider::downloadContinuedWithoutRanges()
{
    TestHttpServer server;
    server.data = testData();
    server.rangesSupported = false;
    server.dropAfter = { 1000 };
    auto [result, data] = download(server);
    QVERIFY(std::holds_alternative<Success>(result));
    QCOMPARE(data, server.data);
    QCOMPARE(server.requests.size(), 2);
}

void tst_QXmppHttpFileSharingProvider::downloadContinuedFileChanged()
{
    TestHttpServer server;
    server.data = testData();
    server.dropAfter = { 1000 };
    server.changedEtag = "\"v2\"";
    auto [result, data] = download(server);
    QVERIFY(std::holds_alternative<QXmppError>(result));
    QVERIFY(std::get<QXmppError>(result).description.contains(u"changed"));
    QCOMPARE(data, server.data.first(1000));
}

// RFC 9110, section 15.3.7.3: responses can only be combined if they have the same strong
// validator, otherwise the download must be started again.
static void verifyRestartRequired(const QXmppFileSharingProvider::DownloadResult &result)
{
    QVERIFY(std::holds_alternative<QXmppError>(result));
    QVERIFY(std::get<QXmppError>(result).holdsType<QXmpp::Private::HttpDownloadRestartRequired>());
}

void tst_QXmppHttpFileSharingProvider::downloadContinuedWeakEtag()
{
    TestHttpServer server;
    server.data = testData();
    server.etag = "W/\"v1\"";
    server.dropAfter = { 1000 };
    auto [result, data] = download(server);
    verifyRestartRequired(result);
    QCOMPARE(data, server.data.first(1000));
    QCOMPARE(server.requests.size(), 1);

    // without data, the download is started again
    server.requests.clear();
    server.dropAfter = { 0 };
    std::tie(result, data) = download(server);
    QVERIFY(std::holds_alternative<Success>(result));
    QCOMPARE(data, server.data);
    QCOMPARE(server.requests.size(), 2);
    QVERIFY(!server.requests.at(1).contains("Range"));
}

void tst_QXmppHttpFileSharingProvider::downloadContinuedWithoutValidator()
{
    TestHttpServer server;
    server.data = testData();
    server.etag = {};
    server.dropAfter = { 1000 };
    auto [result, data] = download(server);
    verifyRestartRequired(result);
    QCOMPARE(server.requests.size(), 1);

    // the modification date is only a strong validator if it is at least one second before the
    // date of the response (RFC 9110, section 8.8.2.2)
    TestHttpServer sameSecondServer;
    sameSecondServer.data = testData();
    sameSecondServer.etag = {};
    sameSecondServer.lastModified = "Sun, 27 Dec 2026 10:00:00 GMT";
    sameSecondServer.date = "Sun, 27 Dec 2026 10:00:00 GMT";
    sameSecondServer.dropAfter = { 1000 };
    std::tie(result, data) = download(sameSecondServer);
    verifyRestartRequired(result);
    QCOMPARE(sameSecondServer.requests.size(), 1);
}

// RFC 9110, section 5.6.7: recipients parse all three date formats
void tst_QXmppHttpFileSharingProvider::downloadContinuedLastModified_data()
{
    QTest::addColumn<QByteArray>("lastModified");
    QTest::addColumn<QByteArray>("date");

    QTest::newRow("IMF-fixdate") << "Sun, 27 Dec 2026 10:00:00 GMT"_ba << "Sun, 27 Dec 2026 10:00:01 GMT"_ba;
    QTest::newRow("RFC 850") << "Sunday, 27-Dec-26 10:00:00 GMT"_ba << "Sunday, 27-Dec-26 10:00:01 GMT"_ba;
    QTest::newRow("asctime") << "Sun Dec 27 10:00:00 2026"_ba << "Sun Dec 27 10:00:01 2026"_ba;
    QTest::newRow("mixed") << "Sun Dec  6 10:00:00 2026"_ba << "Sun, 06 Dec 2026 10:00:01 GMT"_ba;
}

void tst_QXmppHttpFileSharingProvider::downloadContinuedLastModified()
{
    QFETCH(QByteArray, lastModified);
    QFETCH(QByteArray, date);

    TestHttpServer server;
    server.data = testData();
    server.etag = {};
    server.lastModified = lastModified;
    server.date = date;
    server.dropAfter = { 1000 };
    auto [result, data] = download(server);
    QVERIFY(std::holds_alternative<Success>(result));
    QCOMPARE(data, server.data);
    QCOMPARE(server.requests.size(), 2);
    QVERIFY(server.requests.at(1).contains("Range: bytes=1000-"));
    QVERIFY(server.requests.at(1).contains(QByteArray("If-Range: " + lastModified)));
}

// The body of an error response is not written into the file.
void tst_QXmppHttpFileSharingProvider::downloadNotFound()
{
    TestHttpServer server;
    server.data = testData();
    server.statuses = { 404 };
    auto [result, data] = download(server);
    QVERIFY(std::holds_alternative<QXmppError>(result));
    QCOMPARE(std::get<QXmppError>(result).value<QNetworkReply::NetworkError>(), QNetworkReply::ContentNotFoundError);
    QVERIFY(data.isEmpty());

    // also while continuing a download
    TestHttpServer continuedServer;
    continuedServer.data = testData();
    continuedServer.dropAfter = { 1000 };
    continuedServer.statuses = { 0, 404 };
    std::tie(result, data) = download(continuedServer);
    QVERIFY(std::holds_alternative<QXmppError>(result));
    QCOMPARE(std::get<QXmppError>(result).value<QNetworkReply::NetworkError>(), QNetworkReply::ContentNotFoundError);
    QCOMPARE(data, continuedServer.data.first(1000));
}

// The body of an error response is not read until the server ends it.
void tst_QXmppHttpFileSharingProvider::downloadEndlessErrorBody()
{
    TestHttpServer server;
    server.statuses = { 404 };
    server.errorBody = QByteArray(1024 * 1024, 'e');
    server.endlessErrorBody = true;
    auto [result, data] = download(server);
    QVERIFY(std::holds_alternative<QXmppError>(result));
    QCOMPARE(std::get<QXmppError>(result).value<QNetworkReply::NetworkError>(), QNetworkReply::ContentNotFoundError);
    QVERIFY(data.isEmpty());
    QCOMPARE(server.requests.size(), 1);
}

// QNetworkReply only has a generic error for them
void tst_QXmppHttpFileSharingProvider::downloadTemporaryErrors()
{
    TestHttpServer server;
    server.statuses = { 429, 408 };
    auto [result, data] = download(server);
    QVERIFY(std::holds_alternative<QXmppError>(result));
    QCOMPARE(std::get<QXmppError>(result).value<QNetworkReply::NetworkError>(), QNetworkReply::ServiceUnavailableError);

    std::tie(result, data) = download(server);
    QVERIFY(std::holds_alternative<QXmppError>(result));
    QCOMPARE(std::get<QXmppError>(result).value<QNetworkReply::NetworkError>(), QNetworkReply::TimeoutError);
}

void tst_QXmppHttpFileSharingProvider::downloadRedirectNotFollowed()
{
    TestHttpServer server;
    server.data = testData();
    server.statuses = { 302 };
    auto [result, data] = download(server, {}, QNetworkRequest::ManualRedirectPolicy);
    QVERIFY(std::holds_alternative<QXmppError>(result));
    QCOMPARE(std::get<QXmppError>(result).value<QNetworkReply::NetworkError>(), QNetworkReply::ProtocolFailure);
    QVERIFY(data.isEmpty());
}

void tst_QXmppHttpFileSharingProvider::localAddresses_data()
{
    QTest::addColumn<QString>("address");
    QTest::addColumn<bool>("local");

    for (const auto *address : { "127.0.0.1", "127.1.2.3", "0.0.0.0", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.1.1", "100.64.0.1", "224.0.0.1", "255.255.255.255",
                                 "::", "::1", "fe80::1", "fd00::1", "fec0::1", "ff02::1", "::ffff:192.168.1.1", "::ffff:7f00:1", "64:ff9b::192.168.1.1" }) {
        QTest::newRow(address) << QString::fromLatin1(address) << true;
    }
    for (const auto *address : { "1.1.1.1", "9.255.255.255", "11.0.0.1", "172.15.0.1", "172.32.0.1", "192.167.1.1", "100.63.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:1.1.1.1", "64:ff9b::1.1.1.1" }) {
        QTest::newRow(address) << QString::fromLatin1(address) << false;
    }
}

void tst_QXmppHttpFileSharingProvider::localAddresses()
{
    QFETCH(QString, address);
    QFETCH(bool, local);

    QCOMPARE(isLocalAddress(QHostAddress(address)), local);
}

void tst_QXmppHttpFileSharingProvider::downloadRedirectLocalNetwork_data()
{
    QTest::addColumn<QString>("host");
    QTest::addColumn<QString>("redirectHost");
    QTest::addColumn<int>("policy");
    QTest::addColumn<bool>("allowed");

    // "localhost" stands for a server on the internet
    QTest::newRow("local to local") << u"127.0.0.1"_s << u"127.0.0.1"_s << int(QNetworkRequest::NoLessSafeRedirectPolicy) << true;
    QTest::newRow("internet to internet") << u"localhost"_s << u"localhost"_s << int(QNetworkRequest::NoLessSafeRedirectPolicy) << true;
    QTest::newRow("local to internet") << u"127.0.0.1"_s << u"localhost"_s << int(QNetworkRequest::NoLessSafeRedirectPolicy) << true;
    QTest::newRow("internet to local") << u"localhost"_s << u"127.0.0.1"_s << int(QNetworkRequest::NoLessSafeRedirectPolicy) << false;
    QTest::newRow("internet to unknown") << u"localhost"_s << u"unknown.example"_s << int(QNetworkRequest::NoLessSafeRedirectPolicy) << false;
    // the policy of the application does not disable the checks
    QTest::newRow("internet to local, user verified") << u"localhost"_s << u"127.0.0.1"_s << int(QNetworkRequest::UserVerifiedRedirectPolicy) << false;
    QTest::newRow("same origin") << u"localhost"_s << u"localhost"_s << int(QNetworkRequest::SameOriginRedirectPolicy) << true;
    QTest::newRow("other origin") << u"127.0.0.1"_s << u"localhost"_s << int(QNetworkRequest::SameOriginRedirectPolicy) << false;
}

void tst_QXmppHttpFileSharingProvider::downloadRedirectLocalNetwork()
{
    QFETCH(QString, host);
    QFETCH(QString, redirectHost);
    QFETCH(int, policy);
    QFETCH(bool, allowed);

    setHostLookup([](const QString &host) {
        return host == u"localhost" ? QList { QHostAddress(u"1.1.1.1"_s) } : QList<QHostAddress>();
    });
    const auto resetLookup = qScopeGuard([] { setHostLookup({}); });

    TestHttpServer server;
    server.data = testData();
    server.statuses = { 302 };
    server.redirectHost = redirectHost;
    auto [result, data] = download(server, {}, QNetworkRequest::RedirectPolicy(policy), host);
    QCOMPARE(std::holds_alternative<Success>(result), allowed);
    QCOMPARE(server.requests.size(), allowed ? 2 : 1);
    QCOMPARE(data, allowed ? server.data : QByteArray());
}

// The host is resolved again when continuing the download, a host on the internet is not continued
// within the local network (DNS rebinding).
void tst_QXmppHttpFileSharingProvider::downloadRetryLocalNetwork_data()
{
    QTest::addColumn<QString>("host");
    QTest::addColumn<bool>("allowed");

    // "localhost" resolves to the internet first, then to the local network
    QTest::newRow("internet to local") << u"localhost"_s << false;
    QTest::newRow("local to local") << u"127.0.0.1"_s << true;
}

void tst_QXmppHttpFileSharingProvider::downloadRetryLocalNetwork()
{
    QFETCH(QString, host);
    QFETCH(bool, allowed);

    int lookups = 0;
    setHostLookup([&lookups](const QString &) {
        return QList { QHostAddress(lookups++ == 0 ? u"1.1.1.1"_s : u"127.0.0.1"_s) };
    });
    const auto resetLookup = qScopeGuard([] { setHostLookup({}); });

    TestHttpServer server;
    server.data = testData();
    server.dropAfter = { 1000 };
    auto [result, data] = download(server, {}, QNetworkRequest::NoLessSafeRedirectPolicy, host);
    QCOMPARE(server.requests.size(), allowed ? 2 : 1);
    if (allowed) {
        QVERIFY(std::holds_alternative<Success>(result));
        QCOMPARE(data, server.data);
    } else {
        QVERIFY(std::holds_alternative<QXmppError>(result));
        QCOMPARE(std::get<QXmppError>(result).value<QNetworkReply::NetworkError>(), QNetworkReply::ContentAccessDenied);
        QCOMPARE(data, server.data.first(1000));
    }
}

// RFC 9110, section 15.5.17: the size of the file is in the Content-Range of the response.
void tst_QXmppHttpFileSharingProvider::downloadRangeNotSatisfiable_data()
{
    addRangeUnitRows();
}

void tst_QXmppHttpFileSharingProvider::downloadRangeNotSatisfiable()
{
    QFETCH(QByteArray, rangeUnit);
    TestHttpServer server;
    server.data = testData();
    server.rangeUnit = rangeUnit;
    // the connection is closed after the last byte
    server.lengthExcess = { 10 };
    server.statuses = { 0, 416 };
    auto [result, data] = download(server);
    QVERIFY(std::holds_alternative<Success>(result));
    QCOMPARE(data, server.data);
    QCOMPARE(server.requests.size(), 2);
    QVERIFY(server.requests.at(1).contains("Range: bytes=20000-"));
}

void tst_QXmppHttpFileSharingProvider::downloadRetryLimit()
{
    TestHttpServer server;
    server.data = testData();
    server.dropAfter = { 0, 0, 0, 0, 0, 0, 0, 0 };
    auto [result, data] = download(server);
    QVERIFY(std::holds_alternative<QXmppError>(result));
    QCOMPARE(std::get<QXmppError>(result).value<QNetworkReply::NetworkError>(), QNetworkReply::RemoteHostClosedError);
    // the first attempt and five further ones
    QCOMPARE(server.requests.size(), 6);
}

void tst_QXmppHttpFileSharingProvider::downloadCancelledWhileWaiting()
{
    setHttpRetryDelay(std::chrono::seconds(60));
    TestHttpServer server;
    server.data = testData();
    server.dropAfter = { 1000 };
    auto [result, data] = download(server, [&](auto &download) {
        QTRY_COMPARE(server.requests.size(), 1);
        QTest::qWait(100);
        download.cancel();
    });
    QVERIFY(std::holds_alternative<Cancelled>(result));
    QCOMPARE(server.requests.size(), 1);
}

void tst_QXmppHttpFileSharingProvider::downloadContinuedRanges_data()
{
    QTest::addColumn<qsizetype>("start");
    QTest::addColumn<QByteArray>("contentRange");
    QTest::addColumn<bool>("success");

    // the data received twice is skipped
    QTest::newRow("earlier") << qsizetype(500) << QByteArray() << true;
    QTest::newRow("unknown-size") << qsizetype(-1) << "bytes 1000-19999/*"_ba << true;
    QTest::newRow("later") << qsizetype(5000) << QByteArray() << false;
    QTest::newRow("malformed") << qsizetype(-1) << "bytes abc"_ba << false;
    QTest::newRow("other-unit") << qsizetype(-1) << "items 1000-19999/20000"_ba << false;
}

void tst_QXmppHttpFileSharingProvider::downloadContinuedRanges()
{
    QFETCH(qsizetype, start);
    QFETCH(QByteArray, contentRange);
    QFETCH(bool, success);

    TestHttpServer server;
    server.data = testData();
    server.dropAfter = { 1000 };
    server.rangeStarts = { -1, start };
    server.contentRanges = { {}, contentRange };
    auto [result, data] = download(server);
    QCOMPARE(server.requests.size(), 2);
    if (success) {
        QVERIFY(std::holds_alternative<Success>(result));
        QCOMPARE(data, server.data);
    } else {
        QVERIFY(std::holds_alternative<QXmppError>(result));
        QCOMPARE(std::get<QXmppError>(result).value<QNetworkReply::NetworkError>(), QNetworkReply::ProtocolFailure);
        // nothing wrong has been written
        QCOMPARE(data, server.data.first(1000));
    }
}

void tst_QXmppHttpFileSharingProvider::downloadCancelRunning()
{
    TestHttpServer server;
    server.data = testData();
    QNetworkAccessManager netManager;
    QXmppHttpFileSharingProvider provider(nullptr, &netManager);
    QByteArray data;
    auto output = std::make_unique<QBuffer>(&data);
    output->open(QIODevice::WriteOnly);

    // cancelled from the handler of the progress
    std::shared_ptr<QXmppFileSharingProvider::Download> download;
    int results = 0;
    std::optional<QXmppFileSharingProvider::DownloadResult> result;
    download = provider.downloadFile(
        QXmppHttpFileSource(server.url()), std::move(output),
        [&](quint64 received, quint64) {
            if (received > 0) {
                download->cancel();
                download->cancel();
            }
        },
        [&](QXmppFileSharingProvider::DownloadResult r) {
            results++;
            result = std::move(r);
        });
    QTRY_VERIFY(result.has_value());
    QVERIFY(std::holds_alternative<Cancelled>(*result));
    download->cancel();
    QTest::qWait(50);
    QCOMPARE(results, 1);
}

void tst_QXmppHttpFileSharingProvider::downloadWriteFails()
{
#ifdef Q_OS_LINUX
    // writing fails like on a full disk
    TestHttpServer server;
    server.data = testData();
    QNetworkAccessManager netManager;
    QXmppHttpFileSharingProvider provider(nullptr, &netManager);
    auto output = std::make_unique<QFile>(u"/dev/full"_s);
    if (!output->open(QIODevice::WriteOnly | QIODevice::Unbuffered)) {
        QSKIP("/dev/full is not available");
    }
    std::optional<QXmppFileSharingProvider::DownloadResult> result;
    auto download = provider.downloadFile(QXmppHttpFileSource(server.url()), std::move(output), [](quint64, quint64) {}, [&](QXmppFileSharingProvider::DownloadResult r) { result = std::move(r); });
    QTRY_VERIFY(result.has_value());
    QVERIFY(std::holds_alternative<QXmppError>(*result));
    // ENOSPC is reported as QFileDevice::ResourceError
    QCOMPARE(std::get<QXmppError>(*result).value<QFileDevice::FileError>(), QFileDevice::ResourceError);
    // not tried again
    QCOMPARE(server.requests.size(), 1);
#else
    QSKIP("Needs /dev/full");
#endif
}

// The handler of the result drops the last reference to the download, as the manager does.
void tst_QXmppHttpFileSharingProvider::downloadCancelledWhileWaitingLastReference()
{
    setHttpRetryDelay(std::chrono::seconds(60));
    TestHttpServer server;
    server.data = testData();
    server.dropAfter = { 1000 };

    // detects when the handler is destroyed
    struct Guard {
        bool *handlerRunning;
        bool *destroyedWhileRunning;
        ~Guard() { *destroyedWhileRunning = *handlerRunning; }
    };
    bool handlerRunning = false;
    bool destroyedWhileRunning = false;
    auto guard = std::make_shared<Guard>(&handlerRunning, &destroyedWhileRunning);

    QNetworkAccessManager netManager;
    QXmppHttpFileSharingProvider provider(nullptr, &netManager);
    auto *output = new QBuffer();
    output->open(QIODevice::WriteOnly);
    std::shared_ptr<QXmppFileSharingProvider::Download> download;
    std::optional<QXmppFileSharingProvider::DownloadResult> result;
    auto onFinished = [&, guard](QXmppFileSharingProvider::DownloadResult r) {
        handlerRunning = true;
        download.reset();
        result = std::move(r);
        handlerRunning = false;
    };
    guard.reset();
    download = provider.downloadFile(QXmppHttpFileSource(server.url()), std::unique_ptr<QIODevice>(output), [](quint64, quint64) { }, std::move(onFinished));
    QTRY_COMPARE(server.requests.size(), 1);
    QTest::qWait(100);
    QVERIFY(!result);

    download->cancel();
    QVERIFY(!destroyedWhileRunning);
    QVERIFY(result.has_value());
    QVERIFY(std::holds_alternative<Cancelled>(*result));
    QVERIFY(!download);
}

}  // namespace HttpFileSharingProvider

// ============================================================

namespace FileSharingManager {

using namespace QXmpp;
using namespace QXmpp::FileSharing;
using namespace QXmpp::Private;
using namespace std::chrono_literals;

constexpr QStringView TestEncryption = u"urn:test:e2ee";
static const auto RESOURCE_FILE = u":/test.svg"_s;

// The files of a received message, as applications get them.
static FileSharing::ReceivedFiles receivedFilesOf(const Messages::Context &context)
{
    return FileSharing::receivedFiles(context);
}

constexpr quint64 RESOURCE_FILE_SIZE = 2280;

// Uploads immediately or when the test finishes the upload.
template<typename Source>
class FakeUploadProvider : public QXmppFileSharingProvider
{
public:
    using SourceType = Source;

    class FakeUpload : public Upload
    {
    public:
        std::function<void()> onCancel;
        void cancel() override { onCancel(); }
    };

    struct Pending {
        std::function<void(quint64, quint64)> reportProgress;
        std::function<void(UploadResult)> reportFinished;
    };

    // names of the uploaded files
    std::vector<QString> uploadNames;

    class FakeDownload : public Download
    {
    public:
        std::function<void()> onCancel;
        void cancel() override { onCancel(); }
    };

    struct PendingDownload {
        QUrl url;
        std::unique_ptr<QIODevice> target;
        std::function<void(quint64, quint64)> reportProgress;
        std::function<void(DownloadResult)> reportFinished;
    };

    auto downloadFile(const std::any &source, std::unique_ptr<QIODevice> target, std::function<void(quint64, quint64)> reportProgress, std::function<void(DownloadResult)> reportFinished) -> std::shared_ptr<Download> override
    {
        if (failDownloads) {
            reportFinished(QXmppError { u"Download failed"_s, {} });
            return {};
        }
        QUrl url;
        if (const auto *httpSource = std::any_cast<QXmppHttpFileSource>(&source)) {
            url = httpSource->url();
        } else if (const auto *encryptedSource = std::any_cast<QXmppEncryptedFileSource>(&source)) {
            url = encryptedSource->httpSources().constFirst().url();
        }
        const auto index = downloads.size();
        downloads.push_back({ url, std::move(target), std::move(reportProgress), std::move(reportFinished) });
        auto download = std::make_shared<FakeDownload>();
        download->onCancel = [this, index] { finishDownload(index, Cancelled()); };
        return download;
    }

    void finishDownload(size_t index, DownloadResult result, const QByteArray &data = {})
    {
        auto &download = downloads.at(index);
        if (auto target = std::move(download.target)) {
            target->write(data);
            target->close();
        }
        if (auto reportFinished = std::exchange(download.reportFinished, {})) {
            reportFinished(std::move(result));
        }
    }

    auto uploadFile(std::unique_ptr<QIODevice> source, const QXmppFileMetadata &metadata, std::function<void(quint64, quint64)> reportProgress, std::function<void(UploadResult)> reportFinished) -> std::shared_ptr<Upload> override
    {
        uploadNames.push_back(metadata.filename().value_or(QString()));
        const auto index = pending.size();
        const auto size = quint64(source->readAll().size());
        if (autoFinish) {
            reportProgress(size, size);
            reportFinished(std::any(createSource(index)));
            pending.push_back({});
            return {};
        }
        pending.push_back({ std::move(reportProgress), std::move(reportFinished) });
        auto upload = std::make_shared<FakeUpload>();
        upload->onCancel = [this, index] {
            if (auto reportFinished = std::exchange(pending[index].reportFinished, {})) {
                // like an aborted HTTP request
                if (cancelWithError) {
                    reportFinished(QXmppError { u"Operation canceled"_s, QNetworkReply::OperationCanceledError });
                } else {
                    reportFinished(Cancelled());
                }
            }
        };
        return upload;
    }

    void finish(size_t index, UploadResult result)
    {
        std::exchange(pending.at(index).reportFinished, {})(std::move(result));
        // the sending is continued via the event loop
        QCoreApplication::sendPostedEvents();
    }

    // the uploads take too long for waiting for them
    void reportSlowProgress()
    {
        for (quint64 sent : { 1, 2 }) {
            for (auto &upload : pending) {
                if (upload.reportFinished) {
                    upload.reportProgress(sent, 1'000'000'000);
                }
            }
            // the progress is measured for some time
            if (sent == 1) {
                QTest::qWait(400);
            }
        }
    }

    static Source createSource(size_t index)
    {
        const QUrl url(u"https://upload.example.org/file%1"_s.arg(index));
        if constexpr (std::is_same_v<Source, QXmppEncryptedFileSource>) {
            QXmppEncryptedFileSource source;
            source.setCipher(Aes256GcmNoPad);
            source.setKey(QByteArray(32, 'k'));
            source.setIv(QByteArray(12, 'i'));
            source.setHttpSources({ QXmppHttpFileSource(url) });
            return source;
        } else {
            return QXmppHttpFileSource(url);
        }
    }

    bool autoFinish = true;
    // cancelled uploads report an error
    bool cancelWithError = false;
    std::vector<Pending> pending;
    bool failDownloads = false;
    std::vector<PendingDownload> downloads;
};

using HttpProvider = FakeUploadProvider<QXmppHttpFileSource>;

// Whether the provider reports cancelled uploads as cancelled or as failed, like an aborted HTTP
// request.
static void cancelData()
{
    QTest::addColumn<bool>("cancelWithError");
    QTest::newRow("cancelled") << false;
    QTest::newRow("error") << true;
}
using EncryptedProvider = FakeUploadProvider<QXmppEncryptedFileSource>;

static QXmpp::FileSharing::Uploaded uploadedFile(QList<QXmppHttpFileSource> httpSources, QList<QXmppEncryptedFileSource> encryptedSources = {})
{
    QXmppFileMetadata metadata;
    metadata.setFilename(u"file.txt"_s);
    QXmppFileShare fileShare;
    fileShare.setId(u"uploaded-file"_s);
    fileShare.setMetadata(metadata);
    fileShare.setHttpSources(httpSources);
    fileShare.setEncryptedSources(encryptedSources);
    return { fileShare, {} };
}

// acknowledges the stanzas sent so far by the server
static void acknowledge(TestClient &client, int count)
{
    client.handlePacketReceived(xmlToDom(u"<a xmlns='urn:xmpp:sm:3' h='%1'/>"_s.arg(count)));
    // the sending is continued via the event loop
    QCoreApplication::sendPostedEvents();
}

static QXmppMessage takeMessage(TestClient &client)
{
    QXmppMessage message;
    parsePacket(message, client.takePacket().toUtf8());
    return message;
}

class tst_QXmppFileSharingManager : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void init();
    Q_SLOT void cleanup();
    Q_SLOT void discoFeatures();
    Q_SLOT void uploadedSerialization();
    Q_SLOT void sendFile();
    Q_SLOT void sendFileName();
    Q_SLOT void sendFileUrlEncoded();
    Q_SLOT void sendDuplicateIds();
    Q_SLOT void sendDisposition();
    Q_SLOT void transferErrorTemporary();
    Q_SLOT void generateMetadata();
    Q_SLOT void generateMetadataCancel_data();
    Q_SLOT void generateMetadataCancel();
    Q_SLOT void generateMetadataTimeout();
    Q_SLOT void deprecatedMetadataGenerator();
    Q_SLOT void sendFilesWithText();
    Q_SLOT void sendEncrypted();
    Q_SLOT void sendUploaded();
    Q_SLOT void sendUploadedEncryptionMismatch();
    Q_SLOT void cancel_data();
    Q_SLOT void cancel();
    Q_SLOT void uploadFailure_data();
    Q_SLOT void uploadFailure();
    Q_SLOT void messageFailure();
    Q_SLOT void uploadQueue();
    Q_SLOT void generateMetadataQueue();
    Q_SLOT void fileChanged();
    Q_SLOT void statesBeforeResults();
    Q_SLOT void httpTransferTimeout();
    Q_SLOT void uploadErrorTypes_data();
    Q_SLOT void uploadErrorTypes();
    Q_SLOT void missingProvider();
    Q_SLOT void attachSources();
    Q_SLOT void attachSourcesGroupChat();
    Q_SLOT void attachSourcesGroupChatWithoutStanzaId();
    Q_SLOT void attachSourcesGroupChatFallback_data();
    Q_SLOT void attachSourcesGroupChatFallback();
    Q_SLOT void attachSourcesCorrection_data();
    Q_SLOT void attachSourcesCorrection();
    Q_SLOT void attachSourcesUnconfirmed_data();
    Q_SLOT void attachSourcesUnconfirmed();
    Q_SLOT void fallbacksDisabled();
    Q_SLOT void attachSourcesShortUpload();
    Q_SLOT void attachSourcesSlowConnection();
    Q_SLOT void attachSourcesEncrypted();
    Q_SLOT void attachSourcesUploaded();
    Q_SLOT void attachSourcesUploadFailure();
    Q_SLOT void attachSourcesNotSent();
    Q_SLOT void attachSourcesMessageFailure();
    Q_SLOT void uploadFirstFallbackFailure();
    Q_SLOT void sendFileRemovedWhileQueued();
    Q_SLOT void attachSourcesCancel_data();
    Q_SLOT void attachSourcesCancel();
    Q_SLOT void cancelFile();
    Q_SLOT void cancelFileWithoutText();
    Q_SLOT void cancelFileAttachSources();
    Q_SLOT void attachSourcesLater();
    Q_SLOT void attachSourcesLaterInvalid();
    Q_SLOT void attachSourcesLaterChanged();
    Q_SLOT void attachSourcesLaterGroupChat();
    Q_SLOT void upload();
    Q_SLOT void uploadCancel_data();
    Q_SLOT void uploadCancel();
    Q_SLOT void managerDestroyed();
    Q_SLOT void managerDestroyedAttachSources();
    Q_SLOT void sendWithoutHandle();
    Q_SLOT void uploadMissingFile();
    Q_SLOT void sendFilesInvalidInput();
    Q_SLOT void sendFilesCancelWhileSelectingEncryption();
    Q_SLOT void uploadFilename();
    Q_SLOT void downloadUnsupportedSource();
    Q_SLOT void downloadVerifyHash();
    Q_SLOT void downloadRestoreFile();
    Q_SLOT void downloadSizeExceeded();
    Q_SLOT void downloadTruncated();
    Q_SLOT void downloadCbcWithoutHash();
    Q_SLOT void download();
    Q_SLOT void downloadChosenFileName();
    Q_SLOT void downloadMaxSize();
    Q_SLOT void downloadMaxSizeEncrypted();
    Q_SLOT void downloadToDevice();
    Q_SLOT void downloadToDeviceFailure();
    Q_SLOT void downloadMaxSizeAnnounced();
    Q_SLOT void downloadMaxSizeIfUnknown();
    Q_SLOT void downloadEncryptedSourceUrls();
    Q_SLOT void downloadRequireTls();
    Q_SLOT void downloadRejectLocalNetwork();
    Q_SLOT void downloadThirdPartySources();
    Q_SLOT void storedFile();
    Q_SLOT void equality();
    Q_SLOT void downloadFileName_data();
    Q_SLOT void downloadFileName();
    Q_SLOT void downloadDanglingSymlink();
    Q_SLOT void downloadRemovesStalePartialFiles();
    Q_SLOT void fetchSize();
    Q_SLOT void downloadAnonymous();
    Q_SLOT void downloadRestarted();
    Q_SLOT void downloadEncryptedInterrupted_data();
    Q_SLOT void downloadEncryptedInterrupted();
    Q_SLOT void downloadInsecureSources();
    Q_SLOT void downloadQueue();
    Q_SLOT void downloadQueueManagerDestroyed();
    Q_SLOT void downloadMarked();
    Q_SLOT void downloadSources();
    Q_SLOT void downloadSourcesLimited();
    Q_SLOT void downloadWithoutClient();
    Q_SLOT void downloadCancel();
    Q_SLOT void downloadFailure();
    Q_SLOT void thumbnails();
    Q_SLOT void parseMetadata();
    Q_SLOT void bodyOnlyText();
    Q_SLOT void bodyOnlyWithoutText();
    Q_SLOT void bodyOnlyAttachSources();
    Q_SLOT void bodyOnlyAttachSourcesFailure_data();
    Q_SLOT void bodyOnlyAttachSourcesFailure();
    Q_SLOT void bodyOnlyOtherCipher();
    Q_SLOT void bodyOnlyThumbnail();
    Q_SLOT void bodyOnlyFallbacksDisabled();
    Q_SLOT void bodyOnlySameMessageId();
    Q_SLOT void encryptionMismatch();
    Q_SLOT void receiveOutOfBandData();
    Q_SLOT void receiveOutOfBandDataIgnored();
    Q_SLOT void receiveOutOfBandDataBodyOnly();
    Q_SLOT void receivedFilesDataBlobs();
    Q_SLOT void receiveUndecryptable();
    Q_SLOT void acceptedSources();

    void addBodyOnlyEncryption();

    std::unique_ptr<TestClient> client;
    // bodies of messages encrypted with an encryption protecting only the body
    QStringList bodies;
    std::shared_ptr<EncryptedProvider> encryptedProvider;
    QXmppFileSharingManager *manager = nullptr;
    std::shared_ptr<HttpProvider> httpProvider;
};

void tst_QXmppFileSharingManager::init()
{
    client = std::make_unique<TestClient>();
    client->configuration().setJid(u"me@example.org/res"_s);
    manager = client->addNewExtension<QXmppFileSharingManager>();
    httpProvider = std::make_shared<HttpProvider>();
    manager->registerProvider(httpProvider);
    // set by tests of the HTTP provider
    setHttpRetryDelay(std::chrono::milliseconds(10));
    // host names are on the internet, local servers are reached via IP addresses
    setHostLookup([](const QString &) { return QList { QHostAddress(u"1.1.1.1"_s) }; });
}

void tst_QXmppFileSharingManager::cleanup()
{
    setHostLookup({});
}

void tst_QXmppFileSharingManager::discoFeatures()
{
    auto features = addedDiscoveryFeatures<QXmppFileSharingManager>();
    features.sort();
    QCOMPARE(features,
             (QStringList {
                 u"urn:xmpp:hash-function-text-names:blake2b-256"_s,
                 u"urn:xmpp:hash-function-text-names:blake2b-512"_s,
                 u"urn:xmpp:hash-function-text-names:sha-224"_s,
                 u"urn:xmpp:hash-function-text-names:sha-256"_s,
                 u"urn:xmpp:hash-function-text-names:sha-384"_s,
                 u"urn:xmpp:hash-function-text-names:sha-512"_s,
                 u"urn:xmpp:hash-function-text-names:sha3-256"_s,
                 u"urn:xmpp:hash-function-text-names:sha3-512"_s,
                 u"urn:xmpp:hashes:2"_s,
             }));
}

void tst_QXmppFileSharingManager::uploadedSerialization()
{
    using namespace QXmpp::FileSharing;

    QXmppEncryptedFileSource encryptedSource;
    encryptedSource.setCipher(Aes256GcmNoPad);
    encryptedSource.setKey(QByteArray(32, 'k'));
    encryptedSource.setIv(QByteArray(12, 'i'));
    encryptedSource.setHttpSources({ QXmppHttpFileSource(QUrl(u"https://example.org/encrypted"_s)) });
    auto uploaded = uploadedFile({ QXmppHttpFileSource(QUrl(u"https://example.org/file.txt"_s)) }, { encryptedSource });
    uploaded.addThumbnail("thumbnail", QMimeDatabase().mimeTypeForName(u"image/jpeg"_s), QSize(2, 1));

    QBuffer buffer;
    buffer.open(QIODevice::ReadWrite);
    QXmlStreamWriter writer(&buffer);
    uploaded.toXml(&writer);
    QCOMPARE(buffer.data(),
             "<uploaded xmlns=\"org.qxmpp.file-sharing\">"
             "<file-sharing xmlns=\"urn:xmpp:sfs:0\" id=\"uploaded-file\">"
             "<file xmlns=\"urn:xmpp:file:metadata:0\"><name>file.txt</name>"
             "<thumbnail xmlns=\"urn:xmpp:thumbs:1\" uri=\"cid:sha1+f26a4b0d2539d8fda79f47d81a3bd73a51f40716@bob.xmpp.org\" media-type=\"image/jpeg\" width=\"2\" height=\"1\"/></file>"
             "<sources>"
             "<url-data xmlns=\"http://jabber.org/protocol/url-data\" target=\"https://example.org/file.txt\"/>"
             "<encrypted xmlns=\"urn:xmpp:esfs:0\" cipher=\"urn:xmpp:ciphers:aes-256-gcm-nopadding:0\">"
             "<key>a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=</key><iv>aWlpaWlpaWlpaWlp</iv>"
             "<sources xmlns=\"urn:xmpp:sfs:0\"><url-data xmlns=\"http://jabber.org/protocol/url-data\" target=\"https://example.org/encrypted\"/></sources>"
             "</encrypted>"
             "</sources>"
             "</file-sharing>"
             "<data xmlns=\"urn:xmpp:bob\" cid=\"sha1+f26a4b0d2539d8fda79f47d81a3bd73a51f40716@bob.xmpp.org\" type=\"image/jpeg\">dGh1bWJuYWls</data>"
             "</uploaded>");

    const auto parsed = Uploaded::fromDom(xmlToDom(buffer.data()));
    QVERIFY(parsed);
    QCOMPARE(parsed->fileShare.id(), u"uploaded-file"_s);
    QCOMPARE(parsed->fileShare.metadata().filename(), u"file.txt"_s);
    QCOMPARE(parsed->fileShare.metadata().thumbnails().size(), 1);
    QCOMPARE(parsed->fileShare.httpSources().size(), 1);
    QCOMPARE(parsed->fileShare.httpSources().constFirst().url(), QUrl(u"https://example.org/file.txt"_s));
    QCOMPARE(parsed->fileShare.encryptedSources().size(), 1);
    QCOMPARE(parsed->fileShare.encryptedSources().constFirst().key(), encryptedSource.key());
    QCOMPARE(parsed->fileShare.encryptedSources().constFirst().iv(), encryptedSource.iv());
    QCOMPARE(parsed->dataBlobs.size(), 1);
    QCOMPARE(parsed->dataBlobs.constFirst().data(), QByteArray("thumbnail"));
    QCOMPARE(parsed->dataBlobs.constFirst().cid(), uploaded.dataBlobs.constFirst().cid());

    // serialized again without changes
    QBuffer buffer2;
    buffer2.open(QIODevice::ReadWrite);
    QXmlStreamWriter writer2(&buffer2);
    parsed->toXml(&writer2);
    QCOMPARE(buffer2.data(), buffer.data());

    QVERIFY(!Uploaded::fromDom(xmlToDom(u"<uploaded xmlns='org.qxmpp.other'/>"_s)));
    QVERIFY(!Uploaded::fromDom(xmlToDom(u"<uploaded xmlns='org.qxmpp.file-sharing'/>"_s)));

    // XEP-0447: no empty <sources/> for files whose sources are attached later
    Uploaded pending { uploadedFile({}).fileShare, {} };
    QBuffer buffer3;
    buffer3.open(QIODevice::ReadWrite);
    QXmlStreamWriter writer3(&buffer3);
    pending.toXml(&writer3);
    QCOMPARE(buffer3.data(),
             "<uploaded xmlns=\"org.qxmpp.file-sharing\">"
             "<file-sharing xmlns=\"urn:xmpp:sfs:0\" id=\"uploaded-file\">"
             "<file xmlns=\"urn:xmpp:file:metadata:0\"><name>file.txt</name></file>"
             "</file-sharing>"
             "</uploaded>");
}

void tst_QXmppFileSharingManager::sendFile()
{
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .filePath = RESOURCE_FILE, .description = u"An image"_s } });
    QCOMPARE(sending.files().size(), 1);
    auto file = sending.files().constFirst();
    QCOMPARE(file.bytesTotal().value(), RESOURCE_FILE_SIZE);
    QCOMPARE(sending.state().value(), Sending::State::Uploading);
    QVERIFY(sending.state().isReadOnly());
    QVERIFY(file.state().isReadOnly());
    // the ID is known before the file has been uploaded
    const auto fileId = file.id();
    QVERIFY(!fileId.isEmpty());

    auto task = sending.result();
    QTRY_VERIFY(client->hasPacket());
    QCOMPARE(sending.state().value(), Sending::State::Sending);
    acknowledge(*client, 1);
    QVERIFY(task.isFinished());
    auto sent = expectFutureVariant<FilesSent>(task);
    QCOMPARE(sending.files().at(0).state().value(), SendingFile::State::Sent);
    QCOMPARE(sending.state().value(), Sending::State::Sent);
    QCOMPARE(file.bytesTransferred().value(), RESOURCE_FILE_SIZE);
    QCOMPARE(file.bytesTotal().value(), RESOURCE_FILE_SIZE);

    const auto uploaded = unwrap(file.uploaded().value());
    QCOMPARE(uploaded.fileShare.id(), fileId);
    QCOMPARE(uploaded.fileShare.metadata().description(), u"An image"_s);
    QCOMPARE(uploaded.fileShare.metadata().filename(), u"test.svg"_s);
    // cancelling after sending has no effect
    QVERIFY(!sending.cancel());

    // the URL is the body for clients without stateless file sharing
    auto message = takeMessage(*client);
    client->expectNoPacket();
    QCOMPARE(message.to(), u"alice@example.org"_s);
    QVERIFY(!message.id().isEmpty());
    QCOMPARE(message.originId(), message.id());
    QCOMPARE(message.sharedFiles().size(), 1);
    QCOMPARE(message.sharedFiles().constFirst().id(), uploaded.fileShare.id());
    QCOMPARE(message.body(), u"https://upload.example.org/file0"_s);
    QCOMPARE(message.outOfBandUrls().size(), 1);
    QCOMPARE(message.outOfBandUrls().constFirst().url(), u"https://upload.example.org/file0"_s);
    QCOMPARE(message.outOfBandUrls().constFirst().description(), u"An image"_s);
    QVERIFY(message.readFallbackRemovedText(QXmppFallback::Body, { u"urn:xmpp:sfs:0"_s }).isEmpty());
    // the body is only a fallback
    QVERIFY(message.hasHint(QXmppMessage::Store));
    QCOMPARE(unwrap(sent.message).message().id(), message.id());

    // a result requested after sending
    auto laterTask = sending.result();
    QVERIFY(laterTask.isFinished());
    expectFutureVariant<FilesSent>(laterTask);
}

void tst_QXmppFileSharingManager::sendFileUrlEncoded()
{
    httpProvider->autoFinish = false;
    manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } });
    const auto url = u"https://upload.example.org/Gr%C3%BC%C3%9Fe%20a.svg"_s;
    httpProvider->finish(0, std::any(QXmppHttpFileSource(QUrl(url))));
    QTRY_VERIFY(client->hasPacket());
    const auto message = takeMessage(*client);
    QCOMPARE(message.body(), url);
    QCOMPARE(message.outOfBandUrls().constFirst().url(), url);
}

// XEP-0447: the IDs of the files of a message must differ
void tst_QXmppFileSharingManager::sendDuplicateIds()
{
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s), { FileToSend { .filePath = RESOURCE_FILE, .id = u"same"_s }, FileToSend { .filePath = RESOURCE_FILE, .id = u"same"_s } });
    auto task = sending.result();
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<QXmpp::FileSharing::TransferError>(task).description, u"The files have the same ID"_s);
    QVERIFY(httpProvider->uploadNames.empty());
    client->expectNoPacket();
}

void tst_QXmppFileSharingManager::sendFileName()
{
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .filePath = RESOURCE_FILE, .id = u"drawing"_s, .filename = u"drawing.svg"_s } });
    QCOMPARE(sending.files().constFirst().id(), u"drawing"_s);
    QTRY_VERIFY(client->hasPacket());
    acknowledge(*client, 1);
    auto message = takeMessage(*client);
    QCOMPARE(message.sharedFiles().constFirst().id(), u"drawing"_s);
    auto metadata = message.sharedFiles().constFirst().metadata();
    QCOMPARE(metadata.filename(), u"drawing.svg"_s);
    // the type is still determined from the file
    QCOMPARE(unwrap(metadata.mediaType()).name(), u"image/svg+xml"_s);

    // the name of an earlier upload is replaced
    auto earlier = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = uploadedFile({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/earlier"_s)) }), .filename = u"renamed.svg"_s } });
    QTRY_VERIFY(client->hasPacket());
    acknowledge(*client, 1);
    message = takeMessage(*client);
    QCOMPARE(message.sharedFiles().constFirst().metadata().filename(), u"renamed.svg"_s);
    QCOMPARE(earlier.files().constFirst().id(), message.sharedFiles().constFirst().id());
}

void tst_QXmppFileSharingManager::sendDisposition()
{
    // uploaded with the message, sent before or after the upload
    int acknowledged = 0;
    for (auto mode : { SendMode::UploadFirst, SendMode::AttachSources }) {
        httpProvider->autoFinish = mode == SendMode::UploadFirst;
        auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .filePath = RESOURCE_FILE, .disposition = QXmppFileShare::Inline } }, { .mode = mode });
        if (mode == SendMode::AttachSources) {
            httpProvider->reportSlowProgress();
        }
        QTRY_VERIFY(client->hasPacket());
        auto message = takeMessage(*client);
        QCOMPARE(message.sharedFiles().constFirst().dispositionOpt(), QXmppFileShare::Inline);
        acknowledge(*client, ++acknowledged);
        if (mode == SendMode::AttachSources) {
            const auto index = httpProvider->pending.size() - 1;
            httpProvider->finish(index, std::any(HttpProvider::createSource(index)));
            QTRY_VERIFY(client->hasPacket());
            QVERIFY(!takeMessage(*client).fileSourcesAttachments().isEmpty());
            acknowledge(*client, ++acknowledged);
        }
        QCOMPARE(unwrap(sending.files().constFirst().uploaded().value()).fileShare.dispositionOpt(), QXmppFileShare::Inline);
    }

    // an earlier upload
    auto uploaded = uploadedFile({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/earlier"_s)) });
    uploaded.fileShare.setDisposition(QXmppFileShare::Inline);
    manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = uploaded } });
    QCOMPARE(takeMessage(*client).sharedFiles().constFirst().dispositionOpt(), QXmppFileShare::Inline);
    manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = uploaded, .disposition = QXmppFileShare::Attachment } });
    QCOMPARE(takeMessage(*client).sharedFiles().constFirst().dispositionOpt(), QXmppFileShare::Attachment);
}

void tst_QXmppFileSharingManager::transferErrorTemporary()
{
    using Type = TransferError::Type;
    // applications retry transfers exactly if their errors are temporary
    const std::array temporary = { Type::ConnectionFailed, Type::ServiceUnavailable };
    const std::array permanent = {
        Type::DeliveryUnconfirmed,
        Type::NotAllowed,
        Type::NoUploadService,
        Type::FileTooLarge,
        Type::NotFound,
        Type::NoSupportedSource,
        Type::IntegrityError,
        Type::FileError,
        Type::EncryptionError,
        Type::UnencryptedUpload,
        Type::LocalNetwork,
        Type::Other,
    };
    static_assert(temporary.size() + permanent.size() == std::size_t(Type::Other) + 1);
    for (auto type : temporary) {
        QVERIFY(TransferError { type }.isTemporary());
    }
    for (auto type : permanent) {
        QVERIFY(!TransferError { type }.isTemporary());
    }
}

void tst_QXmppFileSharingManager::generateMetadata()
{
    const auto jpeg = QMimeDatabase().mimeTypeForName(u"image/jpeg"_s);
    QXmppPromise<void> promise;
    QStringList paths;
    client->hooks(this).add<FileSharing::GenerateMetadata>([&](FileSharing::MetadataRequest &request) {
        paths << request.filePath();
        QCOMPARE(request.mediaType().name(), u"image/svg+xml"_s);
        request.setDimensions(QSize(20, 10));
        // ignored
        request.addThumbnail({}, jpeg, QSize(2, 1));
    });
    client->hooks(this).add<FileSharing::GenerateMetadata>([&](FileSharing::MetadataRequest &request) -> QXmppTask<void> {
        co_await promise.task();
        request.setLength(5);
        request.addThumbnail("data", jpeg, QSize(2, 1));
    });

    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } });
    // the message waits for all handlers
    QTest::qWait(100);
    client->expectNoPacket();
    QCOMPARE(paths, QStringList { RESOURCE_FILE });
    promise.finish();

    QTRY_VERIFY(client->hasPacket());
    const auto message = takeMessage(*client);
    const auto metadata = message.sharedFiles().constFirst().metadata();
    QCOMPARE(metadata.width(), 20u);
    QCOMPARE(metadata.height(), 10u);
    QCOMPARE(metadata.length(), 5u);
    QCOMPARE(metadata.thumbnails().size(), 1);
    QCOMPARE(metadata.thumbnails().constFirst().width(), 2u);
    QCOMPARE(message.bitsOfBinaryData().constFirst().data(), QByteArray("data"));
    QCOMPARE(message.bitsOfBinaryData().constFirst().cid().toCidUrl(), metadata.thumbnails().constFirst().uri());
}

// Sending can be cancelled while a handler is running.
void tst_QXmppFileSharingManager::generateMetadataCancel()
{
    QFETCH(bool, uploaded);
    QFETCH(SendMode, mode);

    httpProvider->autoFinish = uploaded;
    QXmppPromise<void> promise;
    client->hooks(this).add<FileSharing::GenerateMetadata>([&](FileSharing::MetadataRequest &request) -> QXmppTask<void> {
        co_await promise.task();
        request.setLength(5);
    });
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = mode });
    auto task = sending.result();
    QTest::qWait(100);
    QVERIFY(!task.isFinished());
    client->expectNoPacket();

    QVERIFY(sending.cancel());
    QVERIFY(!sending.cancel());
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<Cancelled>(task);
    QCOMPARE(sending.state().value(), Sending::State::Cancelled);

    promise.finish();
    QTest::qWait(50);
    client->expectNoPacket();

    // other messages are not blocked
    client->sendMessage(QXmppMessage({}, u"alice@example.org"_s, u"Later"_s));
    QCOMPARE(takeMessage(*client).body(), u"Later"_s);
}

void tst_QXmppFileSharingManager::generateMetadataCancel_data()
{
    QTest::addColumn<bool>("uploaded");
    QTest::addColumn<SendMode>("mode");
    QTest::newRow("uploaded") << true << SendMode::UploadFirst;
    QTest::newRow("uploading") << false << SendMode::UploadFirst;
    QTest::newRow("attach-uploaded") << true << SendMode::AttachSources;
    QTest::newRow("attach-uploading") << false << SendMode::AttachSources;
}

// The file is sent without the generated metadata if generating it takes too long.
void tst_QXmppFileSharingManager::generateMetadataTimeout()
{
    setMetadataTimeout(*manager, 200ms);
    httpProvider->autoFinish = false;
    QXmppPromise<void> promise;
    client->hooks(this).add<FileSharing::GenerateMetadata>([&](FileSharing::MetadataRequest &request) -> QXmppTask<void> {
        co_await promise.task();
        request.setLength(5);
    });
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } });

    // the timeout only starts once the file has been uploaded
    QTest::qWait(400);
    client->expectNoPacket();
    QCOMPARE(httpProvider->pending.size(), size_t(1));
    httpProvider->finish(0, std::any(HttpProvider::createSource(0)));
    client->expectNoPacket();

    QTRY_VERIFY(client->hasPacket());
    const auto message = takeMessage(*client);
    QCOMPARE(message.sharedFiles().size(), 1);
    QVERIFY(!message.sharedFiles().constFirst().metadata().length());
    QVERIFY(!message.sharedFiles().constFirst().metadata().hashes().isEmpty());

    // the late handler has no effect
    promise.finish();
    acknowledge(*client, 1);
    auto task = sending.result();
    expectFutureVariant<FilesSent>(task);
    QVERIFY(!unwrap(sending.files().constFirst().uploaded().value()).fileShare.metadata().length());
}

void tst_QXmppFileSharingManager::deprecatedMetadataGenerator()
{
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    manager->setMetadataGenerator([](std::unique_ptr<QIODevice> device) {
        auto result = std::make_shared<QXmppFileSharingManager::MetadataGeneratorResult>();
        result->length = uint32_t(device->size());
        result->dimensions = QSize(20, 10);
        return QtFuture::makeReadyValueFuture(result);
    });
    QT_WARNING_POP
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } });
    QTRY_VERIFY(client->hasPacket());
    const auto metadata = takeMessage(*client).sharedFiles().constFirst().metadata();
    QCOMPARE(metadata.length(), uint32_t(RESOURCE_FILE_SIZE));
    QCOMPARE(metadata.width(), 20u);
}

void tst_QXmppFileSharingManager::sendFilesWithText()
{
    QXmppMessage message({}, u"alice@example.org"_s, u"Holidays"_s);
    message.setId(u"message-id"_s);
    auto sending = manager->sendFiles(std::move(message), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } });
    auto task = sending.result();
    QTRY_VERIFY(client->hasPacket());

    // the text is kept, the files are sent in additional messages
    auto main = takeMessage(*client);
    // after the message they are attached to
    client->expectNoPacket();
    acknowledge(*client, 1);
    QCOMPARE(main.id(), u"message-id"_s);
    QCOMPARE(main.body(), u"Holidays"_s);
    QCOMPARE(main.sharedFiles().size(), 2);
    QVERIFY(main.outOfBandUrls().isEmpty());
    QVERIFY(main.fallbackMarkers().isEmpty());

    for (qsizetype i = 0; i < 2; i++) {
        auto attachment = takeMessage(*client);
        QCOMPARE(attachment.to(), u"alice@example.org"_s);
        QVERIFY(attachment.id() != main.id());
        QCOMPARE(attachment.attachId(), u"message-id"_s);
        const auto url = u"https://upload.example.org/file%1"_s.arg(i);
        QCOMPARE(attachment.body(), url);
        QCOMPARE(attachment.outOfBandUrls().constFirst().url(), url);
        QVERIFY(attachment.readFallbackRemovedText(QXmppFallback::Body, { u"urn:xmpp:sfs:0"_s }).isEmpty());
        QVERIFY(attachment.sharedFiles().isEmpty());
        QCOMPARE(attachment.fileSourcesAttachments().size(), 1);
        const auto sources = attachment.fileSourcesAttachments().constFirst();
        QCOMPARE(sources.id(), main.sharedFiles().at(i).id());
        QCOMPARE(sources.httpSources().constFirst().url(), QUrl(url));
    }
    client->expectNoPacket();

    QVERIFY(!task.isFinished());
    acknowledge(*client, 3);
    QVERIFY(task.isFinished());
    auto sent = expectFutureVariant<FilesSent>(task);
    QCOMPARE(unwrap(sent.message).message().id(), u"message-id"_s);
    QCOMPARE(sending.files().at(0).state().value(), SendingFile::State::Sent);
    QCOMPARE(sending.files().at(1).state().value(), SendingFile::State::Sent);
}

void tst_QXmppFileSharingManager::sendEncrypted()
{
    auto encryptedProvider = std::make_shared<EncryptedProvider>();
    manager->registerProvider(encryptedProvider);

    QObject owner;
    int selections = 0;
    client->hooks(&owner).add<Messages::SelectEncryption>([&](Messages::EncryptionSelection &selection) {
        selections++;
        // changes after the upload have no effect
        selection.setEncryption(selections == 1 ? TestEncryption : QStringView());
    });
    QList<QXmppMessage> encryptedMessages;
    E2ee::Providers(client->hooks(&owner)).add(E2ee::Provider {
        .encryption = TestEncryption,
        .encryptMessage = [&](E2ee::EncryptRequest request) {
            encryptedMessages.append(request.message());
            return makeReadyTask<E2ee::EncryptResult>(E2ee::Encrypted()); },
    });

    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } });
    auto task = sending.result();
    QTRY_VERIFY(client->hasPacket());
    client->takePacket();
    acknowledge(*client, 1);
    QVERIFY(task.isFinished());
    auto sent = expectFutureVariant<FilesSent>(task);
    QCOMPARE(selections, 1);
    QCOMPARE(unwrap(sent.message).encryption(), TestEncryption);
    QVERIFY(httpProvider->pending.empty());
    QCOMPARE(encryptedProvider->pending.size(), 2);

    // encrypted files have no URL for clients without stateless file sharing
    QCOMPARE(sending.files().at(0).state().value(), SendingFile::State::Sent);
    QCOMPARE(sending.files().at(1).state().value(), SendingFile::State::Sent);
    QCOMPARE(encryptedMessages.size(), 1);
    const auto &message = encryptedMessages.constFirst();
    QVERIFY(message.body().isEmpty());
    QVERIFY(message.hasHint(QXmppMessage::Store));
    QCOMPARE(message.sharedFiles().size(), 2);
    QCOMPARE(message.sharedFiles().constFirst().encryptedSources().size(), 1);
    QVERIFY(message.sharedFiles().constFirst().httpSources().isEmpty());
    client->expectNoPacket();
}

void tst_QXmppFileSharingManager::sendUploaded()
{
    auto file = uploadedFile({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/earlier"_s)) });
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = file } });
    auto task = sending.result();
    QVERIFY(httpProvider->pending.empty());
    QCOMPARE(unwrap(sending.files().constFirst().uploaded().value()).fileShare.id(), u"uploaded-file"_s);

    auto message = takeMessage(*client);
    acknowledge(*client, 1);
    expectFutureVariant<FilesSent>(task);
    QCOMPARE(message.body(), u"https://upload.example.org/earlier"_s);
    QCOMPARE(message.sharedFiles().constFirst().id(), u"uploaded-file"_s);
    QVERIFY(!message.sharedFiles().constFirst().metadata().description());

    // with a new description
    auto sending2 = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = file, .description = u"Beach"_s } });
    auto message2 = takeMessage(*client);
    acknowledge(*client, 2);
    auto task2 = sending2.result();
    expectFutureVariant<FilesSent>(task2);
    QCOMPARE(message2.sharedFiles().constFirst().metadata().description(), u"Beach"_s);
}

void tst_QXmppFileSharingManager::sendUploadedEncryptionMismatch()
{
    // an encrypted file may be sent in an unencrypted message, the server would get it anyway if
    // it was uploaded again
    auto encryptedFile = uploadedFile({}, { EncryptedProvider::createSource(0) });
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = encryptedFile } });
    auto task = sending.result();
    QTRY_VERIFY(client->hasPacket());
    auto message = takeMessage(*client);
    QCOMPARE(message.sharedFiles().constFirst().encryptedSources().size(), 1);
    // no URL for clients without encryption for stateless file sharing
    QVERIFY(message.body().isEmpty());
    acknowledge(*client, 1);
    expectFutureVariant<FilesSent>(task);

    // an unencrypted file is not sent in an encrypted message
    QXmppSendStanzaParams params;
    params.setForcedEncryption(TestEncryption.toString());
    auto unencryptedFile = uploadedFile({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/earlier"_s)) });
    auto encryptedSending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = unencryptedFile } }, { .mode = SendMode::UploadFirst }, params);
    auto encryptedTask = encryptedSending.result();
    QVERIFY(encryptedTask.isFinished());
    const auto encryptionError = expectFutureVariant<QXmpp::FileSharing::TransferError>(encryptedTask);
    // uploading the file again fixes it
    QCOMPARE(encryptionError.type, QXmpp::FileSharing::TransferError::Type::UnencryptedUpload);
    QCOMPARE(encryptionError.stage, QXmpp::FileSharing::TransferError::Stage::Transfer);
    QVERIFY(!encryptionError.isTemporary());

    QVERIFY(httpProvider->pending.empty());
    client->expectNoPacket();

    // with the path, the file is uploaded again with encryption
    auto encryptedProvider = std::make_shared<EncryptedProvider>();
    manager->registerProvider(encryptedProvider);
    QObject owner;
    E2ee::Providers(client->hooks(&owner)).add(E2ee::Provider {
        .encryption = TestEncryption,
        .encryptMessage = [](E2ee::EncryptRequest) { return makeReadyTask<E2ee::EncryptResult>(E2ee::Encrypted()); },
    });
    auto reuploading = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .filePath = RESOURCE_FILE, .uploaded = unencryptedFile } }, { .mode = SendMode::UploadFirst }, params);
    auto reuploadingTask = reuploading.result();
    QTRY_VERIFY(client->hasPacket());
    // encrypted
    QVERIFY(takeMessage(*client).sharedFiles().isEmpty());
    acknowledge(*client, 2);
    QTRY_VERIFY(reuploadingTask.isFinished());
    expectFutureVariant<FilesSent>(reuploadingTask);
    QCOMPARE(encryptedProvider->pending.size(), size_t(1));
    QVERIFY(httpProvider->pending.empty());
    const auto reuploaded = unwrap(reuploading.files().constFirst().uploaded().value());
    QCOMPARE(reuploaded.fileShare.id(), u"uploaded-file"_s);
    QVERIFY(reuploaded.fileShare.httpSources().isEmpty());
    QCOMPARE(reuploaded.fileShare.encryptedSources().size(), 1);
}

void tst_QXmppFileSharingManager::cancel_data()
{
    cancelData();
}

void tst_QXmppFileSharingManager::cancel()
{
    QFETCH(bool, cancelWithError);
    httpProvider->autoFinish = false;
    httpProvider->cancelWithError = cancelWithError;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } });
    auto task = sending.result();
    QCOMPARE(httpProvider->pending.size(), 2);

    httpProvider->pending.at(0).reportProgress(100, 3000);
    QCOMPARE(sending.files().at(0).bytesTransferred().value(), 100);
    QCOMPARE(sending.files().at(0).bytesTotal().value(), 3000);

    sending.cancel();
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<Cancelled>(task);
    QCOMPARE(sending.state().value(), Sending::State::Cancelled);
    for (const auto &file : sending.files()) {
        QCOMPARE(file.state().value(), SendingFile::State::Cancelled);
    }
    QVERIFY(!httpProvider->pending.at(0).reportFinished);
    QVERIFY(!httpProvider->pending.at(1).reportFinished);
    client->expectNoPacket();
}

void tst_QXmppFileSharingManager::uploadFailure_data()
{
    cancelData();
}

void tst_QXmppFileSharingManager::uploadFailure()
{
    QFETCH(bool, cancelWithError);
    httpProvider->autoFinish = false;
    httpProvider->cancelWithError = cancelWithError;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } });
    auto task = sending.result();

    // the other upload is cancelled
    httpProvider->finish(1, QXmppError { u"Upload failed"_s, QNetworkReply::ContentNotFoundError });
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<QXmpp::FileSharing::TransferError>(task).description, u"Upload failed"_s);
    QCOMPARE(sending.state().value(), Sending::State::Failed);
    QVERIFY(!httpProvider->pending.at(0).reportFinished);
    client->expectNoPacket();

    // the other file failed because of it, not because of being cancelled
    for (const auto &file : sending.files()) {
        QCOMPARE(file.state().value(), SendingFile::State::Failed);
        QCOMPARE(unwrap(file.error()).type, TransferError::Type::NotFound);
        QCOMPARE(unwrap(file.error()).stage, TransferError::Stage::Transfer);
    }
}

// Errors of sending the message are told apart from those of uploading the files.
void tst_QXmppFileSharingManager::messageFailure()
{
    QObject owner;
    client->hooks(&owner).add<Messages::SelectEncryption>([&](Messages::EncryptionSelection &selection) {
        selection.setEncryption(TestEncryption);
    });
    E2ee::Providers(client->hooks(&owner)).add(E2ee::Provider {
        .encryption = TestEncryption,
        .encryptMessage = [&](E2ee::EncryptRequest) { return makeReadyTask<E2ee::EncryptResult>(QXmppError { u"No trusted devices"_s, SendError::NoEncryptionRecipients }); },
    });
    manager->registerProvider(std::make_shared<EncryptedProvider>());

    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } });
    auto task = sending.result();
    QTRY_VERIFY(task.isFinished());
    const auto error = expectFutureVariant<QXmpp::FileSharing::TransferError>(task);
    QCOMPARE(error.type, TransferError::Type::EncryptionError);
    QCOMPARE(error.stage, TransferError::Stage::Message);
    QVERIFY(error.holdsType<SendError>());
    QCOMPARE(error.value<SendError>(), SendError::NoEncryptionRecipients);
    for (const auto &file : sending.files()) {
        QCOMPARE(file.state().value(), SendingFile::State::Failed);
        QCOMPARE(unwrap(file.error()).stage, TransferError::Stage::Message);
        // can be sent again without uploading it
        QVERIFY(file.uploaded().value());
    }
}

void tst_QXmppFileSharingManager::uploadQueue()
{
    httpProvider->autoFinish = false;
    QList<FileToSend> files;
    for (int i = 0; i < 5; i++) {
        files.append(FileToSend { RESOURCE_FILE });
    }
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), files);
    auto task = sending.result();

    // only some files are uploaded at the same time
    QCOMPARE(httpProvider->pending.size(), size_t(3));
    auto states = [&] {
        return transform<QList<SendingFile::State>>(sending.files(), [](const SendingFile &file) { return file.state().value(); });
    };
    using enum SendingFile::State;
    QCOMPARE(states(), (QList { Uploading, Uploading, Uploading, Queued, Queued }));
    httpProvider->finish(1, std::any(HttpProvider::createSource(1)));
    // once the file has been hashed as well
    QTRY_COMPARE(states(), (QList { Uploading, Uploaded, Uploading, Uploading, Queued }));
    QCOMPARE(httpProvider->pending.size(), size_t(4));
    httpProvider->finish(0, QXmppError { u"Upload failed"_s, {} });

    // the waiting files are not uploaded anymore
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<QXmpp::FileSharing::TransferError>(task).description, u"Upload failed"_s);
    QCOMPARE(httpProvider->pending.size(), size_t(4));
    // all files failed because of the failed upload, whether uploaded, uploading or waiting
    for (const auto &file : sending.files()) {
        QCOMPARE(file.state().value(), SendingFile::State::Failed);
        QCOMPARE(unwrap(file.error()).description, u"Upload failed"_s);
    }
    QVERIFY(sending.files().at(1).uploaded().value());

    // the queue is free again
    auto upload = manager->uploadFile(RESOURCE_FILE, FileSharing::UploadEncryption::None);
    QCOMPARE(httpProvider->pending.size(), size_t(5));
    QCOMPARE(upload.state().value(), FileSharing::Upload::State::Uploading);
    upload.cancel();
}

void tst_QXmppFileSharingManager::generateMetadataQueue()
{
    int running = 0;
    int maxRunning = 0;
    std::vector<QXmppPromise<void>> promises;
    client->hooks(this).add<FileSharing::GenerateMetadata>([&](FileSharing::MetadataRequest &) -> QXmppTask<void> {
        running++;
        maxRunning = std::max(maxRunning, running);
        promises.emplace_back();
        co_await promises.back().task();
        running--;
    });
    // only the message with the files is sent
    manager->setFallbacksEnabled(false);
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } });
    auto task = sending.result();

    QCOMPARE(promises.size(), size_t(2));
    for (size_t i = 0; i < 3; i++) {
        QTRY_VERIFY(promises.size() > i);
        auto promise = std::move(promises.at(i));
        promise.finish();
    }
    QTRY_VERIFY(client->hasPacket());
    QCOMPARE(maxRunning, 2);
    takeMessage(*client);
    acknowledge(*client, 1);
    expectFutureVariant<FilesSent>(task);
}

void tst_QXmppFileSharingManager::fileChanged()
{
    QTemporaryDir directory;
    const auto path = directory.filePath(u"file.txt"_s);
    QFile file(path);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write("data");
    file.close();

    httpProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { path } });
    auto task = sending.result();
    QCOMPARE(httpProvider->pending.size(), size_t(1));

    QVERIFY(file.open(QIODevice::Append));
    file.write("more data");
    file.close();
    httpProvider->finish(0, std::any(HttpProvider::createSource(0)));

    QTRY_VERIFY(task.isFinished());
    const auto error = expectFutureVariant<QXmpp::FileSharing::TransferError>(task);
    QCOMPARE(error.type, TransferError::Type::FileError);
    client->expectNoPacket();
}

void tst_QXmppFileSharingManager::statesBeforeResults()
{
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Text"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    bool messageHandled = false;
    bool resultHandled = false;
    sending.sentMessage().then(this, [&](auto &&) {
        // the file is contained in the message, its fallback is sent afterwards
        QCOMPARE(sending.files().constFirst().state().value(), SendingFile::State::Uploaded);
        messageHandled = true;
    });
    sending.result().then(this, [&](auto &&) {
        QCOMPARE(sending.state().value(), Sending::State::Sent);
        QCOMPARE(sending.files().constFirst().state().value(), SendingFile::State::Sent);
        resultHandled = true;
    });
    QTRY_VERIFY(client->hasPacket());
    takeMessage(*client);
    acknowledge(*client, 1);
    QVERIFY(messageHandled);
    QTRY_VERIFY(client->hasPacket());
    takeMessage(*client);
    acknowledge(*client, 2);
    QVERIFY(resultHandled);
}

void tst_QXmppFileSharingManager::httpTransferTimeout()
{
    QNetworkAccessManager netManager;
    QNetworkRequest request;
    setHttpTransferTimeout(netManager, request, HttpDownloadTimeout);
    QCOMPARE(request.transferTimeout(), int(HttpDownloadTimeout.count()));

    // the timeout of the application is used
    netManager.setTransferTimeout(5000);
    QNetworkRequest request2;
    setHttpTransferTimeout(netManager, request2, HttpDownloadTimeout);
    QCOMPARE(request2.transferTimeout(), 0);
}

void tst_QXmppFileSharingManager::uploadErrorTypes_data()
{
    using Type = TransferError::Type;
    QTest::addColumn<std::any>("details");
    QTest::addColumn<Type>("type");

    QXmppStanza::Error tooLarge(QXmppStanza::Error::Modify, QXmppStanza::Error::NotAcceptable);
    tooLarge.setFileTooLarge(true);

    QTest::newRow("connection refused") << std::any(QNetworkReply::ConnectionRefusedError) << Type::ConnectionFailed;
    QTest::newRow("proxy") << std::any(QNetworkReply::ProxyTimeoutError) << Type::ConnectionFailed;
    QTest::newRow("certificate") << std::any(QNetworkReply::SslHandshakeFailedError) << Type::Other;
    QTest::newRow("timeout") << std::any(QNetworkReply::TimeoutError) << Type::ConnectionFailed;
    QTest::newRow("server error") << std::any(QNetworkReply::InternalServerError) << Type::ServiceUnavailable;
    QTest::newRow("service unavailable") << std::any(QNetworkReply::ServiceUnavailableError) << Type::ServiceUnavailable;
    QTest::newRow("unknown server error") << std::any(QNetworkReply::UnknownServerError) << Type::ServiceUnavailable;
    QTest::newRow("not found") << std::any(QNetworkReply::ContentNotFoundError) << Type::NotFound;
    QTest::newRow("gone") << std::any(QNetworkReply::ContentGoneError) << Type::NotFound;
    QTest::newRow("not implemented") << std::any(QNetworkReply::OperationNotImplementedError) << Type::Other;
    QTest::newRow("access denied") << std::any(QNetworkReply::ContentAccessDenied) << Type::NotAllowed;
    QTest::newRow("authentication required") << std::any(QNetworkReply::AuthenticationRequiredError) << Type::NotAllowed;
    QTest::newRow("stanza forbidden") << std::any(QXmppStanza::Error(QXmppStanza::Error::Auth, QXmppStanza::Error::Forbidden)) << Type::NotAllowed;
    QTest::newRow("stanza not allowed") << std::any(QXmppStanza::Error(QXmppStanza::Error::Cancel, QXmppStanza::Error::NotAllowed)) << Type::NotAllowed;
    QTest::newRow("stanza not authorized") << std::any(QXmppStanza::Error(QXmppStanza::Error::Auth, QXmppStanza::Error::NotAuthorized)) << Type::NotAllowed;
    QTest::newRow("stanza other") << std::any(QXmppStanza::Error(QXmppStanza::Error::Cancel, QXmppStanza::Error::InternalServerError)) << Type::Other;
    QTest::newRow("stanza wait") << std::any(QXmppStanza::Error(QXmppStanza::Error::Wait, QXmppStanza::Error::ResourceConstraint)) << Type::ServiceUnavailable;
    QTest::newRow("file too large") << std::any(tooLarge) << Type::FileTooLarge;
    QTest::newRow("too large for service") << std::any(QXmpp::HttpUpload::Error { QXmpp::HttpUpload::Error::Type::FileTooLarge }) << Type::FileTooLarge;
    QTest::newRow("no service") << std::any(QXmpp::HttpUpload::Error { QXmpp::HttpUpload::Error::Type::NoService }) << Type::NoUploadService;
    QTest::newRow("disconnected") << std::any(SendError::Disconnected) << Type::ConnectionFailed;
    QTest::newRow("socket write") << std::any(SendError::SocketWriteError) << Type::ConnectionFailed;
    QTest::newRow("unconfirmed") << std::any(SendError::ConfirmationTimeout) << Type::DeliveryUnconfirmed;
    QTest::newRow("encryption") << std::any(SendError::EncryptionError) << Type::EncryptionError;
    QTest::newRow("no recipients") << std::any(SendError::NoEncryptionRecipients) << Type::EncryptionError;
    QTest::newRow("iq timeout") << std::any(QXmpp::TimeoutError()) << Type::ConnectionFailed;
    QTest::newRow("restart required") << std::any(QXmpp::Private::HttpDownloadRestartRequired()) << Type::ConnectionFailed;
    QTest::newRow("prepare cancelled") << std::any(SendError::Cancelled) << Type::Other;
    QTest::newRow("file") << std::any(QFileDevice::ReadError) << Type::FileError;
    QTest::newRow("unknown") << std::any() << Type::Other;
}

void tst_QXmppFileSharingManager::uploadErrorTypes()
{
    QFETCH(std::any, details);
    QFETCH(TransferError::Type, type);

    httpProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } });
    auto task = sending.result();
    httpProvider->finish(0, QXmppError { u"Upload failed"_s, details });
    QTRY_VERIFY(task.isFinished());

    for (const auto &error : { expectFutureVariant<QXmpp::FileSharing::TransferError>(task), *sending.files().constFirst().error() }) {
        QCOMPARE(error.type, type);
        QCOMPARE(error.details.type(), details.type());
        QCOMPARE(unwrap(error.toError().value<TransferError>()).type, type);
    }
}

void tst_QXmppFileSharingManager::missingProvider()
{
    QXmppSendStanzaParams params;
    params.setForcedEncryption(TestEncryption.toString());
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::UploadFirst }, params);
    auto task = sending.result();
    QVERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<QXmpp::FileSharing::TransferError>(task).type, TransferError::Type::NoUploadService);
    QVERIFY(httpProvider->pending.empty());
}

void tst_QXmppFileSharingManager::attachSources()
{
    httpProvider->autoFinish = false;
    QXmppMessage message({}, u"alice@example.org"_s, u"Holidays"_s);
    message.setId(u"message-id"_s);
    message.setType(QXmppMessage::Normal);
    auto sending = manager->sendFiles(std::move(message), { FileToSend { .filePath = RESOURCE_FILE, .id = u"file-a"_s }, FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    auto task = sending.result();
    auto messageTask = sending.sentMessage();

    // sent before the files have been uploaded
    httpProvider->reportSlowProgress();
    QTRY_VERIFY(client->hasPacket());
    auto main = takeMessage(*client);
    QCOMPARE(main.id(), u"message-id"_s);
    QCOMPARE(main.body(), u"Holidays"_s);
    QCOMPARE(main.sharedFiles().size(), 2);
    QCOMPARE(main.sharedFiles().at(0).id(), u"file-a"_s);
    QVERIFY(!main.sharedFiles().at(1).id().isEmpty());
    for (const auto &file : main.sharedFiles()) {
        QVERIFY(file.httpSources().isEmpty());
        QVERIFY(file.encryptedSources().isEmpty());
        QCOMPARE(file.metadata().filename(), u"test.svg"_s);
        QCOMPARE(file.metadata().hashes().size(), 2);
    }
    client->expectNoPacket();

    QVERIFY(!messageTask.isFinished());
    acknowledge(*client, 3);
    QVERIFY(messageTask.isFinished());
    const auto sentMessage = unwrap(messageTask.takeResult());
    QCOMPARE(sentMessage.message().id(), u"message-id"_s);
    QVERIFY(!task.isFinished());
    QCOMPARE(sending.state().value(), Sending::State::Uploading);

    // what applications store for attachSources()
    const auto target = AttachTarget::fromSent(sentMessage);
    QCOMPARE(target.chat->toString(), u"alice@example.org"_s);
    QVERIFY(!target.groupChat);
    QCOMPARE(target.id, u"message-id"_s);
    QVERIFY(target.encryption.value().isEmpty());
    QCOMPARE(target.files.size(), 2);
    QCOMPARE(target.files.at(0).id(), u"file-a"_s);
    QCOMPARE(target.files.at(0).metadata().hashes().size(), 2);
    client->expectNoPacket();

    // the sources are attached in the order of the uploads
    for (int i : { 1, 0 }) {
        httpProvider->finish(i, std::any(HttpProvider::createSource(i)));
        auto attachment = takeMessage(*client);
        client->expectNoPacket();
        const auto url = u"https://upload.example.org/file%1"_s.arg(i);
        QCOMPARE(attachment.attachId(), u"message-id"_s);
        // copied via carbons (XEP-0280, 6.1 Recommended Rules)
        QCOMPARE(attachment.type(), QXmppMessage::Chat);
        QCOMPARE(attachment.body(), url);
        QVERIFY(attachment.hasHint(QXmppMessage::Store));
        QCOMPARE(attachment.fileSourcesAttachments().size(), 1);
        QCOMPARE(attachment.fileSourcesAttachments().constFirst().id(), main.sharedFiles().at(i).id());
        QCOMPARE(attachment.fileSourcesAttachments().constFirst().httpSources().constFirst().url(), QUrl(url));
        QCOMPARE(unwrap(sending.files().at(i).uploaded().value()).fileShare.id(), main.sharedFiles().at(i).id());

        // received by a client supporting stateless file sharing
        const auto received = FileSharing::receivedFiles(attachment, std::nullopt);
        QVERIFY(received.files.isEmpty());
        QVERIFY(!received.bodyIsUrl);
        QVERIFY(received.text.isEmpty());
        QCOMPARE(received.attachedSources.size(), 1);
        const auto accepted = FileSharing::acceptedSources(received.attachedSources.constFirst(), std::nullopt, { .hashes = main.sharedFiles().at(i).metadata().hashes(), .sameSender = true });
        QVERIFY(accepted);
        QCOMPARE(accepted->sources.httpSources().constFirst().url(), QUrl(url));
    }

    acknowledge(*client, 5);
    QVERIFY(task.isFinished());
    auto sent = expectFutureVariant<FilesSent>(task);
    QCOMPARE(unwrap(sent.message).message().id(), u"message-id"_s);
    QCOMPARE(sending.files().at(0).state().value(), SendingFile::State::Sent);
    QCOMPARE(sending.files().at(1).state().value(), SendingFile::State::Sent);
    QCOMPARE(sending.state().value(), Sending::State::Sent);
}

static constexpr QStringView ROOM_JID = u"room@muc.example.org";

// Confirms the delivery of groupchat messages like a MUC room assigning a stanza ID.
static void confirmGroupChatMessages(TestClient &client, QObject &owner, QStringList &stanzaIds)
{
    client.hooks(&owner).add<Messages::ConfirmDelivery>([&stanzaIds](const Messages::OutgoingMessage &message, std::optional<Result<Messages::Confirmation>> &confirmation) {
        if (message.message().type() == QXmppMessage::GroupChat) {
            const auto stanzaId = u"room-id-%1"_s.arg(stanzaIds.size());
            stanzaIds << stanzaId;
            confirmation = Messages::Confirmation { QXmppStanzaId { stanzaId, ROOM_JID.toString() } };
        }
    });
}

// Answers the service discovery request for the room, which tells whether it assigns stanza IDs.
static void answerRoomInfo(TestClient &client, const QString &feature)
{
    QTRY_VERIFY(client.hasPacket());
    auto request = xmlToDom(client.takePacket());
    QCOMPARE(request.attribute(u"to"_s), ROOM_JID.toString());
    QCOMPARE(request.firstChildElement().namespaceURI(), u"http://jabber.org/protocol/disco#info"_s);
    client.inject(u"<iq id='%1' from='%2' type='result'>"
                  "<query xmlns='http://jabber.org/protocol/disco#info'>"
                  "<identity category='conference' type='text'/>"
                  "<feature var='%3'/>"
                  "</query></iq>"_s.arg(request.attribute(u"id"_s), ROOM_JID, feature));
}

void tst_QXmppFileSharingManager::attachSourcesGroupChat()
{
    QObject owner;
    QStringList stanzaIds;
    confirmGroupChatMessages(*client, owner, stanzaIds);
    client->addNewExtension<QXmppDiscoveryManager>();

    httpProvider->autoFinish = false;
    QXmppMessage message({}, ROOM_JID.toString(), u"Holidays"_s);
    message.setType(QXmppMessage::GroupChat);
    message.setId(u"message-id"_s);
    auto sending = manager->sendFiles(std::move(message), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    auto task = sending.result();
    answerRoomInfo(*client, u"urn:xmpp:sid:0"_s);

    httpProvider->reportSlowProgress();
    QTRY_VERIFY(client->hasPacket());
    auto main = takeMessage(*client);
    QCOMPARE(main.type(), QXmppMessage::GroupChat);
    acknowledge(*client, 2);
    QCOMPARE(stanzaIds, QStringList { u"room-id-0"_s });

    // XEP-0367: the stanza ID assigned by the room is referenced, not the ID of the stanza
    httpProvider->finish(0, std::any(HttpProvider::createSource(0)));
    auto attachment = takeMessage(*client);
    QCOMPARE(attachment.type(), QXmppMessage::GroupChat);
    QCOMPARE(attachment.attachId(), u"room-id-0"_s);
    QCOMPARE(attachment.fileSourcesAttachments().constFirst().id(), main.sharedFiles().constFirst().id());
    acknowledge(*client, 3);

    QVERIFY(task.isFinished());
    const auto target = AttachTarget::fromSent(unwrap(expectFutureVariant<FilesSent>(task).message));
    QCOMPARE(target.chat->toString(), ROOM_JID.toString());
    QVERIFY(target.groupChat);
    QCOMPARE(target.id, u"room-id-0"_s);
}

void tst_QXmppFileSharingManager::attachSourcesCorrection_data()
{
    QTest::addColumn<bool>("groupChat");
    QTest::addColumn<QString>("correctedArchiveId");

    QTest::newRow("chat") << false << QString();
    QTest::newRow("group chat") << true << u"room-original"_s;
    QTest::newRow("group chat without stanza ID") << true << QString();
}

void tst_QXmppFileSharingManager::attachSourcesCorrection()
{
    QFETCH(bool, groupChat);
    QFETCH(QString, correctedArchiveId);

    QObject owner;
    QStringList stanzaIds;
    if (groupChat) {
        confirmGroupChatMessages(*client, owner, stanzaIds);
    }
    // the corrected message has a stanza ID, so the room is not asked whether it assigns them
    client->addNewExtension<QXmppDiscoveryManager>();

    const bool sourcesLater = !groupChat || !correctedArchiveId.isEmpty();
    httpProvider->autoFinish = !sourcesLater;
    QXmppMessage message({}, groupChat ? ROOM_JID.toString() : u"alice@example.org"_s, u"Holidays"_s);
    message.setType(groupChat ? QXmppMessage::GroupChat : QXmppMessage::Chat);
    message.setId(u"correction-id"_s);
    message.setReplaceId(u"original-id"_s);
    auto sending = manager->sendFiles(std::move(message), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources, .correctedArchiveId = correctedArchiveId });
    auto task = sending.result();
    if (sourcesLater) {
        httpProvider->reportSlowProgress();
    }
    QTRY_VERIFY(client->hasPacket());
    const auto main = takeMessage(*client);
    QCOMPARE(main.replaceId(), u"original-id"_s);
    acknowledge(*client, 1);

    if (sourcesLater) {
        // XEP-0308: receivers refer to the corrected message
        QVERIFY(main.sharedFiles().constFirst().httpSources().isEmpty());
        httpProvider->finish(0, std::any(HttpProvider::createSource(0)));
        const auto attachment = takeMessage(*client);
        QCOMPARE(attachment.attachId(), groupChat ? correctedArchiveId : u"original-id"_s);
        QVERIFY(attachment.replaceId().isEmpty());
        acknowledge(*client, 2);
        // XEP-0424: retracted via the stanza ID assigned by the group chat
        QCOMPARE(sending.files().constFirst().sourcesMessageId(), groupChat ? u"room-id-1"_s : attachment.originId());
        QCOMPARE(attachment.originId(), attachment.id());
    } else {
        // without the stanza ID of the corrected message, the message contains the sources
        QCOMPARE(main.sharedFiles().constFirst().httpSources().size(), 1);
        QVERIFY(sending.files().constFirst().sourcesMessageId().isEmpty());
    }
    client->expectNoPacket();

    QVERIFY(task.isFinished());
    const auto sent = unwrap(expectFutureVariant<FilesSent>(task).message);
    const auto target = AttachTarget::fromSent(sent);
    QCOMPARE(target.id, groupChat ? QString() : u"original-id"_s);
    if (groupChat) {
        const auto archiveId = QXmppStanzaId { u"room-original"_s, ROOM_JID.toString() };
        QCOMPARE(AttachTarget::fromMessage(sent.message(), sent.encryption(), archiveId).id, u"room-original"_s);
    }
}

void tst_QXmppFileSharingManager::attachSourcesUnconfirmed_data()
{
    QTest::addColumn<bool>("groupChat");

    QTest::newRow("chat") << false;
    QTest::newRow("group chat") << true;
}

void tst_QXmppFileSharingManager::attachSourcesUnconfirmed()
{
    QFETCH(bool, groupChat);

    // only the first message is not confirmed
    QObject owner;
    bool confirmed = false;
    client->hooks(&owner).add<Messages::ConfirmDelivery>([&confirmed](const Messages::OutgoingMessage &, std::optional<Result<Messages::Confirmation>> &confirmation) {
        if (!std::exchange(confirmed, true)) {
            confirmation = QXmppError { u"Timeout"_s, SendError::ConfirmationTimeout };
        }
    });

    httpProvider->autoFinish = false;
    client->addNewExtension<QXmppDiscoveryManager>();
    QXmppMessage message({}, groupChat ? ROOM_JID.toString() : u"alice@example.org"_s, u"Holidays"_s);
    message.setType(groupChat ? QXmppMessage::GroupChat : QXmppMessage::Chat);
    auto sending = manager->sendFiles(std::move(message), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    auto task = sending.result();
    auto messageTask = sending.sentMessage();
    if (groupChat) {
        answerRoomInfo(*client, u"urn:xmpp:mam:2"_s);
    }
    httpProvider->reportSlowProgress();
    QTRY_VERIFY(client->hasPacket());
    const auto main = takeMessage(*client);
    acknowledge(*client, groupChat ? 2 : 1);

    // the message is available, the file is still uploaded
    QVERIFY(messageTask.isFinished());
    QVERIFY(!messageTask.result());
    const auto unconfirmed = unwrap(sending.unconfirmedMessage());
    QCOMPARE(unconfirmed.id(), main.id());
    QCOMPARE(unconfirmed.sharedFiles().constFirst().id(), main.sharedFiles().constFirst().id());
    QVERIFY(!task.isFinished());
    QCOMPARE(sending.state().value(), Sending::State::Uploading);

    httpProvider->finish(0, std::any(HttpProvider::createSource(0)));
    if (groupChat) {
        client->expectNoPacket();
    } else {
        QCOMPARE(takeMessage(*client).attachId(), main.id());
        acknowledge(*client, 2);
    }
    QVERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::DeliveryUnconfirmed);
    QCOMPARE(sending.state().value(), Sending::State::Failed);
    const auto file = sending.files().constFirst();
    QCOMPARE(file.state().value(), groupChat ? SendingFile::State::Failed : SendingFile::State::Sent);
    QCOMPARE(unwrap(file.uploaded().value()).fileShare.httpSources().size(), 1);

    // the sources can be attached once the message turns out to have been delivered
    const auto archiveId = groupChat ? std::optional(QXmppStanzaId { u"room-id"_s, ROOM_JID.toString() }) : std::nullopt;
    const auto target = AttachTarget::fromMessage(unconfirmed, {}, archiveId);
    QCOMPARE(target.chat->toString(), unconfirmed.to());
    QCOMPARE(target.groupChat, groupChat);
    QCOMPARE(target.id, groupChat ? u"room-id"_s : main.id());
    QCOMPARE(target.encryption.value(), QString());
    QCOMPARE(target.files, main.sharedFiles());
    if (groupChat) {
        QVERIFY(AttachTarget::fromMessage(unconfirmed, {}).id.isEmpty());
        auto attaching = manager->attachSources(target, { FileToSend { .uploaded = file.uploaded().value() } });
        QTRY_VERIFY(client->hasPacket());
        const auto attachment = takeMessage(*client);
        QCOMPARE(attachment.attachId(), u"room-id"_s);
        QCOMPARE(attachment.fileSourcesAttachments().constFirst().httpSources().size(), 1);
    }
}

void tst_QXmppFileSharingManager::attachSourcesGroupChatWithoutStanzaId()
{
    // the files are contained in the message, only the fallbacks can not be attached
    QXmppMessage message({}, ROOM_JID.toString(), u"Holidays"_s);
    message.setType(QXmppMessage::GroupChat);
    auto sending = manager->sendFiles(std::move(message), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } });
    auto task = sending.result();
    QTRY_VERIFY(client->hasPacket());
    auto main = takeMessage(*client);
    QCOMPARE(main.sharedFiles().size(), 2);
    QCOMPARE(main.sharedFiles().constFirst().httpSources().size(), 1);
    acknowledge(*client, 1);
    client->expectNoPacket();
    QVERIFY(task.isFinished());
    expectFutureVariant<FilesSent>(task);
    QCOMPARE(sending.files().at(0).state().value(), SendingFile::State::Sent);
    QCOMPARE(sending.files().at(1).state().value(), SendingFile::State::Sent);

    // the sources of files uploaded afterwards can not be attached, if the room announces stanza
    // IDs, but does not assign them
    client->addNewExtension<QXmppDiscoveryManager>();
    httpProvider->autoFinish = false;
    QXmppMessage message2({}, ROOM_JID.toString());
    message2.setType(QXmppMessage::GroupChat);
    auto sending2 = manager->sendFiles(std::move(message2), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    auto task2 = sending2.result();
    answerRoomInfo(*client, u"urn:xmpp:sid:0"_s);
    httpProvider->reportSlowProgress();
    QTRY_VERIFY(client->hasPacket());
    takeMessage(*client);
    acknowledge(*client, 3);
    httpProvider->finish(2, std::any(HttpProvider::createSource(2)));
    client->expectNoPacket();
    QVERIFY(task2.isFinished());
    expectFutureVariant<FilesPartiallySent>(task2);
    QCOMPARE(sending2.files().at(0).state().value(), SendingFile::State::Failed);
}

void tst_QXmppFileSharingManager::attachSourcesGroupChatFallback_data()
{
    QTest::addColumn<bool>("discovery");

    QTest::newRow("room without stanza IDs") << true;
    QTest::newRow("no service discovery") << false;
}

void tst_QXmppFileSharingManager::attachSourcesGroupChatFallback()
{
    QFETCH(bool, discovery);

    // XEP-0367, 4 Business Rules: the files are uploaded before the message is sent instead
    if (discovery) {
        client->addNewExtension<QXmppDiscoveryManager>();
    }
    httpProvider->autoFinish = false;
    QXmppMessage message({}, ROOM_JID.toString(), u"Holidays"_s);
    message.setType(QXmppMessage::GroupChat);
    auto sending = manager->sendFiles(std::move(message), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    auto task = sending.result();
    if (discovery) {
        answerRoomInfo(*client, u"http://jabber.org/protocol/muc"_s);
    }
    httpProvider->reportSlowProgress();
    client->expectNoPacket();
    QVERIFY(!sending.sentMessage().isFinished());

    httpProvider->finish(0, std::any(HttpProvider::createSource(0)));
    QTRY_VERIFY(client->hasPacket());
    auto main = takeMessage(*client);
    QCOMPARE(main.sharedFiles().constFirst().httpSources().size(), 1);
    acknowledge(*client, discovery ? 2 : 1);
    QVERIFY(task.isFinished());
    expectFutureVariant<FilesSent>(task);
    QCOMPARE(sending.files().constFirst().state().value(), SendingFile::State::Sent);
}

void tst_QXmppFileSharingManager::fallbacksDisabled()
{
    QVERIFY(manager->fallbacksEnabled());
    manager->setFallbacksEnabled(false);
    QVERIFY(!manager->fallbacksEnabled());

    auto checkNoFallback = [](const QXmppMessage &message) {
        QVERIFY(message.body().isEmpty());
        QVERIFY(message.outOfBandUrls().isEmpty());
        QVERIFY(message.fallbackMarkers().isEmpty());
        QVERIFY(message.hasHint(QXmppMessage::Store));
    };

    // a single file
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } });
    QTRY_VERIFY(client->hasPacket());
    auto message = takeMessage(*client);
    checkNoFallback(message);
    QCOMPARE(message.sharedFiles().constFirst().httpSources().size(), 1);
    acknowledge(*client, 1);
    auto task = sending.result();
    expectFutureVariant<FilesSent>(task);

    // the files are not attached again
    auto sending2 = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } });
    QTRY_VERIFY(client->hasPacket());
    message = takeMessage(*client);
    QCOMPARE(message.body(), u"Holidays"_s);
    QCOMPARE(message.sharedFiles().size(), 2);
    acknowledge(*client, 2);
    client->expectNoPacket();
    auto task2 = sending2.result();
    expectFutureVariant<FilesSent>(task2);
    QCOMPARE(sending2.files().at(0).state().value(), SendingFile::State::Sent);
    QCOMPARE(sending2.files().at(1).state().value(), SendingFile::State::Sent);

    // missing sources are still attached
    httpProvider->autoFinish = false;
    auto sending3 = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    httpProvider->reportSlowProgress();
    QTRY_VERIFY(client->hasPacket());
    checkNoFallback(takeMessage(*client));
    acknowledge(*client, 3);
    httpProvider->finish(3, std::any(HttpProvider::createSource(3)));
    message = takeMessage(*client);
    checkNoFallback(message);
    QCOMPARE(message.fileSourcesAttachments().constFirst().httpSources().size(), 1);
}

void tst_QXmppFileSharingManager::attachSourcesShortUpload()
{
    httpProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    auto task = sending.result();
    httpProvider->pending.at(0).reportProgress(RESOURCE_FILE_SIZE - 1, RESOURCE_FILE_SIZE);

    // it is waited for the upload after the metadata has been generated
    QTest::qWait(500);
    client->expectNoPacket();

    // the source is sent in the message
    httpProvider->finish(0, std::any(HttpProvider::createSource(0)));
    QTRY_VERIFY(client->hasPacket());
    auto message = takeMessage(*client);
    QCOMPARE(message.body(), u"https://upload.example.org/file0"_s);
    QCOMPARE(message.sharedFiles().constFirst().httpSources().size(), 1);
    acknowledge(*client, 1);
    expectFutureVariant<FilesSent>(task);
    QCOMPARE(sending.files().constFirst().state().value(), SendingFile::State::Sent);
    client->expectNoPacket();
}

void tst_QXmppFileSharingManager::attachSourcesSlowConnection()
{
    httpProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });

    // the time for connecting is not part of the estimated duration
    QTest::qWait(500);
    client->expectNoPacket();
    httpProvider->pending.at(0).reportProgress(10, 100);
    client->expectNoPacket();
    QTest::qWait(300);
    httpProvider->pending.at(0).reportProgress(90, 100);
    client->expectNoPacket();

    httpProvider->finish(0, std::any(HttpProvider::createSource(0)));
    QTRY_VERIFY(client->hasPacket());
    QCOMPARE(takeMessage(*client).sharedFiles().constFirst().httpSources().size(), 1);
}

void tst_QXmppFileSharingManager::attachSourcesEncrypted()
{
    auto encryptedProvider = std::make_shared<EncryptedProvider>();
    encryptedProvider->autoFinish = false;
    manager->registerProvider(encryptedProvider);

    QObject owner;
    QList<QXmppMessage> encryptedMessages;
    E2ee::Providers(client->hooks(&owner)).add(E2ee::Provider {
        .encryption = TestEncryption,
        .encryptMessage = [&](E2ee::EncryptRequest request) {
            encryptedMessages.append(request.message());
            return makeReadyTask<E2ee::EncryptResult>(E2ee::Encrypted()); },
    });

    QXmppSendStanzaParams params;
    params.setForcedEncryption(TestEncryption.toString());
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources }, params);
    QTRY_COMPARE(encryptedMessages.size(), 1);
    QVERIFY(encryptedMessages.at(0).body().isEmpty());
    QVERIFY(encryptedMessages.at(0).hasHint(QXmppMessage::Store));
    QVERIFY(encryptedMessages.at(0).sharedFiles().constFirst().encryptedSources().isEmpty());
    acknowledge(*client, 1);

    // the keys are only sent encrypted, without a fallback
    encryptedProvider->finish(0, std::any(EncryptedProvider::createSource(0)));
    QCOMPARE(encryptedMessages.size(), 2);
    const auto &attachment = encryptedMessages.at(1);
    QVERIFY(attachment.body().isEmpty());
    QVERIFY(attachment.hasHint(QXmppMessage::Store));
    QCOMPARE(attachment.fileSourcesAttachments().constFirst().encryptedSources().size(), 1);
    acknowledge(*client, 2);
    QCOMPARE(sending.state().value(), Sending::State::Sent);
}

void tst_QXmppFileSharingManager::attachSourcesUploaded()
{
    // the sources are known, so the message contains them
    auto file = uploadedFile({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/earlier"_s)) });
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = file } }, { .mode = SendMode::AttachSources });
    auto task = sending.result();
    auto message = takeMessage(*client);
    client->expectNoPacket();
    acknowledge(*client, 1);
    QCOMPARE(message.body(), u"https://upload.example.org/earlier"_s);
    QCOMPARE(message.sharedFiles().constFirst().httpSources().size(), 1);
    auto sent = expectFutureVariant<FilesSent>(task);
    QCOMPARE(sending.files().at(0).state().value(), SendingFile::State::Sent);
    client->expectNoPacket();

    // the ID is generated if the file has none
    file.fileShare.setId({});
    auto sending2 = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = file } });
    const auto id = takeMessage(*client).sharedFiles().constFirst().id();
    QVERIFY(!id.isEmpty());
    QCOMPARE(unwrap(sending2.files().constFirst().uploaded().value()).fileShare.id(), id);
}

void tst_QXmppFileSharingManager::attachSourcesUploadFailure()
{
    httpProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    auto task = sending.result();
    httpProvider->reportSlowProgress();
    QTRY_VERIFY(client->hasPacket());
    client->takePacket();
    acknowledge(*client, 1);

    // the message has been sent, so the other file is still uploaded
    const auto files = sending.files();
    QCOMPARE(files.at(0).state().value(), SendingFile::State::Uploading);
    httpProvider->finish(0, QXmppError { u"Upload failed"_s, {} });
    QCOMPARE(files.at(0).state().value(), SendingFile::State::Failed);
    QCOMPARE(unwrap(files.at(0).error()).description, u"Upload failed"_s);
    client->expectNoPacket();
    QVERIFY(!task.isFinished());
    httpProvider->finish(1, std::any(HttpProvider::createSource(1)));
    QTRY_COMPARE(files.at(1).state().value(), SendingFile::State::Uploaded);
    QCOMPARE(takeMessage(*client).body(), u"https://upload.example.org/file1"_s);
    acknowledge(*client, 2);
    QCOMPARE(files.at(1).state().value(), SendingFile::State::Sent);
    QVERIFY(!files.at(1).error());

    QVERIFY(expectFutureVariant<FilesPartiallySent>(task).message);
    QCOMPARE(sending.state().value(), Sending::State::PartiallySent);
    QCOMPARE(sending.files().at(0).error()->description, u"Upload failed"_s);
    QCOMPARE(sending.files().at(1).state().value(), SendingFile::State::Sent);
}

void tst_QXmppFileSharingManager::attachSourcesNotSent()
{
    // failing before the message has been sent
    httpProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    auto task = sending.result();
    auto messageTask = sending.sentMessage();

    httpProvider->finish(0, QXmppError { u"Upload failed"_s, {} });
    QCOMPARE(expectFutureVariant<QXmpp::FileSharing::TransferError>(task).description, u"Upload failed"_s);
    QCOMPARE(sending.state().value(), Sending::State::Failed);
    QVERIFY(messageTask.isFinished());
    QVERIFY(!messageTask.takeResult());
    QVERIFY(!httpProvider->pending.at(1).reportFinished);
    client->expectNoPacket();

    // missing file
    auto missing = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { u":/missing"_s } }, { .mode = SendMode::AttachSources });
    auto missingTask = missing.result();
    QVERIFY(missingTask.isFinished());
    expectFutureVariant<QXmpp::FileSharing::TransferError>(missingTask);
    client->sendMessage(QXmppMessage({}, u"alice@example.org"_s, u"Even later"_s));
    QCOMPARE(takeMessage(*client).body(), u"Even later"_s);
}

// The message attaching the sources fails after the message with the files has been sent.
void tst_QXmppFileSharingManager::attachSourcesMessageFailure()
{
    QObject owner;
    client->hooks(&owner).add<Messages::ConfirmDelivery>([](const Messages::OutgoingMessage &message, std::optional<Result<Messages::Confirmation>> &confirmation) {
        if (!message.message().attachId().isEmpty()) {
            confirmation = QXmppError { u"Disconnected"_s, SendError::Disconnected };
        }
    });
    httpProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Text"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    auto task = sending.result();
    httpProvider->reportSlowProgress();
    QTRY_VERIFY(client->hasPacket());
    client->takePacket();
    acknowledge(*client, 1);

    httpProvider->finish(0, std::any(HttpProvider::createSource(0)));
    QTRY_VERIFY(task.isFinished());
    QVERIFY(expectFutureVariant<FilesPartiallySent>(task).message);
    QCOMPARE(sending.state().value(), Sending::State::PartiallySent);
    const auto file = sending.files().constFirst();
    QCOMPARE(file.state().value(), SendingFile::State::Failed);
    QCOMPARE(unwrap(file.error()).type, TransferError::Type::ConnectionFailed);
    QCOMPARE(unwrap(file.error()).stage, TransferError::Stage::Message);
    // can be attached again without uploading it
    QVERIFY(file.uploaded().value());
}

void tst_QXmppFileSharingManager::uploadFirstFallbackFailure()
{
    // the additional messages with the URLs for clients without stateless file sharing fail
    QObject owner;
    client->hooks(&owner).add<Messages::ConfirmDelivery>([](const Messages::OutgoingMessage &message, std::optional<Result<Messages::Confirmation>> &confirmation) {
        if (!message.message().attachId().isEmpty()) {
            confirmation = QXmppError { u"Disconnected"_s, SendError::Disconnected };
        }
    });
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Text"_s), { FileToSend { RESOURCE_FILE } });
    auto task = sending.result();
    QTRY_VERIFY(client->hasPacket());
    QCOMPARE(takeMessage(*client).sharedFiles().constFirst().httpSources().size(), 1);
    acknowledge(*client, 1);
    QTRY_VERIFY(client->hasPacket());
    client->takePacket();
    acknowledge(*client, 2);

    QTRY_VERIFY(task.isFinished());
    QVERIFY(expectFutureVariant<FilesPartiallySent>(task).message);
    QCOMPARE(sending.state().value(), Sending::State::PartiallySent);
    // the sources have been sent with the message
    const auto file = sending.files().constFirst();
    QCOMPARE(file.state().value(), SendingFile::State::Sent);
    QCOMPARE(unwrap(file.error()).type, TransferError::Type::ConnectionFailed);
    QCOMPARE(unwrap(file.error()).stage, TransferError::Stage::Message);
}

void tst_QXmppFileSharingManager::sendFileRemovedWhileQueued()
{
    QTemporaryDir directory;
    QList<FileToSend> files;
    for (int i = 0; i < 4; i++) {
        const auto path = directory.filePath(u"%1.txt"_s.arg(i));
        QFile file(path);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("data");
        files.append(FileToSend { path });
    }
    httpProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), files);
    auto task = sending.result();
    QTRY_COMPARE(httpProvider->pending.size(), size_t(3));
    QCOMPARE(sending.files().at(3).state().value(), SendingFile::State::Queued);

    // The last file is uploaded once another upload has finished. On Windows, it can not be removed
    // while it is being hashed.
    QVERIFY(QTest::qWaitFor([&] { return QFile::remove(files.at(3).filePath); }));
    httpProvider->finish(0, std::any(HttpProvider::createSource(0)));
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::FileError);
    QCOMPARE(sending.files().at(3).state().value(), SendingFile::State::Failed);
    // the other uploads are cancelled
    QVERIFY(!httpProvider->pending.at(1).reportFinished);
    QVERIFY(!httpProvider->pending.at(2).reportFinished);
    QCOMPARE(httpProvider->pending.size(), size_t(3));
    client->expectNoPacket();
}

void tst_QXmppFileSharingManager::attachSourcesCancel_data()
{
    cancelData();
}

void tst_QXmppFileSharingManager::attachSourcesCancel()
{
    QFETCH(bool, cancelWithError);
    httpProvider->autoFinish = false;
    httpProvider->cancelWithError = cancelWithError;

    // before the message has been sent
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    auto task = sending.result();
    sending.cancel();
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<Cancelled>(task);
    client->expectNoPacket();

    // afterwards
    auto sending2 = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    httpProvider->reportSlowProgress();
    auto task2 = sending2.result();
    auto messageTask = sending2.sentMessage();
    QTRY_VERIFY(client->hasPacket());
    client->takePacket();
    acknowledge(*client, 1);
    sending2.cancel();
    QTRY_VERIFY(task2.isFinished());
    // the message has been sent, but not the source of the file
    QVERIFY(expectFutureVariant<FilesPartiallySent>(task2).message);
    QVERIFY(messageTask.takeResult().has_value());
    QCOMPARE(sending2.state().value(), Sending::State::PartiallySent);
    QCOMPARE(sending2.files().constFirst().state().value(), SendingFile::State::Cancelled);
    client->expectNoPacket();
}

// A cancelled file is not contained in the message, the others are still sent.
void tst_QXmppFileSharingManager::cancelFile()
{
    httpProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } });
    auto task = sending.result();
    auto files = sending.files();

    QVERIFY(files[0].cancel());
    QCOMPARE(files.at(0).state().value(), SendingFile::State::Cancelled);
    QVERIFY(!files[0].cancel());
    QCOMPARE(sending.state().value(), Sending::State::Uploading);

    // an uploaded file that has not been sent yet
    httpProvider->finish(1, std::any(HttpProvider::createSource(1)));
    // the upload finishes once the file has also been hashed
    QTRY_COMPARE(files.at(1).state().value(), SendingFile::State::Uploaded);
    QVERIFY(files[1].cancel());
    QCOMPARE(files.at(1).state().value(), SendingFile::State::Cancelled);
    QVERIFY(files.at(1).uploaded().value());

    httpProvider->finish(2, std::any(HttpProvider::createSource(2)));
    QTRY_VERIFY(client->hasPacket());
    auto message = takeMessage(*client);
    QCOMPARE(message.body(), u"Holidays"_s);
    QCOMPARE(message.sharedFiles().size(), 1);
    QCOMPARE(message.sharedFiles().constFirst().id(), files.at(2).id());
    // the sources are being sent
    QVERIFY(!files[2].cancel());
    acknowledge(*client, 1);
    // the fallback for clients without stateless file sharing
    QTRY_VERIFY(client->hasPacket());
    QCOMPARE(takeMessage(*client).body(), u"https://upload.example.org/file2"_s);
    acknowledge(*client, 2);

    // the message contains all files that have not been cancelled
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<FilesSent>(task);
    QCOMPARE(files.at(0).state().value(), SendingFile::State::Cancelled);
    QCOMPARE(files.at(1).state().value(), SendingFile::State::Cancelled);
    QCOMPARE(files.at(2).state().value(), SendingFile::State::Sent);
    QVERIFY(!files[2].cancel());

    // all files of a message with a text
    auto textOnly = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s), { FileToSend { RESOURCE_FILE } });
    auto textOnlyTask = textOnly.result();
    QVERIFY(textOnly.files().first().cancel());
    QTRY_VERIFY(client->hasPacket());
    message = takeMessage(*client);
    QCOMPARE(message.body(), u"Holidays"_s);
    QVERIFY(message.sharedFiles().isEmpty());
    acknowledge(*client, 3);
    expectFutureVariant<FilesSent>(textOnlyTask);
}

// Without a text, the message would be empty, so it is cancelled via Sending::cancel().
void tst_QXmppFileSharingManager::cancelFileWithoutText()
{
    httpProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } });
    auto task = sending.result();
    auto files = sending.files();

    QVERIFY(files[0].cancel());
    QVERIFY(!files[1].cancel());
    QCOMPARE(files.at(1).state().value(), SendingFile::State::Uploading);

    QVERIFY(sending.cancel());
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<Cancelled>(task);
    client->expectNoPacket();
}

// After the message has been sent, the sources of a cancelled file are missing.
void tst_QXmppFileSharingManager::cancelFileAttachSources()
{
    httpProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    auto task = sending.result();
    auto files = sending.files();
    httpProvider->reportSlowProgress();
    QTRY_VERIFY(client->hasPacket());
    QCOMPARE(takeMessage(*client).sharedFiles().size(), 2);
    acknowledge(*client, 1);

    // also the last file, since the message has been sent
    QVERIFY(files[0].cancel());
    httpProvider->finish(1, std::any(HttpProvider::createSource(1)));
    QTRY_VERIFY(client->hasPacket());
    QCOMPARE(takeMessage(*client).fileSourcesAttachments().constFirst().id(), files.at(1).id());
    acknowledge(*client, 2);

    QTRY_VERIFY(task.isFinished());
    QVERIFY(expectFutureVariant<FilesPartiallySent>(task).message);
    QCOMPARE(files.at(0).state().value(), SendingFile::State::Cancelled);
    QVERIFY(!files.at(0).error());
    QCOMPARE(files.at(1).state().value(), SendingFile::State::Sent);
    client->expectNoPacket();
}

// The encryption can not be left out by mistake.
static_assert(!std::is_default_constructible_v<AttachTarget>);

void tst_QXmppFileSharingManager::attachSourcesLater()
{
    const AttachTarget target { .chat = unwrap(Jid::fromString(u"alice@example.org")), .id = u"message-id"_s, .encryption = QString() };
    auto uploaded = uploadedFile({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/earlier"_s)) });

    // a missing file does not affect the others
    auto sending = manager->attachSources(target, { FileToSend { .uploaded = uploaded }, FileToSend { .filePath = RESOURCE_FILE, .id = u"file-b"_s }, FileToSend { .filePath = u":/missing"_s, .id = u"file-c"_s } });
    auto task = sending.result();

    auto attachment = takeMessage(*client);
    QCOMPARE(attachment.to(), u"alice@example.org"_s);
    QCOMPARE(attachment.type(), QXmppMessage::Chat);
    QCOMPARE(attachment.attachId(), u"message-id"_s);
    QVERIFY(attachment.sharedFiles().isEmpty());
    QCOMPARE(attachment.fileSourcesAttachments().constFirst().id(), u"uploaded-file"_s);
    QTRY_VERIFY(client->hasPacket());
    QCOMPARE(takeMessage(*client).fileSourcesAttachments().constFirst().id(), u"file-b"_s);
    acknowledge(*client, 2);

    QVERIFY(!expectFutureVariant<FilesPartiallySent>(task).message);
    QCOMPARE(sending.state().value(), Sending::State::PartiallySent);
    QCOMPARE(sending.files().at(0).state().value(), SendingFile::State::Sent);
    QCOMPARE(sending.files().at(1).state().value(), SendingFile::State::Sent);
    QCOMPARE(sending.files().at(2).state().value(), SendingFile::State::Failed);
    // attachSources() sends no message with the files
    auto messageTask = sending.sentMessage();
    QVERIFY(messageTask.isFinished());
    QVERIFY(!messageTask.takeResult());

    // nothing has been attached
    auto failing = manager->attachSources(target, { FileToSend { .filePath = u":/missing"_s, .id = u"file-c"_s } });
    auto failingTask = failing.result();
    QTRY_VERIFY(failingTask.isFinished());
    expectFutureVariant<QXmpp::FileSharing::TransferError>(failingTask);
    QCOMPARE(failing.state().value(), Sending::State::Failed);
    client->expectNoPacket();

    // the encryption of the message is used, not the one of the parameters
    auto encryptedTarget = target;
    encryptedTarget.encryption = TestEncryption.toString();
    QXmppSendStanzaParams params;
    params.setForcedEncryption(QString());
    auto encryptedTask = manager->attachSources(encryptedTarget, { FileToSend { .uploaded = uploaded } }, params).result();
    QVERIFY(encryptedTask.isFinished());
    QCOMPARE(expectFutureVariant<QXmpp::FileSharing::TransferError>(encryptedTask).type, TransferError::Type::UnencryptedUpload);
    client->expectNoPacket();
}

// Files uploaded again must match the metadata sent before, which is not generated again.
void tst_QXmppFileSharingManager::attachSourcesLaterChanged()
{
    int generated = 0;
    client->hooks(this).add<FileSharing::GenerateMetadata>([&](FileSharing::MetadataRequest &) { generated++; });

    QFile resource(RESOURCE_FILE);
    QVERIFY(resource.open(QIODevice::ReadOnly));
    QXmppHash sha256;
    sha256.setAlgorithm(HashAlgorithm::Sha256);
    sha256.setHash(QCryptographicHash::hash(resource.readAll(), QCryptographicHash::Sha256));
    QXmppHash wrongHash = sha256;
    wrongHash.setHash(QByteArray(32, 'x'));
    // unknown algorithms are ignored
    QXmppHash otherAlgorithm;
    otherAlgorithm.setAlgorithm(HashAlgorithm::Sha3_512);
    otherAlgorithm.setHash(QByteArray(64, 'x'));

    auto sentFile = [](const QString &id, std::optional<quint64> size, QList<QXmppHash> hashes) {
        QXmppFileMetadata metadata;
        metadata.setSize(size);
        metadata.setHashes(hashes);
        QXmppFileShare fileShare;
        fileShare.setId(id);
        fileShare.setMetadata(metadata);
        return fileShare;
    };
    const AttachTarget target {
        .chat = unwrap(Jid::fromString(u"alice@example.org")),
        .id = u"message-id"_s,
        .encryption = QString(),
        .files = {
            sentFile(u"unchanged"_s, RESOURCE_FILE_SIZE, { sha256, otherAlgorithm }),
            sentFile(u"other-size"_s, RESOURCE_FILE_SIZE + 1, { sha256 }),
            sentFile(u"other-hash"_s, RESOURCE_FILE_SIZE, { wrongHash }),
        },
    };

    auto sending = manager->attachSources(target, {
                                                      FileToSend { .filePath = RESOURCE_FILE, .id = u"unchanged"_s },
                                                      FileToSend { .filePath = RESOURCE_FILE, .id = u"other-size"_s },
                                                      FileToSend { .filePath = RESOURCE_FILE, .id = u"other-hash"_s },
                                                      // not contained in the message
                                                      FileToSend { .filePath = RESOURCE_FILE, .id = u"unknown"_s },
                                                  });
    auto task = sending.result();
    const auto files = sending.files();
    // the size is checked before uploading
    QCOMPARE(files.at(1).state().value(), SendingFile::State::Failed);
    QCOMPARE(unwrap(files.at(1).error()).type, TransferError::Type::FileError);

    QTRY_VERIFY(files.at(2).state().value() == SendingFile::State::Failed);
    QCOMPARE(unwrap(files.at(2).error()).type, TransferError::Type::FileError);
    // in the order the files have been hashed
    QStringList attachedIds;
    for (int i = 0; i < 2; i++) {
        QTRY_VERIFY(client->hasPacket());
        attachedIds.append(takeMessage(*client).fileSourcesAttachments().constFirst().id());
    }
    attachedIds.sort();
    QCOMPARE(attachedIds, (QStringList { u"unchanged"_s, u"unknown"_s }));
    acknowledge(*client, 2);
    expectFutureVariant<FilesPartiallySent>(task);
    QCOMPARE(generated, 0);
}

void tst_QXmppFileSharingManager::attachSourcesLaterInvalid()
{
    // no message ID
    AttachTarget target { .chat = unwrap(Jid::fromString(u"alice@example.org")), .encryption = QString() };
    auto task = manager->attachSources(target, { FileToSend { .filePath = RESOURCE_FILE, .id = u"file"_s } }).result();
    expectFutureVariant<QXmpp::FileSharing::TransferError>(task);

    // no file ID
    target.id = u"message-id"_s;
    auto task2 = manager->attachSources(target, { FileToSend { RESOURCE_FILE } }).result();
    expectFutureVariant<QXmpp::FileSharing::TransferError>(task2);

    QVERIFY(httpProvider->pending.empty());
    client->expectNoPacket();
}

void tst_QXmppFileSharingManager::attachSourcesLaterGroupChat()
{
    AttachTarget target { .chat = unwrap(Jid::fromString(ROOM_JID)), .groupChat = true, .encryption = QString() };
    auto uploaded = uploadedFile({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/earlier"_s)) });

    // the stanza ID assigned by the room is needed
    auto task = manager->attachSources(target, { FileToSend { .uploaded = uploaded } }).result();
    expectFutureVariant<QXmpp::FileSharing::TransferError>(task);
    client->expectNoPacket();

    target.id = u"room-id"_s;
    auto task2 = manager->attachSources(target, { FileToSend { .uploaded = uploaded } }).result();
    auto attachment = takeMessage(*client);
    QCOMPARE(attachment.type(), QXmppMessage::GroupChat);
    QCOMPARE(attachment.attachId(), u"room-id"_s);
    acknowledge(*client, 1);
    expectFutureVariant<FilesSent>(task2);
}

static QXmppFileShare downloadableFile(const QString &name, size_t sourceCount = 1)
{
    QXmppFileMetadata metadata;
    metadata.setFilename(name);
    metadata.setSize(4);
    QXmppFileShare fileShare;
    fileShare.setMetadata(metadata);
    for (size_t i = 0; i < sourceCount; i++) {
        QXmpp::Private::addFileSource(fileShare, std::any(HttpProvider::createSource(i)));
    }
    return fileShare;
}

void tst_QXmppFileSharingManager::upload()
{
    auto upload = manager->uploadFile(RESOURCE_FILE, FileSharing::UploadEncryption::None, { .description = u"An image"_s });
    QCOMPARE(upload.bytesTotal().value(), RESOURCE_FILE_SIZE);
    auto task = upload.result();
    QTRY_VERIFY(task.isFinished());
    auto file = expectFutureVariant<QXmpp::FileSharing::Uploaded>(task);
    QCOMPARE(upload.state().value(), FileSharing::Upload::State::Finished);
    QCOMPARE(upload.bytesTransferred().value(), RESOURCE_FILE_SIZE);
    QCOMPARE(file.fileShare.metadata().description(), u"An image"_s);
    QVERIFY(!file.fileShare.metadata().hashes().isEmpty());
    QCOMPARE(file.fileShare.httpSources().constFirst().url(), QUrl(u"https://upload.example.org/file0"_s));

    // a result requested afterwards
    QVERIFY(upload.result().isFinished());

    // no provider for encrypted files is registered
    auto encrypted = manager->uploadFile(RESOURCE_FILE, FileSharing::UploadEncryption::Encrypted);
    QCOMPARE(encrypted.state().value(), FileSharing::Upload::State::Failed);
    auto encryptedTask = encrypted.result();
    QVERIFY(encryptedTask.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(encryptedTask).type, TransferError::Type::NoUploadService);
}

// Files are sent also if the application does not keep the handle.
void tst_QXmppFileSharingManager::sendWithoutHandle()
{
    manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Text"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    QTRY_VERIFY(client->hasPacket());
    QCOMPARE(takeMessage(*client).body(), u"Text"_s);
    acknowledge(*client, 1);
    QTRY_VERIFY(client->hasPacket());
    QCOMPARE(takeMessage(*client).fileSourcesAttachments().size(), 1);
    acknowledge(*client, 2);
    client->expectNoPacket();
}

void tst_QXmppFileSharingManager::uploadMissingFile()
{
    auto upload = manager->uploadFile(u"/nonexistent/file.txt"_s, FileSharing::UploadEncryption::None);
    QCOMPARE(upload.bytesTotal().value(), 0);
    auto task = upload.result();
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::FileError);
    QCOMPARE(upload.state().value(), FileSharing::Upload::State::Failed);
    QVERIFY(!upload.cancel());
    QCOMPARE(upload.state().value(), FileSharing::Upload::State::Failed);
    QVERIFY(httpProvider->pending.empty());
}

void tst_QXmppFileSharingManager::sendFilesInvalidInput()
{
    auto expectFailure = [&](Sending sending, TransferError::Type type, TransferError::Stage stage) {
        auto task = sending.result();
        QTRY_VERIFY(task.isFinished());
        const auto error = expectFutureVariant<TransferError>(task);
        QCOMPARE(error.type, type);
        QCOMPARE(error.stage, stage);
        QCOMPARE(sending.state().value(), Sending::State::Failed);
        auto sentMessage = sending.sentMessage();
        QVERIFY(sentMessage.isFinished());
        QVERIFY(!sentMessage.result());
        client->expectNoPacket();
        QVERIFY(httpProvider->pending.empty());
    };

    expectFailure(manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), {}), TransferError::Type::Other, TransferError::Stage::Transfer);
    expectFailure(manager->sendFiles(QXmppMessage({}, u"alice@@example.org"_s), { FileToSend { RESOURCE_FILE } }), TransferError::Type::Other, TransferError::Stage::Message);

    // no end-to-end encryption is available
    QXmppSendStanzaParams params;
    params.setEncryptionRequired(true);
    expectFailure(manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, {}, params), TransferError::Type::EncryptionError, TransferError::Stage::Message);
}

void tst_QXmppFileSharingManager::sendFilesCancelWhileSelectingEncryption()
{
    QXmppPromise<void> promise;
    QObject owner;
    client->hooks(&owner).add<Messages::SelectEncryption>([&](Messages::EncryptionSelection &) -> QXmppTask<void> {
        co_await promise.task();
    });
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } });
    auto task = sending.result();
    QVERIFY(sending.cancel());
    promise.finish();
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<Cancelled>(task);
    QCOMPARE(sending.state().value(), Sending::State::Cancelled);
    QCOMPARE(sending.files().constFirst().state().value(), SendingFile::State::Cancelled);
    QVERIFY(httpProvider->pending.empty());
    client->expectNoPacket();
}

void tst_QXmppFileSharingManager::uploadFilename()
{
    using enum FileSharing::UploadFilename;
    QCOMPARE(manager->uploadFilename(), RandomWithExtension);

    auto upload = [&](FileSharing::UploadFilename uploadFilename) {
        manager->setUploadFilename(uploadFilename);
        auto task = manager->uploadFile(RESOURCE_FILE, FileSharing::UploadEncryption::None).result();
        [&] { QTRY_VERIFY(task.isFinished()); }();
        // the name in the metadata of the message is not changed
        [&] { QCOMPARE(expectFutureVariant<Uploaded>(task).fileShare.metadata().filename(), u"test.svg"_s); }();
        return httpProvider->uploadNames.back();
    };

    const auto random = upload(Random);
    QVERIFY(!random.isEmpty());
    QVERIFY(!random.contains(u'.'));
    const auto withExtension = upload(RandomWithExtension);
    QVERIFY(withExtension.endsWith(u".svg"_s));
    QVERIFY(withExtension != u"test.svg"_s);
    QCOMPARE(upload(Original), u"test.svg"_s);

    // options of a single upload
    manager->setUploadFilename(Random);
    auto task = manager->uploadFile(RESOURCE_FILE, FileSharing::UploadEncryption::None, { .filename = u"shown.svg"_s, .uploadFilename = RandomWithExtension }).result();
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<Uploaded>(task).fileShare.metadata().filename(), u"shown.svg"_s);
    QVERIFY(httpProvider->uploadNames.back().endsWith(u".svg"_s));

    // and of sending files
    FileSharing::SendOptions options { .mode = SendMode::UploadFirst };
    options.uploadFilename = Original;
    manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, options);
    QTRY_COMPARE(httpProvider->uploadNames.back(), u"test.svg"_s);
}

void tst_QXmppFileSharingManager::uploadCancel_data()
{
    cancelData();
}

void tst_QXmppFileSharingManager::uploadCancel()
{
    QFETCH(bool, cancelWithError);
    httpProvider->autoFinish = false;
    httpProvider->cancelWithError = cancelWithError;
    auto upload = manager->uploadFile(RESOURCE_FILE, FileSharing::UploadEncryption::None);
    auto task = upload.result();
    QTRY_COMPARE(httpProvider->pending.size(), 1);

    httpProvider->pending.at(0).reportProgress(100, 3000);
    QCOMPARE(upload.bytesTransferred().value(), 100);
    QCOMPARE(upload.bytesTotal().value(), 3000);

    upload.cancel();
    QVERIFY(task.isFinished());
    expectFutureVariant<Cancelled>(task);
    QCOMPARE(upload.state().value(), FileSharing::Upload::State::Cancelled);
    QVERIFY(!httpProvider->pending.at(0).reportFinished);
}

// the deprecated downloadFile() writing into a QIODevice
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED

void tst_QXmppFileSharingManager::downloadUnsupportedSource()
{
    QXmppFileShare encrypted;
    QXmpp::Private::addFileSource(encrypted, std::any(EncryptedProvider::createSource(0)));
    for (const auto &fileShare : { QXmppFileShare(encrypted), downloadableFile(u"a.txt"_s, 0) }) {
        auto output = std::make_unique<QBuffer>();
        QVERIFY(output->open(QIODevice::WriteOnly));
        auto download = manager->downloadFile(fileShare, std::move(output));
        QVERIFY(download->isFinished());
        QVERIFY(std::holds_alternative<QXmppError>(download->result()));
    }
}

static QStringList allFiles(const QString &directory)
{
    return QDir(directory).entryList(QDir::Files | QDir::Hidden, QDir::Name);
}

static QByteArray fileData(const QString &path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

static QXmppHash sha256Hash(const QByteArray &data)
{
    QXmppHash hash;
    hash.setAlgorithm(HashAlgorithm::Sha256);
    hash.setHash(QCryptographicHash::hash(data, QCryptographicHash::Sha256));
    return hash;
}

static QXmppFileShare withHashes(QXmppFileShare fileShare, const QList<QXmppHash> &hashes)
{
    auto metadata = fileShare.metadata();
    metadata.setHashes(hashes);
    fileShare.setMetadata(metadata);
    return fileShare;
}

// The hash is verified for any device while downloading.
void tst_QXmppFileSharingManager::downloadVerifyHash()
{
    auto blake2b = sha256Hash("data"_ba);
    blake2b.setAlgorithm(HashAlgorithm::Blake2b_256);
    blake2b.setHash(QCryptographicHash::hash("data"_ba, QCryptographicHash::Blake2b_256));
    auto weak = sha256Hash("data"_ba);
    weak.setAlgorithm(HashAlgorithm::Sha1);
    weak.setHash("wrong"_ba);

    struct Row {
        QList<QXmppHash> hashes;
        QByteArray data;
        bool success;
    };
    for (const auto &[hashes, data, success] : {
             Row { { sha256Hash("data"_ba) }, "data"_ba, true },
             Row { { sha256Hash("data"_ba) }, "atad"_ba, false },
             Row { { weak, sha256Hash("data"_ba) }, "data"_ba, true },
             Row { { blake2b }, "data"_ba, true },
             Row { { blake2b }, "atad"_ba, false },
         }) {
        auto output = std::make_unique<QBuffer>();
        QVERIFY(output->open(QIODevice::WriteOnly));
        auto download = manager->downloadFile(withHashes(downloadableFile(u"a.txt"_s), hashes), std::move(output));
        httpProvider->finishDownload(httpProvider->downloads.size() - 1, Success(), data);
        QVERIFY(download->isFinished());
        if (success) {
            QCOMPARE(std::get<QXmppFileDownload::Downloaded>(download->result()).hashVerificationResult, QXmppFileDownload::HashVerified);
        } else {
            QCOMPARE(std::get<QXmppError>(download->result()).value<TransferError>()->type, TransferError::Type::IntegrityError);
        }
    }
}

// Unverified data does not stay in a file.
void tst_QXmppFileSharingManager::downloadRestoreFile()
{
    QTemporaryFile output;
    QVERIFY(output.open());
    output.write("existing"_ba);
    output.close();

    auto outputFile = std::make_unique<QFile>(output.fileName());
    QVERIFY(outputFile->open(QIODevice::Append));
    auto download = manager->downloadFile(withHashes(downloadableFile(u"a.txt"_s), { sha256Hash("data"_ba) }), std::move(outputFile));
    httpProvider->finishDownload(0, Success(), "atad"_ba);
    QVERIFY(std::holds_alternative<QXmppError>(download->result()));
    QCOMPARE(fileData(output.fileName()), "existing"_ba);
}

// Unencrypted files larger than specified are not downloaded completely.
void tst_QXmppFileSharingManager::downloadSizeExceeded()
{
    auto output = std::make_unique<QBuffer>();
    QVERIFY(output->open(QIODevice::WriteOnly));
    auto *buffer = output.get();
    auto download = manager->downloadFile(downloadableFile(u"a.txt"_s), std::move(output));
    auto &target = httpProvider->downloads.at(0).target;
    QCOMPARE(target->write("dat"_ba), 3);
    QCOMPARE(target->write("ab"_ba), -1);
    QCOMPARE(buffer->data(), "dat"_ba);
    httpProvider->finishDownload(0, QXmppError { u"Write error"_s, {} });
    const auto error = std::get<QXmppError>(download->result());
    QCOMPARE(error.description, u"The file is larger than its specified size."_s);
    QCOMPARE(error.value<TransferError>()->type, TransferError::Type::IntegrityError);
}

// Unencrypted files smaller than specified are not accepted, also without a hash.
void tst_QXmppFileSharingManager::downloadTruncated()
{
    auto output = std::make_unique<QBuffer>();
    QVERIFY(output->open(QIODevice::WriteOnly));
    auto download = manager->downloadFile(downloadableFile(u"a.txt"_s), std::move(output));
    httpProvider->finishDownload(0, Success(), "dat"_ba);
    const auto error = std::get<QXmppError>(download->result());
    QCOMPARE(error.description, u"The file is smaller than its specified size."_s);
    QCOMPARE(error.value<TransferError>()->type, TransferError::Type::IntegrityError);
}

// AES-CBC does not authenticate the data, so a hash is required.
void tst_QXmppFileSharingManager::downloadCbcWithoutHash()
{
    auto encryptedProvider = std::make_shared<EncryptedProvider>();
    manager->registerProvider(encryptedProvider);
    auto source = EncryptedProvider::createSource(0);
    source.setCipher(Aes256CbcPkcs7);
    source.setIv(QByteArray(16, 'i'));
    QXmppFileShare fileShare;
    QXmpp::Private::addFileSource(fileShare, std::any(source));

    auto output = std::make_unique<QBuffer>();
    QVERIFY(output->open(QIODevice::WriteOnly));
    auto download = manager->downloadFile(fileShare, std::move(output));
    QVERIFY(download->isFinished());
    QCOMPARE(std::get<QXmppError>(download->result()).value<TransferError>()->type, TransferError::Type::IntegrityError);
    QVERIFY(encryptedProvider->downloads.empty());

    // with a hash
    auto output2 = std::make_unique<QBuffer>();
    QVERIFY(output2->open(QIODevice::WriteOnly));
    auto download2 = manager->downloadFile(withHashes(fileShare, { sha256Hash("data"_ba) }), std::move(output2));
    QVERIFY(!download2->isFinished());
    QCOMPARE(encryptedProvider->downloads.size(), 1);
}

QT_WARNING_POP

void tst_QXmppFileSharingManager::download()
{
    QTemporaryDir parent;
    const auto directory = parent.filePath(u"new/directory"_s);

    for (const auto &name : { u"file.txt"_s, u"file (1).txt"_s }) {
        auto download = manager->downloadFile(downloadableFile(u"file.txt"_s), directory);
        auto task = download.result();
        QCOMPARE(download.state().value(), Download::State::Downloading);
        QCOMPARE(download.bytesTotal().value(), 4);

        auto &transfer = httpProvider->downloads.back();
        transfer.reportProgress(2, 4);
        QCOMPARE(download.bytesTransferred().value(), 2);
        // the incomplete file does not have the name yet
        QVERIFY(!allFiles(directory).contains(name));

        httpProvider->finishDownload(httpProvider->downloads.size() - 1, Success(), "data"_ba);
        QTRY_VERIFY(task.isFinished());
        auto downloaded = expectFutureVariant<Downloaded>(task);
        QCOMPARE(QFileInfo(downloaded.filePath).fileName(), name);
        QCOMPARE(downloaded.integrity, Integrity::Unverified);
        QCOMPARE(fileData(downloaded.filePath), "data"_ba);
        QCOMPARE(download.state().value(), Download::State::Finished);
        // also available afterwards
        auto task2 = download.result();
        expectFutureVariant<Downloaded>(task2);
    }
    QCOMPARE(allFiles(directory), (QStringList { u"file (1).txt"_s, u"file.txt"_s }));
}

void tst_QXmppFileSharingManager::downloadChosenFileName()
{
    QTemporaryDir directory;
    auto task = manager->downloadFile(downloadableFile(u"file.txt"_s), directory.path(), { .filename = u"../chosen.txt"_s }).result();
    httpProvider->finishDownload(httpProvider->downloads.size() - 1, Success(), "data"_ba);
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(QFileInfo(expectFutureVariant<Downloaded>(task).filePath).fileName(), u"chosen.txt"_s);
    QCOMPARE(allFiles(directory.path()), QStringList { u"chosen.txt"_s });
}

void tst_QXmppFileSharingManager::downloadMaxSize()
{
    QTemporaryDir directory;
    auto verifyTooLarge = [&](FileSharing::Download download) {
        auto task = download.result();
        QVERIFY(QTest::qWaitFor([&] { return task.isFinished(); }));
        QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::FileTooLarge);
        QVERIFY(allFiles(directory.path()).isEmpty());
    };

    // the claimed size is already too large
    verifyTooLarge(manager->downloadFile(downloadableFile(u"a.txt"_s), directory.path(), { .maxSize = 3 }));
    QVERIFY(httpProvider->downloads.empty());

    // the size reported by the server, the other source is not used
    auto file = downloadableFile(u"a.txt"_s, 2);
    file.setMetadata({});
    auto download = manager->downloadFile(file, directory.path(), { .maxSize = 4 });
    QCOMPARE(httpProvider->downloads.size(), 1);
    httpProvider->downloads.at(0).reportProgress(0, 5);
    verifyTooLarge(download);
    QCOMPARE(httpProvider->downloads.size(), 1);

    // the server sends more data without reporting a size
    QByteArray data;
    auto buffer = std::make_unique<QBuffer>(&data);
    QVERIFY(buffer->open(QIODevice::WriteOnly));
    download = manager->downloadToDevice(file, std::move(buffer), { .maxSize = 4 });
    QCOMPARE(httpProvider->downloads.at(1).target->write("data"_ba), 4);
    QCOMPARE(httpProvider->downloads.at(1).target->write("a"_ba), -1);
    httpProvider->finishDownload(1, QXmppError { u"Write error"_s, {} });
    verifyTooLarge(download);
    QVERIFY(data.isEmpty());

    // exactly the maximum size
    download = manager->downloadFile(file, directory.path(), { .maxSize = 4 });
    httpProvider->downloads.at(2).reportProgress(4, 4);
    httpProvider->finishDownload(2, Success(), "data"_ba);
    auto task = download.result();
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<Downloaded>(task);
}

// The authentication tag is transferred additionally.
void tst_QXmppFileSharingManager::downloadMaxSizeEncrypted()
{
    encryptedProvider = std::make_shared<EncryptedProvider>();
    manager->registerProvider(encryptedProvider);
    QXmppEncryptedFileSource source;
    source.setCipher(Aes256GcmNoPad);
    source.setHttpSources({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/a"_s)) });
    QXmppFileShare file;
    QXmpp::Private::addFileSource(file, std::any(source));

    QTemporaryDir directory;
    auto download = manager->downloadFile(file, directory.path(), { .maxSize = 4 });
    encryptedProvider->downloads.at(0).reportProgress(4, 20);
    encryptedProvider->finishDownload(0, Success(), "data"_ba);
    auto task = download.result();
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<Downloaded>(task);

    auto tooLarge = manager->downloadFile(file, directory.path(), { .maxSize = 4 });
    encryptedProvider->downloads.at(1).reportProgress(4, 21);
    auto tooLargeTask = tooLarge.result();
    QTRY_VERIFY(tooLargeTask.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(tooLargeTask).type, TransferError::Type::FileTooLarge);
}

void tst_QXmppFileSharingManager::downloadToDevice()
{
    // the data of a failed source is replaced by the one of the next source
    QByteArray data = "kept";
    auto buffer = std::make_unique<QBuffer>(&data);
    QVERIFY(buffer->open(QIODevice::WriteOnly | QIODevice::Append));
    auto download = manager->downloadToDevice(downloadableFile(u"a.txt"_s, 2), std::move(buffer));
    auto task = download.result();
    QCOMPARE(download.bytesTotal().value(), 4);
    httpProvider->finishDownload(httpProvider->downloads.size() - 1, QXmppError { u"Not found"_s, {} }, "longer invalid data"_ba);
    httpProvider->finishDownload(httpProvider->downloads.size() - 1, Success(), "data"_ba);
    QTRY_VERIFY(task.isFinished());
    const auto downloaded = expectFutureVariant<Downloaded>(task);
    QVERIFY(downloaded.filePath.isEmpty());
    QCOMPARE(data, "keptdata"_ba);

    // not writable
    auto closed = manager->downloadToDevice(downloadableFile(u"a.txt"_s), std::make_unique<QBuffer>()).result();
    QVERIFY(closed.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(closed).type, TransferError::Type::FileError);
}

// Unverified data does not stay in the device.
void tst_QXmppFileSharingManager::downloadToDeviceFailure()
{
    QTemporaryFile file;
    QVERIFY(file.open());
    file.write("kept");
    file.flush();
    auto output = std::make_unique<QFile>(file.fileName());
    QVERIFY(output->open(QIODevice::WriteOnly | QIODevice::Append));
    auto task = manager->downloadToDevice(downloadableFile(u"a.txt"_s), std::move(output)).result();
    httpProvider->finishDownload(httpProvider->downloads.size() - 1, QXmppError { u"Not found"_s, {} }, "invalid"_ba);
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<TransferError>(task);
    QCOMPARE(fileData(file.fileName()), "kept"_ba);

    QByteArray data = "kept";
    auto buffer = std::make_unique<QBuffer>(&data);
    QVERIFY(buffer->open(QIODevice::WriteOnly | QIODevice::Append));
    auto cancelled = manager->downloadToDevice(downloadableFile(u"a.txt"_s), std::move(buffer));
    auto cancelledTask = cancelled.result();
    httpProvider->downloads.back().target->write("da");
    QVERIFY(cancelled.cancel());
    QTRY_VERIFY(cancelledTask.isFinished());
    expectFutureVariant<Cancelled>(cancelledTask);
    QCOMPARE(data, "kept"_ba);
}

// The download is stopped once the server has announced a too large file, before receiving its data.
void tst_QXmppFileSharingManager::downloadMaxSizeAnnounced()
{
    HttpFileSharingProvider::TestHttpServer server;
    server.data = QByteArray(20000, 'a');
    server.withholdBody = true;
    QNetworkAccessManager netManager;
    manager->registerProvider(std::make_shared<QXmppHttpFileSharingProvider>(nullptr, &netManager));

    QTemporaryDir directory;
    auto file = withHashes(downloadableFile(u"a.txt"_s), { sha256Hash(server.data) });
    auto metadata = file.metadata();
    metadata.setSize({});
    file.setMetadata(metadata);
    file.setHttpSources({ QXmppHttpFileSource(server.url()) });
    auto download = manager->downloadFile(file, directory.path(), { .maxSize = 10000, .rejectLocalNetwork = false });
    auto task = download.result();
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::FileTooLarge);
    QCOMPARE(server.requests.size(), 1);
    QVERIFY(allFiles(directory.path()).isEmpty());
}

void tst_QXmppFileSharingManager::downloadMaxSizeIfUnknown()
{
    QTemporaryDir directory;
    auto file = downloadableFile(u"a.txt"_s, 2);
    file.setMetadata({});

    // neither the metadata nor the server tells the size
    auto task = manager->downloadFile(file, directory.path(), { .maxSizeIfUnknown = 4 }).result();
    httpProvider->downloads.at(0).reportProgress(4, 0);
    QVERIFY(!task.isFinished());
    httpProvider->downloads.at(0).reportProgress(5, 0);
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::FileTooLarge);
    QCOMPARE(httpProvider->downloads.size(), 1);
    QVERIFY(allFiles(directory.path()).isEmpty());

    // larger files are downloaded if the server tells their size
    auto download = manager->downloadFile(file, directory.path(), { .maxSizeIfUnknown = 4 });
    httpProvider->downloads.at(1).reportProgress(5, 10);
    QCOMPARE(download.state().value(), Download::State::Downloading);
    download.cancel();

    // or if it is contained in the metadata
    QXmppFileMetadata metadata;
    metadata.setSize(10);
    file.setMetadata(metadata);
    download = manager->downloadFile(file, directory.path(), { .maxSizeIfUnknown = 4 });
    httpProvider->downloads.at(2).reportProgress(5, 0);
    QCOMPARE(download.state().value(), Download::State::Downloading);
    download.cancel();
}

// All URLs of an encrypted source are tried.
void tst_QXmppFileSharingManager::downloadEncryptedSourceUrls()
{
    auto encryptedProvider = std::make_shared<EncryptedProvider>();
    manager->registerProvider(encryptedProvider);
    auto source = EncryptedProvider::createSource(0);
    source.setHttpSources({ HttpProvider::createSource(1), HttpProvider::createSource(2) });
    auto file = downloadableFile(u"a.txt"_s, 0);
    file.setEncryptedSources({ source });

    QTemporaryDir directory;
    auto task = manager->downloadFile(file, directory.path()).result();
    QCOMPARE(encryptedProvider->downloads.size(), 1);
    QCOMPARE(encryptedProvider->downloads.at(0).url, HttpProvider::createSource(1).url());
    encryptedProvider->finishDownload(0, QXmppError { u"Not found"_s, {} });
    QTRY_COMPARE(encryptedProvider->downloads.size(), 2);
    QCOMPARE(encryptedProvider->downloads.at(1).url, HttpProvider::createSource(2).url());
    encryptedProvider->finishDownload(1, Success(), "data"_ba);
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<Downloaded>(task);
}

static QXmppHash hash(HashAlgorithm algorithm)
{
    QXmppHash hash;
    hash.setAlgorithm(algorithm);
    hash.setHash("hash"_ba);
    return hash;
}

void tst_QXmppFileSharingManager::downloadRequireTls()
{
    auto file = downloadableFile(u"a.txt"_s, 0);
    auto metadata = file.metadata();
    metadata.setHashes({ hash(HashAlgorithm::Sha256) });
    file.setMetadata(metadata);
    file.setHttpSources({ QXmppHttpFileSource(QUrl(u"http://192.168.1.1/a"_s)) });

    QTemporaryDir directory;
    auto task = manager->downloadFile(file, directory.path(), { .requireTls = true, .rejectLocalNetwork = false }).result();
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::NoSupportedSource);
    QVERIFY(httpProvider->downloads.empty());

    // allowed by default, since the hash is verified
    auto download = manager->downloadFile(file, directory.path(), { .rejectLocalNetwork = false });
    QCOMPARE(httpProvider->downloads.size(), 1);
    download.cancel();

    file.setHttpSources({ QXmppHttpFileSource(QUrl(u"http://192.168.1.1/a"_s)), QXmppHttpFileSource(QUrl(u"https://example.org/a"_s)) });
    download = manager->downloadFile(file, directory.path(), { .requireTls = true, .rejectLocalNetwork = false });
    QCOMPARE(httpProvider->downloads.size(), 2);
    download.cancel();
}

void tst_QXmppFileSharingManager::downloadRejectLocalNetwork()
{
    QHash<QString, QList<QHostAddress>> addresses {
        { u"local.example"_s, { QHostAddress(u"1.1.1.1"_s), QHostAddress(u"192.168.1.1"_s) } },
        { u"public.example"_s, { QHostAddress(u"1.1.1.1"_s) } },
    };
    setHostLookup([addresses](const QString &host) { return addresses.value(host); });
    const auto resetLookup = qScopeGuard([] { setHostLookup({}); });

    QTemporaryDir directory;
    auto downloadFrom = [&](const QStringList &urls, bool rejectLocalNetwork = true) {
        auto file = downloadableFile(u"a.txt"_s, 0);
        QList<QXmppHttpFileSource> sources;
        for (const auto &url : urls) {
            sources.append(QXmppHttpFileSource(QUrl(url)));
        }
        file.setHttpSources(sources);
        return manager->downloadFile(file, directory.path(), { .rejectLocalNetwork = rejectLocalNetwork });
    };
    auto errorOf = [](Download download) {
        auto task = download.result();
        [&] { QTRY_VERIFY(task.isFinished()); }();
        return expectFutureVariant<TransferError>(task);
    };

    for (const auto &url : { u"https://192.168.1.1/a"_s, u"https://[::1]/a"_s, u"https://2130706433/a"_s, u"https://local.example/a"_s }) {
        const auto error = errorOf(downloadFrom({ url }));
        QCOMPARE(error.type, TransferError::Type::LocalNetwork);
        QCOMPARE(error.value<QUrl>(), QUrl(url));
        QVERIFY(!error.isTemporary());
    }
    QCOMPARE(errorOf(downloadFrom({ u"https://unknown.example/a"_s })).type, TransferError::Type::ConnectionFailed);
    QVERIFY(httpProvider->downloads.empty());
    QVERIFY(allFiles(directory.path()).isEmpty());

    // sources on the internet are used, the application can allow the others afterwards
    auto download = downloadFrom({ u"https://192.168.1.1/a"_s, u"https://public.example/a"_s });
    QCOMPARE(httpProvider->downloads.size(), 1);
    QCOMPARE(httpProvider->downloads.at(0).url, QUrl(u"https://public.example/a"_s));
    httpProvider->finishDownload(0, QXmppError { u"Not found"_s, QNetworkReply::ContentNotFoundError });
    QCOMPARE(errorOf(download).type, TransferError::Type::LocalNetwork);

    download = downloadFrom({ u"https://192.168.1.1/a"_s }, false);
    QCOMPARE(httpProvider->downloads.size(), 2);
    download.cancel();

    // cancelled while the host is being resolved
    setHostLookup({});
    download = downloadFrom({ u"https://localhost/a"_s });
    QVERIFY(!download.result().isFinished());
    QVERIFY(download.cancel());
    QTest::qWait(50);
    QCOMPARE(httpProvider->downloads.size(), 2);

    // resolved by the system
    QCOMPARE(errorOf(downloadFrom({ u"https://localhost/a"_s })).type, TransferError::Type::LocalNetwork);
}

void tst_QXmppFileSharingManager::downloadThirdPartySources()
{
    StoredFile file { { downloadableFile(u"a.txt"_s, 0), {} }, {} };
    QXmppFileSourcesAttachment sources;
    sources.setHttpSources({ HttpProvider::createSource(0) });
    file.thirdPartySources = { { u"bob"_s, sources } };

    auto expectNoSource = [&](const DownloadOptions &options) {
        QTemporaryDir directory;
        auto task = manager->downloadFile(file, directory.path(), options).result();
        QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::NoSupportedSource);
        QVERIFY(httpProvider->downloads.empty());
    };

    // a third party could choose the content without a hash
    expectNoSource({ .useThirdPartySources = true });

    QXmppHash dataHash;
    dataHash.setAlgorithm(HashAlgorithm::Sha256);
    dataHash.setHash(QCryptographicHash::hash("data", QCryptographicHash::Sha256));
    auto metadata = file.file.fileShare.metadata();
    metadata.setHashes({ dataHash });
    file.file.fileShare.setMetadata(metadata);

    // not used by default
    expectNoSource({});

    // the source of the sender is tried first
    file.file.fileShare.setHttpSources({ HttpProvider::createSource(1) });
    QByteArray data;
    auto buffer = std::make_unique<QBuffer>(&data);
    QVERIFY(buffer->open(QIODevice::WriteOnly));
    auto task = manager->downloadToDevice(file, std::move(buffer), { .useThirdPartySources = true }).result();
    QCOMPARE(httpProvider->downloads.size(), 1);
    QCOMPARE(httpProvider->downloads.at(0).url, HttpProvider::createSource(1).url());
    httpProvider->finishDownload(0, QXmppError { u"Not found"_s, {} });
    QTRY_COMPARE(httpProvider->downloads.size(), 2);
    QCOMPARE(httpProvider->downloads.at(1).url, HttpProvider::createSource(0).url());
    httpProvider->finishDownload(1, Success(), "data"_ba);
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<Downloaded>(task);
    QCOMPARE(data, "data"_ba);
}

// Compares objects that do not share their data, so all members are compared.
template<typename T, typename... Changes>
static void verifyEquality(const std::function<T()> &create, Changes... changes)
{
    QVERIFY(create() == create());
    (
        [&] {
            auto changed = create();
            changes(changed);
            QVERIFY(!(changed == create()));
        }(),
        ...);
}

void tst_QXmppFileSharingManager::equality()
{
    auto hash = [](const QByteArray &value) {
        QXmppHash hash;
        hash.setAlgorithm(HashAlgorithm::Sha256);
        hash.setHash(value);
        return hash;
    };
    verifyEquality<QXmppHash>(
        [&] { return hash("a"_ba); },
        [](QXmppHash &h) { h.setAlgorithm(HashAlgorithm::Blake2b_256); },
        [](QXmppHash &h) { h.setHash("b"_ba); });

    auto thumbnail = [] {
        QXmppThumbnail thumbnail;
        thumbnail.setUri(u"cid:a"_s);
        thumbnail.setMediaType(QMimeDatabase().mimeTypeForName(u"image/png"_s));
        thumbnail.setWidth(1);
        thumbnail.setHeight(2);
        return thumbnail;
    };
    verifyEquality<QXmppThumbnail>(
        thumbnail,
        [](QXmppThumbnail &t) { t.setUri(u"cid:b"_s); },
        [](QXmppThumbnail &t) { t.setMediaType(QMimeDatabase().mimeTypeForName(u"image/jpeg"_s)); },
        [](QXmppThumbnail &t) { t.setWidth(3); },
        [](QXmppThumbnail &t) { t.setHeight(3); });

    verifyEquality<QXmppHttpFileSource>(
        [] { return QXmppHttpFileSource(QUrl(u"https://example.org/a"_s)); },
        [](QXmppHttpFileSource &source) { source.setUrl(QUrl(u"https://example.org/b"_s)); });

    auto encryptedSource = [&] {
        QXmppEncryptedFileSource source;
        source.setCipher(Aes256GcmNoPad);
        source.setKey(QByteArray(32, 'k'));
        source.setIv(QByteArray(12, 'i'));
        source.setHashes({ hash("a"_ba) });
        source.setHttpSources({ QXmppHttpFileSource(QUrl(u"https://example.org/a"_s)) });
        return source;
    };
    verifyEquality<QXmppEncryptedFileSource>(
        encryptedSource,
        [](QXmppEncryptedFileSource &s) { s.setCipher(Aes256CbcPkcs7); },
        [](QXmppEncryptedFileSource &s) { s.setKey(QByteArray(32, 'l')); },
        [](QXmppEncryptedFileSource &s) { s.setIv(QByteArray(12, 'j')); },
        [&](QXmppEncryptedFileSource &s) { s.setHashes({ hash("b"_ba) }); },
        [](QXmppEncryptedFileSource &s) { s.setHttpSources({}); });

    auto metadata = [&] {
        QXmppFileMetadata metadata;
        metadata.setLastModified(QDateTime({ 2026, 1, 1 }, {}, QTimeZone::utc()));
        metadata.setDescription(u"description"_s);
        metadata.setHashes({ hash("a"_ba) });
        metadata.setHeight(1);
        metadata.setLength(2);
        metadata.setMediaType(QMimeDatabase().mimeTypeForName(u"image/png"_s));
        metadata.setFilename(u"a.png"_s);
        metadata.setSize(3);
        metadata.setThumbnails({ thumbnail() });
        metadata.setWidth(4);
        return metadata;
    };
    verifyEquality<QXmppFileMetadata>(
        metadata,
        [](QXmppFileMetadata &m) { m.setLastModified(QDateTime({ 2026, 1, 2 }, {}, QTimeZone::utc())); },
        [](QXmppFileMetadata &m) { m.setDescription({}); },
        [&](QXmppFileMetadata &m) { m.setHashes({ hash("b"_ba) }); },
        [](QXmppFileMetadata &m) { m.setHeight(5); },
        [](QXmppFileMetadata &m) { m.setLength(5); },
        [](QXmppFileMetadata &m) { m.setMediaType(QMimeDatabase().mimeTypeForName(u"image/jpeg"_s)); },
        [](QXmppFileMetadata &m) { m.setFilename(u"b.png"_s); },
        [](QXmppFileMetadata &m) { m.setSize(5); },
        [](QXmppFileMetadata &m) { m.setThumbnails({}); },
        [](QXmppFileMetadata &m) { m.setWidth(5); });

    auto fileShare = [&] {
        QXmppFileShare share;
        share.setMetadata(metadata());
        share.setId(u"id"_s);
        share.setDisposition(QXmppFileShare::Attachment);
        share.setHttpSources({ QXmppHttpFileSource(QUrl(u"https://example.org/a"_s)) });
        share.setEncryptedSources({ encryptedSource() });
        return share;
    };
    verifyEquality<QXmppFileShare>(
        fileShare,
        [](QXmppFileShare &f) { f.setMetadata({}); },
        [](QXmppFileShare &f) { f.setId(u"other"_s); },
        [](QXmppFileShare &f) { f.setDisposition(QXmppFileShare::Inline); },
        [](QXmppFileShare &f) { f.setHttpSources({}); },
        [](QXmppFileShare &f) { f.setEncryptedSources({}); });

    verifyEquality<Uploaded>(
        [&] { return Uploaded { fileShare(), QXmppBitsOfBinaryDataList(QList { QXmppBitsOfBinaryData::fromByteArray("data"_ba) }) }; },
        [](Uploaded &u) { u.fileShare.setId(u"other"_s); },
        [](Uploaded &u) { u.dataBlobs.clear(); });
}

void tst_QXmppFileSharingManager::storedFile()
{
    auto accepted = [](const QString &url, const QByteArray &key, bool fromThirdParty) {
        const QXmppHttpFileSource httpSource { QUrl(url) };
        QXmppEncryptedFileSource encryptedSource;
        encryptedSource.setCipher(Aes256GcmNoPad);
        // padded to the key size of the cipher, keys with another size are not parsed
        encryptedSource.setKey(key.leftJustified(32, ' '));
        encryptedSource.setIv("iv"_ba);
        encryptedSource.setHttpSources({ httpSource });
        AcceptedSources accepted { {}, fromThirdParty };
        accepted.sources.setHttpSources({ httpSource });
        accepted.sources.setEncryptedSources({ encryptedSource });
        return accepted;
    };
    auto keys = [](const auto &sources) {
        QByteArrayList keys;
        for (const auto &source : sources.encryptedSources()) {
            keys.append(source.key().trimmed());
        }
        return keys;
    };

    StoredFile file { { downloadableFile(u"a.txt"_s, 0), {} }, {} };
    const auto url = u"https://example.org/a"_s;
    const auto otherUrl = u"https://example.com/b?c=1&d=2"_s;

    // Known sources are not added again, but those of different senders are kept.
    file.addSources(accepted(otherUrl, "bob"_ba, true), u"bob"_s, u"bob-1"_s);
    file.addSources(accepted(otherUrl, "bob2"_ba, true), u"bob"_s, u"bob-2"_s);
    file.addSources(accepted(otherUrl, "eve"_ba, true), u"eve <\"&"_s, u"eve-1"_s);
    QCOMPARE(file.thirdPartySources.size(), 2);
    QCOMPARE(file.thirdPartySources.at(0).senderId, u"bob"_s);
    QCOMPARE(keys(file.thirdPartySources.at(0).sources), QByteArrayList { "bob"_ba });
    QCOMPARE(keys(file.thirdPartySources.at(1).sources), QByteArrayList { "eve"_ba });
    QVERIFY(file.file.fileShare.httpSources().isEmpty());
    // only the messages of the sender of the file are retracted with it
    QVERIFY(file.sourcesMessageIds.isEmpty());

    // third parties can not replace the sources of the sender
    file.addSources(accepted(url, "alice"_ba, false), u"alice"_s, u"alice-1"_s);
    file.addSources(accepted(url, "alice"_ba, false), u"alice"_s, u"alice-1"_s);
    file.addSources(accepted(url, "bob"_ba, true), u"bob"_s, u"bob-3"_s);
    QCOMPARE(keys(file.file.fileShare), QByteArrayList { "alice"_ba });
    QCOMPARE(file.sourcesMessageIds, QList<QString> { u"alice-1"_s });
    QCOMPARE(keys(file.thirdPartySources.at(0).sources), QByteArrayList { "bob"_ba });

    QByteArray xml;
    QXmlStreamWriter writer(&xml);
    file.toXml(&writer);
    const auto parsed = StoredFile::fromDom(xmlToDom(xml));
    QVERIFY(parsed);
    QCOMPARE(parsed->file.fileShare.metadata().filename(), u"a.txt"_s);
    QCOMPARE(keys(parsed->file.fileShare), QByteArrayList { "alice"_ba });
    QCOMPARE(parsed->sourcesMessageIds, QList<QString> { u"alice-1"_s });
    QCOMPARE(parsed->thirdPartySources.size(), 2);
    QCOMPARE(parsed->thirdPartySources.at(1).senderId, u"eve <\"&"_s);
    QCOMPARE(parsed->thirdPartySources.at(1).sources.httpSources().constFirst().url(), QUrl(otherUrl));
    QCOMPARE(keys(parsed->thirdPartySources.at(1).sources), QByteArrayList { "eve"_ba });

    QByteArray xml2;
    QXmlStreamWriter writer2(&xml2);
    parsed->toXml(&writer2);
    QCOMPARE(xml2, xml);

    QVERIFY(*parsed == file);
    auto changed = file;
    changed.thirdPartySources.first().senderId = u"carol"_s;
    QVERIFY(changed != file);
    changed = file;
    auto encryptedSources = file.file.fileShare.encryptedSources();
    encryptedSources.first().setKey("other"_ba);
    changed.file.fileShare.setEncryptedSources(encryptedSources);
    QVERIFY(changed != file);
    changed = file;
    auto metadata = file.file.fileShare.metadata();
    metadata.setHashes({ hash(HashAlgorithm::Sha256) });
    changed.file.fileShare.setMetadata(metadata);
    QVERIFY(changed != file);
    changed = file;
    changed.file.addThumbnail("thumbnail"_ba, QMimeDatabase().mimeTypeForName(u"image/png"_s), QSize(1, 1));
    QVERIFY(changed != file);
    changed = file;
    changed.sourcesMessageIds.append(u"alice-2"_s);
    QVERIFY(changed != file);

    // the sender attaches the same URL
    file.addSources(accepted(otherUrl, "alice2"_ba, false), u"alice"_s, u"alice-2"_s);
    QCOMPARE(keys(file.file.fileShare), (QByteArrayList { "alice"_ba, "alice2"_ba }));
    QCOMPARE(file.sourcesMessageIds, (QList<QString> { u"alice-1"_s, u"alice-2"_s }));
    QVERIFY(file.thirdPartySources.isEmpty());

    QVERIFY(!StoredFile::fromDom(xmlToDom(u"<stored-file xmlns='org.qxmpp.file-sharing'/>"_s)));
    QVERIFY(!StoredFile::fromDom(xmlToDom(u"<stored-file xmlns='org.qxmpp.other'/>"_s)));
}

void tst_QXmppFileSharingManager::downloadFileName_data()
{
    QTest::addColumn<QString>("name");
    QTest::addColumn<QString>("mimeType");
    QTest::addColumn<QString>("expected");

    QTest::newRow("simple") << u"Photo (2).jpg"_s << u"image/jpeg"_s << u"Photo (2).jpg"_s;
    QTest::newRow("other-suffix") << u"photo.JPEG"_s << u"image/jpeg"_s << u"photo.JPEG"_s;
    QTest::newRow("no-mime-type") << u"a.b.txt"_s << QString() << u"a.b.txt"_s;
    QTest::newRow("no-extension") << u"photo"_s << u"image/jpeg"_s << u"photo.jpg"_s;
    QTest::newRow("wrong-extension") << u"photo.desktop"_s << u"image/jpeg"_s << u"photo.desktop.jpg"_s;
    QTest::newRow("empty") << QString() << u"image/png"_s << u"file.png"_s;
    QTest::newRow("nothing") << QString() << QString() << u"file"_s;
    QTest::newRow("path") << u"../../etc/passwd"_s << QString() << u"passwd"_s;
    QTest::newRow("windows-path") << u"C:\\dir\\a.txt"_s << QString() << u"a.txt"_s;
    QTest::newRow("directory") << u"dir/.."_s << QString() << u"file"_s;
    QTest::newRow("hidden") << u".bashrc"_s << QString() << u"bashrc"_s;
    QTest::newRow("invalid-characters") << u"a:b*c\nd?.txt"_s << QString() << u"abcd.txt"_s;
    // the direction override displays it as "photoexe.jpg"
    QTest::newRow("direction-override") << u"photo\u202Egpj.exe"_s << QString() << u"photogpj.exe"_s;
    QTest::newRow("reserved") << u"CON.txt"_s << QString() << u"_CON.txt"_s;
    QTest::newRow("long") << QString(300, u'\u00e4') + u".txt"_s << QString() << QString(98, u'\u00e4') + u".txt"_s;
    QTest::newRow("long-extension") << u"a."_s + QString(300, u'b') << QString() << u"a."_s + QString(198, u'b');
    QTest::newRow("long-dots") << QString(150, u'a') + QString(100, u'.') + u"x"_s << QString() << QString(150, u'a') + u".x"_s;
    QTest::newRow("line-separator") << u"a\u2028b\u2029c.txt"_s << QString() << u"abc.txt"_s;
    QTest::newRow("lone-surrogate") << QString(QChar(0xd800)) + u"a"_s + QChar(0xdc00) + u".txt"_s << QString() << u"a.txt"_s;
    QTest::newRow("emoji") << u"\U0001F600.txt"_s << QString() << u"\U0001F600.txt"_s;
    // shortened without splitting surrogate pairs
    QTest::newRow("long-emoji") << QString(u"\U0001F600"_s).repeated(150) + u".txt"_s << QString() << QString(u"\U0001F600"_s).repeated(49) + u".txt"_s;
    QTest::newRow("reserved-superscript") << u"COM\u00b9.txt"_s << QString() << u"_COM\u00b9.txt"_s;
    QTest::newRow("reserved-space") << u"nul .txt"_s << QString() << u"_nul.txt"_s;
    QTest::newRow("reserved-console") << u"CONIN$"_s << QString() << u"_CONIN$"_s;
    QTest::newRow("not-reserved") << u"console.txt"_s << QString() << u"console.txt"_s;
    QTest::newRow("executable-type") << u"photo.jpg"_s << u"application/x-ms-dos-executable"_s << u"photo.jpg.exe"_s;
    QTest::newRow("shortcut") << u"photo.LNK"_s << QString() << u"photo.LNK.download"_s;
    QTest::newRow("shortcut-type") << u"photo"_s << u"application/x-ms-shortcut"_s << u"photo.lnk.download"_s;
    QTest::newRow("desktop-entry") << u"a.desktop"_s << QString() << u"a.desktop.download"_s;
    QTest::newRow("kde-link") << u"a.kdelnk"_s << QString() << u"a.kdelnk.download"_s;
    QTest::newRow("clickonce") << u"setup.application"_s << QString() << u"setup.application.download"_s;
    QTest::newRow("windows-theme") << u"a.theme"_s << QString() << u"a.theme.download"_s;
    QTest::newRow("macos-command") << u"a.command"_s << QString() << u"a.command.download"_s;
    QTest::newRow("clsid") << u"a.{645FF040-5081-101B-9F08-00AA002F954E}"_s << QString() << u"a.{645FF040-5081-101B-9F08-00AA002F954E}.download"_s;
    QTest::newRow("desktop-ini") << u"Desktop.ini"_s << QString() << u"Desktop.ini.download"_s;
    QTest::newRow("trailing-dots") << u"a.txt. . "_s << QString() << u"a.txt"_s;
}

void tst_QXmppFileSharingManager::downloadFileName()
{
    QFETCH(QString, name);
    QFETCH(QString, mimeType);
    QFETCH(QString, expected);

    auto fileShare = downloadableFile(name);
    if (!mimeType.isEmpty()) {
        const auto type = QMimeDatabase().mimeTypeForName(mimeType);
        if (!type.isValid()) {
            // e.g. the database built into Qt on Windows, no extension is added then
            QSKIP("The MIME type is unknown on this platform");
        }
        auto metadata = fileShare.metadata();
        metadata.setMediaType(type);
        fileShare.setMetadata(metadata);
    }
    QCOMPARE(QXmpp::FileSharing::safeFilename(fileShare.metadata()), expected);

    QTemporaryDir directory;
    auto task = manager->downloadFile(fileShare, directory.path()).result();
    httpProvider->finishDownload(0, Success(), "data"_ba);
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<Downloaded>(task);
    QCOMPARE(allFiles(directory.path()), QStringList { expected });
}

// A symbolic link with the name of the file is not followed, even if its target does not exist.
void tst_QXmppFileSharingManager::downloadDanglingSymlink()
{
#ifdef Q_OS_WIN
    QSKIP("Symbolic links need privileges on Windows");
#else
    QTemporaryDir directory;
    QTemporaryDir other;
    const auto target = other.filePath(u"target.txt"_s);
    QVERIFY(QFile::link(target, directory.filePath(u"a.txt"_s)));

    auto task = manager->downloadFile(downloadableFile(u"a.txt"_s), directory.path()).result();
    httpProvider->finishDownload(0, Success(), "data"_ba);
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<Downloaded>(task).filePath, directory.filePath(u"a (1).txt"_s));
    QVERIFY(!QFileInfo::exists(target));
#endif
}

// Incomplete downloads left e.g. after a crash are removed after seven days.
void tst_QXmppFileSharingManager::downloadRemovesStalePartialFiles()
{
    QTemporaryDir directory;
    auto createFile = [&](const QString &name, int ageInDays) {
        QFile file(directory.filePath(name));
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("partial");
        // writing changes the time
        file.flush();
        QVERIFY(file.setFileTime(QDateTime::currentDateTime().addDays(-ageInDays), QFileDevice::FileModificationTime));
    };
    createFile(u".abcdefghij012345.part"_s, 8);
    createFile(u".ABCDEFGHIJ678901.part"_s, 6);
    createFile(u".other.part"_s, 8);
    createFile(u"abcdefghij012345.part"_s, 8);

    auto task = manager->downloadFile(downloadableFile(u"a.txt"_s), directory.path()).result();
    httpProvider->finishDownload(0, Success(), "data"_ba);
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<Downloaded>(task);

    auto files = QDir(directory.path()).entryList(QDir::Files | QDir::Hidden);
    files.sort();
    QCOMPARE(files, (QStringList { u".ABCDEFGHIJ678901.part"_s, u".other.part"_s, u"a.txt"_s, u"abcdefghij012345.part"_s }));
}

// The size of files is fetched via HEAD requests, also for encrypted files.
void tst_QXmppFileSharingManager::fetchSize()
{
    using HttpFileSharingProvider::TestHttpServer;

    // only HTTP sources with the HTTP provider
    auto task = manager->fetchSize(downloadableFile(u"a.txt"_s));
    QVERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::NoSupportedSource);

    TestHttpServer server;
    server.data = QByteArray(12345, 'a');
    QNetworkAccessManager netManager;
    manager->registerProvider(std::make_shared<QXmppHttpFileSharingProvider>(nullptr, &netManager));
    manager->registerProvider(std::make_shared<QXmppEncryptedFileSharingProvider>(manager, nullptr));

    // XEP-0447, 6. Security Considerations: no sources without TLS for files without a strong hash
    QXmppFileShare fileShare;
    fileShare.setHttpSources({ QXmppHttpFileSource(server.url()) });
    task = manager->fetchSize(fileShare, { .rejectLocalNetwork = false });
    QVERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::NoSupportedSource);
    QVERIFY(server.requests.isEmpty());

    QXmppFileMetadata metadata;
    metadata.setHashes({ sha256Hash(server.data) });
    fileShare.setMetadata(metadata);
    task = manager->fetchSize(fileShare, { .rejectLocalNetwork = false });
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<quint64>(task), 12345);
    QCOMPARE(server.requests.size(), 1);
    QVERIFY(server.requests.constFirst().startsWith("HEAD "));

    // the options for requests that are not triggered by the user
    task = manager->fetchSize(fileShare, { .requireTls = true, .rejectLocalNetwork = false });
    QVERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::NoSupportedSource);
    // rejected by default
    task = manager->fetchSize(fileShare);
    QTRY_VERIFY(task.isFinished());
    const auto localNetworkError = expectFutureVariant<TransferError>(task);
    QCOMPARE(localNetworkError.type, TransferError::Type::LocalNetwork);
    QCOMPARE(localNetworkError.value<QUrl>(), server.url());
    QVERIFY(!localNetworkError.holdsType<QString>());
    QCOMPARE(server.requests.size(), 1);

    // hosts on the internet are still requested
    setHostLookup([](const QString &host) {
        return host == u"localhost" ? QList { QHostAddress(u"1.1.1.1"_s) } : QList<QHostAddress>();
    });
    const auto resetLookup = qScopeGuard([] { setHostLookup({}); });
    QXmppFileShare publicFileShare;
    publicFileShare.setMetadata(metadata);
    publicFileShare.setHttpSources({ QXmppHttpFileSource(server.url(u"localhost"_s)) });
    task = manager->fetchSize(publicFileShare, { .rejectLocalNetwork = true });
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<quint64>(task), 12345);
    QCOMPARE(server.requests.size(), 2);

    QXmppFileShare unknownHost;
    unknownHost.setMetadata(metadata);
    unknownHost.setHttpSources({ QXmppHttpFileSource(server.url(u"unknown.example"_s)) });
    task = manager->fetchSize(unknownHost, { .rejectLocalNetwork = true });
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::ConnectionFailed);
    QCOMPARE(server.requests.size(), 2);

    // without the authentication tag of AES-GCM
    QXmppEncryptedFileSource encryptedSource;
    encryptedSource.setCipher(Aes256GcmNoPad);
    encryptedSource.setHttpSources({ QXmppHttpFileSource(server.url()) });
    QXmppFileShare encryptedFileShare;
    encryptedFileShare.setMetadata(metadata);
    encryptedFileShare.setEncryptedSources({ encryptedSource });
    task = manager->fetchSize(encryptedFileShare, { .rejectLocalNetwork = false });
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<quint64>(task), 12345 - 16);

    encryptedSource.setCipher(Aes256CbcPkcs7);
    encryptedFileShare.setEncryptedSources({ encryptedSource });
    task = manager->fetchSize(encryptedFileShare, { .rejectLocalNetwork = false });
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<quint64>(task), 12345);

    QXmppFileShare notFound;
    notFound.setMetadata(metadata);
    notFound.setHttpSources({ QXmppHttpFileSource(QUrl(u"http://127.0.0.1:1/file"_s)) });
    task = manager->fetchSize(notFound, { .rejectLocalNetwork = false });
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::ConnectionFailed);
}

// Servers can not recognize the user via cookies.
// No cookies, cached data or languages of the user are sent to the server.
void tst_QXmppFileSharingManager::downloadAnonymous()
{
    using HttpFileSharingProvider::TestHttpServer;

    TestHttpServer server;
    server.data = "data"_ba;
    server.cookie = "tracking=1";
    QNetworkAccessManager netManager;
    netManager.cookieJar()->setCookiesFromUrl({ QNetworkCookie("other", "2") }, server.url());
    QCOMPARE(netManager.cookieJar()->cookiesForUrl(server.url()).size(), 1);
    QTemporaryDir cacheDirectory;
    auto *cache = new QNetworkDiskCache(&netManager);
    cache->setCacheDirectory(cacheDirectory.path());
    netManager.setCache(cache);
    manager->registerProvider(std::make_shared<QXmppHttpFileSharingProvider>(nullptr, &netManager));

    auto file = withHashes(downloadableFile(u"a.txt"_s), { sha256Hash(server.data) });
    file.setHttpSources({ QXmppHttpFileSource(server.url()) });
    auto sizeTask = manager->fetchSize(file, { .rejectLocalNetwork = false });
    QTRY_VERIFY(sizeTask.isFinished());
    QTemporaryDir directory;
    for (int i = 0; i < 2; i++) {
        auto task = manager->downloadFile(file, directory.path(), { .rejectLocalNetwork = false }).result();
        QTRY_VERIFY(task.isFinished());
        expectFutureVariant<Downloaded>(task);
    }

    QCOMPARE(server.requests.size(), 3);
    for (const auto &request : std::as_const(server.requests)) {
        QVERIFY(!request.contains("Cookie:"));
        QVERIFY(!request.contains("If-None-Match:"));
        QVERIFY(request.contains("Accept-Language: *"));
    }
    QCOMPARE(netManager.cookieJar()->cookiesForUrl(server.url()).size(), 1);
    QVERIFY(!cache->metaData(server.url()).isValid());
}

// Interrupted downloads that can not be continued are started again with an empty file.
void tst_QXmppFileSharingManager::downloadEncryptedInterrupted_data()
{
    QTest::addColumn<int>("cipherId");
    QTest::addColumn<bool>("continued");
    QTest::addColumn<bool>("modified");

    QTest::newRow("gcm-continued") << int(Aes256GcmNoPad) << true << false;
    QTest::newRow("gcm-restarted") << int(Aes256GcmNoPad) << false << false;
    QTest::newRow("gcm-modified") << int(Aes256GcmNoPad) << true << true;
    QTest::newRow("cbc-continued") << int(Aes256CbcPkcs7) << true << false;
    QTest::newRow("cbc-restarted") << int(Aes256CbcPkcs7) << false << false;
}

void tst_QXmppFileSharingManager::downloadEncryptedInterrupted()
{
    using HttpFileSharingProvider::TestHttpServer;
    QFETCH(int, cipherId);
    QFETCH(bool, continued);
    QFETCH(bool, modified);
    const auto cipher = Cipher(cipherId);

    QNetworkAccessManager netManager;
    auto provider = std::make_shared<QXmppHttpFileSharingProvider>(nullptr, &netManager);
    manager->registerProvider(provider);
    manager->registerProvider(std::make_shared<QXmppEncryptedFileSharingProvider>(manager, provider));

    const QByteArray data(20000, 'a');
    const auto key = QXmpp::Private::Encryption::generateKey(cipher);
    const auto iv = QXmpp::Private::Encryption::generateInitializationVector(cipher);
    QByteArray buffer = data;
    auto input = std::make_unique<QBuffer>(&buffer);
    input->open(QIODevice::ReadOnly);

    TestHttpServer server;
    server.data = QXmpp::Private::Encryption::EncryptionDevice(std::move(input), cipher, key, iv).readAll();
    if (modified) {
        server.data[15000] = char(server.data[15000] ^ 1);
    }
    // the second time within the authentication tag or the last block
    server.dropAfter = { 1001, continued ? server.data.size() - 1001 - 5 : server.data.size() - 5 };
    if (!continued) {
        server.etag = {};
    }

    QXmppHttpFileSource httpSource(server.url());
    QXmppEncryptedFileSource source;
    source.setCipher(cipher);
    source.setKey(key);
    source.setIv(iv);
    source.setHttpSources({ httpSource });
    QXmppFileMetadata metadata;
    metadata.setFilename(u"a.txt"_s);
    metadata.setSize(data.size());
    // a hash allows the source without TLS
    metadata.setHashes({ sha256Hash(data) });
    QXmppFileShare fileShare;
    fileShare.setMetadata(metadata);
    fileShare.setEncryptedSources({ source });

    QTemporaryDir directory;
    auto task = manager->downloadFile(fileShare, directory.path(), { .rejectLocalNetwork = false }).result();
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(server.requests.size(), 3);
    QCOMPARE(server.requests.at(2).contains("Range"), continued);
    if (modified) {
        QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::IntegrityError);
        QVERIFY(allFiles(directory.path()).isEmpty());
        return;
    }
    QFile file(expectFutureVariant<Downloaded>(task).filePath);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(file.readAll(), data);
}

void tst_QXmppFileSharingManager::downloadRestarted()
{
    using HttpFileSharingProvider::TestHttpServer;

    QNetworkAccessManager netManager;
    manager->registerProvider(std::make_shared<QXmppHttpFileSharingProvider>(nullptr, &netManager));

    TestHttpServer server;
    server.data = QByteArray(20000, 'a');
    server.etag = {};
    server.dropAfter = { 1000, 5000 };
    QXmppFileMetadata metadata;
    metadata.setFilename(u"a.txt"_s);
    // a hash allows the source without TLS
    metadata.setHashes({ sha256Hash(server.data) });
    QXmppFileShare fileShare;
    fileShare.setMetadata(metadata);
    fileShare.setHttpSources({ QXmppHttpFileSource(server.url()) });

    QTemporaryDir directory;
    auto task = manager->downloadFile(fileShare, directory.path(), { .rejectLocalNetwork = false }).result();
    QTRY_VERIFY(task.isFinished());
    const auto downloaded = expectFutureVariant<Downloaded>(task);
    QFile file(downloaded.filePath);
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(file.readAll(), server.data);
    QCOMPARE(server.requests.size(), 3);
    QVERIFY(!server.requests.at(1).contains("Range"));
    QVERIFY(!server.requests.at(2).contains("Range"));

    // at most three times
    TestHttpServer failingServer;
    failingServer.data = QByteArray(20000, 'a');
    failingServer.etag = {};
    failingServer.dropAfter = { 1000, 1000, 1000, 1000 };
    fileShare.setHttpSources({ QXmppHttpFileSource(failingServer.url()) });
    task = manager->downloadFile(fileShare, directory.path(), { .rejectLocalNetwork = false }).result();
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::ConnectionFailed);
    QCOMPARE(failingServer.requests.size(), 4);
}

// XEP-0447 section 6: sources without TLS are ignored for files without a strong hash
void tst_QXmppFileSharingManager::downloadInsecureSources()
{
    using HttpFileSharingProvider::TestHttpServer;

    QNetworkAccessManager netManager;
    manager->registerProvider(std::make_shared<QXmppHttpFileSharingProvider>(nullptr, &netManager));

    TestHttpServer server;
    server.data = "data"_ba;
    QXmppFileMetadata metadata;
    metadata.setFilename(u"a.txt"_s);
    QXmppFileShare fileShare;
    fileShare.setMetadata(metadata);
    fileShare.setHttpSources({ QXmppHttpFileSource(server.url()) });

    QXmppEncryptedFileSource encrypted;
    encrypted.setCipher(Aes256GcmNoPad);
    encrypted.setKey(QByteArray(32, 'k'));
    encrypted.setIv(QByteArray(12, 'i'));
    encrypted.setHttpSources({ QXmppHttpFileSource(server.url()) });
    fileShare.setEncryptedSources({ encrypted });

    QTemporaryDir directory;
    auto task = manager->downloadFile(fileShare, directory.path(), { .rejectLocalNetwork = false }).result();
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::NoSupportedSource);
    QVERIFY(server.requests.isEmpty());

    // with a weak hash
    QXmppHash sha1;
    sha1.setAlgorithm(HashAlgorithm::Sha1);
    sha1.setHash(QCryptographicHash::hash(server.data, QCryptographicHash::Sha1));
    metadata.setHashes({ sha1 });
    fileShare.setMetadata(metadata);
    task = manager->downloadFile(fileShare, directory.path(), { .rejectLocalNetwork = false }).result();
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(task).type, TransferError::Type::NoSupportedSource);
    QVERIFY(server.requests.isEmpty());

    // with a strong hash
    metadata.setHashes({ sha256Hash(server.data) });
    fileShare.setMetadata(metadata);
    fileShare.setEncryptedSources({});
    task = manager->downloadFile(fileShare, directory.path(), { .rejectLocalNetwork = false }).result();
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(expectFutureVariant<Downloaded>(task).integrity, Integrity::HashVerified);
    QCOMPARE(server.requests.size(), 1);
}

// At most three files are downloaded at the same time, the others wait in their order.
void tst_QXmppFileSharingManager::downloadQueue()
{
    QTemporaryDir parent;
    const auto directory = parent.filePath(u"downloads"_s);
    std::vector<Download> downloads;
    for (int i = 0; i < 3; i++) {
        downloads.push_back(manager->downloadFile(downloadableFile(u"a.txt"_s), directory));
    }
    QCOMPARE(httpProvider->downloads.size(), 3);
    QCOMPARE(allFiles(directory).size(), 3);

    // nothing is created before the download starts
    const auto otherDirectory = parent.filePath(u"other"_s);
    downloads.push_back(manager->downloadFile(downloadableFile(u"a.txt"_s), otherDirectory));
    downloads.push_back(manager->downloadFile(downloadableFile(u"b.txt"_s), directory));
    QCOMPARE(httpProvider->downloads.size(), 3);
    QCOMPARE(downloads.at(2).state().value(), Download::State::Downloading);
    QCOMPARE(downloads.at(3).state().value(), Download::State::Queued);
    QCOMPARE(downloads.at(4).state().value(), Download::State::Queued);
    QCOMPARE(downloads.at(3).bytesTransferred().value(), 0);
    QVERIFY(!QFileInfo::exists(otherDirectory));
    QCOMPARE(allFiles(directory).size(), 3);

    // cancelling a waiting download
    QVERIFY(downloads.at(3).cancel());
    QCOMPARE(downloads.at(3).state().value(), Download::State::Cancelled);
    QVERIFY(downloads.at(3).result().isFinished());

    // the next waiting one starts once a download has finished
    httpProvider->finishDownload(0, Success(), "data"_ba);
    QTRY_COMPARE(httpProvider->downloads.size(), 4);
    QCOMPARE(downloads.at(0).state().value(), Download::State::Finished);
    QCOMPARE(downloads.at(4).state().value(), Download::State::Downloading);
    QVERIFY(!QFileInfo::exists(otherDirectory));
    httpProvider->finishDownload(3, Success(), "data"_ba);
    QTRY_COMPARE(downloads.at(4).state().value(), Download::State::Finished);
    auto task = downloads.at(4).result();
    QCOMPARE(expectFutureVariant<Downloaded>(task).filePath, QDir(directory).filePath(u"b.txt"_s));

    // failed downloads leave nothing behind
    httpProvider->finishDownload(1, QXmppError { u"Download failed"_s, {} });
    QTRY_VERIFY(downloads.at(1).result().isFinished());
    httpProvider->finishDownload(2, Success(), "data"_ba);
    QTRY_COMPARE(downloads.at(2).state().value(), Download::State::Finished);
    QCOMPARE(httpProvider->downloads.size(), 4);
    QCOMPARE(allFiles(directory), (QStringList { u"a (1).txt"_s, u"a.txt"_s, u"b.txt"_s }));
}

// Waiting and running downloads are cancelled when the manager is destroyed.
void tst_QXmppFileSharingManager::downloadQueueManagerDestroyed()
{
    QTemporaryDir directory;
    std::vector<Download> downloads;
    for (int i = 0; i < 5; i++) {
        downloads.push_back(manager->downloadFile(downloadableFile(u"a.txt"_s), directory.path()));
    }
    QCOMPARE(allFiles(directory.path()).size(), 3);

    client.reset();
    manager = nullptr;
    for (const auto &download : downloads) {
        QCOMPARE(download.state().value(), Download::State::Cancelled);
        QVERIFY(download.result().isFinished());
    }
    QVERIFY(allFiles(directory.path()).isEmpty());
}

// Downloaded files are marked as coming from the internet, also while they are incomplete.
void tst_QXmppFileSharingManager::downloadMarked()
{
#if defined(Q_OS_WIN) || defined(Q_OS_MACOS)
    auto isMarked = [](const QString &path) {
#ifdef Q_OS_WIN
        QFile zoneIdentifier(path + u":Zone.Identifier"_s);
        return zoneIdentifier.open(QIODevice::ReadOnly) && zoneIdentifier.readAll().contains("ZoneId=3");
#else
        return getxattr(QFile::encodeName(path).constData(), "com.apple.quarantine", nullptr, 0, 0, 0) > 0;
#endif
    };

    QTemporaryDir directory;
    auto task = manager->downloadFile(downloadableFile(u"a.txt"_s), directory.path()).result();
    const auto partialFiles = allFiles(directory.path());
    QCOMPARE(partialFiles.size(), 1);
    QVERIFY(isMarked(directory.filePath(partialFiles.constFirst())));

    httpProvider->finishDownload(0, Success(), "data"_ba);
    QTRY_VERIFY(task.isFinished());
    QVERIFY(isMarked(expectFutureVariant<Downloaded>(task).filePath));
#else
    QSKIP("Files are only marked on Windows and macOS");
#endif
}

// The next source is used if downloading fails.
void tst_QXmppFileSharingManager::downloadSources()
{
    QTemporaryDir directory;
    auto task = manager->downloadFile(downloadableFile(u"a.txt"_s, 2), directory.path()).result();
    QCOMPARE(httpProvider->downloads.size(), 1);
    httpProvider->finishDownload(0, QXmppError { u"Not found"_s, {} }, "longer invalid data"_ba);
    QCOMPARE(httpProvider->downloads.size(), 2);
    QCOMPARE(httpProvider->downloads.at(1).url, HttpProvider::createSource(1).url());
    httpProvider->finishDownload(1, Success(), "data"_ba);
    QTRY_VERIFY(task.isFinished());
    QCOMPARE(fileData(expectFutureVariant<Downloaded>(task).filePath), "data"_ba);
    QCOMPARE(allFiles(directory.path()), QStringList { u"a.txt"_s });
}

void tst_QXmppFileSharingManager::downloadWithoutClient()
{
    // the location of the host is checked without the connection to the server
    QXmppFileSharingManager standalone;
    auto provider = std::make_shared<HttpProvider>();
    standalone.registerProvider(provider);
    auto buffer = std::make_unique<QBuffer>();
    buffer->open(QIODevice::WriteOnly);
    auto download = standalone.downloadToDevice(downloadableFile(u"a.txt"_s), std::move(buffer));
    QTRY_COMPARE(provider->downloads.size(), 1);
    download.cancel();
}

void tst_QXmppFileSharingManager::downloadSourcesLimited()
{
    // at most eight sources are tried
    QTemporaryDir directory;
    auto task = manager->downloadFile(downloadableFile(u"a.txt"_s, 10), directory.path()).result();
    for (int i = 0; i < 8; i++) {
        QTRY_COMPARE(httpProvider->downloads.size(), i + 1);
        httpProvider->finishDownload(i, QXmppError { u"Not found"_s, {} }, {});
    }
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<TransferError>(task);
    QCOMPARE(httpProvider->downloads.size(), 8);
}

void tst_QXmppFileSharingManager::downloadCancel()
{
    QTemporaryDir directory;
    auto download = manager->downloadFile(downloadableFile(u"a.txt"_s, 2), directory.path());
    auto task = download.result();
    download.cancel();
    expectFutureVariant<Cancelled>(task);
    QCOMPARE(download.state().value(), Download::State::Cancelled);
    // the other source is not used
    QCOMPARE(httpProvider->downloads.size(), 1);
    QVERIFY(!httpProvider->downloads.at(0).reportFinished);
    QVERIFY(allFiles(directory.path()).isEmpty());
    download.cancel();

    // after it has been downloaded
    auto fileShare = downloadableFile(u"a.txt"_s);
    auto download2 = manager->downloadFile(fileShare, directory.path());
    httpProvider->finishDownload(1, Success(), "data"_ba);
    QTRY_COMPARE(download2.state().value(), Download::State::Finished);
    download2.cancel();
    QCOMPARE(download2.state().value(), Download::State::Finished);
    QCOMPARE(allFiles(directory.path()), QStringList { u"a.txt"_s });
    QVERIFY(QFile::remove(directory.filePath(u"a.txt"_s)));

    // the manager is destroyed
    auto download3 = manager->downloadFile(fileShare, directory.path());
    client.reset();
    httpProvider.reset();
    manager = nullptr;
    download3 = download2;
    QVERIFY(allFiles(directory.path()).isEmpty());
}

// The message has already been sent, while its files are still uploaded.
void tst_QXmppFileSharingManager::managerDestroyedAttachSources()
{
    httpProvider->autoFinish = false;
    auto send = [&] {
        return manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources });
    };
    auto sent = send();
    QTRY_VERIFY_WITH_TIMEOUT(client->hasPacket(), 5000);
    acknowledge(*client, 1);
    QVERIFY(sent.sentMessage().isFinished());
    const auto messageId = takeMessage(*client).id();

    // not acknowledged
    auto unconfirmed = send();
    QTRY_VERIFY_WITH_TIMEOUT(client->hasPacket(), 5000);
    QCOMPARE(unconfirmed.state().value(), Sending::State::Uploading);

    client.reset();
    manager = nullptr;

    auto sentTask = sent.result();
    QVERIFY(sentTask.isFinished());
    QCOMPARE(unwrap(expectFutureVariant<FilesPartiallySent>(sentTask).message).message().id(), messageId);
    QCOMPARE(sent.state().value(), Sending::State::PartiallySent);
    QCOMPARE(sent.files().constFirst().state().value(), SendingFile::State::Cancelled);

    auto unconfirmedTask = unconfirmed.result();
    QVERIFY(unconfirmedTask.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(unconfirmedTask).type, TransferError::Type::DeliveryUnconfirmed);
    QVERIFY(unconfirmed.unconfirmedMessage());
    QVERIFY(!sent.unconfirmedMessage());
}

void tst_QXmppFileSharingManager::managerDestroyed()
{
    httpProvider->autoFinish = false;
    // the message is being sent
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .filePath = RESOURCE_FILE } });
    QTRY_COMPARE(httpProvider->pending.size(), 1);
    httpProvider->finish(0, std::any(HttpProvider::createSource(0)));
    QTRY_VERIFY(client->hasPacket());
    QCOMPARE(sending.state().value(), Sending::State::Sending);

    auto upload = manager->uploadFile(RESOURCE_FILE, FileSharing::UploadEncryption::None);
    auto uploading = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .filePath = RESOURCE_FILE } });
    QTemporaryDir directory;
    auto download = manager->downloadFile(downloadableFile(u"a.txt"_s), directory.path());
    QTRY_COMPARE(httpProvider->pending.size(), 3);

    auto uploadResult = upload.result();
    auto uploadingResult = uploading.result();
    auto sendingResult = sending.result();
    auto downloadResult = download.result();
    client.reset();
    manager = nullptr;

    QVERIFY(uploadResult.isFinished());
    expectFutureVariant<Cancelled>(uploadResult);
    QCOMPARE(upload.state().value(), FileSharing::Upload::State::Cancelled);
    QVERIFY(uploadingResult.isFinished());
    expectFutureVariant<Cancelled>(uploadingResult);
    QCOMPARE(uploading.state().value(), Sending::State::Cancelled);
    QCOMPARE(uploading.files().constFirst().state().value(), SendingFile::State::Cancelled);
    QVERIFY(sendingResult.isFinished());
    QCOMPARE(expectFutureVariant<TransferError>(sendingResult).type, TransferError::Type::DeliveryUnconfirmed);
    QCOMPARE(sending.state().value(), Sending::State::Failed);
    QVERIFY(downloadResult.isFinished());
    expectFutureVariant<Cancelled>(downloadResult);
    QVERIFY(allFiles(directory.path()).isEmpty());
}

void tst_QXmppFileSharingManager::downloadFailure()
{
    QTemporaryDir directory;
    using Type = TransferError::Type;
    auto expectFailure = [&](Download download, const QString &text, Type type) {
        auto task = download.result();
        QTRY_VERIFY(task.isFinished());
        const auto error = expectFutureVariant<TransferError>(task);
        QCOMPARE(error.description, text);
        QCOMPARE(error.type, type);
        QCOMPARE(download.state().value(), Download::State::Failed);
        QVERIFY(allFiles(directory.path()).isEmpty());
    };

    // no sources
    expectFailure(manager->downloadFile(downloadableFile(u"a.txt"_s, 0), directory.path()), u"The file has no source that can be downloaded"_s, Type::NoSupportedSource);

    // no provider
    QXmppFileShare encrypted;
    QXmpp::Private::addFileSource(encrypted, std::any(EncryptedProvider::createSource(0)));
    expectFailure(manager->downloadFile(encrypted, directory.path()), u"The file has no source that can be downloaded"_s, Type::NoSupportedSource);

    // the last error is reported
    auto download = manager->downloadFile(downloadableFile(u"a.txt"_s, 2), directory.path());
    httpProvider->finishDownload(0, QXmppError { u"First"_s, {} }, "data"_ba);
    httpProvider->finishDownload(1, QXmppError { u"Second"_s, QNetworkReply::ContentNotFoundError });
    expectFailure(download, u"Second"_s, Type::NotFound);

    // reported immediately
    httpProvider->failDownloads = true;
    expectFailure(manager->downloadFile(downloadableFile(u"a.txt"_s, 2), directory.path()), u"Download failed"_s, Type::Other);
    httpProvider->failDownloads = false;

    // wrong hash
    auto fileShare = downloadableFile(u"a.txt"_s);
    auto metadata = fileShare.metadata();
    QXmppHash hash;
    hash.setAlgorithm(HashAlgorithm::Sha256);
    hash.setHash(QByteArray(32, 'a'));
    metadata.setHashes({ hash });
    fileShare.setMetadata(metadata);
    auto wrongHash = manager->downloadFile(fileShare, directory.path());
    httpProvider->finishDownload(2, Success(), "data"_ba);
    expectFailure(wrongHash, u"Checksum does not match"_s, Type::IntegrityError);

    // not a directory
    QFile file(directory.filePath(u"file"_s));
    QVERIFY(file.open(QIODevice::WriteOnly));
    auto task = manager->downloadFile(downloadableFile(u"a.txt"_s), file.fileName()).result();
    QCOMPARE(expectFutureVariant<TransferError>(task).type, Type::FileError);
}

void tst_QXmppFileSharingManager::thumbnails()
{
    QXmpp::FileSharing::Uploaded file;
    QVERIFY(!file.fileShare.thumbnailData(file.dataBlobs));
    const auto jpeg = QMimeDatabase().mimeTypeForName(u"image/jpeg"_s);
    file.addThumbnail("thumbnail"_ba, jpeg, QSize(30, 20));
    QCOMPARE(unwrap(file.fileShare.thumbnailData(file.dataBlobs)), "thumbnail"_ba);
    const auto thumbnail = file.fileShare.metadata().thumbnails().constFirst();
    QCOMPARE(unwrap(thumbnail.width()), 30u);
    QCOMPARE(unwrap(thumbnail.height()), 20u);
    QCOMPARE(thumbnail.mediaType(), jpeg);
    // not sent by the sender
    QVERIFY(!file.fileShare.thumbnailData({}));

    // data not matching the hash of its content ID
    auto blobs = file.dataBlobs;
    blobs.first().setData("other"_ba);
    QVERIFY(!file.fileShare.thumbnailData(blobs));
    QVERIFY(!thumbnail.data(blobs));

    // the data of each thumbnail
    file.addThumbnail("larger thumbnail"_ba, jpeg, QSize(60, 40));
    const auto thumbnails = file.fileShare.metadata().thumbnails();
    QCOMPARE(thumbnails.size(), 2);
    QCOMPARE(unwrap(thumbnails.at(0).data(file.dataBlobs)), "thumbnail"_ba);
    QCOMPARE(unwrap(thumbnails.at(1).data(file.dataBlobs)), "larger thumbnail"_ba);
    QCOMPARE(unwrap(file.fileShare.thumbnailData(file.dataBlobs)), "thumbnail"_ba);
    // not referenced via Bits of Binary
    QXmppThumbnail external;
    external.setUri(u"https://example.org/thumbnail.jpg"_s);
    QVERIFY(!external.data(file.dataBlobs));
}

void tst_QXmppFileSharingManager::parseMetadata()
{
    auto parse = [](const QString &fileXml) -> std::optional<QXmppFileMetadata> {
        QXmppFileShare fileShare;
        if (!fileShare.parse(xmlToDom(u"<file-sharing xmlns='urn:xmpp:sfs:0'>" + fileXml + u"</file-sharing>"))) {
            return {};
        }
        return fileShare.metadata();
    };

    auto metadata = parse(u"<file xmlns='urn:xmpp:file:metadata:0'><media-type>audio/ogg; codecs=opus</media-type><length>1000</length></file>"_s);
    QVERIFY(metadata);
    QCOMPARE(unwrap(metadata->mediaType()).name(), u"audio/ogg"_s);
    QCOMPARE(metadata->length(), 1000u);

    // invalid values are handled as missing
    metadata = parse(u"<file xmlns='urn:xmpp:file:metadata:0'><media-type>unknown</media-type><length>a</length><width>-1</width><height/></file>"_s);
    QVERIFY(metadata);
    QVERIFY(!metadata->mediaType());
    QVERIFY(!metadata->length());
    QVERIFY(!metadata->width());
    QVERIFY(!metadata->height());

    // other namespace
    QVERIFY(!parse(u"<file xmlns='urn:xmpp:jingle:apps:file-transfer:5'><name>a.txt</name></file>"_s));
}

static QString aesGcmUrl(int index)
{
    return u"aesgcm://upload.example.org/file%1#"_s.arg(index) + QString::fromLatin1(QByteArray(QByteArray(12, 'i') + QByteArray(32, 'k')).toHex());
}

static QXmppSendStanzaParams encryptedParams()
{
    QXmppSendStanzaParams params;
    params.setForcedEncryption(TestEncryption.toString());
    return params;
}

void tst_QXmppFileSharingManager::addBodyOnlyEncryption()
{
    bodies.clear();
    encryptedProvider = std::make_shared<EncryptedProvider>();
    manager->registerProvider(encryptedProvider);
    E2ee::Providers(client->hooks(client.get())).add(E2ee::Provider {
        .encryption = TestEncryption,
        .contentEncryption = E2ee::ContentEncryption::BodyOnly,
        .encryptMessage = [this](E2ee::EncryptRequest request) {
            const auto message = request.bodyOnlyMessage();
            if (!message) {
                return makeReadyTask<E2ee::EncryptResult>(QXmppError { u"No body"_s, SendError::EncryptionError });
            }
            bodies.append(message->body());
            return makeReadyTask<E2ee::EncryptResult>(E2ee::Encrypted()); },
    });
}

void tst_QXmppFileSharingManager::bodyOnlySameMessageId()
{
    encryptedProvider = std::make_shared<EncryptedProvider>();
    manager->registerProvider(encryptedProvider);
    // the messages are encrypted later, e.g. after fetching the devices of the recipients
    struct Pending {
        std::shared_ptr<E2ee::EncryptRequest> request;
        QXmppPromise<E2ee::EncryptResult> promise;
    };
    std::vector<Pending> pending;
    E2ee::Providers(client->hooks(client.get())).add(E2ee::Provider {
        .encryption = TestEncryption,
        .contentEncryption = E2ee::ContentEncryption::BodyOnly,
        .encryptMessage = [&](E2ee::EncryptRequest request) {
            pending.push_back({ std::make_shared<E2ee::EncryptRequest>(std::move(request)), {} });
            return pending.back().promise.task();
        },
    });
    auto encrypt = [&](size_t index) {
        auto &[request, promise] = pending.at(index);
        const auto body = unwrap(request->bodyOnlyMessage()).body();
        promise.finish(E2ee::Encrypted());
        return body;
    };

    // e.g. a message sent again by the application while sending it before has not finished
    QXmppMessage message({}, u"alice@example.org"_s, u"Holidays"_s);
    message.setId(u"same-id"_s);
    auto sending = manager->sendFiles(QXmppMessage(message), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::UploadFirst }, encryptedParams());
    auto sending2 = manager->sendFiles(std::move(message), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::UploadFirst }, encryptedParams());
    // the messages to a chat are encrypted one after another
    QTRY_COMPARE(pending.size(), size_t(1));
    QCOMPARE(encrypt(0), u"Holidays"_s);
    acknowledge(*client, 1);
    // the files are hashed in parallel, so any of the messages may be the first one
    QVERIFY(sending.sentMessage().isFinished() != sending2.sentMessage().isFinished());

    // the text of the other message is still kept
    QTRY_COMPARE(pending.size(), size_t(2));
    QCOMPARE(encrypt(1), u"Holidays"_s);
}

void tst_QXmppFileSharingManager::bodyOnlyText()
{
    addBodyOnlyEncryption();
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } }, { .mode = SendMode::UploadFirst }, encryptedParams());
    auto task = sending.result();
    QTRY_COMPARE(bodies, QStringList { u"Holidays"_s });
    acknowledge(*client, 1);
    QCOMPARE(bodies, (QStringList { u"Holidays"_s, aesGcmUrl(0), aesGcmUrl(1) }));
    acknowledge(*client, 3);
    expectFutureVariant<FilesSent>(task);
}

void tst_QXmppFileSharingManager::bodyOnlyWithoutText()
{
    addBodyOnlyEncryption();
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE }, FileToSend { RESOURCE_FILE } }, { .mode = SendMode::UploadFirst }, encryptedParams());
    auto task = sending.result();
    QTRY_COMPARE(bodies, QStringList { aesGcmUrl(0) });
    acknowledge(*client, 1);
    // the first file is not sent again
    QCOMPARE(bodies, (QStringList { aesGcmUrl(0), aesGcmUrl(1) }));
    acknowledge(*client, 2);
    expectFutureVariant<FilesSent>(task);
    QCOMPARE(sending.files().at(0).state().value(), SendingFile::State::Sent);
    QCOMPARE(sending.files().at(1).state().value(), SendingFile::State::Sent);
}

void tst_QXmppFileSharingManager::bodyOnlyAttachSources()
{
    addBodyOnlyEncryption();
    encryptedProvider->autoFinish = false;

    // with a text
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources }, encryptedParams());
    auto task = sending.result();
    encryptedProvider->reportSlowProgress();
    QTRY_COMPARE(bodies, QStringList { u"Holidays"_s });
    acknowledge(*client, 1);
    encryptedProvider->finish(0, std::any(EncryptedProvider::createSource(0)));
    QCOMPARE(bodies, (QStringList { u"Holidays"_s, aesGcmUrl(0) }));
    acknowledge(*client, 2);
    expectFutureVariant<FilesSent>(task);

    // Without a text, the message can not be sent before the file has been uploaded. Other messages
    // are not blocked.
    bodies.clear();
    auto sending2 = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources }, encryptedParams());
    auto task2 = sending2.result();
    auto messageTask = sending2.sentMessage();
    client->sendMessage(QXmppMessage({}, u"alice@example.org"_s, u"Later"_s), encryptedParams());
    encryptedProvider->reportSlowProgress();
    QTRY_COMPARE(bodies, QStringList { u"Later"_s });
    QVERIFY(!messageTask.isFinished());
    encryptedProvider->finish(1, std::any(EncryptedProvider::createSource(1)));
    QCOMPARE(bodies, (QStringList { u"Later"_s, aesGcmUrl(1) }));
    acknowledge(*client, 4);
    QVERIFY(messageTask.takeResult().has_value());
    expectFutureVariant<FilesSent>(task2);
    QCOMPARE(sending2.files().constFirst().state().value(), SendingFile::State::Sent);
    QCOMPARE(bodies.size(), 2);
}

void tst_QXmppFileSharingManager::bodyOnlyAttachSourcesFailure_data()
{
    QTest::addColumn<bool>("cancel");

    QTest::newRow("upload-failed") << false;
    QTest::newRow("cancelled") << true;
}

// Without a text, the message waits for the upload, so nothing is sent if it does not succeed.
void tst_QXmppFileSharingManager::bodyOnlyAttachSourcesFailure()
{
    QFETCH(bool, cancel);

    addBodyOnlyEncryption();
    encryptedProvider->autoFinish = false;
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::AttachSources }, encryptedParams());
    auto task = sending.result();
    auto messageTask = sending.sentMessage();
    encryptedProvider->reportSlowProgress();
    QTRY_COMPARE(encryptedProvider->pending.size(), size_t(1));
    QVERIFY(!messageTask.isFinished());

    if (cancel) {
        QVERIFY(sending.cancel());
        QTRY_VERIFY(task.isFinished());
        expectFutureVariant<Cancelled>(task);
    } else {
        encryptedProvider->finish(0, QXmppError { u"Upload failed"_s, {} });
        QTRY_VERIFY(task.isFinished());
        QCOMPARE(expectFutureVariant<TransferError>(task).description, u"Upload failed"_s);
    }
    QVERIFY(messageTask.isFinished());
    QVERIFY(!messageTask.takeResult());
    QVERIFY(bodies.isEmpty());
    client->expectNoPacket();
}

// Only files encrypted with AES-256-GCM can be sent in OMEMO 0 bodies (XEP-0454).
void tst_QXmppFileSharingManager::bodyOnlyOtherCipher()
{
    addBodyOnlyEncryption();
    auto source = EncryptedProvider::createSource(0);
    source.setCipher(Aes256CbcPkcs7);
    source.setIv(QByteArray(16, 'i'));
    const auto file = FileToSend { .uploaded = uploadedFile({}, { source }) };

    // only the text is sent to recipients of such an encryption
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s), { file }, { .mode = SendMode::UploadFirst }, encryptedParams());
    auto task = sending.result();
    QTRY_COMPARE(bodies, QStringList { u"Holidays"_s });
    acknowledge(*client, 1);
    QTRY_VERIFY(task.isFinished());
    expectFutureVariant<FilesSent>(task);
    QCOMPARE(bodies, QStringList { u"Holidays"_s });

    // without a text, there is nothing to send
    bodies.clear();
    auto sending2 = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { file }, { .mode = SendMode::UploadFirst }, encryptedParams());
    auto task2 = sending2.result();
    QTRY_VERIFY(task2.isFinished());
    const auto error = expectFutureVariant<TransferError>(task2);
    QCOMPARE(error.type, TransferError::Type::EncryptionError);
    QCOMPARE(error.stage, TransferError::Stage::Message);
    QVERIFY(bodies.isEmpty());
}

void tst_QXmppFileSharingManager::bodyOnlyThumbnail()
{
    addBodyOnlyEncryption();

    auto createFile = [](const QString &mimeType, qsizetype size) {
        auto file = uploadedFile({}, { EncryptedProvider::createSource(0) });
        auto data = QXmppBitsOfBinaryData::fromByteArray(QByteArray(size, 'a'));
        data.setContentType(QMimeDatabase().mimeTypeForName(mimeType));
        QXmppThumbnail thumbnail;
        thumbnail.setUri(data.cid().toCidUrl());
        auto metadata = file.fileShare.metadata();
        metadata.setThumbnails({ thumbnail });
        file.fileShare.setMetadata(metadata);
        file.dataBlobs.append(data);
        return file;
    };
    const QString body = aesGcmUrl(0) + u"\ndata:image/jpeg;base64,YWFh"_s;

    // disabled by default, many clients can not parse such bodies
    QVERIFY(!manager->omemoMediaSharingThumbnailsEnabled());
    auto sending0 = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = createFile(u"image/jpeg"_s, 3) } }, { .mode = SendMode::UploadFirst }, encryptedParams());
    QCOMPARE(bodies, QStringList { aesGcmUrl(0) });
    bodies.clear();

    manager->setOmemoMediaSharingThumbnailsEnabled(true);
    QVERIFY(manager->omemoMediaSharingThumbnailsEnabled());
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = createFile(u"image/jpeg"_s, 3) } }, { .mode = SendMode::UploadFirst }, encryptedParams());
    QCOMPARE(bodies, QStringList { body });
    // also readable
    QVERIFY(Private::OmemoMediaSharing::parseBody(body));

    // attached
    bodies.clear();
    auto sending2 = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s), { FileToSend { .uploaded = createFile(u"image/jpeg"_s, 3) } }, { .mode = SendMode::UploadFirst }, encryptedParams());
    acknowledge(*client, 3);
    QCOMPARE(bodies, (QStringList { u"Holidays"_s, body }));

    // other formats and large thumbnails
    for (const auto &file : { createFile(u"image/png"_s, 3), createFile(u"image/jpeg"_s, 10'000) }) {
        bodies.clear();
        auto sending3 = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { .uploaded = file } }, { .mode = SendMode::UploadFirst }, encryptedParams());
        QCOMPARE(bodies, QStringList { aesGcmUrl(0) });
    }
}

void tst_QXmppFileSharingManager::bodyOnlyFallbacksDisabled()
{
    addBodyOnlyEncryption();
    manager->setFallbacksEnabled(false);

    // only the text is sent
    auto sending = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s, u"Holidays"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::UploadFirst }, encryptedParams());
    auto task = sending.result();
    QTRY_COMPARE(bodies, QStringList { u"Holidays"_s });
    acknowledge(*client, 1);
    expectFutureVariant<FilesSent>(task);
    QCOMPARE(bodies.size(), 1);

    // nothing to send
    auto sending2 = manager->sendFiles(QXmppMessage({}, u"alice@example.org"_s), { FileToSend { RESOURCE_FILE } }, { .mode = SendMode::UploadFirst }, encryptedParams());
    auto task2 = sending2.result();
    QTRY_VERIFY(task2.isFinished());
    expectFutureVariant<QXmpp::FileSharing::TransferError>(task2);

    // not sent via sendFiles()
    QXmppMessage message({}, u"alice@example.org"_s, u"Text"_s);
    message.setSharedFiles({ uploadedFile({}, { EncryptedProvider::createSource(0) }).fileShare });
    client->sendMessage(std::move(message), encryptedParams());
    QCOMPARE(bodies, (QStringList { u"Holidays"_s, u"Text"_s }));
}

void tst_QXmppFileSharingManager::encryptionMismatch()
{
    addBodyOnlyEncryption();

    // not sent via sendFiles()
    const auto encryptedFile = uploadedFile({}, { EncryptedProvider::createSource(0) }).fileShare;
    const auto file = uploadedFile({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/file"_s)) }).fileShare;
    auto send = [&](const QXmppFileShare &file, bool attached, const QXmppSendStanzaParams &params) {
        QXmppMessage message({}, u"alice@example.org"_s, u"Text"_s);
        if (attached) {
            QXmppFileSourcesAttachment attachment;
            attachment.setHttpSources(file.httpSources());
            attachment.setEncryptedSources(file.encryptedSources());
            message.setFileSourcesAttachments({ attachment });
        } else {
            message.setSharedFiles({ file });
        }
        auto task = client->sendMessage(std::move(message), params);
        const bool failed = task.isFinished() && std::holds_alternative<QXmppError>(task.result()) &&
            std::get<QXmppError>(task.result()).value<QXmpp::SendError>() == QXmpp::SendError::EncryptionError;
        if (!failed) {
            client->takePacket();
        }
        return !failed;
    };
    for (bool attached : { false, true }) {
        QVERIFY(send(file, attached, {}));
        QVERIFY(send(encryptedFile, attached, encryptedParams()));
        QVERIFY(!send(file, attached, encryptedParams()));
        // the server would get the file anyway if it was uploaded again without encryption
        QVERIFY(send(encryptedFile, attached, {}));
    }
    client->expectNoPacket();
}

void tst_QXmppFileSharingManager::receiveOutOfBandData()
{
    QObject owner;
    std::optional<FileSharing::ReceivedFiles> received;
    std::optional<QXmppMessage> message;
    client->hooks(&owner).add<Messages::Received>([&](Messages::Context &context) {
        received = receivedFilesOf(context);
        message = context.message();
        return HookResult::Continue;
    });

    client->injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='1'>"
                          "<body>https://upload.example.org/photo.jpg</body>"
                          "<x xmlns='jabber:x:oob'><url>https://upload.example.org/photo.jpg</url><desc>A photo</desc></x>"
                          "</message>"_s);
    QVERIFY(received);
    QCOMPARE(received->files.size(), 1);
    QVERIFY(received->bodyIsUrl);
    QVERIFY(received->text.isEmpty());
    const auto file = received->files.constFirst().file.fileShare;
    QCOMPARE(file.metadata().filename(), u"photo.jpg"_s);
    QCOMPARE(unwrap(file.metadata().mediaType()).name(), u"image/jpeg"_s);
    QCOMPARE(file.metadata().description(), u"A photo"_s);
    QCOMPARE(file.httpSources().constFirst().url(), QUrl(u"https://upload.example.org/photo.jpg"_s));
    // the message is not changed
    QVERIFY(message->sharedFiles().isEmpty());
    QVERIFY(message->fallbackMarkers().isEmpty());

    // a body with a text is kept
    received.reset();
    client->injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='2'>"
                          "<body>Look at this</body>"
                          "<x xmlns='jabber:x:oob'><url>https://upload.example.org/photo.jpg</url></x>"
                          "</message>"_s);
    QVERIFY(received);
    QCOMPARE(received->files.size(), 1);
    QVERIFY(!received->files.constFirst().file.fileShare.metadata().description());
    QVERIFY(!received->bodyIsUrl);
    QCOMPARE(received->text, u"Look at this"_s);

    // files shared via stateless file sharing
    received.reset();
    client->injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='3'>"
                          "<file-sharing xmlns='urn:xmpp:sfs:0' id='file'><file xmlns='urn:xmpp:file:metadata:0'><name>a.txt</name></file>"
                          "<sources><url-data xmlns='http://jabber.org/protocol/url-data' target='https://upload.example.org/a.txt'/></sources></file-sharing>"
                          "</message>"_s);
    QVERIFY(received);
    QCOMPARE(received->files.size(), 1);
    QCOMPARE(received->files.constFirst().file.fileShare.id(), u"file"_s);
    QVERIFY(!received->bodyIsUrl);
    QVERIFY(received->text.isEmpty());

    // the URL of the file as fallback, with a text
    received.reset();
    client->injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='4'>"
                          "<body>Look at this&#10;https://upload.example.org/a.txt</body>"
                          "<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:sfs:0'><body start='13' end='45'/></fallback>"
                          "<file-sharing xmlns='urn:xmpp:sfs:0' id='file'><file xmlns='urn:xmpp:file:metadata:0'><name>a.txt</name></file>"
                          "<sources><url-data xmlns='http://jabber.org/protocol/url-data' target='https://upload.example.org/a.txt'/></sources></file-sharing>"
                          "</message>"_s);
    QVERIFY(received);
    QCOMPARE(received->files.size(), 1);
    QCOMPARE(received->text, u"Look at this\n"_s);
    QVERIFY(received->attachedSources.isEmpty());

    // sources attached to an earlier message with a fallback body
    received.reset();
    client->injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='5'>"
                          "<body>https://upload.example.org/a.txt</body>"
                          "<x xmlns='jabber:x:oob'><url>https://upload.example.org/a.txt</url></x>"
                          "<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:sfs:0'><body/></fallback>"
                          "<attach-to xmlns='urn:xmpp:message-attaching:1' id='3'/>"
                          "<sources xmlns='urn:xmpp:sfs:0' id='file'><url-data xmlns='http://jabber.org/protocol/url-data' target='https://upload.example.org/a.txt'/></sources>"
                          "</message>"_s);
    QVERIFY(received);
    QVERIFY(received->files.isEmpty());
    QVERIFY(received->text.isEmpty());
    QCOMPARE(received->attachedSources.size(), 1);
    QCOMPARE(received->attachedSources.constFirst().id(), u"file"_s);

    // without fallback marker, as sent by Dino
    for (const auto &[body, text] : { std::pair { u"https://upload.example.org/a.txt"_s, QString() }, std::pair { u"Look at this"_s, u"Look at this"_s } }) {
        received.reset();
        client->injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='6'>"
                              "<body>%1</body>"
                              "<x xmlns='jabber:x:oob'><url>https://upload.example.org/a.txt</url></x>"
                              "<attach-to xmlns='urn:xmpp:message-attaching:1' id='3'/>"
                              "<sources xmlns='urn:xmpp:sfs:0' id='file'><url-data xmlns='http://jabber.org/protocol/url-data' target='https://upload.example.org/a.txt'/></sources>"
                              "</message>"_s.arg(body));
        QVERIFY(received);
        QCOMPARE(received->attachedSources.size(), 1);
        QCOMPARE(received->text, text);
    }
}

void tst_QXmppFileSharingManager::receiveOutOfBandDataIgnored()
{
    QObject owner;
    std::optional<FileSharing::ReceivedFiles> received;
    client->hooks(&owner).add<Messages::Received>([&](Messages::Context &context) {
        received = receivedFilesOf(context);
        return HookResult::Continue;
    });

    // not HTTP
    client->injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='1'>"
                          "<body>ftp://example.org/photo.jpg</body>"
                          "<x xmlns='jabber:x:oob'><url>ftp://example.org/photo.jpg</url></x>"
                          "</message>"_s);
    QVERIFY(received);
    QVERIFY(received->files.isEmpty());
    QVERIFY(!received->bodyIsUrl);

    // not HTTPS
    received.reset();
    client->injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='3'>"
                          "<body>http://example.org/photo.jpg</body>"
                          "<x xmlns='jabber:x:oob'><url>http://example.org/photo.jpg</url></x>"
                          "</message>"_s);
    QVERIFY(received);
    QVERIFY(received->files.isEmpty());
    QVERIFY(!received->bodyIsUrl);

    // the sender supports stateless file sharing and shares the file in another message
    received.reset();
    client->injectMessage(u"<message from='alice@example.org/phone' to='me@example.org/res' type='chat' id='2'>"
                          "<body>https://upload.example.org/photo.jpg</body>"
                          "<x xmlns='jabber:x:oob'><url>https://upload.example.org/photo.jpg</url></x>"
                          "<fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:sfs:0'><body/></fallback>"
                          "</message>"_s);
    QVERIFY(received);
    QVERIFY(received->files.isEmpty());
}

// Next to an encryption of only the body, the elements in the clear are not authenticated.
void tst_QXmppFileSharingManager::receivedFilesDataBlobs()
{
    const auto png = QMimeDatabase().mimeTypeForName(u"image/png"_s);
    auto file = [&](const QString &id, const QByteArray &thumbnail) {
        Uploaded uploaded;
        uploaded.fileShare.setId(id);
        uploaded.addThumbnail(thumbnail, png, QSize(1, 1));
        return uploaded;
    };
    const auto a = file(u"a"_s, "a"_ba);
    const auto b = file(u"b"_s, "b"_ba);
    const auto other = file(u"other"_s, "other"_ba);

    QXmppMessage message(u"alice@example.org/phone"_s, u"me@example.org/res"_s);
    message.setSharedFiles({ a.fileShare, b.fileShare });
    message.setBitsOfBinaryData(QXmppBitsOfBinaryDataList(other.dataBlobs + b.dataBlobs + a.dataBlobs));

    // each file only gets the data of its own thumbnails
    const auto received = FileSharing::receivedFiles(message, std::nullopt);
    QCOMPARE(received.files.size(), 2);
    QCOMPARE(received.files.at(0), (StoredFile { a, {} }));
    QCOMPARE(received.files.at(1), (StoredFile { b, {} }));

    // data that is not contained in the message is missing
    message.setBitsOfBinaryData(a.dataBlobs);
    QVERIFY(FileSharing::receivedFiles(message, std::nullopt).files.at(1).file.dataBlobs.isEmpty());
}

void tst_QXmppFileSharingManager::receiveOutOfBandDataBodyOnly()
{
    auto receive = [](const QString &body) {
        QXmppMessage message(u"alice@example.org/phone"_s, u"me@example.org/res"_s, body);
        QXmppOutOfBandUrl outOfBandUrl;
        outOfBandUrl.setUrl(u"https://upload.example.org/photo.jpg"_s);
        outOfBandUrl.setDescription(u"Injected"_s);
        message.setOutOfBandUrls({ outOfBandUrl });
        QXmppFileShare file;
        file.setId(u"injected"_s);
        message.setSharedFiles({ file });

        Messages::Context context(std::move(message), Messages::Origin::Stream);
        auto &data = MessageContextAccess::d(context);
        data.decryptionState = Messages::DecryptionState::Decrypted;
        QXmppE2eeMetadata metadata;
        metadata.setContentEncryption(E2ee::ContentEncryption::BodyOnly);
        data.e2eeMetadata = metadata;
        return receivedFilesOf(context);
    };

    // the URL is authenticated by the body, the description is not
    auto received = receive(u"https://upload.example.org/photo.jpg"_s);
    QCOMPARE(received.files.size(), 1);
    QVERIFY(received.bodyIsUrl);
    QCOMPARE(received.files.constFirst().file.fileShare.httpSources().constFirst().url(), QUrl(u"https://upload.example.org/photo.jpg"_s));
    QVERIFY(!received.files.constFirst().file.fileShare.metadata().description());

    // a URL only in the clear
    QVERIFY(receive(u"Hello"_s).files.isEmpty());
    QCOMPARE(receive(u"Hello"_s).text, u"Hello"_s);
}

void tst_QXmppFileSharingManager::receiveUndecryptable()
{
    QXmppMessage message(u"alice@example.org/phone"_s, u"me@example.org/res"_s);
    QXmppFileShare file;
    file.setId(u"injected"_s);
    message.setSharedFiles({ file });

    Messages::Context context(QXmppMessage(message), Messages::Origin::Stream);
    MessageContextAccess::d(context).decryptionState = Messages::DecryptionState::Failed;
    // the elements may have been added by the server
    QVERIFY(FileSharing::receivedFiles(context).files.isEmpty());

    MessageContextAccess::d(context).decryptionState = Messages::DecryptionState::NotEncrypted;
    QCOMPARE(FileSharing::receivedFiles(context).files.size(), 1);
}

void tst_QXmppFileSharingManager::acceptedSources()
{
    QXmppFileSourcesAttachment sources;
    sources.setId(u"file"_s);
    sources.setHttpSources({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/a"_s)), QXmppHttpFileSource(QUrl(u"http://upload.example.org/b"_s)) });

    SourcesTarget target { {}, true, false };

    // without a hash, only sources with TLS from the sender of the file are accepted
    auto accepted = FileSharing::acceptedSources(sources, std::nullopt, target);
    QVERIFY(accepted);
    QCOMPARE(accepted->sources.id(), u"file"_s);
    QVERIFY(!accepted->fromThirdParty);
    QCOMPARE(accepted->sources.httpSources().size(), 1);
    QCOMPARE(accepted->sources.httpSources().constFirst().url(), QUrl(u"https://upload.example.org/a"_s));
    target.sameSender = false;
    QVERIFY(!FileSharing::acceptedSources(sources, std::nullopt, target));

    // an insecure hash is not enough
    target.hashes = { hash(HashAlgorithm::Sha1) };
    QVERIFY(!FileSharing::acceptedSources(sources, std::nullopt, target));

    // all sources are accepted from anyone if the file has a secure hash
    target.hashes = { hash(HashAlgorithm::Sha256) };
    accepted = FileSharing::acceptedSources(sources, std::nullopt, target);
    QVERIFY(accepted);
    QCOMPARE(accepted->sources.httpSources().size(), 2);
    QVERIFY(accepted->fromThirdParty);

    // sources for an encrypted file must be encrypted
    target = { {}, true, true };
    QXmppEncryptedFileSource encryptedSource;
    encryptedSource.setHttpSources({ QXmppHttpFileSource(QUrl(u"https://upload.example.org/c"_s)) });
    QXmppEncryptedFileSource insecureSource;
    insecureSource.setHttpSources({ QXmppHttpFileSource(QUrl(u"http://upload.example.org/d"_s)) });
    sources.setHttpSources({});
    sources.setEncryptedSources({ encryptedSource, insecureSource });
    QVERIFY(!FileSharing::acceptedSources(sources, std::nullopt, target));
    // the elements next to an encrypted body are not authenticated
    QVERIFY(!FileSharing::acceptedSources(sources, E2ee::ContentEncryption::BodyOnly, target));
    accepted = FileSharing::acceptedSources(sources, E2ee::ContentEncryption::Sce, target);
    QVERIFY(accepted);
    QCOMPARE(accepted->sources.encryptedSources().size(), 1);
    QCOMPARE(accepted->sources.encryptedSources().constFirst().httpSources().constFirst().url(), QUrl(u"https://upload.example.org/c"_s));

    // nothing is left
    sources.setEncryptedSources({ insecureSource });
    QVERIFY(!FileSharing::acceptedSources(sources, E2ee::ContentEncryption::Sce, target));

    // with the context of a received message: encrypted, but not decrypted
    sources.setEncryptedSources({ encryptedSource });
    Messages::Context context(QXmppMessage(), Messages::Origin::Stream);
    auto &data = MessageContextAccess::d(context);
    QXmppE2eeMetadata metadata;
    metadata.setContentEncryption(E2ee::ContentEncryption::Sce);
    data.e2eeMetadata = metadata;
    data.decryptionState = Messages::DecryptionState::Failed;
    QVERIFY(!FileSharing::acceptedSources(sources, context, target));
    data.decryptionState = Messages::DecryptionState::Decrypted;
    QVERIFY(FileSharing::acceptedSources(sources, context, target));
    // unencrypted files accept sources of unencrypted messages
    data.e2eeMetadata = std::nullopt;
    data.decryptionState = Messages::DecryptionState::NotEncrypted;
    QVERIFY(!FileSharing::acceptedSources(sources, context, target));
    target.encrypted = false;
    QVERIFY(FileSharing::acceptedSources(sources, context, target));
}

}  // namespace FileSharingManager

// one runTests() call, so a test function given on the command line is looked up in all classes
#ifdef WITH_ENCRYPTION
QXMPP_TEST_MAIN(HttpUpload::tst_QXmppHttpUploadManager, Transfer::tst_QXmppTransferManager, FileHashing::tst_FileHashing, HttpUploadIq::tst_QXmppHttpUploadIq, StreamInitiationIq::tst_QXmppStreamInitiationIq, HttpFileSharingProvider::tst_QXmppHttpFileSharingProvider, FileSharingManager::tst_QXmppFileSharingManager, OmemoMediaSharing::tst_OmemoMediaSharing, FileEncryption::tst_QXmppFileEncryption)
#else
QXMPP_TEST_MAIN(HttpUpload::tst_QXmppHttpUploadManager, Transfer::tst_QXmppTransferManager, FileHashing::tst_FileHashing, HttpUploadIq::tst_QXmppHttpUploadIq, StreamInitiationIq::tst_QXmppStreamInitiationIq, HttpFileSharingProvider::tst_QXmppHttpFileSharingProvider, FileSharingManager::tst_QXmppFileSharingManager, OmemoMediaSharing::tst_OmemoMediaSharing)
#endif

#include "FileSharing.moc"
