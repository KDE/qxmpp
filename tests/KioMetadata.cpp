// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppKioMetadata.h"

#include "util.h"

#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>

using namespace QXmpp;
using namespace QXmpp::FileSharing;

class tst_KioMetadata : public QObject
{
    Q_OBJECT

private:
    Q_SLOT void initTestCase();
    Q_SLOT void encodeThumbnail();
    Q_SLOT void transparency();
    Q_SLOT void generate();
    Q_SLOT void otherFile();
    Q_SLOT void alwaysFinishes_data();
    Q_SLOT void alwaysFinishes();
    Q_SLOT void addGenerator();
};

// noise does not compress well
static QImage noise(int edge)
{
    QImage image(edge, edge, QImage::Format_RGB32);
    quint32 seed = 1;
    for (int y = 0; y < edge; y++) {
        for (int x = 0; x < edge; x++) {
            seed = seed * 1664525 + 1013904223;
            image.setPixel(x, y, seed >> 8);
        }
    }
    return image;
}

void tst_KioMetadata::initTestCase()
{
    // own cache of thumbnails
    QStandardPaths::setTestModeEnabled(true);
}

void tst_KioMetadata::encodeThumbnail()
{
    const auto [data, size] = FileSharing::Private::encodeThumbnail(noise(256), 8 * 1024);
    QVERIFY(!data.isEmpty());
    QVERIFY(data.size() <= 8 * 1024);
    QCOMPARE(QImage::fromData(data, "JPEG").size(), size);

    // too small for any JPEG image
    QVERIFY(FileSharing::Private::encodeThumbnail(noise(64), 10).first.isEmpty());
    QVERIFY(FileSharing::Private::encodeThumbnail({}, 8 * 1024).first.isEmpty());
}

void tst_KioMetadata::transparency()
{
    QImage image(32, 32, QImage::Format_ARGB32);
    image.fill(Qt::transparent);
    const auto [data, size] = FileSharing::Private::encodeThumbnail(image, 8 * 1024);
    QCOMPARE(QImage::fromData(data).pixelColor(16, 16), QColor(Qt::white));
}

void tst_KioMetadata::generate()
{
    QTemporaryDir dir;
    const auto path = dir.filePath(QStringLiteral("image.png"));
    QVERIFY(noise(300).save(path));

    MetadataRequest request(path);
    auto task = generateKioMetadata(request);
    QTRY_VERIFY_WITH_TIMEOUT(task.isFinished(), 10'000);
    QCOMPARE(request.dimensions(), QSize(300, 300));

    if (request.thumbnails().isEmpty()) {
        QSKIP("No thumbnailer for PNG images installed");
    }
    const auto thumbnail = request.thumbnails().constFirst();
    QCOMPARE(thumbnail.mimeType.name(), QStringLiteral("image/jpeg"));
    QVERIFY(thumbnail.data.size() <= 8 * 1024);
    QCOMPARE(QImage::fromData(thumbnail.data).size(), thumbnail.size);
}

void tst_KioMetadata::otherFile()
{
    QTemporaryDir dir;
    QFile file(dir.filePath(QStringLiteral("text.txt")));
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write("text");
    file.close();

    MetadataRequest request(file.fileName());
    QVERIFY(generateKioMetadata(request).isFinished());
    QVERIFY(!request.dimensions());
    QVERIFY(request.thumbnails().isEmpty());
}

// Otherwise, the message would never be sent.
void tst_KioMetadata::alwaysFinishes_data()
{
    QTest::addColumn<QByteArray>("content");
    QTest::addColumn<QStringList>("disabledPlugins");
    QTest::addColumn<bool>("kill");

    QByteArray png;
    QBuffer buffer(&png);
    buffer.open(QIODevice::WriteOnly);
    noise(300).save(&buffer, "PNG");

    QTest::newRow("broken") << png.left(200) << QStringList() << false;
    QTest::newRow("no-image") << QByteArray("text") << QStringList() << false;
    QTest::newRow("missing") << QByteArray() << QStringList() << false;
    QTest::newRow("no-plugin") << png << KIO::PreviewJob::availablePlugins() << false;
    QTest::newRow("killed") << png << QStringList() << true;
}

void tst_KioMetadata::alwaysFinishes()
{
    QFETCH(QByteArray, content);
    QFETCH(QStringList, disabledPlugins);
    QFETCH(bool, kill);

    QTemporaryDir dir;
    QFile file(dir.filePath(QStringLiteral("image.png")));
    if (!content.isEmpty()) {
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write(content);
        file.close();
    }

    MetadataRequest request(file.fileName());
    KIO::PreviewJob *job = nullptr;
    auto task = FileSharing::Private::generateKioMetadata(request, { .disabledPlugins = disabledPlugins }, job);
    if (kill) {
        QVERIFY(job);
        job->kill(KJob::Quietly);
    }
    QTRY_VERIFY_WITH_TIMEOUT(task.isFinished(), 10'000);
}

void tst_KioMetadata::addGenerator()
{
    QXmppClient client;
    QVERIFY(!client.hooks(this).hasHandlers<GenerateMetadata>());
    addKioMetadataGenerator(&client);
    QVERIFY(client.hooks(this).hasHandlers<GenerateMetadata>());
}

QTEST_MAIN(tst_KioMetadata)
#include "KioMetadata.moc"
