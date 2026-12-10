// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPKIOMETADATA_H
#define QXMPPKIOMETADATA_H

// Header-only, so QXmpp does not depend on KIO. Users must link KF6::KIOGui and Qt6::Gui.

#include "QXmppClient.h"
#include "QXmppFileSharingManager.h"
#include "QXmppPromise.h"
#include "QXmppTask.h"

#include <memory>

#ifndef QXMPP_DOC
#include <KFileItem>
#include <KIO/PreviewJob>
#include <KJob>

#include <QBuffer>
#include <QImage>
#include <QImageReader>
#include <QMimeDatabase>
#include <QPainter>
#include <QUrl>
#endif

namespace QXmpp::FileSharing {

/*!
    \struct QXmpp::FileSharing::KioMetadataOptions
    \inmodule QXmpp
    \inheaderfile QXmppKioMetadata.h
    \brief Options of QXmpp::FileSharing::generateKioMetadata().

    \since QXmpp 1.18
*/
struct KioMetadataOptions {
    /*! Edge length in pixels of the square thumbnails fit in. */
    int thumbnailSize = 128;
    /*!
        Maximum size of the data of thumbnails. They are compressed more or scaled down for it.
        Larger ones than the default of 8 KiB are not sent via \xep{0454}{OMEMO Media Sharing}.
    */
    qsizetype maximumThumbnailBytes = 8 * 1024;
    /*! IDs of thumbnailers that are not used, by default an unreliable one for videos. */
    QStringList disabledPlugins = { QStringLiteral("gst-video-thumbnailer") };
};

#ifndef QXMPP_DOC

namespace Private {

// Encodes an image as JPEG with a limited size.
inline std::pair<QByteArray, QSize> encodeThumbnail(QImage image, qsizetype maximumBytes)
{
    image.setDevicePixelRatio(1);
    if (image.hasAlphaChannel()) {
        // JPEG has no transparency, it would become black
        QImage opaque(image.size(), QImage::Format_RGB32);
        opaque.fill(Qt::white);
        QPainter(&opaque).drawImage(0, 0, image);
        image = opaque;
    }

    while (!image.isNull()) {
        for (int quality : { 85, 70, 50, 30 }) {
            QByteArray data;
            QBuffer buffer(&data);
            buffer.open(QIODevice::WriteOnly);
            if (!image.save(&buffer, "JPEG", quality)) {
                return {};
            }
            if (data.size() <= maximumBytes) {
                return { data, image.size() };
            }
        }
        if (image.width() < 16 || image.height() < 16) {
            break;
        }
        image = image.scaled(image.size() / 2, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    }
    return {};
}

inline QSize imageDimensions(const QString &filePath)
{
    QImageReader reader(filePath);
    const auto transformation = reader.transformation();
    auto size = reader.size();
    if (!size.isValid()) {
        // not supported by all formats
        size = reader.read().size();
    }
    if (transformation & QImageIOHandler::TransformationRotate90) {
        size.transpose();
    }
    return size;
}

// job is set if a thumbnail is generated
inline QXmppTask<void> generateKioMetadata(MetadataRequest request, const KioMetadataOptions &options, KIO::PreviewJob *&job)
{
    auto promise = std::make_shared<QXmppPromise<void>>();
    auto task = promise->task();

    const auto mimeType = QMimeDatabase().mimeTypeForFile(request.filePath());
    const bool isImage = mimeType.name().startsWith(u"image/");
    if (isImage) {
        if (const auto size = imageDimensions(request.filePath()); size.isValid()) {
            request.setDimensions(size);
        }
    }
    if (!isImage && !mimeType.name().startsWith(u"video/")) {
        promise->finish();
        return task;
    }

    auto plugins = KIO::PreviewJob::availablePlugins();
    for (const auto &plugin : options.disabledPlugins) {
        plugins.removeAll(plugin);
    }

    const QSize size(options.thumbnailSize, options.thumbnailSize);
    job = new KIO::PreviewJob({ KFileItem(QUrl::fromLocalFile(request.filePath()), mimeType.name()) }, size, &plugins);
    job->setDevicePixelRatio(1);

    QObject::connect(job, &KIO::PreviewJob::generated, job, [request, maximumBytes = options.maximumThumbnailBytes](const KFileItem &, const QImage &image) mutable {
        const auto [data, size] = encodeThumbnail(image, maximumBytes);
        request.addThumbnail(data, QMimeDatabase().mimeTypeForName(QStringLiteral("image/jpeg")), size);
    });
    // Emitted last in any case, also on errors, without a thumbnailer and if the job is killed.
    QObject::connect(job, &KJob::finished, job, [promise]() { promise->finish(); });

    return task;
}

}  // namespace Private

#endif

/*!
    \inheaderfile QXmppKioMetadata.h

    Generates the dimensions of images and JPEG thumbnails of images and videos via KIO for \a
    request, using \a options. The task also finishes if that fails.

    Usually, addKioMetadataGenerator() is used instead.

    \since QXmpp 1.18
*/
inline QXmppTask<void> generateKioMetadata(MetadataRequest request, const KioMetadataOptions &options = {})
#ifdef QXMPP_DOC
    ;
#else
{
    KIO::PreviewJob *job = nullptr;
    return Private::generateKioMetadata(std::move(request), options, job);
}
#endif

/*!
    \inheaderfile QXmppKioMetadata.h

    Generates the dimensions of images and thumbnails of images and videos via KIO for all files
    sent by \a client, using \a options.

    \code
    #include <QXmppKioMetadata.h>

    QXmpp::FileSharing::addKioMetadataGenerator(client);
    \endcode

    This header is the only part of QXmpp using KIO. Applications including it must link
    \c KF6::KIOGui and \c Qt6::Gui. The thumbnailers are part of \c kio-extras, without them only
    the dimensions are generated.

    \sa QXmpp::FileSharing::GenerateMetadata
    \since QXmpp 1.18
*/
inline void addKioMetadataGenerator(QXmppClient *client, const KioMetadataOptions &options = {})
#ifdef QXMPP_DOC
    ;
#else
{
    client->hooks(client).add<GenerateMetadata>([options](MetadataRequest request) {
        return generateKioMetadata(request, options);
    });
}
#endif

}  // namespace QXmpp::FileSharing

#endif  // QXMPPKIOMETADATA_H
