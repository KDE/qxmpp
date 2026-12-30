// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
// SPDX-FileCopyrightText: 2025 Filipe Azevedo <pasnox@gmail.com>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppHttpUploadManager.h"

#include "QXmppClient.h"
#include "QXmppDiscoveryManager_p.h"
#include "QXmppHttpTransfers_p.h"
#include "QXmppHttpUploadIq.h"
#include "QXmppTask.h"
#include "QXmppUtils_p.h"

#include "Async.h"
#include "StringLiterals.h"

#include <QFile>
#include <QFileInfo>
#include <QMimeDatabase>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QPointer>

using namespace QXmpp;
using namespace QXmpp::Private;

/*!
    \property QXmppHttpUploadManager::support

    \sa QXmppHttpUploadManager::support()

    \since QXmpp 1.13
    \deprecated since QXmpp 1.18, use watchServices() instead.
*/

/*!
    \property QXmppHttpUploadManager::services

    \sa QXmppHttpUploadManager::services()

    \since QXmpp 1.13
    \deprecated since QXmpp 1.18, use watchServices() instead.
*/

class QXmppHttpUploadServicePrivate : public QSharedData
{
public:
    QString jid;
    std::optional<quint64> sizeLimit;
};

/*!
    \class QXmppHttpUploadService
    \inmodule QXmpp
    \inheaderfile QXmppHttpUploadManager.h

    \brief QXmppHttpUploadService represents an HTTP File Upload service.

    It is used to store the JID and maximum file size for uploads.
*/

QXmppHttpUploadService::QXmppHttpUploadService()
    : d(new QXmppHttpUploadServicePrivate)
{
}

QXMPP_PRIVATE_DEFINE_RULE_OF_SIX(QXmppHttpUploadService)

/*! Returns the JID of the HTTP File Upload service. */
QString QXmppHttpUploadService::jid() const
{
    return d->jid;
}

/*!
    Sets the JID of the HTTP File Upload service.

    \a jid.
*/
void QXmppHttpUploadService::setJid(const QString &jid)
{
    d->jid = jid;
}

/*!
    Returns the size limit of files that can be uploaded to this upload
    service.
*/
std::optional<quint64> QXmppHttpUploadService::sizeLimit() const
{
    return d->sizeLimit;
}

/*!
    Sets the size limit of files that can be uploaded to this upload service.

    \a sizeLimit.
*/
void QXmppHttpUploadService::setSizeLimit(std::optional<quint64> sizeLimit)
{
    d->sizeLimit = sizeLimit;
}

/*!
    Returns true if \a other has the same JID and size limit.

    \since QXmpp 1.17
*/
bool QXmppHttpUploadService::operator==(const QXmppHttpUploadService &other) const
{
    return d->jid == other.d->jid && d->sizeLimit == other.d->sizeLimit;
}

struct QXmppHttpUploadPrivate {
    explicit QXmppHttpUploadPrivate(QXmppHttpUpload *q) : q(q) { }

    QUrl getUrl;
    std::optional<QXmppError> error;
    quint64 bytesSent = 0;
    quint64 bytesTotal = 0;
    QPointer<QNetworkReply> reply;
    bool finished = false;
    bool cancelled = false;

    void reportError(QXmppStanza::Error err)
    {
        error = QXmppError {
            err.text(),
            std::move(err)
        };
    }
    void reportError(QXmppError newError)
    {
        error.emplace(std::move(newError));
    }
    void reportFinished()
    {
        if (!finished) {
            finished = true;
            Q_EMIT q->finished(result());
        }
    }
    void reportProgress(quint64 sent, quint64 total)
    {
        if (total == 0 && bytesTotal > 0) {
            // QNetworkReply resets the progress in the end
            // ignore that so we can still see how large the file was
            return;
        }

        if (bytesSent != sent || bytesTotal != total) {
            bytesSent = sent;
            bytesTotal = total;
            Q_EMIT q->progressChanged();
        }
    }
    [[nodiscard]]
    QXmppHttpUpload::Result result() const
    {
        // assumes finished = true
        // aborting the reply reports QNetworkReply::OperationCanceledError
        if (cancelled) {
            return Cancelled();
        }
        if (error) {
            return *error;
        }
        return getUrl;
    }

private:
    QXmppHttpUpload *q;
};

/*!
    \class QXmppHttpUpload
    \inmodule QXmpp
    \inheaderfile QXmppHttpUploadManager.h

    Object that represents an ongoing or finished upload.

    \since QXmpp 1.5
*/

/*!
    \typealias QXmppHttpUpload::Result

    Contains the URL of the uploaded file, QXmpp::Cancelled or an error.

    The details of the error (QXmppError::value()) are a QXmpp::HttpUpload::Error, a
    QNetworkReply::NetworkError if uploading the data failed, or a QXmppStanza::Error or a
    QXmpp::SendError if requesting the upload slot failed.
*/

/*!
    \typealias QXmppHttpUpload::Error

    Alias of QXmpp::HttpUpload::Error.

    \since QXmpp 1.18
*/

/*!
    \namespace QXmpp::HttpUpload
    \inmodule QXmpp
    \inheaderfile QXmppHttpUploadManager.h

    \brief Types of \xep{0363}{HTTP File Upload}.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::HttpUpload::Error
    \inmodule QXmpp
    \inheaderfile QXmppHttpUploadManager.h

    \brief Reason why the upload service can not be used for a file, contained in the QXmppError of
    QXmppHttpUpload::Result and QXmppHttpUploadManager::requestSlot().

    \since QXmpp 1.18
*/

/*!
    \enum QXmpp::HttpUpload::Error::Type

    \value NoService No upload service has been found.
    \value FileTooLarge The file is larger than the service or its HTTP server (status 413) accepts.
*/

/*!
    \variable QXmpp::HttpUpload::Error::type
    \brief The type of the error. NoService for a value-initialized error.
*/

/*!
    \variable QXmpp::HttpUpload::Error::sizeLimit
    \brief The maximum size of files in bytes announced by the service, if known.
*/

/*!
    \property QXmppHttpUpload::progress

    The current progress of the upload as a floating point number between 0 and 1.
*/

/*!
    \property QXmppHttpUpload::bytesSent

    Number of bytes sent so far
*/

/*!
    \property QXmppHttpUpload::bytesTotal

    Number of bytes that need to be sent in total to complete the upload
*/

/*!
    \fn void QXmppHttpUpload::progressChanged()

    Emitted when the upload has made progress.
*/

/*!
    \fn void QXmppHttpUpload::finished(const QXmppHttpUpload::Result &result)

    Emitted when the upload has finished for any reason (success, cancelled, error).
    \a result is the result of the upload.
*/

QXmppHttpUpload::~QXmppHttpUpload() = default;

/*!
    \class QXmppHttpUploadManager
    \inmodule QXmpp
    \inheaderfile QXmppHttpUploadManager.h
    \ingroup qxmpp-managers

    The upload manager allows to upload a file to a server via \xep{0363}{HTTP File Upload}.
    This can be used for sending files to other users.

    QXmppHttpUploadManager depends on QXmppDiscoveryManager.

    \since QXmpp 1.5
*/

/*! Returns the current progress of the upload as a floating point number between 0 and 1. */
float QXmppHttpUpload::progress() const
{
    return calculateProgress(d->bytesSent, d->bytesTotal);
}

/*! The number of bytes sent so far. */
quint64 QXmppHttpUpload::bytesSent() const
{
    return d->bytesSent;
}

/*! The number of bytes that need to be sent in total to complete the upload. */
quint64 QXmppHttpUpload::bytesTotal() const
{
    return d->bytesTotal;
}

/*! Cancels the upload. */
void QXmppHttpUpload::cancel()
{
    d->cancelled = true;
    if (d->reply) {
        d->reply->abort();
    }
}

/*! Returns whether the upload is already finished. */
bool QXmppHttpUpload::isFinished() const
{
    return d->finished;
}

/*!
    If the upload has already finished, returns the result of the upload as QXmppHttpUpload::Result,
    otherwise returns an empty std::optional.
*/
std::optional<QXmppHttpUpload::Result> QXmppHttpUpload::result() const
{
    if (d->finished) {
        return d->result();
    }
    return {};
}

QXmppHttpUpload::QXmppHttpUpload()
    : d(std::make_unique<QXmppHttpUploadPrivate>(this))
{
}

struct QXmppHttpUploadManagerPrivate {
    explicit QXmppHttpUploadManagerPrivate(QXmppHttpUploadManager *q, QNetworkAccessManager *netManager)
        : q(q), netManager(netManager)
    {
    }

    static QXmppHttpUploadService parseService(const QXmppDiscoService &discoService)
    {
        QXmppHttpUploadService service;
        service.setJid(discoService.jid);
        if (auto form = discoService.info.dataForm(ns_http_upload)) {
            if (auto maxSizeValue = form->fieldValue(u"max-file-size")) {
                service.setSizeLimit(parseInt<uint64_t>(maxSizeValue->toString()));
            }
        }
        return service;
    }

    // The deprecated services() and support() need the services all the time.
    void setupWatch()
    {
        servicesWatch = q->watchServices();

        services.setBinding([this] {
            return servicesWatch.services().value();
        });
        support.setBinding([this]() -> QXmppHttpUploadManager::Support {
            using enum QXmppHttpUploadManager::Support;
            using State = QXmppDiscoInfoWatch::State;
            if (!services.value().isEmpty()) {
                return Supported;
            }
            const auto state = servicesWatch.state().value();
            return state == State::Loaded || state == State::Error ? Unsupported : Unknown;
        });

        QT_WARNING_PUSH
        QT_WARNING_DISABLE_DEPRECATED
        servicesNotifier = services.addNotifier([this]() {
            Q_EMIT q->servicesChanged();
        });
        supportNotifier = support.addNotifier([this]() {
            Q_EMIT q->supportChanged();
        });
        QT_WARNING_POP
    }

    QXmppHttpUploadManager *q;
    QNetworkAccessManager *netManager;
    QProperty<QXmppHttpUploadManager::Support> support { QXmppHttpUploadManager::Support::Unknown };
    QProperty<QList<QXmppHttpUploadService>> services;
    QXmpp::Disco::ServicesWatch<QXmppHttpUploadService> servicesWatch;
    QPropertyNotifier servicesNotifier;
    QPropertyNotifier supportNotifier;
};

/*!
    Constructor

    Creates and uses a new network access manager.
*/
QXmppHttpUploadManager::QXmppHttpUploadManager()
    : d(std::make_unique<QXmppHttpUploadManagerPrivate>(this, new QNetworkAccessManager(this)))
{
}

/*!
    Constructor

    \a netManager is a shared network access manager, which needs to have at least the lifetime
    of this manager.
*/
QXmppHttpUploadManager::QXmppHttpUploadManager(QNetworkAccessManager *netManager)
    : d(std::make_unique<QXmppHttpUploadManagerPrivate>(this, netManager))
{
}

/*!
    Returns a watch on the HTTP File Upload services of the own server.

    The services are discovered as long as the watch exists, once per stream. Check the state
    of the watch to distinguish a server without upload services from a discovery that has not
    finished yet.

    \code
    auto watch = manager->watchServices();
    auto services = co_await watch.resolve();
    if (services.isEmpty()) {
        // the server does not support HTTP File Upload
    }
    \endcode

    \since QXmpp 1.18
*/
QXmpp::Disco::ServicesWatch<QXmppHttpUploadService> QXmppHttpUploadManager::watchServices() const
{
    return { Private::watchServices(client(), Disco::Category::Store, Disco::Type::File, { Namespace::HttpUpload0 }),
             &QXmppHttpUploadManagerPrivate::parseService };
}

/*!
    Returns all discovered HTTP File Upload services.

    \since QXmpp 1.13
    \deprecated since QXmpp 1.18, use watchServices() instead.
*/
QList<QXmppHttpUploadService> QXmppHttpUploadManager::services() const
{
    return d->services;
}

/*!
    \fn QXmppHttpUploadManager::servicesChanged()

    \brief Emitted when services have changed.

    \deprecated since QXmpp 1.18, use watchServices() instead.
*/

/*!
    Returns the server's support for upload services.

    The support is Supported as soon as an upload service has been discovered, even if the
    discovery of other services is still running.

    \since QXmpp 1.13
    \deprecated since QXmpp 1.18, use watchServices() instead.
*/
QXmppHttpUploadManager::Support QXmppHttpUploadManager::support() const
{
    return d->support;
}

/*!
    \fn QXmppHttpUploadManager::supportChanged()

    \brief Emitted when support has changed.

    \deprecated since QXmpp 1.18, use watchServices() instead.
*/

QXmppHttpUploadManager::~QXmppHttpUploadManager() = default;

/*!
    Uploads the data from a QIODevice.

    \a data is the QIODevice to read the data from. This can for example be a QFile.
    It can be sequential or non-sequential.
    \a filename specifies how the file on the server should be called.
    This is commonly used as last part of the resulting url.
    \a fileSize is the size of the file, in bytes. If negative the size from the IO device is used.
    \a mimeType is the mime type of the file.
    \a uploadServiceJid optionally specifies the jid from which an upload url can be requested
    (upload service).

    Returns an object representing the ongoing upload.
    The object is passed as a shared_ptr,
    which means it will be stored as long as there is a reference to it.
    While this avoids errors from accessing it after it was deleted,
    you should try not store it unnecessarily long to keep the memory usage down.
    You can for example use std::weak_ptr to not increase the lifetime,
    for example when capturing in long living lambdas, for example in connects.
    You should also make sure to use the 4-arg QObject::connect,
    so the connection and the connected lambda can be deleted after the upload finished.
    \code
    std::weak_ptr<QXmppHttpUpload> uploadPtr = upload;
    connect(upload.get(), &QXmppHttpUpload::progressChanged, this, [uploadPtr]() {
        auto upload = uploadPtr.lock();
        if (upload) {
            qDebug() << upload->progress();
        }
    });
    \endcode

    The upload fails if it makes no progress for 5 minutes (unless the QNetworkAccessManager
    has a transfer timeout), if the network changes or is lost, and if the server responds with
    another status than 2xx. A file larger than the limit of the upload service fails with
    QXmpp::HttpUpload::Error::Type::FileTooLarge, also if the HTTP server responds with the status
    413. Cookies of the QNetworkAccessManager are neither sent nor stored.
*/
std::shared_ptr<QXmppHttpUpload> QXmppHttpUploadManager::uploadFile(std::unique_ptr<QIODevice> data, const QString &filename, const QMimeType &mimeType, qint64 fileSize, const QString &uploadServiceJid)
{
    std::shared_ptr<QXmppHttpUpload> upload(new QXmppHttpUpload);

    if (!data->isOpen()) {
        upload->d->reportError({ u"Input data device MUST be open."_s, std::any() });
        upload->d->reportFinished();
        return upload;
    }

    if (fileSize < 0) {
        if (!data->isSequential()) {
            fileSize = data->size();
        } else {
            warning(u"No fileSize set and cannot determine size from IO device."_s);
            upload->d->reportError({ u"File size MUST be set for sequential devices."_s, std::any() });
            upload->d->reportFinished();
            return upload;
        }
    }

    auto future = requestSlot(filename, fileSize, mimeType, uploadServiceJid);
    // The device is deleted with the reply, or here if no request is sent.
    future.then(this, [this, upload, rawSourceDevice = data.release(), mimeType](SlotResult result) mutable {
        // first check whether upload was cancelled in the meantime
        if (upload->d->cancelled) {
            delete rawSourceDevice;
            upload->d->reportFinished();
            return;
        }

        if (hasError(result)) {
            delete rawSourceDevice;
            upload->d->reportError(getError(std::move(result)));
            upload->d->reportFinished();
        } else {
            auto slot = getValue(std::move(result));

            if (!isHttpsUrl(slot.getUrl()) || !isHttpsUrl(slot.putUrl())) {
                delete rawSourceDevice;
                auto message = u"The server replied with an insecure non-https url. This is forbidden by XEP-0363."_s;
                upload->d->reportError(QXmppError { std::move(message), {} });
                upload->d->reportFinished();
                return;
            }

            upload->d->getUrl = slot.getUrl();

            QNetworkRequest request(slot.putUrl());
            request.setHeader(QNetworkRequest::ContentTypeHeader, mimeType.name());
            auto headers = slot.putHeaders();
            for (auto itr = headers.cbegin(); itr != headers.cend(); ++itr) {
                request.setRawHeader(itr.key().toUtf8(), itr.value().toUtf8());
            }

            setHttpTransferTimeout(*d->netManager, request, HttpUploadTimeout);
            prepareAnonymousRequest(request);
            auto *reply = d->netManager->put(request, rawSourceDevice);
            abortOnNetworkChange(reply);
            rawSourceDevice->setParent(reply);
            upload->d->reply = reply;

            connect(reply, &QNetworkReply::finished, this, [reply, upload]() {
                if (reply->error() == QNetworkReply::NoError) {
                    // XEP-0363: the file is available once the server replied with 201, other
                    // responses without an error are e.g. redirections that have not been followed
                    if (const auto status = httpStatus(*reply); status < 200 || status >= 300) {
                        upload->d->reportError(unexpectedStatusError(status, QNetworkReply::ProtocolFailure));
                    }
                    upload->d->reportFinished();
                }
                reply->deleteLater();
            });

            connect(reply, &QNetworkReply::errorOccurred, this,
                    [upload, reply]() {
                        // RFC 9110, section 15.5.14: the file is larger than the service accepts
                        if (httpStatus(*reply) == 413) {
                            upload->d->reportError({ reply->errorString(), HttpUpload::Error { HttpUpload::Error::Type::FileTooLarge } });
                        } else {
                            upload->d->reportError(httpReplyError(*reply));
                        }
                        upload->d->reportFinished();
                        reply->deleteLater();
                    });

            connect(reply, &QNetworkReply::uploadProgress, this, [upload](qint64 sent, qint64 total) {
                quint64 sentBytes = sent < 0 ? 0 : quint64(sent);
                quint64 totalBytes = total < 0 ? 0 : quint64(total);
                upload->d->reportProgress(sentBytes, totalBytes);
            });
        }
    });

    return upload;
}

/*!
    Upload data from a local file.

    \a fileInfo is a QFileInfo about a local file.
    \a filename specifies how the file on the server should be called.
    This is commonly used as last part of the resulting url.
    \a uploadServiceJid optionally specifies the jid from which an upload url can be requested
    (upload service).

    Returns an object representing the ongoing upload.
    The object is passed as a shared_ptr,
    which means it will be stored as long as there is a reference to it.
    While this avoids errors from accessing it after it was deleted,
    you should try not store it unnecessarily long to keep the memory usage down.
    You can for example use std::weak_ptr to not increase the lifetime,
    for example when capturing in long living lambdas, for example in connects.
    You should also make sure to use the 4-arg QObject::connect,
    so the connection and the connected lambda can be deleted after the upload finished.
    \code
    std::weak_ptr<QXmppHttpUpload> uploadPtr = upload;
    connect(upload.get(), &QXmppHttpUpload::progressChanged, this, [uploadPtr]() {
    auto upload = uploadPtr.lock();
    if (upload) {
    qDebug() << upload->progress();
    }
    });
    \endcode
*/
std::shared_ptr<QXmppHttpUpload> QXmppHttpUploadManager::uploadFile(const QFileInfo &fileInfo, const QString &filename, const QString &uploadServiceJid)
{
    auto file = std::make_unique<QFile>(fileInfo.absoluteFilePath());
    if (!file->open(QIODevice::ReadOnly)) {
        std::shared_ptr<QXmppHttpUpload> upload(new QXmppHttpUpload);
        upload->d->reportError({ file->errorString(), file->error() });
        upload->d->reportFinished();
        return upload;
    }

    auto upload = uploadFile(
        std::move(file),
        filename.isEmpty() ? fileInfo.fileName() : filename,
        QMimeDatabase().mimeTypeForFile(fileInfo),
        -1,
        uploadServiceJid);
    return upload;
}

void QXmppHttpUploadManager::onRegistered(QXmppClient *)
{
    d->setupWatch();
}

void QXmppHttpUploadManager::onUnregistered(QXmppClient *)
{
    d->servicesNotifier = {};
    d->supportNotifier = {};
    d->services = QList<QXmppHttpUploadService>();
    d->support = Support::Unknown;
    d->servicesWatch = {};
}

/*!
    Requests an upload slot from the server.

    \a file is the info of the file to be uploaded.
    \a uploadService is the HTTP File Upload service that is used to request
    the upload slot. If this is empty, the first discovered one is used.

    \since QXmpp 1.13
*/
QXmppTask<QXmppHttpUploadManager::SlotResult> QXmppHttpUploadManager::requestSlot(const QFileInfo &file,
                                                                                  const QString &uploadService)
{
    return requestSlot(file, file.fileName(), uploadService);
}

/*!
    Requests an upload slot from the server.

    \a file is the info of the file to be uploaded.
    \a customFileName is used instead of the file's actual name for requesting the upload slot.
    \a uploadService is the HTTP File Upload service that is used to request
    the upload slot. If this is empty, the first discovered one is used.

    \since QXmpp 1.13
*/
QXmppTask<QXmppHttpUploadManager::SlotResult> QXmppHttpUploadManager::requestSlot(const QFileInfo &file,
                                                                                  const QString &customFileName,
                                                                                  const QString &uploadService)
{
    return requestSlot(customFileName, file.size(),
                       QMimeDatabase().mimeTypeForFile(file),
                       uploadService);
}

/*!
    Requests an upload slot from the server.

    \a fileName is the name of the file to be uploaded. This may be used by
    the server to generate the URL.
    \a fileSize is the size of the file to be uploaded. The server may reject
    too large files.
    \a mimeType is the content-type of the file. This can be used by the
    server to set the HTTP MIME-type of the URL.
    \a uploadService is the HTTP File Upload service that is used to request
    the upload slot. If this is empty, the first discovered one is used.

    If the service announced a size limit and the file is larger, no slot is
    requested and the request fails with QXmpp::HttpUpload::Error::Type::FileTooLarge.

    \since QXmpp 1.13
*/
QXmppTask<QXmppHttpUploadManager::SlotResult> QXmppHttpUploadManager::requestSlot(const QString &fileName,
                                                                                  qint64 fileSize,
                                                                                  const QMimeType &mimeType,
                                                                                  const QString &uploadService)
{
    QXmppHttpUploadRequestIq iq;
    iq.setTo(uploadService);
    iq.setType(QXmppIq::Get);
    iq.setFileName(fileName);
    iq.setSize(fileSize);
    iq.setContentType(mimeType);

    // the references are not valid after co_await
    auto servicesWatch = d->servicesWatch;
    if (servicesWatch.state().value() == QXmppDiscoInfoWatch::State::Loading) {
        co_await servicesWatch.resolve().withContext(this);
    }
    const auto services = servicesWatch.services().value();

    std::optional<QXmppHttpUploadService> service;
    if (iq.to().isEmpty()) {
        if (services.isEmpty()) {
            co_return SlotResult(QXmppError { u"Couldn't request upload slot: No service found."_s, HttpUpload::Error { HttpUpload::Error::Type::NoService } });
        }
        service = services.first();
        iq.setTo(service->jid());
    } else if (const auto itr = std::ranges::find(services, iq.to(), &QXmppHttpUploadService::jid); itr != services.end()) {
        service = *itr;
    }

    // XEP-0363, 3. Discovering Support: the size limit avoids unnecessary round trips
    if (service && service->sizeLimit() && fileSize >= 0 && quint64(fileSize) > *service->sizeLimit()) {
        const auto description = u"The file is larger than the upload service accepts (%1 bytes)."_s.arg(*service->sizeLimit());
        co_return SlotResult(QXmppError { description, HttpUpload::Error { HttpUpload::Error::Type::FileTooLarge, service->sizeLimit() } });
    }

    co_return parseIq<QXmppHttpUploadSlotIq>(co_await client()->sendIq(std::move(iq)));
}
