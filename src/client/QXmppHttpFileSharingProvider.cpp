// SPDX-FileCopyrightText: 2022 Jonah Brüchert <jbb@kaidan.im>
// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
// SPDX-FileCopyrightText: 2025 Filipe Azevedo <pasnox@gmail.com>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppHttpFileSharingProvider.h"

#include "QXmppFileMetadata.h"
#include "QXmppHttpTransfers_p.h"
#include "QXmppHttpUploadManager.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "Async.h"
#include "StringLiterals.h"

#include <QMimeDatabase>
#include <QNetworkInformation>
#include <QNetworkReply>
#include <QRegularExpression>
#include <QTimer>

using namespace QXmpp;
using namespace QXmpp::Private;

/*!
    \class QXmppHttpFileSharingProvider
    \inmodule QXmpp
    \inheaderfile QXmppHttpFileSharingProvider.h

    A file sharing provider that uses HTTP File Upload to upload and download files.

    \since QXmpp 1.5
*/

class QXmppHttpFileSharingProviderPrivate
{
public:
    QXmppHttpUploadManager *manager;
    QNetworkAccessManager *netManager;
};

/*!
    \brief Create a QXmppHttpFileSharingProvider with the given upload \a manager. \a netManager
    is a QNetworkAccessManager that can be reused all over your application.
*/
QXmppHttpFileSharingProvider::QXmppHttpFileSharingProvider(QXmppHttpUploadManager *manager, QNetworkAccessManager *netManager)
    : d(std::make_unique<QXmppHttpFileSharingProviderPrivate>())
{
    d->manager = manager;
    d->netManager = netManager;
}

QXmppHttpFileSharingProvider::~QXmppHttpFileSharingProvider() = default;

namespace {

// first delay before continuing an interrupted download, doubled for each further attempt
std::chrono::milliseconds retryDelay = std::chrono::seconds(1);
// attempts without receiving any data before the download fails
constexpr int MaxRetries = 5;
// how long a lost network is waited for
constexpr auto NetworkWaitTimeout = std::chrono::seconds(60);

// Whether the connection has failed, e.g. it has been closed, has timed out or has been aborted
// because the network has changed, so the download can be continued.
bool isConnectionError(QNetworkReply::NetworkError error)
{
    return error != QNetworkReply::NoError && error < QNetworkReply::ContentAccessDenied;
}

// Downloads a file via HTTP. Interrupted downloads are continued where they stopped.
struct HttpDownload : QXmppFileSharingProvider::Download, std::enable_shared_from_this<HttpDownload> {
    QNetworkAccessManager *netManager = nullptr;
    QUrl url;
    std::unique_ptr<QIODevice> output;
    std::function<void(quint64, quint64)> reportProgress;
    std::function<void(QXmppFileSharingProvider::DownloadResult)> reportFinished;
    // the download can not be continued, e.g. the data could not be written
    std::optional<QXmppError> error;
    QNetworkReply *reply = nullptr;
    // waiting for continuing the download
    QMetaObject::Connection waitConnection;
    // bytes written to the output
    quint64 written = 0;
    // size of the file, 0 if unknown
    quint64 total = 0;
    // ETag or Last-Modified of the file, it must not change when continuing the download
    QByteArray validator;
    // bytes of the current response that have been written before
    quint64 skip = 0;
    // the headers of the current response have been checked
    bool checked = false;
    int retries = 0;
    // number of the current request, timers of earlier waits are ignored
    int attempt = 0;
    bool finished = false;
    bool cancelled = false;

    ~HttpDownload() override = default;

    void cancel() override
    {
        if (cancelled || finished) {
            return;
        }
        cancelled = true;
        if (reply) {
            reply->abort();
        } else {
            finish(Cancelled());
        }
    }

    void finish(QXmppFileSharingProvider::DownloadResult &&result)
    {
        // The handler may drop the last reference to this download, e.g. if it is cancelled
        // while waiting for a retry.
        auto self = shared_from_this();
        finished = true;
        QObject::disconnect(waitConnection);
        if (output && output->isOpen()) {
            output->close();
        }
        reportFinished(std::move(result));
    }

    void start()
    {
        QNetworkRequest request(url);
        setHttpTransferTimeout(*netManager, request, HttpDownloadTimeout);
        if (written > 0) {
            request.setRawHeader("Range", "bytes=" + QByteArray::number(written) + '-');
            // RFC 9110, section 13.1.5: only strong entity tags are allowed. Dates would need
            // to be checked to be strong. Without If-Range, a changed file is detected by the
            // validator of the response.
            if (validator.startsWith('"')) {
                request.setRawHeader("If-Range", validator);
            }
        }
        checked = false;
        skip = 0;
        attempt++;
        reply = netManager->get(request);
        abortOnNetworkChange(reply);

        auto *currentReply = reply;
        std::weak_ptr<HttpDownload> weakThis = shared_from_this();
        QObject::connect(reply, &QNetworkReply::readyRead, reply, [weakThis, currentReply] {
            if (auto self = weakThis.lock(); self && self->reply == currentReply) {
                self->readData();
            }
        });
        QObject::connect(reply, &QNetworkReply::downloadProgress, reply, [weakThis, currentReply] {
            if (auto self = weakThis.lock(); self && self->reply == currentReply && !self->finished) {
                self->reportProgress(self->written, self->total);
            }
        });
        // Qt doc: finished() will "probably" follow errorOccurred(), so both are handled
        auto onDone = [weakThis, currentReply] {
            if (auto self = weakThis.lock(); self && self->reply == currentReply) {
                self->replyDone();
            }
        };
        QObject::connect(reply, &QNetworkReply::finished, reply, onDone);
        QObject::connect(reply, &QNetworkReply::errorOccurred, reply, onDone);
    }

    // Checks that the response continues the file.
    std::optional<QXmppError> checkResponse()
    {
        const auto status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const auto etag = reply->rawHeader("ETag");
        const auto responseValidator = etag.isEmpty() ? reply->rawHeader("Last-Modified") : etag;
        if (written > 0 && !validator.isEmpty() && responseValidator != validator) {
            return QXmppError { u"The file has been changed on the server while downloading it"_s, QNetworkReply::ContentConflictError };
        }
        validator = responseValidator;

        quint64 start = 0;
        if (status == 206) {
            // e.g. "bytes 100-199/200"
            static const QRegularExpression contentRange(u"^bytes (\\d+)-\\d+/(\\d+|\\*)$"_s);
            const auto match = contentRange.match(QString::fromLatin1(reply->rawHeader("Content-Range")));
            if (!match.hasMatch()) {
                return QXmppError { u"The server sent an invalid range of the file"_s, QNetworkReply::ProtocolFailure };
            }
            start = match.captured(1).toULongLong();
            if (match.captured(2) != u"*") {
                total = match.captured(2).toULongLong();
            }
        } else if (const auto length = reply->header(QNetworkRequest::ContentLengthHeader); length.isValid()) {
            total = length.toULongLong();
        }
        // a server not supporting ranges sends the whole file again
        if (start > written) {
            return QXmppError { u"The server sent a range of the file after the data received so far"_s, QNetworkReply::ProtocolFailure };
        }
        skip = written - start;
        return {};
    }

    void readData()
    {
        if (error || finished) {
            return;
        }
        if (!checked) {
            checked = true;
            if ((error = checkResponse())) {
                reply->abort();
                return;
            }
        }
        auto data = reply->readAll();
        if (skip > 0) {
            const auto skipped = std::min(skip, quint64(data.size()));
            data.remove(0, qsizetype(skipped));
            skip -= skipped;
        }
        if (data.isEmpty()) {
            return;
        }
        if (output->write(data) != data.size()) {
            error = QXmppError::fromIoDevice(*output);
            reply->abort();
            return;
        }
        written += quint64(data.size());
        // the connection works, so the next interruption is not counted to the earlier ones
        retries = 0;
    }

    void replyDone()
    {
        // the handlers ignore replies that are not the current one
        auto *doneReply = std::exchange(reply, nullptr);
        doneReply->deleteLater();
        if (finished) {
            return;
        }
        // remaining data, e.g. if readyRead() has not been handled yet
        if (doneReply->error() == QNetworkReply::NoError && !error && !cancelled) {
            reply = doneReply;
            readData();
            reply = nullptr;
        }

        if (error) {
            finish(std::move(*error));
        } else if (cancelled) {
            finish(Cancelled());
        } else if (doneReply->error() == QNetworkReply::NoError) {
            finish(Success());
        } else if (doneReply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt() == 416 && total > 0 && written == total) {
            // the connection broke after the last byte
            finish(Success());
        } else if (isConnectionError(doneReply->error()) && retries < MaxRetries) {
            retries++;
            retryLater(QXmppError::fromNetworkReply(*doneReply));
        } else {
            finish(QXmppError::fromNetworkReply(*doneReply));
        }
    }

    // Continues the download after a delay, or once the network is available again.
    void retryLater(QXmppError &&lastError)
    {
        std::weak_ptr<HttpDownload> weakThis = shared_from_this();
        auto *networkInformation = QNetworkInformation::instance();
        if (networkInformation && networkInformation->supports(QNetworkInformation::Feature::Reachability) &&
            networkInformation->reachability() == QNetworkInformation::Reachability::Disconnected) {
            waitConnection = QObject::connect(networkInformation, &QNetworkInformation::reachabilityChanged, netManager, [weakThis](QNetworkInformation::Reachability reachability) {
                if (auto self = weakThis.lock(); self && reachability != QNetworkInformation::Reachability::Disconnected) {
                    QObject::disconnect(self->waitConnection);
                    self->start();
                }
            });
            QTimer::singleShot(NetworkWaitTimeout, netManager, [weakThis, attempt = attempt, lastError = std::move(lastError)]() mutable {
                if (auto self = weakThis.lock(); self && !self->finished && !self->reply && self->attempt == attempt) {
                    self->finish(std::move(lastError));
                }
            });
            return;
        }
        QTimer::singleShot(retryDelay * (1 << (retries - 1)), netManager, [weakThis, attempt = attempt] {
            if (auto self = weakThis.lock(); self && !self->finished && !self->reply && self->attempt == attempt) {
                self->start();
            }
        });
    }
};

}  // namespace

void QXmpp::Private::setHttpRetryDelay(std::chrono::milliseconds delay)
{
    retryDelay = delay;
}

// Fetches the size of the file at url via a HEAD request.
void QXmppHttpFileSharingProvider::fetchSize(const QUrl &url, std::function<void(std::variant<quint64, QXmppError>)> reportFinished)
{
    // other schemes (e.g. file:, qrc:, data:) must not be accessed
    if (url.scheme() != u"https" && url.scheme() != u"http") {
        later(d->netManager, [scheme = url.scheme(), reportFinished = std::move(reportFinished)] {
            reportFinished(QXmppError { u"Unsupported URL scheme for HTTP file download: '%1'"_s.arg(scheme), QNetworkReply::ProtocolUnknownError });
        });
        return;
    }

    QNetworkRequest request(url);
    setHttpTransferTimeout(*d->netManager, request, HttpDownloadTimeout);
    // the size of the file, not of a compressed response
    request.setRawHeader("Accept-Encoding", "identity");
    auto *reply = d->netManager->head(request);
    abortOnNetworkChange(reply);
    QObject::connect(reply, &QNetworkReply::finished, reply, [reply, reportFinished = std::move(reportFinished)] {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) {
            reportFinished(QXmppError::fromNetworkReply(*reply));
            return;
        }
        bool ok = false;
        const auto size = reply->header(QNetworkRequest::ContentLengthHeader).toULongLong(&ok);
        if (!ok) {
            reportFinished(QXmppError { u"The server did not report the size of the file"_s, QNetworkReply::ProtocolFailure });
            return;
        }
        reportFinished(size);
    });
}

auto QXmppHttpFileSharingProvider::downloadFile(const std::any &source,
                                                std::unique_ptr<QIODevice> target,
                                                std::function<void(quint64, quint64)> reportProgress,
                                                std::function<void(DownloadResult)> reportFinished)
    -> std::shared_ptr<Download>
{
    QXmppHttpFileSource httpSource;
    try {
        httpSource = std::any_cast<QXmppHttpFileSource>(source);
    } catch (const std::bad_any_cast &) {
        qFatal("QXmppHttpFileSharingProvider::downloadFile can only handle QXmppHttpFileSource.");
    }

    auto state = std::make_shared<HttpDownload>();
    state->netManager = d->netManager;
    state->url = httpSource.url();
    state->output = std::move(target);
    state->reportProgress = std::move(reportProgress);
    state->reportFinished = std::move(reportFinished);

    // The URL comes from the sender, other schemes (e.g. file:, qrc:, data:) must not be
    // accessed.
    if (state->url.scheme() != u"https" && state->url.scheme() != u"http") {
        later(d->netManager, [state, scheme = state->url.scheme()]() mutable {
            if (!state->finished) {
                if (state->cancelled) {
                    state->finish(Cancelled());
                } else {
                    state->finish(QXmppError {
                        u"Unsupported URL scheme for HTTP file download: '%1'"_s.arg(scheme),
                        QNetworkReply::ProtocolUnknownError,
                    });
                }
            }
        });
        return state;
    }

    state->start();
    return state;
}

auto QXmppHttpFileSharingProvider::uploadFile(std::unique_ptr<QIODevice> data,
                                              const QXmppFileMetadata &info,
                                              std::function<void(quint64, quint64)> reportProgress,
                                              std::function<void(UploadResult)> reportFinished)
    -> std::shared_ptr<Upload>
{
    struct State : Upload {
        ~State() override = default;

        std::shared_ptr<QXmppHttpUpload> upload;
        void cancel() override { upload->cancel(); }
    };

    Q_ASSERT(d->manager);

    auto state = std::make_shared<State>();
    state->upload = d->manager->uploadFile(
        std::move(data),
        info.filename().value_or(generateSecureRandomName(10)),
        info.mediaType().value_or(QMimeDatabase().mimeTypeForName(u"application/octet-stream"_s)),
        info.size() ? info.size().value() : -1);
    auto finished = [state, reportFinished = std::move(reportFinished)](const QXmppHttpUpload::Result &result) mutable {
        reportFinished(map<UploadResult>(
            [](const QUrl &url) {
                return std::any(QXmppHttpFileSource(url));
            },
            std::move(result)));

        // reduce ref count, so the signal connection doesn't keep the state alive forever
        state.reset();
    };

    QObject::connect(state->upload.get(), &QXmppHttpUpload::finished, finished);
    QObject::connect(state->upload.get(), &QXmppHttpUpload::progressChanged, [stateRef = std::weak_ptr<State>(state), reportProgress = std::move(reportProgress)]() {
        if (auto state = stateRef.lock()) {
            reportProgress(state->upload->bytesSent(), state->upload->bytesTotal());
        }
    });

    // If we have an early error from d->manager->uploadFile, then trigger finished ourselves.
    if (state->upload->isFinished()) {
        finished(*state->upload->result());
    }

    return std::dynamic_pointer_cast<QXmppFileSharingProvider::Upload>(state);
}
