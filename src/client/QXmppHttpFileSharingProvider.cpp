// SPDX-FileCopyrightText: 2022 Jonah Brüchert <jbb@kaidan.im>
// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
// SPDX-FileCopyrightText: 2025 Filipe Azevedo <pasnox@gmail.com>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppHttpFileSharingProvider.h"

#include "QXmppFileMetadata.h"
#include "QXmppHttpTransfers_p.h"
#include "QXmppHttpUploadManager.h"
#include "QXmppLocalNetwork_p.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "Async.h"
#include "StringLiterals.h"

#include <QDateTime>
#include <QMimeDatabase>
#include <QNetworkInformation>
#include <QNetworkReply>
#include <QRegularExpression>
#include <QTimeZone>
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
// bytes of the body of an error response that are read before the download is aborted
constexpr quint64 MaxErrorBodySize = 256 * 1024;

// Parses a date in one of the formats of HTTP (RFC 9110, section 5.6.7), e.g.
// "Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT" or "Sun Nov  6 08:49:37 1994".
// Dates are always in UTC, so they are not parsed in the local time zone.
QDateTime parseHttpDate(const QByteArray &value)
{
    static const QRegularExpression imfFixdate(u"^[A-Za-z]{3}, (\\d{2}) ([A-Za-z]{3}) (\\d{4}) (\\d{2}):(\\d{2}):(\\d{2}) GMT$"_s);
    static const QRegularExpression rfc850(u"^[A-Za-z]+, (\\d{2})-([A-Za-z]{3})-(\\d{2}) (\\d{2}):(\\d{2}):(\\d{2}) GMT$"_s);
    static const QRegularExpression asctime(u"^[A-Za-z]{3} ([A-Za-z]{3}) +(\\d{1,2}) (\\d{2}):(\\d{2}):(\\d{2}) (\\d{4})$"_s);
    constexpr std::array<QStringView, 12> months = {
        u"Jan", u"Feb", u"Mar", u"Apr", u"May", u"Jun", u"Jul", u"Aug", u"Sep", u"Oct", u"Nov", u"Dec"
    };

    const auto string = QString::fromLatin1(value);
    QStringView day, month, year, hour, minute, second;
    if (auto match = imfFixdate.match(string); match.hasMatch()) {
        std::tie(day, month, year) = std::tuple { match.capturedView(1), match.capturedView(2), match.capturedView(3) };
        std::tie(hour, minute, second) = std::tuple { match.capturedView(4), match.capturedView(5), match.capturedView(6) };
    } else if (match = rfc850.match(string); match.hasMatch()) {
        std::tie(day, month, year) = std::tuple { match.capturedView(1), match.capturedView(2), match.capturedView(3) };
        std::tie(hour, minute, second) = std::tuple { match.capturedView(4), match.capturedView(5), match.capturedView(6) };
    } else if (match = asctime.match(string); match.hasMatch()) {
        std::tie(month, day) = std::tuple { match.capturedView(1), match.capturedView(2) };
        std::tie(hour, minute, second, year) = std::tuple { match.capturedView(3), match.capturedView(4), match.capturedView(5), match.capturedView(6) };
    } else {
        return {};
    }

    const auto monthIt = std::ranges::find(months, month);
    if (monthIt == months.end()) {
        return {};
    }
    auto yearNumber = year.toInt();
    if (year.size() == 2) {
        // RFC 9110, section 5.6.7: the year of the past with the same last two digits
        const auto currentYear = QDate::currentDate().year();
        yearNumber += currentYear / 100 * 100;
        if (yearNumber > currentYear + 50) {
            yearNumber -= 100;
        }
    }
    return QDateTime(QDate(yearNumber, int(monthIt - months.begin()) + 1, day.toInt()),
                     QTime(hour.toInt(), minute.toInt(), second.toInt()),
                     QTimeZone::utc());
}

QXmppError unsupportedSchemeError(const QString &scheme)
{
    return { u"Unsupported URL scheme for HTTP file download: '%1'"_s.arg(scheme), QNetworkReply::ProtocolUnknownError };
}

bool isFileResponse(int status)
{
    return status == 200 || status == 206;
}

// A Content-Range header (RFC 9110, section 14.4), e.g. "bytes 100-199/200", "bytes 100-199/*" or,
// in a response with the status 416, "bytes */200".
struct ContentRange {
    // first byte, unset for "*"
    std::optional<quint64> start;
    // size of the file, unset if unknown
    std::optional<quint64> size;
};

std::optional<ContentRange> parseContentRange(const QByteArray &value)
{
    // range units are case-insensitive (RFC 9110, section 14.1)
    static const QRegularExpression contentRange(u"^bytes (?:(\\d+)-\\d+|\\*)/(\\d+|\\*)$"_s, QRegularExpression::CaseInsensitiveOption);
    const auto match = contentRange.match(QString::fromLatin1(value));
    if (!match.hasMatch() || (!match.hasCaptured(1) && match.captured(2) == u"*")) {
        return {};
    }
    ContentRange range;
    if (match.hasCaptured(1)) {
        range.start = match.captured(1).toULongLong();
    }
    if (match.captured(2) != u"*") {
        range.size = match.captured(2).toULongLong();
    }
    return range;
}

// Returns the size of the file from the Content-Range of a response with the status 416 (RFC 9110,
// section 15.5.17), e.g. "bytes */200".
std::optional<quint64> unsatisfiedRangeSize(const QNetworkReply &reply)
{
    if (auto range = parseContentRange(reply.rawHeader("Content-Range")); range && !range->start) {
        return range->size;
    }
    return {};
}

// Returns the strong validator of the response (RFC 9110, section 8.8.1): a strong entity tag, or
// the modification date if it is at least one second before the date of the response. Only
// responses with the same strong validator may be combined (RFC 9110, section 15.3.7.3).
QByteArray strongValidator(const QNetworkReply &reply)
{
    if (const auto etag = reply.rawHeader("ETag"); !etag.isEmpty()) {
        if (etag.startsWith('"')) {
            return etag;
        }
        // weak entity tag
        return {};
    }
    const auto lastModifiedHeader = reply.rawHeader("Last-Modified");
    const auto lastModified = parseHttpDate(lastModifiedHeader);
    const auto date = parseHttpDate(reply.rawHeader("Date"));
    if (lastModified.isValid() && date.isValid() && lastModified.secsTo(date) >= 1) {
        return lastModifiedHeader;
    }
    return {};
}

// Downloads a file via HTTP. Interrupted downloads are continued where they stopped if the server
// sent a strong validator for the file. Otherwise, the download fails with
// HttpDownloadRestartRequired, so that it can be started again.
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
    quint64 written = 0;
    // size of the file, 0 if unknown
    quint64 total = 0;
    // strong ETag or Last-Modified of the file, it must not change when continuing the download
    QByteArray validator;
    // bytes of the current response that have been written before
    quint64 skip = 0;
    // the headers of the current response have been checked
    bool checked = false;
    // the body of the current response is not part of the file
    bool discard = false;
    // bytes of the current response that have been discarded
    quint64 discarded = 0;
    int retries = 0;
    // number of the current request, timers of earlier waits are ignored
    int attempt = 0;
    // location of the host of the first request
    std::optional<HostLocation> firstLocation;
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

    // Whether the handlers of the reply are still relevant.
    static std::shared_ptr<HttpDownload> current(const std::weak_ptr<HttpDownload> &weakThis, QNetworkReply *reply)
    {
        auto self = weakThis.lock();
        return self && self->reply == reply ? self : nullptr;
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
        // The host is resolved again for each request. A download that started on the internet
        // is not continued within the local network, e.g. if the host name now resolves to a
        // local address (DNS rebinding), as with redirections.
        std::weak_ptr<HttpDownload> weakThis = shared_from_this();
        const int currentAttempt = ++attempt;
        locateHost(netManager, url, netManager, [weakThis, currentAttempt](HostLocation location) {
            // finished, e.g. cancelled, while resolving the host
            auto self = weakThis.lock();
            if (!self || self->finished || self->attempt != currentAttempt) {
                return;
            }
            if (!self->firstLocation) {
                self->firstLocation = location;
            } else if (location == HostLocation::LocalNetwork && *self->firstLocation != HostLocation::LocalNetwork) {
                self->finish(QXmppError { u"The host of the file has moved into the local network"_s, QNetworkReply::ContentAccessDenied });
                return;
            }
            self->sendRequest(location);
        });
    }

    void sendRequest(HostLocation location)
    {
        QNetworkRequest request(url);
        setHttpTransferTimeout(*netManager, request, HttpDownloadTimeout);
        prepareAnonymousRequest(request);
        // Ranges refer to the representation including its content coding (RFC 9110, sections 8.4
        // and 14), but only the decoded data is counted, so compressed responses could not be
        // continued.
        request.setRawHeader("Accept-Encoding", "identity");
        if (written > 0) {
            // only continued with a strong validator, see replyDone()
            Q_ASSERT(!validator.isEmpty());
            request.setRawHeader("Range", "bytes=" + QByteArray::number(written) + '-');
            request.setRawHeader("If-Range", validator);
        }
        checked = false;
        discard = false;
        discarded = 0;
        skip = 0;
        const bool redirectsChecked = prepareRedirects(*netManager, request);
        reply = netManager->get(request);
        abortOnNetworkChange(reply);

        auto *currentReply = reply;
        std::weak_ptr<HttpDownload> weakThis = shared_from_this();
        if (redirectsChecked) {
            // an unknown host is resolved again if the server redirects
            const auto knownLocation = location == HostLocation::Unknown ? std::nullopt : std::make_optional(location);
            checkRedirects(*netManager, reply, knownLocation, [weakThis, currentReply](QXmppError &&redirectError) {
                if (auto self = current(weakThis, currentReply)) {
                    self->error = std::move(redirectError);
                    currentReply->abort();
                }
            });
        }
        // The size is reported before receiving data, so files that are too large are not downloaded.
        QObject::connect(reply, &QNetworkReply::metaDataChanged, reply, [weakThis, currentReply] {
            auto self = current(weakThis, currentReply);
            if (!self || !isFileResponse(httpStatus(*currentReply))) {
                return;
            }
            self->readData();
            if (self->reply == currentReply && !self->error && !self->finished) {
                self->reportProgress(self->written, self->total);
            }
        });
        QObject::connect(reply, &QNetworkReply::readyRead, reply, [weakThis, currentReply] {
            if (auto self = current(weakThis, currentReply)) {
                self->readData();
            }
        });
        QObject::connect(reply, &QNetworkReply::downloadProgress, reply, [weakThis, currentReply] {
            if (auto self = current(weakThis, currentReply); self && !self->finished) {
                self->reportProgress(self->written, self->total);
            }
        });
        // Qt doc: finished() will "probably" follow errorOccurred(), so both are handled
        auto onDone = [weakThis, currentReply] {
            if (auto self = current(weakThis, currentReply)) {
                self->replyDone();
            }
        };
        QObject::connect(reply, &QNetworkReply::finished, reply, onDone);
        QObject::connect(reply, &QNetworkReply::errorOccurred, reply, onDone);
    }

    // Checks that the response continues the file.
    std::optional<QXmppError> checkResponse(const QNetworkReply &response)
    {
        const auto status = httpStatus(response);
        // The body of other responses, e.g. an error page, is not part of the file. Their status is
        // handled once the reply is finished.
        if (!isFileResponse(status)) {
            discard = true;
            return {};
        }
        const auto responseValidator = strongValidator(response);
        if (written > 0 && responseValidator != validator) {
            return QXmppError { u"The file has been changed on the server while downloading it"_s, QNetworkReply::ContentConflictError };
        }
        validator = responseValidator;

        quint64 start = 0;
        if (status == 206) {
            const auto range = parseContentRange(response.rawHeader("Content-Range"));
            if (!range || !range->start) {
                return QXmppError { u"The server sent an invalid range of the file"_s, QNetworkReply::ProtocolFailure };
            }
            start = *range->start;
            if (range->size) {
                total = *range->size;
            }
        } else if (const auto length = response.header(QNetworkRequest::ContentLengthHeader); length.isValid()) {
            total = length.toULongLong();
        }
        // a server not supporting ranges sends the whole file again
        if (start > written) {
            return QXmppError { u"The server sent a range of the file after the data received so far"_s, QNetworkReply::ProtocolFailure };
        }
        skip = written - start;
        return {};
    }

    void readData() { readData(*reply); }

    // Reads the data of the current reply, or of the one that has just finished.
    void readData(QNetworkReply &response)
    {
        if (error || finished) {
            return;
        }
        if (!checked) {
            checked = true;
            if ((error = checkResponse(response))) {
                response.abort();
                return;
            }
        }
        auto data = response.readAll();
        if (discard) {
            // the server could send data forever
            discarded += quint64(data.size());
            if (discarded > MaxErrorBodySize) {
                const auto status = httpStatus(response);
                error = unexpectedStatusError(status, httpStatusError(status));
                response.abort();
            }
            return;
        }
        if (skip > 0) {
            const auto skipped = std::min(skip, quint64(data.size()));
            data.remove(0, qsizetype(skipped));
            skip -= skipped;
        }
        if (data.isEmpty()) {
            return;
        }
        // The announced size limits the download, e.g. for a chunked body with a Content-Range.
        if (total > 0 && written + quint64(data.size()) > total) {
            error = QXmppError { u"The server sent more data than the announced size of the file"_s, QNetworkReply::ProtocolFailure };
            response.abort();
            return;
        }
        if (output->write(data) != data.size()) {
            error = QXmppError::fromIoDevice(*output);
            response.abort();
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
            readData(*doneReply);
        }

        if (error) {
            finish(std::move(*error));
        } else if (cancelled) {
            finish(Cancelled());
        } else if (const auto status = httpStatus(*doneReply); doneReply->error() == QNetworkReply::NoError) {
            if (isFileResponse(status)) {
                finish(Success());
            } else {
                // e.g. a redirection that has not been followed
                finish(unexpectedStatusError(status, QNetworkReply::ProtocolFailure));
            }
        } else if (status == 416 && written > 0 && written == unsatisfiedRangeSize(*doneReply).value_or(total)) {
            // the connection broke after the last byte
            finish(Success());
        } else if (isConnectionError(doneReply->error()) && written > 0 && validator.isEmpty()) {
            // RFC 9110, section 15.3.7.3: the data received so far can not be combined with
            // another response without a strong validator
            finish(QXmppError { u"The download has been interrupted and can not be continued"_s, HttpDownloadRestartRequired() });
        } else if (isConnectionError(doneReply->error()) && retries < MaxRetries) {
            retries++;
            retryLater(QXmppError::fromNetworkReply(*doneReply));
        } else {
            finish(httpReplyError(*doneReply));
        }
    }

    // Whether the download still waits for the retry of the given attempt.
    bool isWaitingFor(int waitedAttempt) const
    {
        return !finished && !reply && attempt == waitedAttempt;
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
                if (auto self = weakThis.lock(); self && self->isWaitingFor(attempt)) {
                    self->finish(std::move(lastError));
                }
            });
            return;
        }
        QTimer::singleShot(retryDelay * (1 << (retries - 1)), netManager, [weakThis, attempt = attempt] {
            if (auto self = weakThis.lock(); self && self->isWaitingFor(attempt)) {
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

QNetworkAccessManager *QXmppHttpFileSharingProvider::networkAccessManager() const
{
    return d->netManager;
}

// Fetches the size of the file at url via a HEAD request.
void QXmppHttpFileSharingProvider::fetchSize(const QUrl &url, std::function<void(std::variant<quint64, QXmppError>)> reportFinished)
{
    // other schemes (e.g. file:, qrc:, data:) must not be accessed
    if (!isHttpUrl(url)) {
        later(d->netManager, [scheme = url.scheme(), reportFinished = std::move(reportFinished)] {
            reportFinished(unsupportedSchemeError(scheme));
        });
        return;
    }

    QNetworkRequest request(url);
    setHttpTransferTimeout(*d->netManager, request, HttpDownloadTimeout);
    prepareAnonymousRequest(request);
    // the size of the file, not of a compressed response
    request.setRawHeader("Accept-Encoding", "identity");
    const bool redirectsChecked = prepareRedirects(*d->netManager, request);
    auto *reply = d->netManager->head(request);
    abortOnNetworkChange(reply);
    auto redirectError = std::make_shared<std::optional<QXmppError>>();
    if (redirectsChecked) {
        checkRedirects(*d->netManager, reply, std::nullopt, [reply, redirectError](QXmppError &&error) {
            *redirectError = std::move(error);
            reply->abort();
        });
    }
    QObject::connect(reply, &QNetworkReply::finished, reply, [reply, redirectError, reportFinished = std::move(reportFinished)] {
        reply->deleteLater();
        if (*redirectError) {
            reportFinished(std::move(**redirectError));
            return;
        }
        if (reply->error() != QNetworkReply::NoError) {
            reportFinished(httpReplyError(*reply));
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
    const auto *httpSource = std::any_cast<QXmppHttpFileSource>(&source);
    if (!httpSource) {
        qFatal("QXmppHttpFileSharingProvider::downloadFile can only handle QXmppHttpFileSource.");
    }

    auto state = std::make_shared<HttpDownload>();
    state->netManager = d->netManager;
    state->url = httpSource->url();
    state->output = std::move(target);
    state->reportProgress = std::move(reportProgress);
    state->reportFinished = std::move(reportFinished);

    // The URL comes from the sender, other schemes (e.g. file:, qrc:, data:) must not be
    // accessed.
    if (!isHttpUrl(state->url)) {
        later(d->netManager, [state, scheme = state->url.scheme()]() mutable {
            if (!state->finished) {
                if (state->cancelled) {
                    state->finish(Cancelled());
                } else {
                    state->finish(unsupportedSchemeError(scheme));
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

        // the connection to the upload would otherwise keep the state alive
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
