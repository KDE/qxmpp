// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPHTTPTRANSFERS_P_H
#define QXMPPHTTPTRANSFERS_P_H

#include "QXmppError.h"
#include "QXmppGlobal.h"

#include <chrono>
#include <functional>
#include <variant>

#include <QNetworkAccessManager>
#include <QNetworkInformation>
#include <QNetworkReply>
#include <QNetworkRequest>

//
//  W A R N I N G
//  -------------
//
// This file is not part of the QXmpp API.
//
// This header file may change from version to version without notice,
// or even be removed.
//
// We mean it.
//

namespace QXmpp::Private {

// Error of an interrupted download that can not be continued, since the server did not send a
// strong validator for the file (RFC 9110, section 13.1.5). The download can be started again
// with an empty output.
struct HttpDownloadRestartRequired { };

// Sets the first delay before continuing an interrupted download, for tests.
QXMPP_PRIVATE_EXPORT void setHttpRetryDelay(std::chrono::milliseconds delay);

// Transfers of files without any progress for this time are aborted, e.g. if the connection is
// broken without being closed. They fail with an error, so they can be started again.
//
// Downloads receive data continuously on working connections. The progress of uploads is only
// reported once the data is written into the socket's send buffer. Its size is adjusted by the
// system and draining it can take long on slow connections. Uploads are therefore only aborted
// after a long time. Broken connections are mostly detected earlier by network changes or by
// losing the connection to the XMPP server.
constexpr std::chrono::milliseconds HttpDownloadTimeout = std::chrono::seconds(20);
constexpr std::chrono::milliseconds HttpUploadTimeout = std::chrono::minutes(5);

// Sets the timeout of a transfer, unless the application has set one for all transfers of the
// network access manager.
inline void setHttpTransferTimeout(const QNetworkAccessManager &manager, QNetworkRequest &request, std::chrono::milliseconds timeout)
{
#if QT_VERSION >= QT_VERSION_CHECK(6, 7, 0)
    if (manager.transferTimeoutAsDuration() == std::chrono::milliseconds::zero()) {
        request.setTransferTimeout(timeout);
    }
#else
    if (manager.transferTimeout() == 0) {
        request.setTransferTimeout(int(timeout.count()));
    }
#endif
}

// Requests to servers chosen by the senders of files do not contain anything that allows them to
// recognize the user, also with another IP address or account:
// - no cookies; the cookies of an upload slot (XEP-0363) are set as a header, which would be
//   replaced by those of the network access manager
// - no cache of the network access manager, which would store the files and send their validators
//   (If-None-Match, If-Modified-Since) to the server
// - no credentials the user entered for the server before
// - no languages of the user (Accept-Language)
inline void prepareAnonymousRequest(QNetworkRequest &request)
{
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
    request.setAttribute(QNetworkRequest::CacheSaveControlAttribute, false);
    request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
    request.setRawHeader("Accept-Language", "*");
}

// The error of a response with an HTTP status that is not successful. Unlike the errors of
// QNetworkReply, it tells that 408 (Request Timeout) and 429 (Too Many Requests) are temporary.
inline QNetworkReply::NetworkError httpStatusError(int status)
{
    switch (status) {
    case 401:
        return QNetworkReply::AuthenticationRequiredError;
    case 403:
        return QNetworkReply::ContentAccessDenied;
    case 404:
        return QNetworkReply::ContentNotFoundError;
    case 408:
        return QNetworkReply::TimeoutError;
    case 410:
        return QNetworkReply::ContentGoneError;
    case 429:
    case 503:
        return QNetworkReply::ServiceUnavailableError;
    case 500:
        return QNetworkReply::InternalServerError;
    default:
        break;
    }
    if (status >= 500) {
        return QNetworkReply::UnknownServerError;
    }
    return status >= 400 ? QNetworkReply::UnknownContentError : QNetworkReply::ProtocolFailure;
}

// The HTTP status of the response, 0 if there is none.
inline int httpStatus(const QNetworkReply &reply)
{
    return reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
}

// QUrl stores schemes in lower case.
inline bool isHttpsUrl(const QUrl &url)
{
    return url.scheme() == u"https";
}

inline bool isHttpUrl(const QUrl &url)
{
    return isHttpsUrl(url) || url.scheme() == u"http";
}

// Whether the connection has failed, e.g. it has been closed, has timed out or has been aborted
// because the network has changed, so the transfer can be continued or started again.
inline bool isConnectionError(QNetworkReply::NetworkError error)
{
    return error != QNetworkReply::NoError && error < QNetworkReply::ContentAccessDenied;
}

// The error of a response that is neither the expected one nor an error of QNetworkReply, or
// that is an error with an unexpected body.
inline QXmppError unexpectedStatusError(int status, QNetworkReply::NetworkError error)
{
    return { QStringLiteral("The server sent an unexpected response (HTTP status %1)").arg(status), error };
}

// The error of a failed reply.
inline QXmppError httpReplyError(const QNetworkReply &reply)
{
    const auto status = httpStatus(reply);
    if (status == 408 || status == 429) {
        return { reply.errorString(), httpStatusError(status) };
    }
    return QXmppError::fromNetworkReply(reply);
}

// Aborts the transfer if the network changes (e.g. from Wi-Fi to mobile data) or is lost, since
// its connection would then only fail after a timeout. The QNetworkInformation backend must have
// been loaded, e.g. by QXmppNetworkMonitor.
inline void abortOnNetworkChange(QNetworkReply *reply)
{
    auto *networkInformation = QNetworkInformation::instance();
    if (!networkInformation) {
        return;
    }
    if (networkInformation->supports(QNetworkInformation::Feature::TransportMedium)) {
        QObject::connect(networkInformation, &QNetworkInformation::transportMediumChanged, reply, &QNetworkReply::abort);
    }
    if (networkInformation->supports(QNetworkInformation::Feature::Reachability)) {
        QObject::connect(networkInformation, &QNetworkInformation::reachabilityChanged, reply, [reply](QNetworkInformation::Reachability reachability) {
            if (reachability == QNetworkInformation::Reachability::Disconnected) {
                reply->abort();
            }
        });
    }
}

// Fetches the size of the file at url via a HEAD request.
void fetchHttpSize(QNetworkAccessManager &manager, const QUrl &url, std::function<void(std::variant<quint64, QXmppError>)> reportFinished);

}  // namespace QXmpp::Private

#endif  // QXMPPHTTPTRANSFERS_P_H
