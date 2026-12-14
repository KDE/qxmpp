// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPHTTPTRANSFERS_P_H
#define QXMPPHTTPTRANSFERS_P_H

#include "QXmppGlobal.h"

#include <chrono>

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

// Sets the first delay before continuing an interrupted download, for tests.
QXMPP_PRIVATE_EXPORT void setHttpRetryDelay(std::chrono::milliseconds delay);

// Transfers of files without any progress for this time are aborted, e.g. if the connection is
// broken without being closed. They fail with an error, so they can be started again.
constexpr std::chrono::milliseconds HttpTransferTimeout = std::chrono::seconds(20);

// Sets the timeout of a transfer, unless the application has set one for all transfers of the
// network access manager.
inline void setHttpTransferTimeout(const QNetworkAccessManager &manager, QNetworkRequest &request)
{
#if QT_VERSION >= QT_VERSION_CHECK(6, 7, 0)
    if (manager.transferTimeoutAsDuration() == std::chrono::milliseconds::zero()) {
        request.setTransferTimeout(HttpTransferTimeout);
    }
#else
    if (manager.transferTimeout() == 0) {
        request.setTransferTimeout(int(HttpTransferTimeout.count()));
    }
#endif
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

}  // namespace QXmpp::Private

#endif  // QXMPPHTTPTRANSFERS_P_H
