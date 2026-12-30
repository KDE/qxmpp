// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPLOCALNETWORK_P_H
#define QXMPPLOCALNETWORK_P_H

#include "QXmppError.h"
#include "QXmppGlobal.h"

#include <functional>
#include <optional>

#include <QHostAddress>
#include <QList>
#include <QNetworkProxy>

class QNetworkAccessManager;
class QNetworkReply;
class QNetworkRequest;
class QUrl;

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

enum class HostLocation {
    Internet,
    LocalNetwork,
    // the host name could not be resolved
    Unknown,
};

// Whether requests are sent via the proxy, i.e. it is neither "no proxy" nor "the default".
inline bool isProxy(const QNetworkProxy &proxy)
{
    return proxy.type() != QNetworkProxy::NoProxy && proxy.type() != QNetworkProxy::DefaultProxy;
}

// The proxy used for the query: the given one, or the application-wide or system proxy if the
// given one is the default proxy.
inline QNetworkProxy effectiveProxy(const QNetworkProxy &proxy, const QNetworkProxyQuery &query)
{
    if (proxy.type() == QNetworkProxy::DefaultProxy) {
        return QNetworkProxyFactory::proxyForQuery(query).value(0);
    }
    return proxy;
}

// Returns whether the address belongs to this device or to a device within the local network.
QXMPP_PRIVATE_EXPORT bool isLocalAddress(const QHostAddress &address);

// Resolves the host of a URL to find out whether a request to it stays within the local network. Qt
// caches the addresses for a request sent directly afterwards. Hosts reached via a proxy are resolved
// by the proxy, so they are only local if the URL contains a local address. The proxy is the one of
// manager if it is not null, otherwise the one of the application.
void locateHost(const QNetworkAccessManager *manager, const QUrl &url, QObject *context, std::function<void(HostLocation)> handler);

// Resolves host names via the function instead of the system, for tests. Reset by an empty function.
QXMPP_PRIVATE_EXPORT void setHostLookup(std::function<QList<QHostAddress>(const QString &)> lookup);

// Servers on the internet must not redirect requests into the local network. Otherwise, whoever
// chooses the URL could trigger actions on devices that are not reachable from the internet.
//
// prepareRedirects() must be called before sending the request. If it returns true, checkRedirects()
// must be called for the reply. location is the location of the host of the request if it has been
// resolved before. reject is called for redirections that are not allowed, it must abort the reply.
// Redirections are checked for all policies of the manager except ManualRedirectPolicy, which does
// not follow them.
bool prepareRedirects(const QNetworkAccessManager &manager, QNetworkRequest &request);
void checkRedirects(const QNetworkAccessManager &manager, QNetworkReply *reply, std::optional<HostLocation> location, std::function<void(QXmppError &&)> reject);

}  // namespace QXmpp::Private

#endif  // QXMPPLOCALNETWORK_P_H
