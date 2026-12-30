// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppHttpTransfers_p.h"
#include "QXmppLocalNetwork_p.h"

#include "StringLiterals.h"

#include <algorithm>
#include <array>
#include <memory>
#include <utility>

#include <QHostInfo>
#include <QNetworkAccessManager>
#include <QNetworkInterface>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QUrl>

namespace QXmpp::Private {

static std::function<QList<QHostAddress>(const QString &)> hostLookup;

void setHostLookup(std::function<QList<QHostAddress>(const QString &)> lookup)
{
    hostLookup = std::move(lookup);
}

// Returns the IPv4 address contained in an IPv6 address if it is mapped or translated (NAT64).
static QHostAddress embeddedIpv4Address(const QHostAddress &address)
{
    static const auto nat64Prefix = QHostAddress::parseSubnet(u"64:ff9b::/96"_s);

    if (address.protocol() != QAbstractSocket::IPv6Protocol) {
        return address;
    }
    bool isMapped = false;
    if (const auto ipv4Address = address.toIPv4Address(&isMapped); isMapped) {
        return QHostAddress(ipv4Address);
    }
    if (address.isInSubnet(nat64Prefix)) {
        const auto bytes = address.toIPv6Address();
        return QHostAddress(quint32(bytes[12]) << 24 | quint32(bytes[13]) << 16 | quint32(bytes[14]) << 8 | quint32(bytes[15]));
    }
    return address;
}

bool isLocalAddress(const QHostAddress &originalAddress)
{
    static const std::array localSubnets = {
        // this network, usually connects to this device
        QHostAddress::parseSubnet(u"0.0.0.0/8"_s),
        QHostAddress::parseSubnet(u"::/128"_s),
        // private networks (RFC 1918, RFC 4193) and the deprecated site-local addresses
        QHostAddress::parseSubnet(u"10.0.0.0/8"_s),
        QHostAddress::parseSubnet(u"172.16.0.0/12"_s),
        QHostAddress::parseSubnet(u"192.168.0.0/16"_s),
        QHostAddress::parseSubnet(u"fc00::/7"_s),
        QHostAddress::parseSubnet(u"fec0::/10"_s),
        // shared by the customers of a provider (RFC 6598), also used by some VPNs
        QHostAddress::parseSubnet(u"100.64.0.0/10"_s),
    };

    const auto address = embeddedIpv4Address(originalAddress);
    if (address.isLoopback() || address.isLinkLocal() || address.isMulticast() || address.isBroadcast() ||
        std::ranges::any_of(localSubnets, [&](const auto &subnet) { return address.isInSubnet(subnet); })) {
        return true;
    }

    // Devices within the local network can have public addresses, that is usual with IPv6.
    const auto interfaces = QNetworkInterface::allInterfaces();
    return std::ranges::any_of(interfaces, [&](const QNetworkInterface &networkInterface) {
        const auto entries = networkInterface.addressEntries();
        return std::ranges::any_of(entries, [&](const QNetworkAddressEntry &entry) {
            return entry.prefixLength() > 0 && address.isInSubnet(entry.ip(), entry.prefixLength());
        });
    });
}

static bool usesProxy(const QNetworkAccessManager *manager, const QUrl &url)
{
    const QNetworkProxyQuery query(url);
    QNetworkProxy proxy(QNetworkProxy::DefaultProxy);
    if (manager) {
        proxy = manager->proxyFactory() ? manager->proxyFactory()->queryProxy(query).value(0) : manager->proxy();
    }
    return isProxy(effectiveProxy(proxy, query));
}

void locateHost(const QNetworkAccessManager *manager, const QUrl &url, QObject *context, std::function<void(HostLocation)> handler)
{
    const auto host = url.host();
    if (const QHostAddress address(host); !address.isNull()) {
        handler(isLocalAddress(address) ? HostLocation::LocalNetwork : HostLocation::Internet);
        return;
    }
    if (usesProxy(manager, url)) {
        handler(HostLocation::Internet);
        return;
    }

    auto handleAddresses = [handler = std::move(handler)](const QList<QHostAddress> &addresses) {
        if (addresses.isEmpty()) {
            handler(HostLocation::Unknown);
        } else {
            // any of them may be used for the request
            handler(std::ranges::any_of(addresses, isLocalAddress) ? HostLocation::LocalNetwork : HostLocation::Internet);
        }
    };
    if (hostLookup) {
        handleAddresses(hostLookup(host));
        return;
    }
    QHostInfo::lookupHost(host, context, [handleAddresses = std::move(handleAddresses)](const QHostInfo &info) {
        handleAddresses(info.addresses());
    });
}

bool prepareRedirects(const QNetworkAccessManager &manager, QNetworkRequest &request)
{
    // no redirections are followed
    if (manager.redirectPolicy() == QNetworkRequest::ManualRedirectPolicy) {
        return false;
    }
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::UserVerifiedRedirectPolicy);
    return true;
}

static bool isSameOrigin(const QUrl &a, const QUrl &b)
{
    return a.scheme() == b.scheme() && a.host() == b.host() && a.port() == b.port();
}

void checkRedirects(const QNetworkAccessManager &manager, QNetworkReply *reply, std::optional<HostLocation> location, std::function<void(QXmppError &&)> reject)
{
    struct State {
        QUrl url;
        // location of the host of url, it is not resolved again, since it could have changed
        std::optional<HostLocation> location;
    };
    auto state = std::make_shared<State>(State { reply->request().url(), location });
    QObject::connect(reply, &QNetworkReply::redirected, reply, [manager = &manager, reply, state, reject = std::move(reject)](const QUrl &url) {
        const auto previousUrl = std::exchange(state->url, url);
        // as with QNetworkRequest::NoLessSafeRedirectPolicy
        if (isHttpsUrl(previousUrl) && !isHttpsUrl(url)) {
            reject({ u"The server redirected to an insecure URL"_s, QNetworkReply::InsecureRedirectError });
            return;
        }
        if (manager->redirectPolicy() == QNetworkRequest::SameOriginRedirectPolicy && !isSameOrigin(previousUrl, url)) {
            reject({ u"The server redirected to another origin"_s, QNetworkReply::InsecureRedirectError });
            return;
        }
        auto checkTarget = [manager, reply, url, state, reject](HostLocation previousLocation) {
            locateHost(manager, url, reply, [reply, state, previousLocation, reject](HostLocation location) {
                state->location = location;
                switch (location) {
                case HostLocation::Internet:
                    Q_EMIT reply->redirectAllowed();
                    break;
                case HostLocation::Unknown:
                    reject({ u"The host the server redirected to could not be found"_s, QNetworkReply::HostNotFoundError });
                    break;
                case HostLocation::LocalNetwork:
                    if (previousLocation == HostLocation::LocalNetwork) {
                        Q_EMIT reply->redirectAllowed();
                    } else {
                        reject({ u"The server redirected to a device within the local network"_s, QNetworkReply::ContentAccessDenied });
                    }
                    break;
                }
            });
        };
        if (state->location) {
            checkTarget(*state->location);
        } else {
            // The host of the request has just been resolved for sending it, so the cached
            // addresses are used.
            locateHost(manager, previousUrl, reply, std::move(checkTarget));
        }
    });
}

}  // namespace QXmpp::Private
