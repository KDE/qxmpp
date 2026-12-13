// SPDX-FileCopyrightText: 2010 Manjeet Dahiya <manjeetdahiya@gmail.com>
// SPDX-FileCopyrightText: 2021 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPDISCOVERYMANAGER_H
#define QXMPPDISCOVERYMANAGER_H

#include "QXmppClientExtension.h"
#include "QXmppDiscoveryIq.h"
#include "QXmppNamespaces.h"
#include "QXmppTask.h"

#include <functional>
#include <memory>
#include <optional>
#include <variant>

#include <QDateTime>
#include <QProperty>

class QXmppDataForm;
class QXmppDiscoveryIq;
class QXmppDiscoveryManagerPrivate;
class QXmppEntityCapsStorage;
struct QXmppError;

namespace QXmpp::Private {
struct DiscoInfoTracking;
}

namespace QXmpp::Disco {

struct CollectInfo {
    static constexpr QStringView Name = u"org.qxmpp.disco.collect-info";
    using Signature = void(QList<QString> &features, QList<QXmppDiscoIdentity> &identities);
};

}  // namespace QXmpp::Disco

class QXmppDiscoFeatureWatch;

class QXMPP_EXPORT QXmppDiscoInfoWatch
{
public:
    enum class State {
        Unknown,
        Loading,
        Loaded,
        Stale,
        Error,
    };

    QXmppDiscoInfoWatch();

    QBindable<State> state() const;
    QBindable<std::optional<QXmppDiscoInfo>> info() const;
    QBindable<bool> changesTracked() const;

    void refresh();

    QXmppDiscoFeatureWatch watchFeature(const QString &feature) const;
    QXmppDiscoFeatureWatch watchFeatures(const QStringList &features) const;
    QXmppDiscoFeatureWatch watchFeature(QXmpp::Namespace feature) const;
    QXmppDiscoFeatureWatch watchFeatures(const QList<QXmpp::Namespace> &features) const;

private:
    friend class QXmppDiscoveryManager;
    friend class QXmppDiscoveryManagerPrivate;
    friend class QXmppDiscoFeatureWatch;
    struct Data;
    explicit QXmppDiscoInfoWatch(std::shared_ptr<Data> d);

    std::shared_ptr<Data> d;
};

class QXMPP_EXPORT QXmppDiscoFeatureWatch
{
public:
    QXmppDiscoFeatureWatch();

    QBindable<bool> supported() const;
    QBindable<std::optional<bool>> knownSupport() const;
    QBindable<QXmppDiscoInfoWatch::State> state() const;

    QXmppTask<bool> resolve() const;

private:
    friend class QXmppDiscoInfoWatch;
    struct Data;
    explicit QXmppDiscoFeatureWatch(std::shared_ptr<Data> d);

    std::shared_ptr<Data> d;
};

class QXMPP_EXPORT QXmppDiscoServicesWatch
{
public:
    QXmppDiscoServicesWatch();

    QBindable<QXmppDiscoInfoWatch::State> state() const;
    QBindable<QList<QXmppDiscoService>> services() const;

    QXmppTask<QList<QXmppDiscoService>> resolve() const;
    void refresh();

#if QXMPP_DEPRECATED_SINCE(1, 18)
    [[deprecated("Use state()")]]
    QBindable<bool> loaded() const;
#endif

private:
    friend class QXmppDiscoveryManager;
    friend class QXmppDiscoveryManagerPrivate;
    struct Data;
    explicit QXmppDiscoServicesWatch(std::shared_ptr<Data> d);

    std::shared_ptr<Data> d;
};

namespace QXmpp::Disco {

template<typename T>
class ServicesWatch
{
public:
    using Converter = std::function<T(const QXmppDiscoService &)>;

    ServicesWatch()
        : d(std::make_shared<Data>())
    {
    }

    ServicesWatch(QXmppDiscoServicesWatch watch, Converter convert)
        : d(std::make_shared<Data>())
    {
        d->watch = std::move(watch);
        d->services.setBinding([watch = d->watch, convert = std::move(convert)] {
            const auto discoServices = watch.services().value();
            QList<T> services;
            services.reserve(discoServices.size());
            for (const auto &service : discoServices) {
                services.append(convert(service));
            }
            return services;
        });
    }

    QBindable<QXmppDiscoInfoWatch::State> state() const { return d->watch.state(); }
    QBindable<QList<T>> services() const { return &d->services; }

    QXmppTask<QList<T>> resolve() const
    {
        // keeps the services discovered until the task has finished
        auto data = d;
        co_await data->watch.resolve();
        co_return data->services.value();
    }

    void refresh() { d->watch.refresh(); }

    QXmppDiscoServicesWatch discoServicesWatch() const { return d->watch; }

private:
    struct Data {
        QXmppDiscoServicesWatch watch;
        QProperty<QList<T>> services;
    };
    std::shared_ptr<Data> d;
};

}  // namespace QXmpp::Disco

/*!
    \inmodule QXmpp
    \inheaderfile QXmppDiscoveryManager.h

    \brief The QXmppDiscoveryManager class makes it possible to discover information
    about XMPP entities as defined by \xep{0030}{Service Discovery}.

    Since QXmpp 1.12 info and items queries are cached per session by default.

    \include hook-usage.qdocinc QXmppDiscoveryManager

    \ingroup qxmpp-managers
*/
class QXMPP_EXPORT QXmppDiscoveryManager : public QXmppClientExtension
{
    Q_OBJECT

public:
    /*!
        Policies for how cached service discovery information is used.

        \value Strict Always ensure the data is up-to-date. Cached data may be used only if it is guaranteed to be current (e.g. via entity capabilities).
        \value Relaxed Cached data may be used even if it is not guaranteed to be current, within the configured limits.
    */
    enum class CachePolicy {
        Strict,
        Relaxed,
    };

    QXmppDiscoveryManager();
    ~QXmppDiscoveryManager() override;

    QXmppTask<QXmpp::Result<QXmppDiscoInfo>> info(const QString &jid, const QString &node = {}, CachePolicy fetchPolicy = CachePolicy::Relaxed);
    QXmppTask<QXmpp::Result<QList<QXmppDiscoItem>>> items(const QString &jid, const QString &node = {}, CachePolicy fetchPolicy = CachePolicy::Relaxed);

    QXmppDiscoServicesWatch watchServices(QXmpp::Disco::Category category, std::optional<QXmpp::Disco::Type> type = {}, const QList<QXmpp::Namespace> &requiredFeatures = {});
    QXmppDiscoServicesWatch watchServices(QString category, std::optional<QString> type = {}, QStringList requiredFeatures = {});

    QXmppDiscoInfoWatch watchInfo(const QString &jid, const QString &node = {});
    QXmppDiscoInfoWatch watchServerInfo();
    QXmppDiscoInfoWatch watchAccountInfo();

    const QList<QXmppDiscoIdentity> &identities() const;
    void setIdentities(const QList<QXmppDiscoIdentity> &identities);

    const QList<QXmppDataForm> &infoForms() const;
    void setInfoForms(const QList<QXmppDataForm> &dataForms);

    QString clientCapabilitiesNode() const;
    void setClientCapabilitiesNode(const QString &);

    std::shared_ptr<QXmppEntityCapsStorage> entityCapsStorage() const;
    void setEntityCapsStorage(std::shared_ptr<QXmppEntityCapsStorage> storage);

    QXmppDiscoInfo buildClientInfo() const;

#if QXMPP_DEPRECATED_SINCE(1, 18)
    [[deprecated("Use watchServices()")]]
    QXmppDiscoServicesWatch discoverServices(QXmpp::Disco::Category category, std::optional<QXmpp::Disco::Type> type = {}, QStringList requiredFeatures = {});
    [[deprecated("Use watchServices()")]]
    QXmppDiscoServicesWatch discoverServices(QString category, std::optional<QString> type = {}, QStringList requiredFeatures = {});
#endif

#if QXMPP_DEPRECATED_SINCE(1, 13)
    /*!
        This signal is emitted when an information response is received.
        \deprecated
    */
    [[deprecated("Use info()")]]
    Q_SIGNAL void infoReceived(const QXmppDiscoveryIq &);

    /*!
        This signal is emitted when an items response is received.
        \deprecated
    */
    [[deprecated("Use items()")]]
    Q_SIGNAL void itemsReceived(const QXmppDiscoveryIq &);
#endif

#if QXMPP_DEPRECATED_SINCE(1, 12)
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    using InfoResult = std::variant<QXmppDiscoveryIq, QXmppError>;
    using ItemsResult = std::variant<QList<QXmppDiscoveryIq::Item>, QXmppError>;
    [[deprecated("Use info()")]]
    QXmppTask<InfoResult> requestDiscoInfo(const QString &jid, const QString &node = {});
    [[deprecated("Use items()")]]
    QXmppTask<ItemsResult> requestDiscoItems(const QString &jid, const QString &node = {});
    QT_WARNING_POP

    [[deprecated("Use buildClientInfo()")]]
    QXmppDiscoveryIq capabilities();

    [[deprecated("Use identities()")]]
    QString clientCategory() const;
    [[deprecated("Use setIdentities()")]]
    void setClientCategory(const QString &);

    [[deprecated("Use identities()")]]
    void setClientName(const QString &);
    [[deprecated("Use setIdentities()")]]
    QString clientApplicationName() const;

    [[deprecated("Use identities()")]]
    QString clientType() const;
    [[deprecated("Use setIdentities()")]]
    void setClientType(const QString &);

    [[deprecated("Use infoForms()")]]
    QXmppDataForm clientInfoForm() const;
    [[deprecated("Use setInfoForms()()")]]
    void setClientInfoForm(const QXmppDataForm &form);

    [[deprecated("Use info()")]]
    QString requestInfo(const QString &jid, const QString &node = QString());
    [[deprecated("Use items()")]]
    QString requestItems(const QString &jid, const QString &node = QString());
#endif

protected:
    void onRegistered(QXmppClient *client);
    void onUnregistered(QXmppClient *client);

private:
    bool handleIncomingStanza(const QDomElement &stanza);
    friend class QXmppDiscoInfoWatch;
    friend class QXmppDiscoveryManagerPrivate;
    friend struct QXmpp::Private::DiscoInfoTracking;
    const std::unique_ptr<QXmppDiscoveryManagerPrivate> d;
};

#endif  // QXMPPDISCOVERYMANAGER_H
