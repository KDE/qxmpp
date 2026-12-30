// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppPepBookmarkManager.h"

#include "QXmppAsync_p.h"
#include "QXmppClient.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppElement.h"
#include "QXmppPepBookmarkManager_p.h"
#include "QXmppPubSubEvent.h"
#include "QXmppPubSubManager.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "Global.h"
#include "StringLiterals.h"
#include "XmlWriter.h"

using namespace QXmpp;
using namespace QXmpp::Private;

//
// Serialization
//

namespace QXmpp::Private {

struct Bookmarks2Conference {
    bool autojoin = false;
    QString name;
    QString nick;
    QString password;
    // Unknown extensions must be preserved when editing a bookmark (XEP-0402 §3.4).
    QXmppElement extensions;

    bool operator==(const Bookmarks2Conference &other) const
    {
        return autojoin == other.autojoin && name == other.name && nick == other.nick && password == other.password &&
            extensionsXml() == other.extensionsXml();
    }

private:
    QByteArray extensionsXml() const
    {
        QByteArray xml;
        QXmlStreamWriter writer(&xml);
        extensions.toXml(&writer);
        return xml;
    }
};

struct Bookmarks2ConferenceItem : public QXmppPubSubBaseItem {
    Bookmarks2Conference payload;

    void parsePayload(const QDomElement &el) override
    {
        payload.autojoin = parseBoolean(el.attribute(u"autojoin"_s)).value_or(false);
        payload.name = el.attribute(u"name"_s);
        payload.nick = firstChildElement(el, u"nick", ns_bookmarks2).text();
        payload.password = firstChildElement(el, u"password", ns_bookmarks2).text();
        if (const auto extensions = firstChildElement(el, u"extensions", ns_bookmarks2); !extensions.isNull()) {
            payload.extensions = QXmppElement(extensions);
        }
    }
    void serializePayload(QXmlStreamWriter *writer) const override
    {
        XmlWriter(writer).write(Element {
            { u"conference", ns_bookmarks2 },
            OptionalAttribute { u"autojoin", DefaultedBool { payload.autojoin, false } },
            OptionalAttribute { u"name", payload.name },
            OptionalTextElement { u"nick", payload.nick },
            OptionalTextElement { u"password", payload.password },
            payload.extensions,
        });
    }
};

}  // namespace QXmpp::Private

class QXmppMucBookmarkPrivate : public QSharedData
{
public:
    QString jid;
    Bookmarks2Conference payload;
};

QXMPP_PRIVATE_DEFINE_RULE_OF_SIX(QXmppMucBookmark)

/*! Constructs an empty bookmark. */
QXmppMucBookmark::QXmppMucBookmark()
    : d(new QXmppMucBookmarkPrivate)
{
}

/*! Constructs with \a jid, \a name, \a autojoin flag, \a nick, and \a password. */
QXmppMucBookmark::QXmppMucBookmark(const QString &jid, const QString &name, bool autojoin, const QString &nick, const QString &password)
    : d(new QXmppMucBookmarkPrivate { {}, jid, Bookmarks2Conference { autojoin, name, nick, password } })
{
}

QXmppMucBookmark::QXmppMucBookmark(const QString &jid, QXmpp::Private::Bookmarks2Conference conference)
    : d(new QXmppMucBookmarkPrivate { {}, jid, std::move(conference) })
{
}

/*! Returns the (bare) JID of the MUC. */
const QString &QXmppMucBookmark::jid() const { return d->jid; }
/*! Sets the (bare) \a jid of the MUC. */
void QXmppMucBookmark::setJid(const QString &jid) { d->jid = jid; }

/*! Returns the user-defined display name of the MUC. */
const QString &QXmppMucBookmark::name() const { return d->payload.name; }
/*! Sets the user-defined display \a name of the MUC. */
void QXmppMucBookmark::setName(const QString &name) { d->payload.name = name; }

/*! Returns the user's preferred nick for this MUC. */
const QString &QXmppMucBookmark::nick() const { return d->payload.nick; }
/*! Sets the user's preferred \a nick for this MUC. */
void QXmppMucBookmark::setNick(const QString &nick) { d->payload.nick = nick; }

/*! Returns the required password for the MUC. */
const QString &QXmppMucBookmark::password() const { return d->payload.password; }
/*! Sets the required \a password for the MUC. */
void QXmppMucBookmark::setPassword(const QString &password) { d->payload.password = password; }

/*! Returns whether to automatically join this MUC on connection. */
bool QXmppMucBookmark::autojoin() const { return d->payload.autojoin; }
/*! Sets whether to automatically join this MUC on connection to \a autojoin. */
void QXmppMucBookmark::setAutojoin(bool autojoin) { d->payload.autojoin = autojoin; }

//
// Manager
//

using EmptyResult = std::variant<Success, QXmppError>;

static bool hasErrorCondition(const QXmppError &error, QXmppStanza::Error::Condition condition)
{
    const auto stanzaError = error.value<QXmppStanza::Error>();
    return stanzaError && stanzaError->condition() == condition;
}

template<typename Config>
static Config nodeConfig()
{
    Config config;
    config.setPersistItems(true);
    config.setMaxItems(QXmppPubSubNodeConfig::Max());
    config.setSendLastItem(QXmppPubSubNodeConfig::SendLastItemType::Never);
    config.setAccessModel(QXmppPubSubNodeConfig::AccessModel::Allowlist);
    return config;
}

/*!
    \struct QXmppPepBookmarkManager::BookmarkChange
    \inmodule QXmpp
    \inheaderfile QXmppPepBookmarkManager.h

    Change of an existing bookmark as reported by bookmarksChanged().
*/

/*!
    \variable QXmppPepBookmarkManager::BookmarkChange::oldBookmark

    Bookmark before the change.
*/

/*!
    \variable QXmppPepBookmarkManager::BookmarkChange::newBookmark

    Bookmark after the change.
*/

/*!
    \fn QXmppPepBookmarkManager::bookmarksReset()

    Emitted when the total set of bookmarks is replaced, i.e. when the bookmarks have been
    fetched after connecting, when fetching them failed and when the bookmarks node has been
    purged or deleted.

    bookmarks() may be \c std::nullopt when this is emitted (the bookmarks could not be
    fetched). It must be checked before dereferencing it.
*/

/*!
    \fn QXmppPepBookmarkManager::bookmarksAdded(const QList<QXmppMucBookmark> &newBookmarks)

    Emitted with the \a newBookmarks that have been added, by this or another client.
*/

/*!
    \fn QXmppPepBookmarkManager::bookmarksChanged(const QList<QXmppPepBookmarkManager::BookmarkChange> &bookmarkUpdates)

    Emitted with the \a bookmarkUpdates describing the bookmarks that have been changed, by this
    or another client.
*/

/*!
    \fn QXmppPepBookmarkManager::bookmarksRemoved(const QList<QString> &removedBookmarkJids)

    Emitted with the \a removedBookmarkJids of the bookmarks that have been retracted, by this or
    another client.
*/

/*! Default constructor. */
QXmppPepBookmarkManager::QXmppPepBookmarkManager()
    : d(std::make_unique<QXmppPepBookmarkManagerPrivate>(this))
{
    hooks().add<PubSub::EventReceived>(ns_bookmarks2, this, &QXmppPepBookmarkManager::handlePubSubEvent);
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << ns_bookmarks2 + u"+notify";
    });
    hooks().add<Connection::SessionStarted>(this, &QXmppPepBookmarkManager::onSessionStarted);
}

QXmppPepBookmarkManager::~QXmppPepBookmarkManager() = default;

/*!
    Returns the currently cached list of bookmarks.

    Returns \c std::nullopt if the bookmarks are unknown, i.e. they have not been fetched yet or
    the last fetch failed. This is different from an empty list, which means that there are no
    bookmarks on the server. After a failed fetch, the bookmarks are fetched again as soon as one
    of them is changed.

    A failed fetch also discards previously fetched bookmarks, so this can switch back to
    \c std::nullopt on a later connection. Connect to bookmarksReset() to be notified whenever
    the fetch completes, successfully or not.
*/
const std::optional<QList<QXmppMucBookmark>> &QXmppPepBookmarkManager::bookmarks() const { return d->bookmarks; }

/*!
    Publishes or updates a \a bookmark via \xep{0402}{PEP Native Bookmarks}.

    If a bookmark for the same JID already exists it is replaced. The change is
    propagated to all connected clients via PubSub event notification and triggers
    bookmarksAdded() or bookmarksChanged() on this manager.

    Extensions of the existing bookmark that are set by other clients are kept, the bookmark is
    requested for that if the bookmarks are unknown. If the bookmarks
    node is configured differently than needed, e.g. so that others can access it, it is
    reconfigured.

    The JID of \a bookmark must not be empty.
*/
QXmppTask<Result<>> QXmppPepBookmarkManager::setBookmark(QXmppMucBookmark &&bookmark)
{
    return d->setBookmark(std::move(bookmark));
}

/*!
    Retracts the bookmark for the room at \a jid via \xep{0402}{PEP Native Bookmarks}.

    Does nothing if no bookmark for \a jid exists. The retraction is propagated to all connected
    clients, which will trigger bookmarksRemoved() on this manager.
*/
QXmppTask<Result<>> QXmppPepBookmarkManager::removeBookmark(const QString &jid)
{
    return d->removeBookmark(jid);
}

HookResult QXmppPepBookmarkManager::handlePubSubEvent(const QDomElement &element, const QXmpp::Jid &pubSubService, const QString &nodeName)
{
    using enum HookResult;

    if (pubSubService == client()->configuration().jidBare() && nodeName == ns_bookmarks2) {
        QXmppPubSubEvent<Bookmarks2ConferenceItem> event;
        event.parse(element);

        using enum QXmppPubSubEventBase::EventType;
        switch (event.eventType()) {
        case Purge:
        case Delete:
            d->setBookmarks({});
            break;
        case Items:
            d->storeBookmarks(transform<QList<QXmppMucBookmark>>(event.items(), [](const auto &item) {
                return QXmppMucBookmark { item.id(), item.payload };
            }));
            break;
        case Retract:
            d->eraseBookmarks(event.retractIds());
            break;
        case Configuration:
        case Subscription:
            break;
        }
        return Stop;
    }
    return Continue;
}

void QXmppPepBookmarkManager::onSessionStarted()
{
    d->fetchBookmarks();
}

//
// Manager private
//

QXmppTask<void> QXmppPepBookmarkManagerPrivate::fetchBookmarks()
{
    // requests of former sessions are ignored
    const auto id = ++fetchId;
    fetching = true;
    auto result = co_await pubsub()->requestItems<Bookmarks2ConferenceItem>({}, ns_bookmarks2.toString()).withContext(q);
    if (id != fetchId) {
        co_return;
    }
    fetching = false;

    if (hasError(result)) {
        const auto &error = getError(result);
        // The node does not exist before the first bookmark is stored (XEP-0060 §6.5.9.11).
        if (hasErrorCondition(error, QXmppStanza::Error::ItemNotFound)) {
            setBookmarks({});
        } else {
            q->warning(u"Could not fetch bookmarks: " + error.description);
            resetBookmarks();
        }
        co_return;
    }
    setBookmarks(getValue(std::move(result)).items);
}

QXmppTask<EmptyResult> QXmppPepBookmarkManagerPrivate::setBookmark(QXmppMucBookmark bookmark)
{
    const auto node = ns_bookmarks2.toString();
    if (auto &extensions = bookmark.d->payload.extensions; extensions.isNull()) {
        if (bookmarks) {
            if (auto it = std::ranges::find(*bookmarks, bookmark.jid(), &QXmppMucBookmark::jid); it != bookmarks->end()) {
                extensions = it->d->payload.extensions;
            }
        } else {
            // must not be overwritten if they are unknown (XEP-0402 §3.4)
            auto existing = co_await pubsub()->requestItems<Bookmarks2ConferenceItem>({}, node, { bookmark.jid() }).withContext(q);
            if (!hasError(existing)) {
                if (const auto &items = getValue(existing).items; !items.isEmpty()) {
                    extensions = items.constFirst().payload.extensions;
                }
            } else if (!hasErrorCondition(getError(existing), QXmppStanza::Error::ItemNotFound)) {
                co_return getError(std::move(existing));
            }
        }
    }

    const auto options = nodeConfig<QXmppPubSubPublishOptions>();
    auto item = Bookmarks2ConferenceItem();
    item.setId(bookmark.jid());
    item.payload = bookmark.d->payload;

    auto result = co_await pubsub()->publishItem({}, node, item, options).withContext(q);
    // The node exists with another configuration (<precondition-not-met/>, XEP-0060 §7.1.5).
    if (hasError(result) && hasErrorCondition(getError(result), QXmppStanza::Error::Conflict)) {
        auto configResult = co_await pubsub()->configureOwnPepNode(node, nodeConfig<QXmppPubSubNodeConfig>()).withContext(q);
        if (hasError(configResult)) {
            co_return getError(std::move(configResult));
        }
        result = co_await pubsub()->publishItem({}, node, item, options).withContext(q);
    }
    if (hasError(result)) {
        co_return getError(std::move(result));
    }
    storeBookmarks({ std::move(bookmark) });
    co_return Success();
}

QXmppTask<EmptyResult> QXmppPepBookmarkManagerPrivate::removeBookmark(const QString &jid)
{
    return chain<EmptyResult>(pubsub()->retractOwnPepItem(ns_bookmarks2.toString(), jid, true), q, [this, jid](auto &&result) -> EmptyResult {
        if (hasError(result)) {
            return getError(std::move(result));
        }
        eraseBookmarks({ jid });
        return Success();
    });
}

QXmppPubSubManager *QXmppPepBookmarkManagerPrivate::pubsub()
{
    if (!q->client()) {
        qFatal("PepBookmarkManager: Not registered.");
    }
    if (auto manager = q->client()->findExtension<QXmppPubSubManager>()) {
        return manager;
    }
    qFatal("PepBookmarkManager: Missing required PubSubManager.");
    return nullptr;
}

void QXmppPepBookmarkManagerPrivate::setBookmarks(QList<Bookmarks2ConferenceItem> &&items)
{
    bookmarks = transform<QList<QXmppMucBookmark>>(items, [](auto &&item) {
        return QXmppMucBookmark { item.id(), std::move(item.payload) };
    });
    Q_EMIT q->bookmarksReset();
}

void QXmppPepBookmarkManagerPrivate::resetBookmarks()
{
    bookmarks.reset();
    Q_EMIT q->bookmarksReset();
}

// The other bookmarks are unknown after a failed fetch, so changes can not be applied.
void QXmppPepBookmarkManagerPrivate::fetchMissingBookmarks()
{
    if (!fetching) {
        fetchBookmarks();
    }
}

// Own changes are applied on the IQ result and again on the event notification, in any order.
// Only the first one reports them, the second one finds the cache already up to date.
void QXmppPepBookmarkManagerPrivate::storeBookmarks(QList<QXmppMucBookmark> &&newBookmarks)
{
    if (!bookmarks) {
        fetchMissingBookmarks();
        return;
    }

    QList<QXmppPepBookmarkManager::BookmarkChange> changes;
    QList<QXmppMucBookmark> addedBookmarks;

    for (auto &newBookmark : newBookmarks) {
        if (auto it = std::ranges::find(*bookmarks, newBookmark.jid(), &QXmppMucBookmark::jid); it != bookmarks->end()) {
            if (it->d->payload == newBookmark.d->payload) {
                continue;
            }
            changes.push_back({ std::move(*it), newBookmark });
            *it = std::move(newBookmark);
        } else {
            addedBookmarks.push_back(newBookmark);
            bookmarks->push_back(std::move(newBookmark));
        }
    }

    if (!changes.isEmpty()) {
        Q_EMIT q->bookmarksChanged(changes);
    }
    if (!addedBookmarks.isEmpty()) {
        Q_EMIT q->bookmarksAdded(addedBookmarks);
    }
}

void QXmppPepBookmarkManagerPrivate::eraseBookmarks(const QList<QString> &jids)
{
    if (!bookmarks) {
        fetchMissingBookmarks();
        return;
    }

    QList<QString> removedJids;
    for (const auto &jid : jids) {
        if (auto it = std::ranges::find(*bookmarks, jid, &QXmppMucBookmark::jid); it != bookmarks->end()) {
            bookmarks->erase(it);
            removedJids.push_back(jid);
        }
    }

    if (!removedJids.isEmpty()) {
        Q_EMIT q->bookmarksRemoved(removedJids);
    }
}
