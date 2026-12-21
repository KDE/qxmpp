// SPDX-FileCopyrightText: 2012 Jeremy Lainé <jeremy.laine@m4x.org>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppBookmarkManager.h"

#include "QXmppAccountMigrationManager.h"
#include "QXmppBookmarkSet.h"
#include "QXmppClient.h"
#include "QXmppConstants_p.h"
#include "QXmppIq.h"
#include "QXmppIqStanza.h"
#include "QXmppJid_p.h"
#include "QXmppPep_p.h"
#include "QXmppStanzaHandling_p.h"
#include "QXmppTask.h"
#include "QXmppUtils.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "Async.h"
#include "StringLiterals.h"
#include "XmlWriter.h"

#include <QDomDocument>
#include <QDomElement>

using namespace QXmpp;
using namespace QXmpp::Private;

// The QXmppPrivateStorageIq class represents an XML private storage IQ
// as defined by XEP-0049: Private XML Storage.
//
// FIXME: currently, we only handle bookmarks

class QXmppPrivateStorageIq : public QXmppIq
{
public:
    QXmppBookmarkSet bookmarks() const;
    void setBookmarks(const QXmppBookmarkSet &bookmark);

    static constexpr std::tuple PayloadXmlTag = { u"query", ns_private };

protected:
    void parseElementFromChild(const QDomElement &element) override;
    void toXmlElementFromChild(QXmlStreamWriter *writer) const override;

private:
    QXmppBookmarkSet m_bookmarks;
};

QXmppBookmarkSet QXmppPrivateStorageIq::bookmarks() const
{
    return m_bookmarks;
}

void QXmppPrivateStorageIq::setBookmarks(const QXmppBookmarkSet &bookmarks)
{
    m_bookmarks = bookmarks;
}

void QXmppPrivateStorageIq::parseElementFromChild(const QDomElement &element)
{
    const QDomElement queryElement = firstChildElement(element, u"query");
    m_bookmarks.parse(queryElement.firstChildElement());
}

void QXmppPrivateStorageIq::toXmlElementFromChild(QXmlStreamWriter *writer) const
{
    XmlWriter(writer).write(Element { { u"query", ns_private }, m_bookmarks });
}

namespace QXmpp::Private {

// Private XML storage (XEP-0049) with elements of any namespace. Used as IQ payload and for the
// account migration, stored as <query xmlns='jabber:iq:private'/> (XEP-0227, section 4.6).
// The elements are kept as DOM elements to preserve namespaced attributes and mixed content.
struct PrivateStorage {
    std::vector<QDomElement> elements;

    static constexpr std::tuple XmlTag = { u"query", ns_private };
    static std::optional<PrivateStorage> fromDom(const QDomElement &el)
    {
        return PrivateStorage {
            transform<std::vector<QDomElement>>(iterChildElements(el), copyDomElement),
        };
    }
    void toXml(XmlWriter &w) const
    {
        w.write(Element {
            XmlTag,
            [&] {
                for (const auto &element : elements) {
                    writeDomElement(w.writer(), element);
                }
            },
        });
    }
};

static Result<PrivateStorage> parsePrivateStorage(const QDomElement &el)
{
    if (el.tagName() != u"query" || el.namespaceURI() != ns_private) {
        return QXmppError { u"Invalid element."_s, {} };
    }
    return *PrivateStorage::fromDom(el);
}

static void serializePrivateStorage(const PrivateStorage &data, QXmlStreamWriter &writer)
{
    if (!data.elements.empty()) {
        XmlWriter(&writer).write(data);
    }
}

// An empty element is the same as no element. Setting it could remove the XEP-0402 bookmarks on
// servers synchronizing them with the private XML storage.
static bool isEmpty(const QDomElement &element)
{
    return !element.hasChildNodes();
}

// Whether the server does not support the private XML storage.
static bool isUnsupported(const QXmppError &error)
{
    using Condition = QXmppStanza::Error::Condition;
    if (auto stanzaError = error.value<QXmppStanza::Error>()) {
        return stanzaError->condition() == Condition::FeatureNotImplemented ||
            stanzaError->condition() == Condition::ServiceUnavailable;
    }
    return false;
}

// Errors do not make the export fail, like the ones of the other data.
static QXmppTask<Result<PrivateStorage>> exportBookmarks(QXmppClient *client, AccountMigration::ExportContext context)
{
    auto result = co_await client->sendIq(Iq::Get<PrivateStorage> {
        .payload = PrivateStorage { { QDomDocument().createElementNS(ns_bookmarks.toString(), u"storage"_s) } },
    });
    if (hasError(result)) {
        auto error = getError(std::move(result));
        if (!isUnsupported(error)) {
            error.description = u"Could not export the bookmarks of the private XML storage: "_s + error.description;
            context.reportError(std::move(error));
        }
        co_return PrivateStorage();
    }
    auto storage = getValue(std::move(result));
    std::erase_if(storage.elements, [](const auto &element) {
        return element.tagName() != u"storage" || element.namespaceURI() != ns_bookmarks || isEmpty(element);
    });
    co_return storage;
}

// Errors do not make the import fail, like the ones of the other data.
static QXmppTask<Result<>> importPrivateStorageElement(QXmppClient *client, AccountMigration::ImportContext context, QDomElement element)
{
    auto result = co_await client->sendIq(Iq::Set<PrivateStorage> { .payload = PrivateStorage { { element } } });
    if (hasError(result)) {
        auto error = getError(std::move(result));
        error.description = u"Could not import the private XML storage of '%1': %2"_s.arg(element.namespaceURI(), error.description);
        context.reportError(std::move(error));
    }
    co_return Success();
}

static void importPrivateStorage(QXmppClient *client, AccountMigration::ImportContext &context)
{
    const auto data = context.data().extension<PrivateStorage>();
    if (!data) {
        return;
    }
    // The PEP bookmarks (XEP-0402) replace the legacy bookmarks. Servers synchronizing both may
    // replace the PEP bookmarks by the ones from the private XML storage (XEP-0402, section 5.3).
    const auto skipBookmarks = Pep::hasExportedItems(context.data(), ns_bookmarks2);

    // One request per element, a request may only contain elements of one namespace.
    for (const auto &element : data->elements) {
        if (skipBookmarks && element.namespaceURI() == ns_bookmarks) {
            continue;
        }
        if (!isEmpty(element)) {
            context.addTask(importPrivateStorageElement(client, context, element));
        }
    }
}

}  // namespace QXmpp::Private

class QXmppBookmarkManagerPrivate
{
public:
    QXmppBookmarkSet bookmarks;
    QXmppBookmarkSet pendingBookmarks;
    QString pendingId;
    QString pendingRequestId;
    bool bookmarksReceived;
};

/*! Constructs a new bookmark manager. */
QXmppBookmarkManager::QXmppBookmarkManager()
    : d(new QXmppBookmarkManagerPrivate)
{
    hooks().add<Connection::StanzaReceived>(Private::unencryptedStanzaHandler(this, &QXmppBookmarkManager::handleIncomingStanza));
    hooks().add<Connection::SessionStarted>(this, &QXmppBookmarkManager::requestBookmarks);
    hooks().add<Connection::SessionEnded>(this, &QXmppBookmarkManager::resetBookmarks);
    d->bookmarksReceived = false;

    // data import/export
    hooks().add<AccountMigration::Import>([this](AccountMigration::ImportContext &context) {
        importPrivateStorage(client(), context);
    });
    hooks().add<AccountMigration::Export>([this](AccountMigration::ExportContext &context) {
        context.addTask(exportBookmarks(client(), context));
    });

    QXmppExportData::registerExtension<PrivateStorage, parsePrivateStorage, serializePrivateStorage>(u"query", ns_private);
    QXmppExportData::registerExtension<PrivateStorage, parsePrivateStorage, serializePrivateStorage>(QXmppExportData::Format::Xep0227, u"query", ns_private);
}

QXmppBookmarkManager::~QXmppBookmarkManager() = default;

/*!
    Returns true if the bookmarks have been received from the server,
    false otherwise.
*/
bool QXmppBookmarkManager::areBookmarksReceived() const
{
    return d->bookmarksReceived;
}

/*!
    Returns the bookmarks stored on the server.

    Before calling this method, check that the bookmarks
    have indeed been received by calling areBookmarksReceived().
*/
QXmppBookmarkSet QXmppBookmarkManager::bookmarks() const
{
    return d->bookmarks;
}

/*! Stores the \a bookmarks on the server and returns true on success. */
bool QXmppBookmarkManager::setBookmarks(const QXmppBookmarkSet &bookmarks)
{
    QXmppPrivateStorageIq iq;
    iq.setType(QXmppIq::Set);
    iq.setBookmarks(bookmarks);

    if (!client()->sendLegacy(iq)) {
        return false;
    }

    d->pendingBookmarks = bookmarks;
    d->pendingId = iq.id();
    return true;
}

bool QXmppBookmarkManager::handleIncomingStanza(const QDomElement &stanza)
{
    if (stanza.tagName() == u"iq") {
        const auto type = stanza.attribute(u"type"_s);
        if (type != u"result" && type != u"error") {
            return false;
        }
        // Only responses to the own requests are used. The private XML storage belongs to the own
        // account, so other senders could only respond with the IDs of the requests.
        const auto id = stanza.attribute(u"id"_s);
        const auto from = stanza.attribute(u"from"_s);
        if (id.isEmpty() || (id != d->pendingRequestId && id != d->pendingId) ||
            (!from.isEmpty() && !jidsEqual(from, client()->configuration().jidBare()))) {
            return false;
        }

        if (id == d->pendingRequestId) {
            QXmppPrivateStorageIq iq;
            iq.parse(stanza);

            if (iq.type() == QXmppIq::Result) {
                d->bookmarks = iq.bookmarks();
                d->bookmarksReceived = true;
                Q_EMIT bookmarksReceived(d->bookmarks);
            }
            d->pendingRequestId.clear();
            return true;
        } else {
            QXmppIq iq;
            iq.parse(stanza);
            if (iq.type() == QXmppIq::Result) {
                d->bookmarks = d->pendingBookmarks;
                Q_EMIT bookmarksReceived(d->bookmarks);
            }
            d->pendingId = QString();
            return true;
        }
    }
    return false;
}

void QXmppBookmarkManager::requestBookmarks()
{
    QXmppPrivateStorageIq iq;
    iq.setType(QXmppIq::Get);
    d->pendingRequestId = iq.id();
    client()->send(std::move(iq));
}

void QXmppBookmarkManager::resetBookmarks()
{
    d->bookmarks = QXmppBookmarkSet();
    d->bookmarksReceived = false;
    d->pendingRequestId.clear();
    d->pendingId.clear();
}
