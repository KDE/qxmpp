// SPDX-FileCopyrightText: 2012 Jeremy Lainé <jeremy.laine@m4x.org>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppBookmarkManager.h"

#include "QXmppBookmarkSet.h"
#include "QXmppClient.h"
#include "QXmppConstants_p.h"
#include "QXmppIq.h"
#include "QXmppJid_p.h"
#include "QXmppStanzaHandling_p.h"
#include "QXmppTask.h"
#include "QXmppUtils.h"
#include "QXmppUtils_p.h"

#include "StringLiterals.h"
#include "XmlWriter.h"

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
            (!from.isEmpty() && !jidsEqual(from, client()->configuration().accountJid().toString()))) {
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
