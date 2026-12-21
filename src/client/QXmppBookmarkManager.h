// SPDX-FileCopyrightText: 2012 Jeremy Lainé <jeremy.laine@m4x.org>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPBOOKMARKMANAGER_H
#define QXMPPBOOKMARKMANAGER_H

#include "QXmppClientExtension.h"

#include <QUrl>

class QXmppBookmarkManagerPrivate;
class QXmppBookmarkSet;

/*!
    \inmodule QXmpp
    \inheaderfile QXmppBookmarkManager.h
    \ingroup qxmpp-managers

    \brief The QXmppBookmarkManager class allows you to store and retrieve
    bookmarks as defined by \xep{0048}{Bookmarks}.

    \section1 Account migration

    With QXmppAccountMigrationManager, the bookmarks are exported from the private XML storage as
    defined in \xep{0227}{Portable Import/Export Format for XMPP-IM Servers}. Empty bookmarks are
    not exported, storing them could remove the \xep{0402}{PEP Native Bookmarks} on servers
    synchronizing both. On import, all elements of the private XML storage in the data are
    stored, also the ones of other namespaces, e.g. from exports of servers. If the data contains
    PEP Native Bookmarks, the bookmarks of the private XML storage are not imported, they could
    replace the PEP Native Bookmarks on servers synchronizing both. Errors are reported via
    QXmppAccountMigrationManager::errorOccurred() and do not abort the export or import.

    \include hook-usage.qdocinc QXmppBookmarkManager
*/

class QXMPP_EXPORT QXmppBookmarkManager : public QXmppClientExtension
{
    Q_OBJECT

public:
    QXmppBookmarkManager();
    ~QXmppBookmarkManager() override;

    bool areBookmarksReceived() const;
    QXmppBookmarkSet bookmarks() const;
    bool setBookmarks(const QXmppBookmarkSet &bookmarks);

    /*! This signal is emitted when \a bookmarks are received. */
    Q_SIGNAL void bookmarksReceived(const QXmppBookmarkSet &bookmarks);

private:
    bool handleIncomingStanza(const QDomElement &stanza);
    void requestBookmarks();
    void resetBookmarks();

    const std::unique_ptr<QXmppBookmarkManagerPrivate> d;
};

#endif
