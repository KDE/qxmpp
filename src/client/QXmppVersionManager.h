// SPDX-FileCopyrightText: 2010 Manjeet Dahiya <manjeetdahiya@gmail.com>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPVERSIONMANAGER_H
#define QXMPPVERSIONMANAGER_H

#include "QXmppClientExtension.h"

class QXmppVersionIq;
class QXmppVersionManagerPrivate;

/*!
    \inmodule QXmpp
    \inheaderfile QXmppVersionManager.h

    \brief The QXmppVersionManager class makes it possible to request for
    the software version of an entity as defined by \xep{0092}{Software Version}.

    \note Its object should not be created using its constructor. Instead
    \c QXmppClient::findExtension<QXmppVersionManager>() should be used to get
    the instantiated object of this class.

    \include hook-usage.qdocinc QXmppVersionManager

    \ingroup qxmpp-managers
*/
class QXMPP_EXPORT QXmppVersionManager : public QXmppClientExtension
{
    Q_OBJECT

public:
    QXmppVersionManager();
    ~QXmppVersionManager() override;

    QString requestVersion(const QString &jid);

    void setClientName(const QString &);
    void setClientVersion(const QString &);
    void setClientOs(const QString &);

    QString clientName() const;
    QString clientVersion() const;
    QString clientOs() const;

    QXmppVersionIq handleIq(QXmppVersionIq &&iq);

    /*! \brief This signal is emitted when a version response is received. */
    Q_SIGNAL void versionReceived(const QXmppVersionIq &);

private:
    bool handleIncomingStanza(const QDomElement &stanza);
    const std::unique_ptr<QXmppVersionManagerPrivate> d;
};

#endif  // QXMPPVERSIONMANAGER_H
