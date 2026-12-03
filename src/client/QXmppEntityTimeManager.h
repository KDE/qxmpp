// SPDX-FileCopyrightText: 2010 Manjeet Dahiya <manjeetdahiya@gmail.com>
// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPENTITYTIMEMANAGER_H
#define QXMPPENTITYTIMEMANAGER_H

#include "QXmppClientExtension.h"

#include <variant>

template<class T>
class QXmppTask;
class QXmppEntityTimeIq;
struct QXmppError;

/*!
    \inmodule QXmpp
    \inheaderfile QXmppEntityTimeManager.h

    \brief The QXmppEntityTimeManager class provided the functionality to get
    the local time of an entity as defined by \xep{0202}{Entity Time}.

    \include hook-usage.qdocinc QXmppEntityTimeManager

    \ingroup qxmpp-managers
*/
class QXMPP_EXPORT QXmppEntityTimeManager : public QXmppClientExtension
{
    Q_OBJECT

public:
    QXmppEntityTimeManager();
    ~QXmppEntityTimeManager() override;

    QString requestTime(const QString &jid);

    using EntityTimeResult = std::variant<QXmppEntityTimeIq, QXmppError>;
    QXmppTask<EntityTimeResult> requestEntityTime(const QString &jid);

    std::variant<QXmppEntityTimeIq, QXmppStanza::Error> handleIq(QXmppEntityTimeIq iq);

    /*!
        \brief This signal is emitted when a time response is received. It's not
        emitted when the QFuture-based request is used.
    */
    Q_SIGNAL void timeReceived(const QXmppEntityTimeIq &);

private:
    bool handleIncomingStanza(const QDomElement &stanza);
};

#endif  // QXMPPENTITYTIMEMANAGER_H
