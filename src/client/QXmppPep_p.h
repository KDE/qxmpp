// SPDX-FileCopyrightText: 2021 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef QXMPPPEP_P_H
#define QXMPPPEP_P_H

#include <QXmppPubSubEvent.h>
#include <QXmppPubSubManager.h>

#include "StringLiterals.h"

class QXmppExportData;

namespace QXmpp::Private::Pep {

// Whether the account migration data contains items of the own PEP node.
bool hasExportedItems(const QXmppExportData &data, QStringView node);

template<typename T>
using GetResult = std::variant<T, QXmppError>;
using PublishResult = std::variant<QString, QXmppError>;

template<typename ItemT>
inline QXmppTask<GetResult<ItemT>> request(QXmppPubSubManager *pubSub, const QString &jid, const QString &nodeName, QObject *parent)
{
    auto result = co_await pubSub->requestItems<ItemT>(jid, nodeName);

    if (hasValue(result)) {
        if (!getValue(result).items.isEmpty()) {
            co_return getValue(result).items.constFirst();
        }
        co_return QXmppError { u"User has no published items."_s, {} };
    } else {
        co_return getError(std::move(result));
    }
}

// NodeName is a template parameter, so the right qstring comparison overload is used
// (if we used 'const QString &' as type, a 'const char *' string would be converted)
template<typename ItemT, typename NodeName, typename Manager, typename ReceivedSignal>
inline QXmpp::HookResult handlePubSubEvent(const QDomElement &element, const QXmpp::Jid &pubSubService, const QString &eventNode, NodeName nodeName, Manager *manager, ReceivedSignal itemReceived)
{
    using enum QXmpp::HookResult;

    if (eventNode == nodeName && QXmppPubSubEvent<ItemT>::isPubSubEvent(element)) {
        QXmppPubSubEvent<ItemT> event;
        event.parse(element);

        if (event.eventType() == QXmppPubSubEventBase::Items) {
            if (!event.items().isEmpty()) {
                (manager->*itemReceived)(pubSubService, event.items().constFirst());
            } else {
                (manager->*itemReceived)(pubSubService, {});
            }
            return Stop;
        } else if (event.eventType() == QXmppPubSubEventBase::Retract) {
            (manager->*itemReceived)(pubSubService, {});
            return Stop;
        }
    }
    return Continue;
}

}  // namespace QXmpp::Private::Pep

#endif  // QXMPPPEP_P_H
