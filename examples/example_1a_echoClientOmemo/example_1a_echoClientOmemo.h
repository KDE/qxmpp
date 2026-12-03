// SPDX-FileCopyrightText: 2026 J SHIVA SHANKAR <jangamshiva2005@gmail.com>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef EXAMPLE_1A_ECHOCLIENTOMEMO_H
#define EXAMPLE_1A_ECHOCLIENTOMEMO_H

#include "QXmppAtmTrustMemoryStorage.h"
#include "QXmppClient.h"
#include "QXmppJid.h"

#include <QHash>

namespace QXmpp::Messages {
class Context;
}

class EchoClientOmemo : public QXmppClient
{
    Q_OBJECT

public:
    EchoClientOmemo(QObject *parent = nullptr);
    ~EchoClientOmemo() override;

private:
    void handleMessage(const QXmpp::Messages::Context &context);

    QXmppAtmTrustMemoryStorage m_trustStorage;
    // encryption of the last message per contact
    QHash<QXmpp::Jid, QString> m_encryptions;
};

#endif  // EXAMPLE_1A_ECHOCLIENTOMEMO_H
