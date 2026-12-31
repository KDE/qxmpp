// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

///
/// \example muc_bot
///
/// This example demonstrates how to use MucManager to build a simple
/// MUC bot. It covers joining a room, sending and receiving messages, tracking
/// participants, managing bookmarks, and observing room state via QBindable.
///

#include "QXmppClient.h"
#include "QXmppLogger.h"
#include "QXmppMessage.h"
#include "QXmppMessages.h"
#include "QXmppMucManagerV2.h"
#include "QXmppPepBookmarkManager.h"
#include "QXmppPubSubManager.h"

#include <QCoreApplication>
#include <QProperty>
#include <QTimer>

using namespace QXmpp;

class MucBot : public QObject
{
    Q_OBJECT
public:
    MucBot(const QString &jid,
           const QString &password,
           const Jid &roomJid,
           const QString &nick,
           QObject *parent = nullptr)
        : QObject(parent), m_roomJid(roomJid), m_nick(nick)
    {
        m_client.addNewExtension<QXmppPubSubManager>();
        m_muc = m_client.addNewExtension<MucManager>();

        connect(&m_client, &QXmppClient::connected, this, &MucBot::onConnected);
        connect(&m_client, &QXmppClient::disconnected, this, []() { QCoreApplication::quit(); });

        connect(&m_client, &QXmppClient::messageReceived, this, &MucBot::onMessage);
        connect(m_muc, &MucManager::occupantJoined, this, &MucBot::onOccupantJoined);
        connect(m_muc, &MucManager::occupantLeft, this, &MucBot::onOccupantLeft);
        connect(m_muc, &MucManager::removedFromRoom,
                this, [](const Jid &roomJid, const Muc::Removal &removal) {
                    qWarning() << "Removed from room" << roomJid << "reason:" << int(removal.reason) << removal.reasonText;
                });

        m_client.connectToServer(jid, password);
    }

private:
    void onConnected()
    {
        qDebug() << "Connected. Joining room" << m_roomJid;

        const auto room = m_muc->room(m_roomJid);
        room.join(m_nick).then(this, [this, room](Result<> result) {
            if (const auto *error = std::get_if<QXmppError>(&result)) {
                qWarning() << "Failed to join room:" << error->description;
                return;
            }
            qDebug() << "Joined room" << m_roomJid << "as" << room.nickname().value();

            // List participants already present
            qDebug() << "Current participants:";
            for (const auto &p : room.occupants()) {
                qDebug() << " -" << p.nickname().value();
            }

            // Observe subject changes reactively via QBindable
            m_subjectNotifier = room.subject().addNotifier([room]() {
                qDebug() << "Subject:" << room.subject().value().text;
            });

            // Observe joined state – e.g. to detect kicks or bans
            m_joinedNotifier = room.joined().addNotifier([room]() {
                qDebug() << "Joined state changed:" << room.joined().value();
            });

            // Save a bookmark with autojoin enabled
            auto *bm = m_client.addNewExtension<QXmppPepBookmarkManager>();
            QXmppMucBookmark bookmark(m_roomJid, QStringLiteral("My Room"), true, m_nick, {});
            bm->setBookmark(std::move(bookmark)).then(this, [bm](Result<> result) {
                if (const auto *error = std::get_if<QXmppError>(&result)) {
                    qWarning() << "Failed to set bookmark:" << error->description;
                    return;
                }
                if (const auto &bookmarks = bm->bookmarks()) {
                    qDebug() << "Bookmarks count:" << bookmarks->size();
                }
            });

            // Set the room subject
            room.setSubject(QStringLiteral("Hello from MucBot!")).then(this, [](Result<> result) {
                if (const auto *error = std::get_if<QXmppError>(&result)) {
                    qWarning() << "Failed to set subject:" << error->description;
                }
            });

            // Leave after 60 seconds
            QTimer::singleShot(60000, this, [this, room]() {
                room.leave().then(this, [this](Result<> result) {
                    if (const auto *error = std::get_if<QXmppError>(&result)) {
                        qWarning() << "Failed to leave room:" << error->description;
                        return;
                    }
                    qDebug() << "Left room. Disconnecting.";
                    m_client.disconnectFromServer();
                });
            });
        });
    }

    void onMessage(const QXmppMessage &message)
    {
        // the messages of joined rooms are delivered by the client, together with all others
        const auto from = Jid::fromString(message.from());
        if (message.type() != QXmppMessage::GroupChat || !from || from->bare() != m_roomJid || message.body().isEmpty()) {
            return;
        }
        const auto senderNick = from->resource();

        // Ignore own messages
        if (senderNick == m_nick) {
            return;
        }

        qDebug() << "[" << m_roomJid << "]" << senderNick << ":" << message.body();

        // Echo the message back to the room
        QXmppMessage reply({}, m_roomJid, QStringLiteral("Echo: ") + message.body());
        reply.setType(QXmppMessage::GroupChat);
        m_client.sendMessage(std::move(reply)).then(this, [](Result<Messages::Sent> &&result) {
            if (const auto *error = std::get_if<QXmppError>(&result)) {
                qWarning() << "Failed to send message:" << error->description;
            }
        });
    }

    void onOccupantJoined(const Jid &roomJid, const Muc::Occupant &participant)
    {
        qDebug() << participant.nickname().value() << "joined" << roomJid;
    }

    void onOccupantLeft(const Jid &roomJid, const Muc::Occupant &participant, const Muc::Removal &removal)
    {
        Q_UNUSED(removal)
        qDebug() << participant.nickname().value() << "left" << roomJid;
    }

private:
    QXmppClient m_client;
    MucManager *m_muc;
    Jid m_roomJid;
    QString m_nick;
    QPropertyNotifier m_subjectNotifier;
    QPropertyNotifier m_joinedNotifier;
};

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);

    QXmppLogger::getLogger()->setLoggingType(QXmppLogger::StdoutLogging);

    if (argc < 5) {
        qWarning() << "Usage:" << argv[0] << "<jid> <password> <room-jid> <nick>";
        return 1;
    }

    const auto roomJid = Jid::fromString(QString::fromLocal8Bit(argv[3]));
    if (!roomJid) {
        qWarning() << "Invalid room JID:" << argv[3];
        return 1;
    }

    MucBot bot(argv[1], argv[2], *roomJid, argv[4]);

    return app.exec();
}

#include "muc_bot.moc"
