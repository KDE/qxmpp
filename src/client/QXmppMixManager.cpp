// SPDX-FileCopyrightText: 2023 Melvin Keskin <melvo@olomono.de>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppMixManager.h"

#include "QXmppAccountMigrationManager.h"
#include "QXmppClient.h"
#include "QXmppClient_p.h"
#include "QXmppConstants_p.h"
#include "QXmppDiscoveryIq.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppDiscoveryManager_p.h"
#include "QXmppGlobal.h"
#include "QXmppJid_p.h"
#include "QXmppMessage.h"
#include "QXmppMessageContext.h"
#include "QXmppMessages.h"
#include "QXmppMixInfoItem.h"
#include "QXmppMixInvitation.h"
#include "QXmppMixIq.h"
#include "QXmppMixIq_p.h"
#include "QXmppMucManagerV2.h"
#include "QXmppOutgoingMessages_p.h"
#include "QXmppPubSubEvent.h"
#include "QXmppPubSubManager.h"
#include "QXmppRosterManager.h"
#include "QXmppUtils.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "Async.h"
#include "Enums.h"
#include "StringLiterals.h"
#include "XmlWriter.h"

#include <unordered_map>

#include <QDomElement>
#include <QPointer>
#include <QTimer>

using namespace QXmpp;
using namespace QXmpp::Private;

using enum QXmppMixManager::Support;

// Participants of a MIX channel the own account is in, the recipients of encrypted messages.
struct MixChannelParticipants {
    // bare JIDs by participant ID, empty if the channel hides the JID; set once retrieved
    std::optional<std::unordered_map<QString, QString>> jids;
    // changes received while the participants are retrieved, applied to the result (nullopt: left)
    std::unordered_map<QString, std::optional<QString>> changes;
    // messages waiting for the participants, non-empty while they are retrieved
    std::vector<QXmppPromise<Result<QList<QString>>>> waiters;
    // identifies this entry, a retrieval for a removed entry is discarded
    uint64_t generation = 0;
};

// A message sent to a channel waiting for its reflection.
struct MixPendingMessage {
    QString channelJid;
    // the 'id' attribute, it identifies errors without the original payload
    QString stanzaId;
    QXmppPromise<Result<Messages::Confirmation>> promise;
    std::unique_ptr<QTimer, DeleteLaterDeleter> timer;
};

// the channel may need some time to distribute a message to all participants
constexpr auto MixReflectionTimeout = std::chrono::seconds(30);

class QXmppMixManagerPrivate
{
public:
    QXmppTask<HookResult> resolveSender(Messages::Context &context);
    HookResult prepareMessage(Messages::OutgoingMessage &outgoing);
    QXmppTask<void> resolveRecipients(Messages::OutgoingMessage &outgoing);
    QXmppTask<void> confirmDelivery(const Messages::OutgoingMessage &outgoing, std::optional<Result<Messages::Confirmation>> &confirmation);
    void finishPendingMessage(const QString &originId, Result<Messages::Confirmation> &&result);
    bool isJoinedMucRoom(const QString &jid) const;
    QXmppTask<Result<QList<QString>>> requestParticipantJids(const QString &channelJid);
    QXmppTask<void> fetchParticipantJids(QString channelJid, uint64_t generation);
    void updateParticipant(const QString &channelJid, const QString &participantId, std::optional<QString> jid);
    QXmppTask<bool> isJoinedChannel(QString jid);
    void removeChannel(const QString &channelJid);
    void removeAllChannels();
    static void finishWaiters(MixChannelParticipants &channel, const QXmppError &error);

    QXmppMixManager *q = nullptr;
    QXmppClient *client = nullptr;
    QXmppPubSubManager *pubSubManager = nullptr;
    // found when it is needed first, it may be added after this manager
    QPointer<QXmppRosterManager> rosterManager;
    // Participants of the channels encrypted messages have been sent to in this session. Retrieved
    // before the first encrypted message and kept up to date by the events of the participants
    // node.
    std::unordered_map<QString, MixChannelParticipants> channels;
    uint64_t nextGeneration = 0;
    // messages sent to channels waiting for their reflection by origin ID (XEP-0359)
    std::unordered_map<QString, MixPendingMessage> pendingMessages;
    QXmppDiscoveryManager *discoveryManager = nullptr;
    QXmppDiscoFeatureWatch participantSupportWatch;
    QXmppDiscoFeatureWatch messageArchivingSupportWatch;
    QProperty<QXmppMixManager::Support> participantSupport { QXmppMixManager::Support::Unknown };
    QProperty<QXmppMixManager::Support> messageArchivingSupport { QXmppMixManager::Support::Unknown };
    QPropertyNotifier participantSupportNotifier;
    QPropertyNotifier messageArchivingSupportNotifier;
    QProperty<QList<QXmppMixManager::Service>> services;
    QXmpp::Disco::ServicesWatch<QXmppMixManager::Service> servicesWatch;
    QPropertyNotifier servicesNotifier;
};

static QXmppMixManager::Support toSupport(const QXmppDiscoFeatureWatch &watch)
{
    if (watch.supported().value()) {
        return Supported;
    }
    switch (watch.state().value()) {
    case QXmppDiscoInfoWatch::State::Loaded:
    case QXmppDiscoInfoWatch::State::Stale:
        return Unsupported;
    default:
        return Unknown;
    }
}

namespace QXmpp::Private {

struct MixData {
    struct Item {
        QString jid;
        QString nick;

        static constexpr std::tuple XmlTag = { u"item", ns_qxmpp_export };

        void parse(const QDomElement &element)
        {
            jid = element.attribute(u"jid"_s);
            nick = element.attribute(u"nick"_s);
        }

        void toXml(XmlWriter &w) const
        {
            w.write(Element {
                u"item",
                OptionalAttribute { u"jid", jid },
                OptionalAttribute { u"nick", nick },
            });
        }
    };

    using Items = QList<Item>;

    Items items;

    static std::variant<MixData, QXmppError> fromDom(const QDomElement &el)
    {
        if (el.tagName() != u"mix" || el.namespaceURI() != ns_qxmpp_export) {
            return QXmppError { u"Invalid element."_s, {} };
        }

        return MixData {
            parseChildElements<QList<Item>>(el),
        };
    }

    void toXml(XmlWriter &w) const
    {
        w.write(Element { u"mix", items });
    }
};

static void serializeMixData(const MixData &d, QXmlStreamWriter &writer)
{
    XmlWriter(&writer).write(d);
}

// Errors of single channels do not make the import fail, they are only reported.
static QXmppTask<Result<>> importMixData(QXmppMixManager *manager, MixData data, QString defaultNick, AccountMigration::ImportContext context)
{
    auto tasks = transform<std::vector<QXmppTask<QXmppMixManager::JoiningResult>>>(data.items, [&](const auto &item) {
        return manager->joinChannel(item.jid, item.nick.isEmpty() ? defaultNick : item.nick);
    });
    for (auto &task : tasks) {
        if (auto result = co_await task; hasError(result)) {
            context.reportError(getError(std::move(result)));
        }
    }
    co_return Success();
}

// Errors of single channels do not make the export fail, they are only reported.
static QXmppTask<Result<MixData>> exportMixData(QXmppMixManager *manager, QXmppTask<Result<QXmppRosterIq>> rosterTask, AccountMigration::ExportContext context)
{
    auto rosterResult = co_await rosterTask.withContext(manager);

    if (hasError(rosterResult)) {
        co_return getError(std::move(rosterResult));
    }

    const auto iq = getValue(std::move(rosterResult));
    auto mixItems = iq.items();
    removeIf(mixItems, [](const auto &item) { return !item.isMixChannel(); });

    // TODO: Directly request pubsub item with id=item.mixParticipantId() instead of requesting all participants

    auto tasks = transform<std::vector<std::tuple<QXmppTask<QXmppMixManager::ParticipantResult>, QXmppRosterIq::Item>>>(
        std::move(mixItems), [&](auto &&item) {
            return std::tuple { manager->requestParticipants(item.bareJid()), std::move(item) };
        });

    MixData result;
    result.items.reserve(tasks.size());

    for (auto &[task, item] : tasks) {
        auto participantsResult = co_await task;

        if (hasError(participantsResult)) {
            context.reportError(getError(std::move(participantsResult)));
        } else {
            const auto participants = getValue(std::move(participantsResult));

            if (auto participant = find(participants, item.mixParticipantId(), &QXmppMixParticipantItem::id)) {
                result.items.push_back(MixData::Item { item.bareJid(), participant->nick() });
            }
        }
    }
    co_return result;
}

}  // namespace QXmpp::Private

/*!
    \class QXmppMixManager
    \inmodule QXmpp
    \inheaderfile QXmppMixManager.h

    This class manages group chat communication as specified in the following XEPs:
    \list
        \li \xep{0369}{Mediated Information eXchange (MIX)}
        \li \xep{0405}{Mediated Information eXchange (MIX): Participant Server Requirements}
        \li \xep{0406}{Mediated Information eXchange (MIX): MIX Administration}
        \li \xep{0407}{Mediated Information eXchange (MIX): Miscellaneous Capabilities}
    \endlist

    In order to use this manager, make sure to add all managers needed by this manager:
    \code
    client->addNewExtension<QXmppDiscoveryManager>();
    client->addNewExtension<QXmppPubSubManager>();
    \endcode

    Afterwards, you need to add this manager to the client:
    \code
    auto *manager = client->addNewExtension<QXmppMixManager>();
    \endcode

    If you want to be informed about updates of the channel (e.g., its configuration or allowed
    JIDs), make sure to subscribe to the corresponding nodes.

    In order to send a message to a MIX channel, you have to set the type QXmppMessage::GroupChat.

    Example for an unencrypted message:
    \code
    message.setType(QXmppMessage::GroupChat);
    message.setTo(u"group@mix.example.org"_s);
    client->sendMessage(std::move(message));
    \endcode

    An \c origin-id (\xep{0359}{Unique and Stable Stanza IDs}) is added to messages to channels if
    not already set and used to match the reflection of the channel to the own participant. For
    channels in the roster, the task of QXmppClient::sendMessage() finishes when the channel has
    reflected the message (QXmpp::Messages::DeliveryState::Confirmed), with the ID of the message in
    the archive of the channel (QXmpp::Messages::Sent::archiveId()), or with an error if the channel
    responds with an error or the reflection times out.

    If an end-to-end encryption is selected for a message to a channel via
    QXmpp::Messages::SelectEncryption, the message is encrypted for all participants of the channel.
    For that, the manager retrieves the participants before the first encrypted message to a channel
    of a session and keeps them up to date via the events of the participants node. Thus, the
    participants node must be subscribed to (the default of QXmppMixManager::joinChannel()). The
    channel must be in the roster as specified in \xep{0405}{Mediated Information eXchange (MIX):
    Participant Server Requirements}, which requires the QXmppRosterManager. Messages to channels
    hiding the JIDs of their participants cannot be encrypted. If the JIDs to encrypt for are set
    via QXmppSendStanzaParams::setEncryptionJids(), they are used instead.

    The real JID of the sender of a received channel message is taken from the stamp of the
    channel, but only for channels in the roster. If a MUC room with the same JID is joined via
    QXmppMucManagerV2 (e.g., of a service providing both), its messages are handled by the MUC
    manager.

    Channels are recognized by the \xep{0405}{Mediated Information eXchange (MIX): Participant
    Server Requirements} annotations of the roster items. A storage set via
    QXmppRosterManager::setStorage() must keep them (QXmppRosterIq::Item::isMixChannel()), otherwise
    channels are not recognized when the cached roster is still up to date.

    If you receive a message, you can check whether it contains an invitation to a MIX channel and
    use that invitation to join the channel:
    \code
    if (auto invitation = message.mixInvitation()) {
    manager->joinChannel(*invitation, nickname, nodes);
    }
    \endcode

    In order to invite someone to a MIX channel that allows the invitee to participate, you can
    create an invitation on your own.

    That can be done in the following cases:
    \list
        \li Everybody is allowed to participate in the channel.
        \li The invitee is explicitly allowed to participate in the channel.
            That is particularly relevant if the channel does not support invitations received via
            requestInvitation() but the inviter is permitted to allow JIDs via allowJid().
            In that case, the invitee's JID has to be allowed before the invitee tries to join the
            channel.
    \endlist

    Invitations are sent as regular messages.
    They are not meant to be read by a human.
    Instead, the receiving client needs to support it.
    But you can add an appropriate text to the body of the invitation message to enable human users
    of clients that do not support that feature to join the channel manually.
    For example, you could add the JID of the channel or an XMPP URI to the body.

    If the body (i.e., the invitation text) is empty, the message would neither be delivered to all
    clients via \xep{0280}{Message Carbons} nor delivered to clients which are currently offline via
    \xep{0313}{Message Archive Management}.
    To enforce that behavior, set a corresponding message type and message processing hint:
    \code
    QXmppMixInvitation invitation;

    invitation.setInviterJid(client->configuration().jidBare());
    invitation.setInviteeJid(inviteeJid);
    invitation.setChannelJid(channelJid);

    QXmppMessage message;

    message.setTo(inviteeJid);
    message.setMixInvitation(invitation);

    if (messageBody.isEmpty()) {
    message.setType(QXmppMessage::Chat);
    message.addHint(QXmppMessage::Store);
    } else {
    message.setBody(messageBody);
    }

    client->sendMessage(std::move(message));
    \endcode

    In order to invite someone to a MIX channel that does not yet allow the invitee to participate,
    you can request an invitation from the channel (if permitted to do so):
    \code
    manager->requestInvitation().then(this, [](QXmppMixManager::InvitationResult &&result) mutable {
    if (QXmpp::hasError(result)) {
    // Handle the error.
    } else {
    auto invitation = QXmpp::getValue(std::move(result));
    // Create and send the invitation.
    }
    });
    \endcode

    \include hook-usage.qdocinc QXmppMixManager

    \ingroup qxmpp-managers

    \since QXmpp 1.7
*/

/*!
    \property QXmppMixManager::participantSupport

    \sa QXmppMixManager::participantSupport()
*/

/*!
    \property QXmppMixManager::messageArchivingSupport

    \sa QXmppMixManager::messageArchivingSupport()
*/

/*!
    \property QXmppMixManager::services

    \sa QXmppMixManager::services()

    \deprecated since QXmpp 1.18, use watchServices() instead.
*/

/*!
    \enum QXmppMixManager::Support
    \brief Describes whether a feature is supported by the server.

    Server support for a feature, used by the deprecated participantSupport() and
    messageArchivingSupport().

    The information is kept while the client is disconnected and until it has been updated after
    a new connection has been established.

    \value Unknown Whether the server supports the feature is not known.
    That means, there is no corresponding information from the server (yet).
    \value Unsupported The server does not support the feature.
    \value Supported The server supports the feature.
*/

/*!
    \struct QXmppMixManager::Service
    \inmodule QXmpp
    \inheaderfile QXmppMixManager.h

    Service providing MIX channels and corresponding nodes.
*/

/*!
    \variable QXmppMixManager::Service::jid

    JID of the service.
*/

/*!
    \variable QXmppMixManager::Service::channelsSearchable

    Whether the service can be searched for channels.
*/

/*!
    \variable QXmppMixManager::Service::channelCreationAllowed

    Whether channels can be created on the service.
*/

bool QXmppMixManager::Service::operator==(const Service &other) const
{
    return jid == other.jid &&
        channelsSearchable == other.channelsSearchable &&
        channelCreationAllowed == other.channelCreationAllowed;
}

/*!
    \struct QXmppMixManager::Subscription
    \inmodule QXmpp
    \inheaderfile QXmppMixManager.h

    Subscription to nodes of a MIX channel.
*/

/*!
    \variable QXmppMixManager::Subscription::additions

    Nodes belonging to the channel that are subscribed to.
*/

/*!
    \variable QXmppMixManager::Subscription::removals

    Nodes belonging to the channel that are unsubscribed from.
*/

/*!
    \struct QXmppMixManager::Participation
    \inmodule QXmpp
    \inheaderfile QXmppMixManager.h

    Participation in a channel.
*/

/*!
    \variable QXmppMixManager::Participation::participantId

    ID of the user within the channel.
*/

/*!
    \variable QXmppMixManager::Participation::nickname

    Nickname of the user within the channel.

    If the server modified the desired nickname, this is the modified one.
*/

/*!
    \variable QXmppMixManager::Participation::subscriptions

    Nodes belonging to the joined channel that are subscribed to.

    If not all desired nodes could be subscribed, this contains only the
    subscribed nodes.
*/

/*!
    \typedef QXmppMixManager::Jid

    JID of a user or domain.
*/

/*!
    \typedef QXmppMixManager::ChannelJid

    JID of a MIX channel.
*/

/*!
    \typedef QXmppMixManager::Nickname

    Nickname of the user within a MIX channel.

    If the server modified the desired nickname, this is the modified one.
*/

/*!
    \typedef QXmppMixManager::CreationResult

    Contains the JID of the created MIX channel or a QXmppError on failure.
*/

/*!
    \typedef QXmppMixManager::ChannelJidResult

    Contains the JIDs of all discoverable MIX channels of a MIX service or a QXmppError if it
    failed.
*/

/*!
    \typedef QXmppMixManager::ChannelNodeResult

    Contains all nodes of the requested MIX channel that can be subscribed by the user or a
    QXmppError on failure.
*/

/*!
    \typedef QXmppMixManager::ConfigurationResult

    Contains the configuration of the MIX channel or a QXmppError on failure.
*/

/*!
    \typedef QXmppMixManager::InformationResult

    Contains the information of the MIX channel or a QXmppError on failure.
*/

/*!
    \typedef QXmppMixManager::JoiningResult

    Contains the result of the joined MIX channel or a QXmppError on failure.
*/

/*!
    \typedef QXmppMixManager::NicknameResult

    Contains the new nickname within a joined MIX channel or a QXmppError on failure.
*/

/*!
    \typedef QXmppMixManager::InvitationResult

    Contains the requested invitation to a MIX channel or a QXmppError on failure.
*/

/*!
    \typedef QXmppMixManager::SubscriptionResult

    Contains the result of the subscribed/unsubscribed nodes belonging to a MIX channel or a
    QXmppError on failure.
*/

/*!
    \typedef QXmppMixManager::JidResult

    Contains the JIDs of users or domains that are allowed to participate resp. banned from
    participating in a MIX channel or a QXmppError on failure.
*/

/*!
    \typedef QXmppMixManager::ParticipantResult

    Contains the participants of a MIX channel or a QXmppError on failure.
*/

constexpr QStringView MIX_SERVICE_DISCOVERY_NODE = u"mix";

/*! Constructs a MIX manager. */
QXmppMixManager::QXmppMixManager()
    : d(new QXmppMixManagerPrivate())
{
    d->q = this;
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        features << staticString(ns_mix);
    });

    QXmppExportData::registerExtension<MixData, MixData::fromDom, serializeMixData>(u"mix", ns_qxmpp_export);

    // data import/export
    hooks().add<AccountMigration::Import>([this](AccountMigration::ImportContext &context) {
        if (auto data = context.data().extension<MixData>()) {
            context.addTask(importMixData(this, std::move(*data), this->client()->configuration().user(), context));
        }
    });
    hooks().add<AccountMigration::Export>([this](AccountMigration::ExportContext &context) {
        // the joined channels are stored in the roster
        if (auto rosterManager = this->client()->findExtension<QXmppRosterManager>()) {
            context.addTask(exportMixData(this, rosterManager->requestRoster(), context));
        }
    });

    for (auto node : { ns_mix_node_allowed, ns_mix_node_banned, ns_mix_node_config, ns_mix_node_info, ns_mix_node_participants }) {
        hooks().add<PubSub::EventReceived>(node, this, &QXmppMixManager::handlePubSubEvent);
    }
    // The channel stamps the real JID of the sender of channel messages (XEP-0405).
    hooks().add<Messages::ResolveSender>(d.get(), &QXmppMixManagerPrivate::resolveSender);
    // Encrypted messages are encrypted for all participants of the channel.
    hooks().add<Messages::ResolveRecipients>(d.get(), &QXmppMixManagerPrivate::resolveRecipients);
    // The channel reflects messages to the sender (XEP-0369).
    hooks().add<Messages::Prepare>(d.get(), &QXmppMixManagerPrivate::prepareMessage);
    hooks().add<Messages::ConfirmDelivery>(d.get(), &QXmppMixManagerPrivate::confirmDelivery);
    // participant events may have been missed after the session
    hooks().add<Connection::SessionEnded>(d.get(), &QXmppMixManagerPrivate::removeAllChannels);
}

QXmppMixManager::~QXmppMixManager() = default;

/*!
    Returns a watch on whether the server supports MIX channel participants as specified in
    \xep{0405}{Mediated Information eXchange (MIX): Participant Server Requirements}.

    If the server supports it, the server interacts between a client and a MIX channel that the user
    participates in.
    E.g., the server adds the MIX channel to the user's roster after joining it.

    The information is requested as long as a copy of the watch exists and shared with all other
    watches on the account information. If the manager is not registered with a client, a watch
    that never loads is returned.

    \since QXmpp 1.17
*/
QXmppDiscoFeatureWatch QXmppMixManager::watchParticipantSupport() const
{
    return watchAccountFeature(client(), QXmpp::Namespace::MixPam2);
}

/*!
    Returns a watch on whether the server supports archiving messages via
    \xep{0313}{Message Archive Management} of MIX channels the user participates in as specified
    in \xep{0405}{Mediated Information eXchange (MIX): Participant Server Requirements}.

    The information is requested as long as a copy of the watch exists and shared with all other
    watches on the account information. If the manager is not registered with a client, a watch
    that never loads is returned.

    \since QXmpp 1.17
*/
QXmppDiscoFeatureWatch QXmppMixManager::watchMessageArchivingSupport() const
{
    return watchAccountFeature(client(), QXmpp::Namespace::MixPam2Archive);
}

/*!
    Returns the server's support for MIX channel participants as specified in
    \xep{0405}{Mediated Information eXchange (MIX): Participant Server Requirements}.

    \deprecated since QXmpp 1.17, use watchParticipantSupport() instead.
*/
QXmppMixManager::Support QXmppMixManager::participantSupport() const
{
    return d->participantSupport;
}

/*!
    \fn QXmppMixManager::participantSupportChanged()

    Emitted when the server's support for MIX channel participants changed.

    \deprecated since QXmpp 1.17, use watchParticipantSupport() instead.
*/

/*!
    Returns the server's support for archiving messages via \xep{0313}{Message Archive Management}
    of MIX channels the user participates in as specified in
    \xep{0405}{Mediated Information eXchange (MIX): Participant Server Requirements}.

    \deprecated since QXmpp 1.17, use watchMessageArchivingSupport() instead.
*/
QXmppMixManager::Support QXmppMixManager::messageArchivingSupport() const
{
    return d->messageArchivingSupport;
}

/*!
    \fn QXmppMixManager::messageArchivingSupportChanged()

    Emitted when the server's support for archiving MIX messages changed.

    \deprecated since QXmpp 1.17, use watchMessageArchivingSupport() instead.
*/

/*!
    Returns a watch on the services providing MIX on the own server.

    Such services provide MIX channels and their nodes.
    It interacts directly with clients or with their servers.

    The services are discovered as long as the watch exists, once per stream. Check the state
    of the watch to distinguish a server without MIX services from a discovery that has not
    finished yet.

    \since QXmpp 1.18
*/
QXmpp::Disco::ServicesWatch<QXmppMixManager::Service> QXmppMixManager::watchServices() const
{
    return { Private::watchServices(client(), Disco::Category::Conference, Disco::Type::Mix, { QXmpp::Namespace::MixCore1 }),
             [](const QXmppDiscoService &service) {
                 const auto &features = service.info.features();
                 return Service {
                     service.jid,
                     contains(features, ns_mix_searchable),
                     contains(features, ns_mix_create_channel),
                 };
             } };
}

/*!
    Returns the services providing MIX on the own server.

    Such services provide MIX channels and their nodes.
    It interacts directly with clients or with their servers.

    \deprecated since QXmpp 1.18, use watchServices() instead.
*/
QList<QXmppMixManager::Service> QXmppMixManager::services() const
{
    return d->services;
}

/*!
    \fn QXmppMixManager::servicesChanged()

    Emitted when the services providing MIX on the own server changed.

    \deprecated since QXmpp 1.18, use watchServices() instead.
*/

/*!
    Returns whether \a jid is a MIX channel, determined via \xep{0030}{Service Discovery}
    (\xep{0369}{Mediated Information eXchange (MIX)} §6.3).

    The task resolves to \c false for other entities, e.g. MUC rooms, and for channels that do
    not exist. Other errors, e.g. timeouts, resolve to a QXmppError. Together with
    QXmppMucManagerV2::isMucRoom(), it tells whether a JID can be joined at all.

    \since QXmpp 1.18
*/
QXmppTask<Result<bool>> QXmppMixManager::isMixChannel(const QString &jid)
{
    // services have the same identity and feature (XEP-0369 §6.1)
    if (jidLocalpart(jid).isEmpty()) {
        co_return false;
    }

    auto result = co_await d->discoveryManager->info(jid).withContext(this);
    if (auto *error = std::get_if<QXmppError>(&result)) {
        if (auto stanzaError = error->value<QXmppStanza::Error>();
            stanzaError && stanzaError->condition() == QXmppStanza::Error::ItemNotFound) {
            co_return false;
        }
        co_return std::move(*error);
    }

    const auto &info = std::get<QXmppDiscoInfo>(result);
    co_return info.features().contains(ns_mix) &&
        std::ranges::any_of(info.identities(), [](const auto &identity) {
            return identity.category() == u"conference" && identity.type() == u"mix";
        });
}

/*!
    Creates a MIX channel.

    If no channel ID is passed, the channel is created with an ID provided by the MIX service.
    Furthermore, the channel cannot be discovered by anyone.
    A channel with the mentioned properties is called an "ad-hoc channel".

    The channel ID is the local part of the channel JID.
    The MIX service JID is the domain part of the channel JID.
    Example: "channel" is the channel ID and "mix.example.org" the service JID of the channel JID
    "channel@mix.example.org".

    \a serviceJid is the JID of the service. \a channelId is the ID of the
    channel (default: provided by the server).

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::CreationResult> QXmppMixManager::createChannel(const QString &serviceJid, const QString &channelId)
{
    QXmppMixIq iq;
    iq.setType(QXmppIq::Set);
    iq.setTo(serviceJid);
    iq.setActionType(QXmppMixIq::Create);
    iq.setChannelId(channelId);

    co_return parseIq<QXmppMixIq>(co_await client()->sendIq(std::move(iq)), [](QXmppMixIq &&iq) -> CreationResult {
        return iq.channelJid().isEmpty() ? iq.channelId() + u'@' + iq.from() : iq.channelJid();
    });
}

/*!
    Requests the JIDs of all discoverable MIX channels of a MIX service.

    \a serviceJid is the JID of the service that provides the channels.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::ChannelJidResult> QXmppMixManager::requestChannelJids(const QString &serviceJid)
{
    co_return map<ChannelJidResult>(
        [](QList<QXmppDiscoItem> &&items) {
            return transform<QList<ChannelJid>>(items, &QXmppDiscoItem::jid);
        },
        co_await d->discoveryManager->items(serviceJid));
}

/*!
    Requests all nodes of the MIX channel with JID \a channelJid that can be
    subscribed by the user.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::ChannelNodeResult> QXmppMixManager::requestChannelNodes(const QString &channelJid)
{
    co_return mapSuccess(
        co_await d->discoveryManager->items(channelJid, MIX_SERVICE_DISCOVERY_NODE.toString())
            .withContext(this),
        [](QList<QXmppDiscoItem> &&items) -> QXmppMixConfigItem::Nodes {
            return Enums::fromStrings<QXmppMixConfigItem::Node>(
                transform<QList<QString>>(std::move(items), &QXmppDiscoItem::node));
        });
}

/*!
    Requests the configuration of the MIX channel with JID \a channelJid.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::ConfigurationResult> QXmppMixManager::requestChannelConfiguration(const QString &channelJid)
{
    co_return mapSuccess(
        co_await d->pubSubManager->requestItems<QXmppMixConfigItem>(channelJid, ns_mix_node_config.toString())
            .withContext(this),
        [](const QXmppPubSubManager::Items<QXmppMixConfigItem> &items) {
            return items.items.first();
        });
}

/*!
    Updates the configuration of a MIX channel.

    In order to use this method, retrieve the current configuration via
    requestChannelConfiguration() first, change the desired attributes and pass the configuration to
    this method.

    \a channelJid is the JID of the channel whose configuration is to be
    updated. \a configuration is the new configuration of the channel.

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMixManager::updateChannelConfiguration(const QString &channelJid, QXmppMixConfigItem configuration)
{
    configuration.setFormType(QXmppDataForm::Submit);
    co_return mapToSuccess(co_await d->pubSubManager->publishItem(channelJid, ns_mix_node_config.toString(), configuration)
                               .withContext(this));
}

/*!
    \fn QXmppMixManager::channelConfigurationUpdated(const QString &channelJid, const QXmppMixConfigItem &configuration)

    Emitted when the configuration of a MIX channel is updated.

    \a channelJid is the JID of the channel whose configuration is updated.
    \a configuration is the new channel configuration.
*/

/*!
    Requests the information of the MIX channel with JID \a channelJid.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::InformationResult> QXmppMixManager::requestChannelInformation(const QString &channelJid)
{
    co_return mapSuccess(
        co_await d->pubSubManager->requestItems<QXmppMixInfoItem>(channelJid, ns_mix_node_info.toString()).withContext(this),
        [](QXmppPubSubManager::Items<QXmppMixInfoItem> &&items) {
            return items.items.first();
        });
}

/*!
    Updates the information of a MIX channel.

    In order to use this method, retrieve the current information via requestChannelInformation()
    first, change the desired attributes and pass the information to this method.

    \a channelJid is the JID of the channel whose information is to be updated.
    \a information is the new information of the channel.

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMixManager::updateChannelInformation(const QString &channelJid, QXmppMixInfoItem information)
{
    information.setFormType(QXmppDataForm::Submit);
    co_return mapToSuccess(co_await d->pubSubManager->publishItem(channelJid, ns_mix_node_info.toString(), information).withContext(this));
}

/*!
    \fn QXmppMixManager::channelInformationUpdated(const QString &channelJid, const QXmppMixInfoItem &information)

    Emitted when the information of a MIX channel is updated.

    \a channelJid is the JID of the channel whose information is updated.
    \a information is the new channel information.
*/

/*!
    Joins a MIX channel to become a participant of it.

    \a channelJid is the JID of the channel being joined. \a nickname is the
    nickname of the user which is usually required by the server (default: no
    nickname is set). \a nodes are the nodes of the channel that are
    subscribed to for receiving their updates (default: all nodes are
    subcribed to).

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::JoiningResult> QXmppMixManager::joinChannel(const QString &channelJid, const QString &nickname, QXmppMixConfigItem::Nodes nodes)
{
    return joinChannel(prepareJoinIq(channelJid, nickname, nodes));
}

/*!
    Joins a MIX channel via an invitation to become a participant of it.

    \a invitation is the invitation to the channel. \a nickname is the
    nickname of the user which is usually required by the server (default: no
    nickname is set). \a nodes are the nodes of the channel that are
    subscribed to for receiving their updates (default: all nodes are
    subcribed to).

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::JoiningResult> QXmppMixManager::joinChannel(const QXmppMixInvitation &invitation, const QString &nickname, QXmppMixConfigItem::Nodes nodes)
{
    auto iq = prepareJoinIq(invitation.channelJid(), nickname, nodes);

    // Submit the invitation only if it was generated by the channel and thus needed to join.
    if (!invitation.token().isEmpty()) {
        iq.setInvitation(invitation);
    }

    return joinChannel(std::move(iq));
}

/*!
    Updates the nickname within a channel.

    If the update succeeded, the new nickname is returned which may differ from the requested one.

    \a channelJid is the JID of the channel. \a nickname is the nickname to be
    set.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::NicknameResult> QXmppMixManager::updateNickname(const QString &channelJid, const QString &nickname)
{
    QXmppMixIq iq;
    iq.setType(QXmppIq::Set);
    iq.setTo(channelJid);
    iq.setActionType(QXmppMixIq::SetNick);
    iq.setNick(nickname);

    co_return parseIq<QXmppMixIq>(co_await client()->sendIq(std::move(iq)), [](QXmppMixIq &&iq) -> NicknameResult {
        return iq.nick();
    });
}

/*!
    Updates the subscriptions to nodes of a MIX channel.

    \a channelJid is the JID of the channel. \a subscriptionAdditions are the
    nodes to subscribe to. \a subscriptionRemovals are the nodes to
    unsubscribe from.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::SubscriptionResult> QXmppMixManager::updateSubscriptions(const QString &channelJid, QXmppMixConfigItem::Nodes subscriptionAdditions, QXmppMixConfigItem::Nodes subscriptionRemovals)
{
    QXmppMixSubscriptionUpdateIq iq;
    iq.setType(QXmppIq::Set);
    iq.setTo(channelJid);
    iq.setAdditions(subscriptionAdditions);
    iq.setRemovals(subscriptionRemovals);

    co_return mapSuccess(
        parseIq<QXmppMixSubscriptionUpdateIq>(co_await client()->sendIq(std::move(iq))),
        [](QXmppMixSubscriptionUpdateIq &&iq) {
            return Subscription { iq.additions(), iq.removals() };
        });
}

/*!
    Requests an invitation to a MIX channel that the invitee is not yet allowed to participate in.

    The invitee can use the invitation to join the channel.

    That invitation mechanism avoids storing allowed JIDs for an indefinite time if the
    corresponding user never joins the channel.
    By using this method, there is no need to allow the invitee to participate in the channel via
    allowJid().

    This method can be used in the following cases:
    \list
        \li The inviter is an administrator of the channel.
        \li The inviter is a participant of the channel and the channel allows all participants to
            invite new users.
    \endlist

    \a channelJid is the JID of the channel that the invitee is invited to.
    \a inviteeJid is the JID of the invitee.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::InvitationResult> QXmppMixManager::requestInvitation(const QString &channelJid, const QString &inviteeJid)
{
    QXmppMixInvitationRequestIq iq;
    iq.setType(QXmppIq::Get);
    iq.setTo(channelJid);
    iq.setInviteeJid(inviteeJid);

    co_return mapSuccess(
        parseIq<QXmppMixInvitationResponseIq>(co_await client()->sendIq(std::move(iq))),
        [](QXmppMixInvitationResponseIq &&iq) {
            return iq.invitation();
        });
}

/*!
    Requests all JIDs which are allowed to participate in the MIX channel with
    JID \a channelJid.

    The JIDs can specify users (e.g., "alice@example.org") or groups of users (e.g., "example.org")
    for allowing all users to participate that have a JID containing the specified domain.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::JidResult> QXmppMixManager::requestAllowedJids(const QString &channelJid)
{
    return requestJids(channelJid, ns_mix_node_allowed.toString());
}

/*!
    Allows a JID to participate in a MIX channel.

    The JID can specify a user (e.g., "alice@example.org") or a group of users (e.g., "example.org")
    for allowing all users to participate that have a JID containing the specified domain.

    Allowing a JID is only needed if the channel does not allow anyone to participate.
    That is the case when QXmppMixConfigItem::Node::AllowedJids exists for the channel.
    Use requestChannelConfiguration() and QXmppMixConfigItem::nodes() to determine that.
    Call updateChannelConfiguration() and QXmppMixConfigItem::setNodes() to update it accordingly.
    In order to allow all JIDs to participate in a channel, you need to remove
    QXmppMixConfigItem::Node::AllowedJids from the channel's nodes.

    \a channelJid is the JID of the channel. \a jid is the bare JID to be
    allowed.

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMixManager::allowJid(const QString &channelJid, const QString &jid)
{
    return addJidToNode(channelJid, ns_mix_node_allowed.toString(), jid);
}

/*!
    \fn QXmppMixManager::jidAllowed(const QString &channelJid, const QString &jid)

    Emitted when a JID is allowed to participate in a MIX channel.

    That happens if allowJid() was successful or if another resource or user did that.

    \a channelJid is the JID of the channel. \a jid is the allowed bare JID.
*/

/*!
    \fn QXmppMixManager::allJidsAllowed(const QString &channelJid)

    Emitted when all JIDs are allowed to participate in a MIX channel.

    That happens if QXmppMixConfigItem::Node::AllowedJids is removed from a channel.

    \a channelJid is the JID of the channel.
*/

/*!
    Disallows a formerly allowed JID to participate in a MIX channel.

    Only allowed JIDs can be disallowed via this method.
    In order to disallow other JIDs, use banJid().

    \a channelJid is the JID of the channel. \a jid is the bare JID to be
    disallowed.

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMixManager::disallowJid(const QString &channelJid, const QString &jid)
{
    return d->pubSubManager->retractItem(channelJid, ns_mix_node_allowed.toString(), jid);
}

/*!
    \fn QXmppMixManager::jidDisallowed(const QString &channelJid, const QString &jid)

    Emitted when a fomerly allowed JID is disallowed to participate in a MIX channel anymore.

    That happens if disallowJid() was successful or if another resource or user did that.

    \a channelJid is the JID of the channel. \a jid is the disallowed bare
    JID.
*/

/*!
    Disallows all formerly allowed JIDs to participate in the MIX channel
    with JID \a channelJid.

    Only allowed JIDs can be disallowed via this method.
    In order to disallow other JIDs, use banJid().

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMixManager::disallowAllJids(const QString &channelJid)
{
    return d->pubSubManager->purgeItems(channelJid, ns_mix_node_allowed.toString());
}

/*!
    \fn QXmppMixManager::allJidsDisallowed(const QString &channelJid)

    Emitted when no JID is allowed to participate in a MIX channel anymore.

    That happens if disallowAllJids() was successful or if another resource or user did that.

    \a channelJid is the JID of the channel.
*/

/*!
    Requests all JIDs which are not allowed to participate in the MIX channel
    with JID \a channelJid.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::JidResult> QXmppMixManager::requestBannedJids(const QString &channelJid)
{
    return requestJids(channelJid, ns_mix_node_banned.toString());
}

/*!
    Bans a JID from participating in a MIX channel.

    The JID can specify a user (e.g., "alice@example.org") or a group of users (e.g., "example.org")
    for banning all users that have a JID containing the specified domain.

    Before calling this, make sure that QXmppMixConfigItem::Node::BannedJids exists for the channel.
    Use requestChannelConfiguration() and QXmppMixConfigItem::nodes() to determine that.
    Call updateChannelConfiguration() and QXmppMixConfigItem::setNodes() to update it accordingly.

    \a channelJid is the JID of the channel. \a jid is the bare JID to be
    banned.

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMixManager::banJid(const QString &channelJid, const QString &jid)
{
    return addJidToNode(channelJid, ns_mix_node_banned.toString(), jid);
}

/*!
    \fn QXmppMixManager::jidBanned(const QString &channelJid, const QString &jid)

    Emitted when a JID is banned from participating in a MIX channel.

    That happens if banJid() was successful or if another resource or user did that.

    \a channelJid is the JID of the channel. \a jid is the banned bare JID.
*/

/*!
    Unbans a formerly banned JID from participating in a MIX channel.

    \a channelJid is the JID of the channel. \a jid is the bare JID to be
    unbanned.

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMixManager::unbanJid(const QString &channelJid, const QString &jid)
{
    return d->pubSubManager->retractItem(channelJid, ns_mix_node_banned.toString(), jid);
}

/*!
    \fn QXmppMixManager::jidUnbanned(const QString &channelJid, const QString &jid)

    Emitted when a formerly banned JID is unbanned from participating in a MIX channel.

    That happens if unbanJid() was successful or if another resource or user did that.

    \a channelJid is the JID of the channel. \a jid is the unbanned bare JID.
*/

/*!
    Unbans all formerly banned JIDs from participating in the MIX channel
    with JID \a channelJid.

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMixManager::unbanAllJids(const QString &channelJid)
{
    return d->pubSubManager->purgeItems(channelJid, ns_mix_node_banned.toString());
}

/*!
    \fn QXmppMixManager::allJidsUnbanned(const QString &channelJid)

    Emitted when all JIDs are unbanned from participating in a MIX channel.

    That happens if unbanAllJids() was successful or if another resource or user did that.
    Furthermore, that happens if QXmppMixConfigItem::Node::BannedJids is removed from a channel.

    \a channelJid is the JID of the channel.
*/

/*!
    Requests all participants of the MIX channel with JID \a channelJid.

    In the case of a channel that not everybody is allowed to participate in, the participants are a
    subset of the allowed JIDs.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::ParticipantResult> QXmppMixManager::requestParticipants(const QString &channelJid)
{
    co_return mapSuccess(
        co_await d->pubSubManager->requestItems<QXmppMixParticipantItem>(channelJid, ns_mix_node_participants.toString())
            .withContext(this),
        [](QXmppPubSubManager::Items<QXmppMixParticipantItem> items) {
            return items.items;
        });
}

/*!
    \fn QXmppMixManager::participantReceived(const QString &channelJid, const QXmppMixParticipantItem &participant)

    Emitted when a user joined a MIX channel or a participant is updated.

    \a channelJid is the JID of the channel that the user joined or whose
    participant is updated. \a participant is the new or updated participant.
*/

/*!
    \fn QXmppMixManager::participantLeft(const QString &channelJid, const QString &participantId)

    Emitted when a participant left the MIX channel.

    \a channelJid is the JID of the channel that is left by the participant.
    \a participantId is the ID of the left participant.
*/

/*!
    Leaves the MIX channel with JID \a channelJid.

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMixManager::leaveChannel(const QString &channelJid)
{
    QXmppMixIq iq;
    iq.setType(QXmppIq::Set);
    iq.setTo(client()->configuration().jidBare());
    iq.setActionType(QXmppMixIq::ClientLeave);
    iq.setChannelJid(channelJid);

    return client()->sendGenericIq(std::move(iq));
}

/*!
    Deletes the MIX channel with JID \a channelJid.

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMixManager::deleteChannel(const QString &channelJid)
{
    QXmppMixIq iq;
    iq.setType(QXmppIq::Set);
    iq.setTo(jidDomain(channelJid));
    iq.setActionType(QXmppMixIq::Destroy);
    iq.setChannelId(jidLocalpart(channelJid));

    return client()->sendGenericIq(std::move(iq));
}

/*!
    \fn QXmppMixManager::channelDeleted(const QString &channelJid)

    Emitted when a MIX channel is deleted.

    \a channelJid is the JID of the deleted channel.
*/

void QXmppMixManager::onRegistered(QXmppClient *client)
{
    d->client = client;
    d->discoveryManager = client->findExtension<QXmppDiscoveryManager>();
    Q_ASSERT_X(d->discoveryManager, "QXmppMixManager", "QXmppDiscoveryManager is missing");

    // the deprecated services() needs the services all the time
    d->servicesWatch = watchServices();
    d->services.setBinding([this] { return d->servicesWatch.services().value(); });

    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    d->servicesNotifier = d->services.addNotifier([this]() {
        Q_EMIT servicesChanged();
    });
    QT_WARNING_POP

    d->participantSupportWatch = watchParticipantSupport();
    d->messageArchivingSupportWatch = watchMessageArchivingSupport();
    d->participantSupport.setBinding([this] { return toSupport(d->participantSupportWatch); });
    d->messageArchivingSupport.setBinding([this] { return toSupport(d->messageArchivingSupportWatch); });

    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    d->participantSupportNotifier = d->participantSupport.addNotifier([this] {
        Q_EMIT participantSupportChanged();
    });
    d->messageArchivingSupportNotifier = d->messageArchivingSupport.addNotifier([this] {
        Q_EMIT messageArchivingSupportChanged();
    });
    QT_WARNING_POP

    d->pubSubManager = client->findExtension<QXmppPubSubManager>();
    Q_ASSERT_X(d->pubSubManager, "QXmppMixManager", "QXmppPubSubManager is missing");
}

void QXmppMixManager::onUnregistered(QXmppClient *client)
{
    disconnect(client, nullptr, this, nullptr);
    if (d->rosterManager) {
        disconnect(d->rosterManager, nullptr, this, nullptr);
        d->rosterManager = nullptr;
    }
    d->removeAllChannels();
    d->client = nullptr;
    d->servicesNotifier = {};
    d->services = QList<Service>();
    d->servicesWatch = {};
    d->participantSupport = Unknown;
    d->messageArchivingSupport = Unknown;
    d->participantSupportNotifier = {};
    d->messageArchivingSupportNotifier = {};
    d->participantSupportWatch = {};
    d->messageArchivingSupportWatch = {};
}

HookResult QXmppMixManager::handlePubSubEvent(const QDomElement &element, const QXmpp::Jid &pubSubService, const QString &nodeName)
{
    using enum HookResult;

    if (nodeName == ns_mix_node_allowed && QXmppPubSubEvent<QXmppPubSubBaseItem>::isPubSubEvent(element)) {
        QXmppPubSubEvent<QXmppPubSubBaseItem> event;
        event.parse(element);

        switch (event.eventType()) {
        // Items have been published.
        case QXmppPubSubEventBase::Items: {
            const auto items = event.items();
            for (const auto &item : items) {
                Q_EMIT jidAllowed(pubSubService, item.id());
            }
            break;
        }
        // Specific items are deleted.
        case QXmppPubSubEventBase::Retract: {
            const auto ids = event.retractIds();
            for (const auto &id : ids) {
                Q_EMIT jidDisallowed(pubSubService, id);
            }
            break;
        }
        // All items are deleted.
        case QXmppPubSubEventBase::Purge:
            Q_EMIT allJidsDisallowed(pubSubService);
            break;
        // The whole node is deleted.
        case QXmppPubSubEventBase::Delete:
            Q_EMIT allJidsAllowed(pubSubService);
            break;
        case QXmppPubSubEventBase::Configuration:
        case QXmppPubSubEventBase::Subscription:
            break;
        }

        return Stop;
    }

    if (nodeName == ns_mix_node_banned && QXmppPubSubEvent<QXmppPubSubBaseItem>::isPubSubEvent(element)) {
        QXmppPubSubEvent<QXmppPubSubBaseItem> event;
        event.parse(element);

        switch (event.eventType()) {
        // Items have been published.
        case QXmppPubSubEventBase::Items: {
            const auto items = event.items();
            for (const auto &item : items) {
                Q_EMIT jidBanned(pubSubService, item.id());
            }
            break;
        }
        // Specific items are deleted.
        case QXmppPubSubEventBase::Retract: {
            const auto ids = event.retractIds();
            for (const auto &id : ids) {
                Q_EMIT jidUnbanned(pubSubService, id);
            }
            break;
        }
        // All items are deleted.
        case QXmppPubSubEventBase::Purge:
        // The whole node is deleted.
        case QXmppPubSubEventBase::Delete:
            Q_EMIT allJidsUnbanned(pubSubService);
            break;
        case QXmppPubSubEventBase::Configuration:
        case QXmppPubSubEventBase::Subscription:
            break;
        }

        return Stop;
    }

    if (nodeName == ns_mix_node_config && QXmppPubSubEvent<QXmppMixConfigItem>::isPubSubEvent(element)) {
        QXmppPubSubEvent<QXmppMixConfigItem> event;
        event.parse(element);

        switch (event.eventType()) {
        case QXmppPubSubEventBase::Items: {
            // an event may contain no item
            if (const auto items = event.items(); !items.isEmpty()) {
                Q_EMIT channelConfigurationUpdated(pubSubService, items.constFirst());
            }
            break;
        }
        case QXmppPubSubEventBase::Retract:
        case QXmppPubSubEventBase::Purge:
        case QXmppPubSubEventBase::Delete:
        case QXmppPubSubEventBase::Configuration:
        case QXmppPubSubEventBase::Subscription:
            break;
        }

        return Stop;
    }

    if (nodeName == ns_mix_node_info && QXmppPubSubEvent<QXmppMixInfoItem>::isPubSubEvent(element)) {
        QXmppPubSubEvent<QXmppMixInfoItem> event;
        event.parse(element);

        switch (event.eventType()) {
        case QXmppPubSubEventBase::Items: {
            // an event may contain no item
            if (const auto items = event.items(); !items.isEmpty()) {
                Q_EMIT channelInformationUpdated(pubSubService, items.constFirst());
            }
            break;
        }
        case QXmppPubSubEventBase::Retract:
        case QXmppPubSubEventBase::Purge:
        case QXmppPubSubEventBase::Delete:
        case QXmppPubSubEventBase::Configuration:
        case QXmppPubSubEventBase::Subscription:
            break;
        }

        return Stop;
    }

    if (nodeName == ns_mix_node_participants && QXmppPubSubEvent<QXmppMixParticipantItem>::isPubSubEvent(element)) {
        QXmppPubSubEvent<QXmppMixParticipantItem> event;
        event.parse(element);

        switch (event.eventType()) {
        // Items have been published.
        case QXmppPubSubEventBase::Items: {
            const auto items = event.items();
            for (const auto &item : items) {
                d->updateParticipant(pubSubService, item.id(), jidBare(item.jid()));
                Q_EMIT participantReceived(pubSubService, item);
            }
            break;
        }
        // Specific items are deleted.
        case QXmppPubSubEventBase::Retract: {
            const auto ids = event.retractIds();
            for (const auto &id : ids) {
                d->updateParticipant(pubSubService, id, std::nullopt);
                Q_EMIT participantLeft(pubSubService, id);
            }
            break;
        }
        // All items are deleted.
        case QXmppPubSubEventBase::Purge:
        // The whole node is deleted.
        case QXmppPubSubEventBase::Delete:
            d->removeChannel(pubSubService);
            Q_EMIT channelDeleted(pubSubService);
            break;
        case QXmppPubSubEventBase::Configuration:
        case QXmppPubSubEventBase::Subscription:
            break;
        }

        return Stop;
    }

    return Continue;
}

/*!
    Pepares an IQ stanza for joining a MIX channel.

    \a channelJid is the JID of the channel being joined. \a nickname is the
    nickname of the user which is usually required by the server (default: no
    nickname is set). \a nodes are the nodes of the channel that are
    subscribed to for receiving their updates (default: all nodes are
    subcribed to).

    Returns the prepared MIX join IQ stanza.
*/
QXmppMixIq QXmppMixManager::prepareJoinIq(const QString &channelJid, const QString &nickname, QXmppMixConfigItem::Nodes nodes)
{
    QXmppMixIq iq;
    iq.setType(QXmppIq::Set);
    iq.setTo(client()->configuration().jidBare());
    iq.setActionType(QXmppMixIq::ClientJoin);
    iq.setChannelJid(channelJid);
    iq.setNick(nickname);
    iq.setSubscriptions(nodes);

    return iq;
}

/*!
    Joins a MIX channel using the IQ stanza \a iq for joining a channel.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::JoiningResult> QXmppMixManager::joinChannel(QXmppMixIq &&iq)
{
    co_return mapSuccess(
        parseIq<QXmppMixIq>(co_await client()->sendIq(std::move(iq))),
        [](QXmppMixIq iq) {
            return Participation { iq.participantId(), iq.nick(), iq.subscriptions() };
        });
}

/*!
    Requests all JIDs of a node belonging to a MIX.

    This is only used for nodes storing items with IDs representing JIDs.

    \a channelJid is the JID of the channel. \a node is the node to be
    queried.

    Returns the result of the action.
*/
QXmppTask<QXmppMixManager::JidResult> QXmppMixManager::requestJids(const QString &channelJid, const QString &node)
{
    co_return mapSuccess(
        co_await d->pubSubManager->requestItems(channelJid, node).withContext(this),
        [](QXmppPubSubManager::Items<QXmppPubSubBaseItem> items) {
            return transform<QList<Jid>>(items.items, [](const QXmppPubSubBaseItem &item) {
                return item.id();
            });
        });
}

/*!
    Adds a JID to a node of a MIX channel.

    This is only used for nodes storing items with IDs representing JIDs.

    \a channelJid is the JID of the channel. \a node is the node to which the
    JID is added. \a jid is the JID to be added.

    Returns the result of the action.
*/
QXmppTask<QXmppClient::EmptyResult> QXmppMixManager::addJidToNode(const QString &channelJid, const QString &node, const QString &jid)
{
    co_return mapToSuccess(co_await d->pubSubManager->publishItem(channelJid, node, QXmppPubSubBaseItem { jid }).withContext(this));
}

// Sets the participants of a joined channel as recipients of an encrypted message.
QXmppTask<void> QXmppMixManagerPrivate::resolveRecipients(Messages::OutgoingMessage &outgoing)
{
    const auto &message = outgoing.message();
    if (message.type() != QXmppMessage::GroupChat) {
        co_return;
    }
    const auto channelJid = jidBare(message.to());
    // recipients set by the sender are kept
    if (const auto channel = Jid::fromString(channelJid); !channel || outgoing.recipientJids() != QList<Jid> { *channel }) {
        co_return;
    }
    const auto joined = co_await isJoinedChannel(channelJid).withContext(q);
    if (!joined) {
        co_return;
    }

    // also the participants who are offline
    auto result = co_await requestParticipantJids(channelJid).withContext(q);
    if (auto *error = std::get_if<QXmppError>(&result)) {
        outgoing.setError(QXmppError { u"Could not retrieve the participants of the channel: "_s + error->description, SendError::EncryptionError });
        co_return;
    }

    const auto ownJid = ownBareJid(client);
    QList<Jid> recipients;
    for (const auto &participantJid : std::get<QList<QString>>(result)) {
        const auto jid = parseBareJid(participantJid);
        if (!jid) {
            outgoing.setError(QXmppError { u"Messages to channels hiding the JIDs of their participants cannot be encrypted"_s, SendError::EncryptionError });
            co_return;
        }
        if (jid != ownJid && !recipients.contains(*jid)) {
            recipients.append(*jid);
        }
    }
    outgoing.recipientJids() = recipients;
}

// The channel stamps the real JID of the sender of channel messages (XEP-0405) and reflects
// messages to their sender (XEP-0369).
QXmppTask<HookResult> QXmppMixManagerPrivate::resolveSender(Messages::Context &context)
{
    const auto &message = context.message();
    const auto channelJid = jidBare(message.from());
    auto pendingItr = message.originId().isEmpty() ? pendingMessages.end() : pendingMessages.find(message.originId());
    // the server may bounce errors without the original payload, but with the 'id' (RFC 6120)
    if (pendingItr == pendingMessages.end() && message.type() == QXmppMessage::Error && !message.id().isEmpty()) {
        pendingItr = std::ranges::find_if(pendingMessages, [&](const auto &entry) { return entry.second.stanzaId == message.id(); });
    }
    const bool pending = pendingItr != pendingMessages.end() && pendingItr->second.channelJid == channelJid;
    const auto originId = pending ? pendingItr->first : QString();

    if (message.type() == QXmppMessage::Error) {
        if (pending && !isJoinedMucRoom(channelJid)) {
            finishPendingMessage(originId, QXmppError { message.error().text(), message.error() });
            // the error is reported to the sender
            co_return HookResult::Stop;
        }
        co_return HookResult::Continue;
    }
    if (message.type() != QXmppMessage::GroupChat || (message.mixUserJid().isEmpty() && !pending)) {
        co_return HookResult::Continue;
    }
    const auto senderJid = jidBare(message.mixUserJid());
    const auto participantId = jidResource(message.from());
    const bool fromArchive = context.origin() == Messages::Origin::Mam;
    const auto stanzaIds = message.stanzaIds();
    const auto stanzaId = std::ranges::find(stanzaIds, channelJid, &QXmppStanzaId::by);
    const auto archiveId = stanzaId == stanzaIds.end() ? std::nullopt : std::make_optional(*stanzaId);

    // Only the channel can stamp the sender, anybody else (e.g., an occupant of a MUC room) could
    // add the element to their message.
    const auto joined = co_await isJoinedChannel(channelJid).withContext(q);
    if (!joined) {
        co_return HookResult::Continue;
    }
    if (const auto sender = Jid::fromString(senderJid)) {
        context.setSenderJid(sender);
    }

    // Other participants could send a message with the same origin ID. The own participant ID is
    // stored in the roster, the JID of the sender is used if it is missing. If neither is known,
    // the origin ID is trusted: the other participants only learn it from the reflection.
    if (pending && !fromArchive) {
        const auto ownParticipantId = rosterManager ? rosterManager->getRosterEntry(channelJid).mixParticipantId() : QString();
        bool own = true;
        if (!ownParticipantId.isEmpty()) {
            own = participantId == ownParticipantId;
        } else if (!senderJid.isEmpty()) {
            own = senderJid == client->configuration().jidBare();
        }
        if (own) {
            finishPendingMessage(originId, Messages::Confirmation { archiveId });
        }
    }
    co_return HookResult::Continue;
}

HookResult QXmppMixManagerPrivate::prepareMessage(Messages::OutgoingMessage &outgoing)
{
    auto &message = outgoing.message();
    if (message.type() == QXmppMessage::GroupChat) {
        setReflectionIds(message);
    }
    return HookResult::Continue;
}

// Waits for the reflection of a message sent to a joined channel or an error.
QXmppTask<void> QXmppMixManagerPrivate::confirmDelivery(const Messages::OutgoingMessage &outgoing, std::optional<Result<Messages::Confirmation>> &confirmation)
{
    const auto &message = outgoing.message();
    const auto originId = message.originId();
    const auto stanzaId = message.id();
    const auto channelJid = jidBare(message.to());
    if (message.type() != QXmppMessage::GroupChat || originId.isEmpty() || pendingMessages.contains(originId) || isJoinedMucRoom(channelJid)) {
        co_return;
    }

    // registered before waiting for the roster, the reflection may arrive in the meantime
    QXmppPromise<Result<Messages::Confirmation>> promise;
    auto reflected = promise.task();
    std::unique_ptr<QTimer, DeleteLaterDeleter> timer(new QTimer());
    timer->setSingleShot(true);
    QObject::connect(timer.get(), &QTimer::timeout, q, [this, originId]() {
        finishPendingMessage(originId, QXmppError { u"Sending message timed out."_s, SendError::ConfirmationTimeout });
    });
    timer->start(MixReflectionTimeout);
    pendingMessages.emplace(originId, MixPendingMessage { channelJid, stanzaId, std::move(promise), std::move(timer) });

    const auto joined = co_await isJoinedChannel(channelJid).withContext(q);
    if (!joined) {
        if (auto itr = pendingMessages.find(originId); itr != pendingMessages.end() && itr->second.channelJid == channelJid) {
            pendingMessages.erase(itr);
        }
        // An error bounced while waiting for the roster has been consumed by resolveSender(), it
        // is reported to the sender instead. A timeout only applies to channels.
        if (reflected.isFinished()) {
            auto result = reflected.takeResult();
            if (auto *error = std::get_if<QXmppError>(&result); error && error->value<SendError>() != SendError::ConfirmationTimeout) {
                confirmation = std::move(result);
            }
        }
        co_return;
    }
    // confirmation stays valid until this has finished
    confirmation = co_await reflected.withContext(q);
}

void QXmppMixManagerPrivate::finishPendingMessage(const QString &originId, Result<Messages::Confirmation> &&result)
{
    auto itr = pendingMessages.find(originId);
    if (itr == pendingMessages.end()) {
        return;
    }
    auto pending = std::move(itr->second);
    pendingMessages.erase(itr);
    pending.promise.finish(std::move(result));
}

// Whether the own account is a participant of the MIX channel \a jid, i.e., it is in the roster.
// A MUC room joined by this client is handled by QXmppMucManagerV2 instead, even if the account is
// also a participant of a MIX channel with the same JID (e.g., of a service providing both).
QXmppTask<bool> QXmppMixManagerPrivate::isJoinedChannel(QString jid)
{
    if (!client) {
        co_return false;
    }
    if (isJoinedMucRoom(jid)) {
        co_return false;
    }
    if (!rosterManager) {
        rosterManager = client->findExtension<QXmppRosterManager>();
        if (!rosterManager) {
            co_return false;
        }
        // the participants of a left or rejoined channel are retrieved again
        auto remove = [this](const QString &jid) { removeChannel(jid); };
        QObject::connect(rosterManager, &QXmppRosterManager::itemAdded, q, remove);
        QObject::connect(rosterManager, &QXmppRosterManager::itemRemoved, q, remove);
    }
    // Messages may be sent and received before the roster of a new stream. If its request fails,
    // the cached roster is used.
    co_await rosterManager->waitForSync().withContext(q);
    if (!client || !rosterManager) {
        co_return false;
    }
    co_return rosterManager->getRosterEntry(jid).isMixChannel();
}

bool QXmppMixManagerPrivate::isJoinedMucRoom(const QString &jid) const
{
    if (auto *mucManager = client ? client->findExtension<QXmppMucManagerV2>() : nullptr) {
        // a handle of a left room may still exist
        if (auto room = mucManager->findRoom(jid); room && (room->joined().value() || room->joining().value())) {
            return true;
        }
    }
    return false;
}

static QList<QString> participantJids(const std::unordered_map<QString, QString> &jids)
{
    return transform<QList<QString>>(jids, [](const auto &entry) { return entry.second; });
}

// The bare JIDs of the participants of the channel (empty if hidden), retrieved once per session.
QXmppTask<Result<QList<QString>>> QXmppMixManagerPrivate::requestParticipantJids(const QString &channelJid)
{
    auto itr = channels.find(channelJid);
    if (itr == channels.end()) {
        itr = channels.emplace(channelJid, MixChannelParticipants { .generation = nextGeneration++ }).first;
    }
    auto &channel = itr->second;
    if (channel.jids) {
        return makeReadyTask<Result<QList<QString>>>(participantJids(*channel.jids));
    }
    QXmppPromise<Result<QList<QString>>> promise;
    auto task = promise.task();
    channel.waiters.push_back(std::move(promise));
    if (channel.waiters.size() == 1) {
        fetchParticipantJids(channelJid, channel.generation);
    }
    return task;
}

QXmppTask<void> QXmppMixManagerPrivate::fetchParticipantJids(QString channelJid, uint64_t generation)
{
    auto result = co_await q->requestParticipants(channelJid).withContext(q);

    auto itr = channels.find(channelJid);
    if (itr == channels.end() || itr->second.generation != generation) {
        // the waiters have been finished when the channel was removed
        co_return;
    }
    auto &channel = itr->second;

    if (auto *error = std::get_if<QXmppError>(&result)) {
        // the next message retries
        auto removed = std::move(channel);
        channels.erase(itr);
        finishWaiters(removed, *error);
        co_return;
    }

    std::unordered_map<QString, QString> jids;
    for (const auto &participant : std::get<QList<QXmppMixParticipantItem>>(result)) {
        jids.insert_or_assign(participant.id(), jidBare(participant.jid()));
    }
    for (auto &[id, jid] : channel.changes) {
        if (jid) {
            jids.insert_or_assign(id, *jid);
        } else {
            jids.erase(id);
        }
    }
    channel.changes.clear();
    channel.jids = std::move(jids);

    const auto participants = participantJids(*channel.jids);
    auto waiters = std::move(channel.waiters);
    channel.waiters.clear();
    for (auto &waiter : waiters) {
        waiter.finish(participants);
    }
}

// Applies a participant event, \a jid is nullopt if the participant left.
void QXmppMixManagerPrivate::updateParticipant(const QString &channelJid, const QString &participantId, std::optional<QString> jid)
{
    auto itr = channels.find(jidBare(channelJid));
    if (itr == channels.end() || participantId.isEmpty()) {
        return;
    }
    auto &channel = itr->second;
    if (channel.jids) {
        if (jid) {
            channel.jids->insert_or_assign(participantId, *jid);
        } else {
            channel.jids->erase(participantId);
        }
    } else {
        channel.changes.insert_or_assign(participantId, std::move(jid));
    }
}

void QXmppMixManagerPrivate::removeChannel(const QString &channelJid)
{
    auto itr = channels.find(jidBare(channelJid));
    if (itr == channels.end()) {
        return;
    }
    auto removed = std::move(itr->second);
    channels.erase(itr);
    finishWaiters(removed, QXmppError { u"The participants of the channel changed"_s, SendError::EncryptionError });
}

void QXmppMixManagerPrivate::removeAllChannels()
{
    // the reflections of messages sent in the previous session are not received anymore
    auto messages = std::move(pendingMessages);
    pendingMessages.clear();
    for (auto &[_, pending] : messages) {
        pending.promise.finish(QXmppError { u"The session has ended"_s, SendError::Disconnected });
    }

    auto removed = std::move(channels);
    channels.clear();
    for (auto &[_, channel] : removed) {
        finishWaiters(channel, QXmppError { u"The session has ended"_s, SendError::Disconnected });
    }
}

void QXmppMixManagerPrivate::finishWaiters(MixChannelParticipants &channel, const QXmppError &error)
{
    auto waiters = std::move(channel.waiters);
    channel.waiters.clear();
    for (auto &waiter : waiters) {
        waiter.finish(error);
    }
}
