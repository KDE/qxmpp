// SPDX-FileCopyrightText: 2016 Niels Ole Salscheider <niels_ole@salscheider-online.de>
// SPDX-FileCopyrightText: 2022 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppMamManager.h"

#include "QXmppClient.h"
#include "QXmppClient_p.h"
#include "QXmppConstants_p.h"
#include "QXmppDataForm.h"
#include "QXmppDiscoveryManager.h"
#include "QXmppDiscoveryManager_p.h"
#include "QXmppE2eeExtension.h"
#include "QXmppIncomingMessages_p.h"
#include "QXmppJid_p.h"
#include "QXmppMessage.h"
#include "QXmppMessageContext.h"
#include "QXmppMessageContext_p.h"
#include "QXmppMessages.h"
#include "QXmppPromise.h"
#include "QXmppStanzaHandling_p.h"
#include "QXmppUtils.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "Async.h"
#include "StringLiterals.h"

#include <algorithm>
#include <unordered_map>

#include <QDomElement>

using namespace QXmpp;
using namespace QXmpp::Private;
using namespace QXmpp::Messages;

template<typename T>
auto sum(const T &c)
{
    return std::accumulate(c.begin(), c.end(), 0);
}

// XEP-0203: Delayed Delivery of the forwarded message, added by the archive
struct MamDelay {
    QDateTime stamp;
    std::optional<Jid> from;

    void apply(QXmppMessage &message) const
    {
        message.setStamp(stamp);
        message.setStampBy(from);
    }
};

struct MamMessage {
    QDomElement element;
    std::optional<MamDelay> delay;
    // ID in the archive
    QString id;
};

enum EncryptedType { Unencrypted,
                     Encrypted };

QXmppMessage parseMamMessage(const MamMessage &mamMessage, EncryptedType encrypted)
{
    QXmppMessage m;
    m.parse(mamMessage.element, encrypted == Encrypted ? ScePublic : SceAll);
    if (mamMessage.delay) {
        mamMessage.delay->apply(m);
    }
    return m;
}

std::optional<std::tuple<MamMessage, QString>> parseMamMessageResult(const QDomElement &messageEl)
{
    auto resultElement = firstChildElement(messageEl, u"result", ns_mam);
    if (resultElement.isNull()) {
        return {};
    }

    auto forwardedElement = firstChildElement(resultElement, u"forwarded", ns_forwarding);
    if (forwardedElement.isNull()) {
        return {};
    }

    auto queryId = resultElement.attribute(u"queryid"_s);

    auto messageElement = firstChildElement(forwardedElement, u"message", ns_client);
    if (messageElement.isNull()) {
        return {};
    }

    auto parseDelay = [](const auto &forwardedEl) -> std::optional<MamDelay> {
        auto delayEl = firstChildElement(forwardedEl, u"delay", ns_delayed_delivery);
        if (!delayEl.isNull()) {
            return MamDelay {
                QXmppUtils::datetimeFromString(delayEl.attribute(u"stamp"_s)),
                Jid::fromString(delayEl.attribute(u"from"_s)),
            };
        }
        return {};
    };

    return { { MamMessage { messageElement, parseDelay(forwardedElement), resultElement.attribute(u"id"_s) }, queryId } };
}

// Real JID of the sender reported by a MUC archive (XEP-0313). Only used if there is exactly one,
// as a sender could add such an element to its message.
static std::optional<Jid> occupantJid(const QDomElement &messageElement)
{
    QString jid;
    int count = 0;
    for (const auto &x : iterChildElements(messageElement, u"x", ns_muc_user)) {
        for (const auto &item : iterChildElements(x, u"item")) {
            if (auto itemJid = item.attribute(u"jid"_s); !itemJid.isEmpty()) {
                jid = itemJid;
                count++;
            }
        }
    }
    return count == 1 ? Jid::fromString(jid) : std::nullopt;
}

struct RetrieveRequestState {
    // JID the query has been sent to, the results must be sent from it
    Jid queriedJid;
    // the messages have been requested in reverse order
    bool flipPage = false;
    QXmppPromise<Mam::RetrieveResult> promise = {};
    Mam::QueryResult result = {};
    // processed messages in the order of the archive, empty for dropped or consumed messages and
    // messages still being processed
    std::vector<std::optional<Context>> messages = {};
    // messages still being processed by the message pipeline
    uint runningJobs = 0;
    // the result IQ has been received
    bool resultReceived = false;
    // archive ID of the first message received
    QString firstResultId = {};

    void finish()
    {
        std::vector<Context> results;
        results.reserve(messages.size());
        for (auto &context : messages) {
            if (context) {
                results.push_back(std::move(*context));
            }
        }
        // Archives without urn:xmpp:mam:2#extended may ignore <flip-page/>. Flipping doesn't change
        // the result set, so the page has only been flipped if the first message received is not
        // the first one of the result set.
        if (flipPage && firstResultId != result.resultSetReply.first()) {
            std::ranges::reverse(results);
        }
        promise.finish(Mam::Page { std::move(result), std::move(results) });
    }
};

class QXmppMamManagerPrivate
{
public:
    explicit QXmppMamManagerPrivate(QXmppMamManager *q) : q(q) { }

    bool isFromQueriedJid(const Jid &queriedJid, const QString &from) const;
    void processMessage(const QString &queryId, RetrieveRequestState &state, MamMessage &&message);
    QXmppTask<std::optional<Context>> decryptLegacy(QXmppE2eeExtension *e2eeExt, Context context, MamMessage message);
    void finishMessage(const QString &queryId, size_t index, std::optional<Context> &&context);

    QXmppMamManager *q;
    // std::string because older Qt 5 versions don't add std::hash support for QString
    std::unordered_map<std::string, RetrieveRequestState> ongoingRequests;
    // queried JIDs of the running queries of retrieveArchivedMessages() by query ID
    std::unordered_map<std::string, Jid> signalQueries;
};

/*!
    \namespace QXmpp::Mam
    \inmodule QXmpp

    Types of \xep{0313}{Message Archive Management}, see QXmppMamManager.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::Mam::Query
    \inmodule QXmpp
    \inheaderfile QXmppMamManager.h

    Archive query of QXmppMamManager::retrieve().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::Mam::Query::to

    The archive to query, the one of the own account if not set.
*/

/*!
    \variable QXmpp::Mam::Query::node

    The PubSub node to query, usually empty.
*/

/*!
    \variable QXmpp::Mam::Query::with

    Only returns messages exchanged with this JID if set.
*/

/*!
    \variable QXmpp::Mam::Query::start

    Only returns messages after this time if valid.
*/

/*!
    \variable QXmpp::Mam::Query::end

    Only returns messages before this time if valid.
*/

/*!
    \variable QXmpp::Mam::Query::beforeId

    Only returns messages before the message with this archive ID if set. In contrast to
    QXmppResultSetQuery::before(), this does not page backwards through the results.

    This requires the archive to support QXmpp::Namespace::Mam2Extended. The query fails with
    QXmppStanza::Error::ItemNotFound if the archive does not contain the message.
*/

/*!
    \variable QXmpp::Mam::Query::afterId

    Only returns messages after the message with this archive ID if set. Together with beforeId,
    the messages between two known messages can be retrieved.

    This requires the archive to support QXmpp::Namespace::Mam2Extended. The query fails with
    QXmppStanza::Error::ItemNotFound if the archive does not contain the message.
*/

/*!
    \variable QXmpp::Mam::Query::ids

    Only returns the messages with these archive IDs if set.

    This requires the archive to support QXmpp::Namespace::Mam2Extended. The query fails with
    QXmppStanza::Error::ItemNotFound if the archive does not contain one of the messages.
*/

/*!
    \variable QXmpp::Mam::Query::includeGroupchat

    Whether messages of type groupchat should be returned from the archive of the account. If
    unset, it depends on the server whether they are returned.

    This must only be set if the archive supports QXmpp::Namespace::Mam2GroupchatField. Servers
    that store groupchat messages in the archive of the account support
    QXmpp::Namespace::Mam2GroupchatAvailable.
*/

/*!
    \variable QXmpp::Mam::Query::additionalFields

    Further fields of the query form, e.g. fields specific to a server. The fields supported by an
    archive can be requested using QXmppMamManager::requestQueryForm().
*/

/*!
    \variable QXmpp::Mam::Query::resultSetQuery

    Limits the number of results and pages through the archive (\xep{0059}{Result Set Management}).
*/

/*!
    \variable QXmpp::Mam::Query::flipPage

    Whether the archive should send the messages of the page in reverse order, i.e. the newest
    message first. This can be used to show the newest messages first via the
    QXmpp::Mam::MessageReceived hook when loading older messages. It does not change which
    messages are returned and the messages of QXmpp::Mam::Page are still in chronological order.

    This requires the archive to support QXmpp::Namespace::Mam2Extended. Other archives may ignore
    it, the QXmpp::Mam::MessageReceived hook then gets the oldest message first. The order of
    QXmpp::Mam::Page::messages is checked against the result set reply, so it is chronological
    either way, unless the archive sends no result set reply.
*/

/*!
    \struct QXmpp::Mam::Page
    \inmodule QXmpp
    \inheaderfile QXmppMamManager.h

    Result of QXmppMamManager::retrieve().

    \since QXmpp 1.18
*/

/*!
    \variable QXmpp::Mam::Page::result

    The end of the results, it contains the result set reply for paging.
*/

/*!
    \variable QXmpp::Mam::Page::messages

    The processed messages in the order of the archive (also if QXmpp::Mam::Query::flipPage was
    set). Messages consumed by a handler of QXmpp::Mam::MessageReceived are not contained.
*/

/*!
    \typedef QXmpp::Mam::RetrieveResult

    Page or QXmppError.

    \since QXmpp 1.18
*/

/*!
    \struct QXmpp::Mam::MessageReceived
    \inmodule QXmpp
    \inheaderfile QXmppMamManager.h
    \ingroup qxmpp-hook-list

    Hook run for each message of a query of QXmppMamManager::retrieve() as soon as it has been
    processed by the message pipeline (see QXmpp::Messages), i.e. before the query has finished.
    This way, the messages can be shown while further ones are still retrieved. The
    QXmpp::Messages::ArchiveInfo attachment of the context contains the ID of the query.

    Messages of a conversation are passed in the order they are sent by the archive, i.e. in
    chronological order or reversed if QXmpp::Mam::Query::flipPage is set and supported by the
    archive. Handlers returning
    QXmpp::HookResult::Stop consume the message, it is then not contained in the result of the
    query. If the query fails, the hook is still run for the messages received before.

    The QXmpp::Messages::Received hook is not run for archived messages.

    \include hook-usage.qdocinc QXmpp::Mam::MessageReceived

    \since QXmpp 1.18
*/

/*!
    \struct QXmppMamManager::RetrievedMessages
    \inmodule QXmpp
    \inheaderfile QXmppMamManager.h

    \brief Contains all retrieved messages and the result IQ that can be used for pagination.

    \since QXmpp 1.5

    \deprecated since QXmpp 1.18, use retrieve() and QXmpp::Mam::Page
*/

/*!
    \variable QXmppMamManager::RetrievedMessages::result

    The returned result IQ from the MAM server.
*/

/*!
    \variable QXmppMamManager::RetrievedMessages::messages

    A vector of retrieved QXmppMessage objects.
*/

/*!
    \typedef QXmppMamManager::RetrieveResult

    Contains RetrievedMessages or an QXmppError.

    \since QXmpp 1.5

    \deprecated since QXmpp 1.18, use retrieve() and QXmpp::Mam::RetrieveResult
*/

QXmppMamManager::QXmppMamManager()
    : d(std::make_unique<QXmppMamManagerPrivate>(this))
{
    hooks().add<Connection::StanzaReceived>(Private::unencryptedStanzaHandler(this, &QXmppMamManager::handleIncomingStanza));
    hooks().add<Disco::CollectInfo>([](QList<QString> &features, auto &) {
        // XEP-0313: Message Archive Management
        features << staticString(ns_mam);
    });
}

QXmppMamManager::~QXmppMamManager() = default;

/*!
    Returns a watch on whether the own account supports \xep{0313}{Message Archive Management}.

    The information is requested as long as a copy of the watch exists and shared with all other
    watches on the account information. This requires the QXmppDiscoveryManager to be registered
    with the client. If the manager is not registered with a client, a watch that never loads is
    returned.

    \since QXmpp 1.17
*/
QXmppDiscoFeatureWatch QXmppMamManager::watchAccountSupport() const
{
    return watchAccountFeature(client(), QXmpp::Namespace::Mam2);
}

bool QXmppMamManager::handleIncomingStanza(const QDomElement &element)
{
    if (element.tagName() == u"message") {
        if (auto result = parseMamMessageResult(element)) {
            auto &[message, queryId] = *result;

            auto itr = d->ongoingRequests.find(queryId.toStdString());
            if (itr != d->ongoingRequests.end()) {
                // task-based API
                if (!d->isFromQueriedJid(itr->second.queriedJid, element.attribute(u"from"_s))) {
                    warning(u"Ignoring MAM result from unexpected sender "_s + element.attribute(u"from"_s));
                    return true;
                }
                d->processMessage(queryId, itr->second, std::move(message));
            } else {
                // Signal-based API. The archive of queries sent manually via QXmppMamQueryIq is
                // unknown, their results are only accepted from the own archive. Anyone else could
                // send messages with any sender.
                const auto from = element.attribute(u"from"_s);
                const auto signalItr = d->signalQueries.find(queryId.toStdString());
                const auto accepted = signalItr != d->signalQueries.end()
                    ? d->isFromQueriedJid(signalItr->second, from)
                    : from.isEmpty() || jidsEqual(from, client()->configuration().jidBare());
                if (!accepted) {
                    warning(u"Ignoring MAM result from unexpected sender "_s + element.attribute(u"from"_s));
                    return true;
                }
                Q_EMIT archivedMessageReceived(queryId, parseMamMessage(message, Unencrypted));
            }
            return true;
        }
    } else if (auto iq = Iq::Result<Mam::QueryResult>::fromDom(element)) {
        // results of queries not sent via retrieveArchivedMessages()
        Q_EMIT resultsRecieved(iq->id, iq->payload.resultSetReply, iq->payload.complete);
        return true;
    }

    return false;
}

static QXmppDataForm buildForm(const Mam::Query &query)
{
    QList<QXmppDataForm::Field> fields;

    auto addField = [&](QXmppDataForm::Field::Type type, const QString &key, const QVariant &value) {
        QXmppDataForm::Field field(type);
        field.setKey(key);
        field.setValue(value);
        fields << field;
    };

    addField(QXmppDataForm::Field::HiddenField, u"FORM_TYPE"_s, staticString(ns_mam));
    if (query.with) {
        addField(QXmppDataForm::Field::JidSingleField, u"with"_s, query.with->toString());
    }
    if (query.start.isValid()) {
        addField(QXmppDataForm::Field::TextSingleField, u"start"_s, QXmppUtils::datetimeToString(query.start));
    }
    if (query.end.isValid()) {
        addField(QXmppDataForm::Field::TextSingleField, u"end"_s, QXmppUtils::datetimeToString(query.end));
    }
    if (!query.beforeId.isEmpty()) {
        addField(QXmppDataForm::Field::TextSingleField, u"before-id"_s, query.beforeId);
    }
    if (!query.afterId.isEmpty()) {
        addField(QXmppDataForm::Field::TextSingleField, u"after-id"_s, query.afterId);
    }
    if (!query.ids.isEmpty()) {
        addField(QXmppDataForm::Field::ListMultiField, u"ids"_s, QStringList(query.ids));
    }
    if (query.includeGroupchat) {
        addField(QXmppDataForm::Field::BooleanField, u"include-groupchat"_s, *query.includeGroupchat);
    }
    fields << query.additionalFields;

    QXmppDataForm form;
    form.setType(QXmppDataForm::Submit);
    form.setFields(fields);
    return form;
}

/*!
    Retrieves archived messages. For each received message, the
    archivedMessageReceived() signal is emitted. Once all messages are received,
    the resultsRecieved() signal is emitted. It returns a result set that can
    be used to page through the results.
    The number of results may be limited by the server.

    \warning This API does not work with end-to-end encrypted messages. You can
    use retrieve() for that.

    \a to is an optional entity that should be queried. Leave this empty to query the local
    archive. \a node is an optional node that should be queried. This is used when querying a
    pubsub node. \a jid is an optional JID to filter the results. \a start is an optional start
    time to filter the results, \a end an optional end time to filter the results.
    \a resultSetQuery is an optional Result Set Management query. This can be used to limit the
    number of results and to page through the archive.

    Returns the query id of the request. This can be used to associate the corresponding
    resultsRecieved signal.
*/
QString QXmppMamManager::retrieveArchivedMessages(const QString &to,
                                                  const QString &node,
                                                  const QString &jid,
                                                  const QDateTime &start,
                                                  const QDateTime &end,
                                                  const QXmppResultSetQuery &resultSetQuery)
{
    // random, so other entities can't guess it and inject results
    auto queryId = QXmppUtils::generateStanzaUuid();

    auto toJid = Jid::fromString(to);
    auto withJid = Jid::fromString(jid);
    if ((!to.isEmpty() && !toJid) || (!jid.isEmpty() && !withJid)) {
        warning(u"MAM query failed: Invalid JID"_s);
        return queryId;
    }

    const auto queriedJid = toJid ? toJid : ownBareJid(client());
    if (!queriedJid) {
        warning(u"MAM query failed: The account JID is invalid"_s);
        return queryId;
    }

    Iq::Set<Mam::QueryRequest> request {
        .to = toJid,
        .payload = Mam::QueryRequest {
            .queryId = queryId,
            .node = node,
            .form = buildForm(Mam::Query { .with = withJid, .start = start, .end = end }),
            .resultSetQuery = resultSetQuery,
        },
    };
    d->signalQueries.insert({ queryId.toStdString(), *queriedJid });
    client()->sendIq(std::move(request)).then(this, [this, queryId](Result<Mam::QueryResult> &&result) {
        d->signalQueries.erase(queryId.toStdString());
        if (hasError(result)) {
            warning(u"MAM query failed: "_s + getError(result).description);
            return;
        }
        const auto &queryResult = getValue(result);
        Q_EMIT resultsRecieved(queryId, queryResult.resultSetReply, queryResult.complete);
    });
    return queryId;
}

/*!
    Retrieves archived messages and reports all messages at once via a QFuture.

    This function tries to decrypt encrypted messages. Use retrieve() to get the result of the
    decryption and the resolved sender of the messages.

    The number of results may be limited by the server.

    \a to is an optional entity that should be queried. Leave this empty to query the local
    archive. \a node is an optional node that should be queried. This is used when querying a
    pubsub node. \a jid is an optional JID to filter the results. \a start is an optional start
    time to filter the results, \a end an optional end time to filter the results.
    \a resultSetQuery is an optional Result Set Management query. This can be used to limit the
    number of results and to page through the archive.

    Returns the result of the query.

    \since QXmpp 1.5

    \deprecated since QXmpp 1.18, use retrieve()
*/
QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
QXmppTask<QXmppMamManager::RetrieveResult> QXmppMamManager::retrieveMessages(const QString &to, const QString &node, const QString &jid, const QDateTime &start, const QDateTime &end, const QXmppResultSetQuery &resultSetQuery)
{
    auto toJid = parseOptionalJidArgument(to);
    auto withJid = parseOptionalJidArgument(jid);
    for (const auto *parsed : { &toJid, &withJid }) {
        if (const auto *error = std::get_if<QXmppError>(parsed)) {
            return makeReadyTask<RetrieveResult>(*error);
        }
    }

    return retrieve(Mam::Query { .to = std::get<std::optional<Jid>>(toJid), .node = node, .with = std::get<std::optional<Jid>>(withJid), .start = start, .end = end, .resultSetQuery = resultSetQuery }).then(this, [](Mam::RetrieveResult &&result) -> RetrieveResult {
        if (auto *error = std::get_if<QXmppError>(&result)) {
            return std::move(*error);
        }
        auto &page = std::get<Mam::Page>(result);
        QList<QXmppMessage> messages;
        messages.reserve(page.messages.size());
        for (auto &context : page.messages) {
            messages.append(std::move(context.message()));
        }
        QXmppMamResultIq resultIq;
        resultIq.setType(QXmppIq::Result);
        resultIq.setResultSetReply(page.result.resultSetReply);
        resultIq.setComplete(page.result.complete);
        return RetrievedMessages { std::move(resultIq), std::move(messages) };
    });
}
QT_WARNING_POP

/*!
    Retrieves archived messages and returns them with their context.

    The messages are processed by the message pipeline (see QXmpp::Messages): The real sender is
    resolved (QXmpp::Messages::ResolveSender) and encrypted messages are decrypted. The
    QXmpp::Messages::Received hook is not run for them and they are not delivered via
    QXmppClient::messageReceived(). Each context has the origin QXmpp::Messages::Origin::Mam
    and a QXmpp::Messages::ArchiveInfo attachment. Messages without content after the decryption
    (e.g. key exchanges) are not returned. To process the messages while the query is still
    running, use the QXmpp::Mam::MessageReceived hook.

    The number of results may be limited by the server, see \a query's result set query for
    paging through the archive.

    \since QXmpp 1.18
*/
QXmppTask<Mam::RetrieveResult> QXmppMamManager::retrieve(const Mam::Query &query)
{
    const auto queriedJid = query.to ? query.to : ownBareJid(client());
    if (!queriedJid) {
        return makeReadyTask<Mam::RetrieveResult>(QXmppError { u"The account JID is invalid"_s, {} });
    }

    // random, so other entities can't guess it and inject results
    auto queryId = QXmppUtils::generateStanzaUuid();

    auto [itr, inserted] = d->ongoingRequests.insert({ queryId.toStdString(), RetrieveRequestState { .queriedJid = *queriedJid, .flipPage = query.flipPage } });
    Q_ASSERT(inserted);

    // create task here; promise could finish immediately after client()->sendIq()
    auto task = itr->second.promise.task();

    // the messages are processed as they arrive, see handleIncomingStanza()
    Iq::Set<Mam::QueryRequest> request {
        .to = query.to,
        .payload = Mam::QueryRequest {
            .queryId = queryId,
            .node = query.node,
            .form = buildForm(query),
            .resultSetQuery = query.resultSetQuery,
            .flipPage = query.flipPage,
        },
    };
    client()->sendIq(std::move(request)).then(this, [this, queryId](Result<Mam::QueryResult> &&result) {
        auto itr = d->ongoingRequests.find(queryId.toStdString());
        if (itr == d->ongoingRequests.end()) {
            return;
        }
        auto &state = itr->second;

        // handle IQ sending errors
        if (hasError(result)) {
            state.promise.finish(getError(std::move(result)));
            d->ongoingRequests.erase(itr);
            return;
        }

        state.result = getValue(std::move(result));
        state.resultReceived = true;
        if (state.runningJobs == 0) {
            state.finish();
            d->ongoingRequests.erase(itr);
        }
    });

    return task;
}

/*!
    Requests the form with the fields an archive supports in queries.

    Besides the fields defined by \xep{0313}{Message Archive Management}, the form may contain
    fields specific to the server. They can be used via QXmpp::Mam::Query::additionalFields.

    \a to is the archive to query, the one of the own account if not set. \a node is the PubSub
    node to query, usually empty.

    \since QXmpp 1.18
*/
QXmppTask<Result<QXmppDataForm>> QXmppMamManager::requestQueryForm(const std::optional<Jid> &to, const QString &node)
{
    co_return mapSuccess(
        co_await client()->sendIq(Iq::Get<Mam::QueryRequest> { .to = to, .payload = { .node = node } }).withContext(this),
        [](Mam::QueryRequest &&query) { return std::move(query.form); });
}

/*!
    Requests the metadata of an archive, i.e. its first and last message.

    This requires the archive to support QXmpp::Namespace::Mam2Extended.

    \a to is the archive to query, the one of the own account if not set.

    \since QXmpp 1.18
*/
QXmppTask<Result<Mam::ArchiveMetadata>> QXmppMamManager::requestMetadata(const std::optional<Jid> &to)
{
    return client()->sendIq(Iq::Get<Mam::ArchiveMetadata> { .to = to });
}

// Checks that a result has been sent by the queried entity, so other entities can't inject
// messages into the results (XEP-0313, "Sender Impersonation").
bool QXmppMamManagerPrivate::isFromQueriedJid(const Jid &queriedJid, const QString &from) const
{
    // without 'from', sent by the server on behalf of the own account
    return (from.isEmpty() ? ownBareJid(q->client()) : Jid::fromString(from)) == queriedJid;
}

// Processes a message of a task-based query in the message pipeline, it may be decrypted
// asynchronously.
void QXmppMamManagerPrivate::processMessage(const QString &queryId, RetrieveRequestState &state, MamMessage &&message)
{
    const auto index = state.messages.size();
    if (index == 0) {
        state.firstResultId = message.id;
    }
    state.messages.emplace_back();
    state.runningJobs++;

    auto *client = q->client();
    auto *e2eeExt = LegacyE2ee::encryptionExtension(client);
    auto &incomingMessages = client->d->incomingMessages;
    auto parsed = incomingMessages.parse(message.element, e2eeExt);
    if (message.delay) {
        message.delay->apply(parsed.message);
    }

    Context context(std::move(parsed.message), Origin::Mam);
    if (context.senderJid() && context.senderJid() == ownBareJid(client)) {
        // sent by this account
        context.setConversationJid(parseBareJid(context.message().to()));
    }
    ArchiveInfo info(state.queriedJid.bare());
    info.setId(message.id);
    info.setQueryId(queryId);
    info.setOccupantJid(occupantJid(message.element));
    context.attach(std::move(info));

    auto task = parsed.legacyEncrypted
        ? decryptLegacy(e2eeExt, std::move(context), std::move(message))
        : incomingMessages.collect(std::move(context), parsed.encryption);
    task.then(q, [this, queryId, index](std::optional<Context> &&context) {
        finishMessage(queryId, index, std::move(context));
    });
}

// Decrypts a message via the deprecated encryption extension, the hooks of the pipeline are not
// run.
QXmppTask<std::optional<Context>> QXmppMamManagerPrivate::decryptLegacy(QXmppE2eeExtension *e2eeExt, Context context, MamMessage message)
{
    auto result = co_await e2eeExt->decryptMessage(std::move(context.message())).withContext(q);

    auto &d = MessageContextAccess::d(context);
    if (auto *decrypted = std::get_if<QXmppMessage>(&result)) {
        d.message = std::move(*decrypted);
        QT_WARNING_PUSH
        QT_WARNING_DISABLE_DEPRECATED
        d.e2eeMetadata = d.message.e2eeMetadata();
        QT_WARNING_POP
        if (d.e2eeMetadata) {
            d.encryptionNamespace = d.e2eeMetadata->encryptionNamespace();
        }
        d.decryptionState = DecryptionState::Decrypted;
    } else if (auto *error = std::get_if<QXmppError>(&result)) {
        q->warning(u"Error decrypting message."_s);
        d.message = parseMamMessage(message, Unencrypted);
        d.decryptionState = DecryptionState::Failed;
        d.decryptionError = std::move(*error);
    } else {
        d.message = parseMamMessage(message, Unencrypted);
    }
    co_return std::move(context);
}

// Passes a processed message to the hook and finishes the query after its last message.
void QXmppMamManagerPrivate::finishMessage(const QString &queryId, size_t index, std::optional<Context> &&context)
{
    if (context && q->hooks().run<Mam::MessageReceived>(*context) == HookResult::Stop) {
        context.reset();
    }

    auto itr = ongoingRequests.find(queryId.toStdString());
    if (itr == ongoingRequests.end()) {
        // the query failed
        return;
    }
    auto &state = itr->second;
    state.messages[index] = std::move(context);
    state.runningJobs--;
    if (state.resultReceived && state.runningJobs == 0) {
        state.finish();
        ongoingRequests.erase(itr);
    }
}
