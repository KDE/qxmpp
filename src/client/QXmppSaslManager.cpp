// SPDX-FileCopyrightText: 2012 Jeremy Lainé <jeremy.laine@m4x.org>
// SPDX-FileCopyrightText: 2024 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "QXmppConfiguration.h"
#include "QXmppSasl2UserAgent.h"
#include "QXmppSaslManager_p.h"
#include "QXmppSasl_p.h"
#include "QXmppStreamFeatures.h"
#include "QXmppUtils_p.h"

#include "Algorithms.h"
#include "Async.h"
#include "StringLiterals.h"
#include "XmppSocket.h"

#include <ranges>

#include <QDomElement>

using namespace std::placeholders;
namespace views = std::views;
using std::ranges::copy;
using std::ranges::empty;
using std::ranges::max;

namespace QXmpp::Private {

// Whether the mechanism can be used on a stream that is not encrypted: it must not send a secret
// that an attacker could reuse, e.g. a password in the clear or a token.
static bool isUsableWithoutEncryption(const SaslMechanism &mechanism)
{
    return std::holds_alternative<SaslScramMechanism>(mechanism) ||
        std::holds_alternative<SaslDigestMd5Mechanism>(mechanism) ||
        std::holds_alternative<SaslAnonymousMechanism>(mechanism);
}

// Secrets are only sent on encrypted streams, unless allowed explicitly. Otherwise an attacker
// could remove STARTTLS from the stream features.
static bool canUseMechanism(const QXmppConfiguration &config, bool encrypted, const SaslMechanism &mechanism)
{
    return encrypted || config.allowInsecureAuthentication() || isUsableWithoutEncryption(mechanism);
}

// Returns the chosen mechanism, the available mechanisms that are disabled and those that are not
// used because the stream is not encrypted.
static auto chooseMechanism(const QXmppConfiguration &config, const QList<QString> &availableMechanisms, bool encrypted)
    -> std::tuple<std::optional<SaslMechanism>, QStringList, QStringList>
{
    const auto disabled = config.disabledSaslMechanisms();
    QStringList disabledAvailable;
    auto isEnabled = [&](const QString &mechanism) {
        if (disabled.contains(mechanism)) {
            disabledAvailable.push_back(mechanism);
            return false;
        }
        return true;
    };
    QStringList insecure;
    auto isUsable = [&](const SaslMechanism &mechanism) {
        if (!canUseMechanism(config, encrypted, mechanism)) {
            insecure.push_back(mechanism.toString());
            return false;
        }
        return true;
    };

    // mechanisms that are available and supported by us
    auto mechanismsView = availableMechanisms |
        views::filter(isEnabled) |
        views::transform(&SaslMechanism::fromString) |
        views::filter([](const auto &o) { return o.has_value(); }) |
        views::transform([](const auto &v) { return *v; }) |
        views::filter(std::bind(&QXmppSaslClient::isMechanismAvailable, _1, config.credentialData())) |
        views::filter(isUsable);

    std::vector<SaslMechanism> mechanisms(mechanismsView.begin(), mechanismsView.end());

    // no mechanisms supported
    if (mechanisms.empty()) {
        return { std::nullopt, disabledAvailable, insecure };
    }

    // try to use configured mechanism
    if (auto preferredString = config.saslAuthMechanism();
        !preferredString.isEmpty()) {
        // parse
        if (auto preferred = SaslMechanism::fromString(preferredString)) {
            if (contains(mechanisms, *preferred)) {
                return { *preferred, {}, {} };
            }
        }
    }

    // max can be used: mechanisms is not empty (checked above)
    return { max(mechanisms), disabledAvailable, insecure };
}

struct InitSaslAuthResult {
    std::unique_ptr<QXmppSaslClient> saslClient;
    std::optional<SaslManager::AuthError> error;
    QByteArray initialResponse;
};

static InitSaslAuthResult error(QString text, AuthenticationError err)
{
    return { {}, SaslManager::AuthError { text, err }, {} };
}

static InitSaslAuthResult initSaslAuthentication(const QXmppConfiguration &config, const QList<QString> &availableMechanisms, bool encrypted, QXmppLoggable *parent)
{
    auto info = [&](const auto &message) {
        Q_EMIT parent->logMessage(QXmppLogger::InformationMessage, message);
    };

    auto [mechanism, disabled, insecure] = chooseMechanism(config, availableMechanisms, encrypted);
    if (!mechanism) {
        QStringList reasons;
        if (!disabled.empty()) {
            reasons.push_back(u"%1 is disabled"_s.arg(disabled.join(u", ")));
        }
        if (!insecure.empty()) {
            reasons.push_back(u"%1 is not used on unencrypted streams"_s.arg(insecure.join(u", ")));
        }
        auto text = reasons.empty()
            ? u"No supported SASL mechanism available"_s
            : u"No supported SASL mechanism available (%1)"_s.arg(reasons.join(u"; "));

        return error(std::move(text), { AuthenticationError::MechanismMismatch, {}, {} });
    }

    auto saslClient = QXmppSaslClient::create(*mechanism, parent);
    if (!saslClient) {
        return error(u"SASL mechanism negotiation failed"_s,
                     AuthenticationError { AuthenticationError::ProcessingError, {}, {} });
    }
    info(u"SASL mechanism '%1' selected"_s.arg(saslClient->mechanism().toString()));
    saslClient->setHost(config.accountJid().domain().toString());
    saslClient->setServiceType(u"xmpp"_s);
    saslClient->setUsername(config.accountJid().localpart().toString());
    saslClient->setCredentials(config.credentialData());

    // send SASL auth request
    if (auto response = saslClient->respond(QByteArray())) {
        return { std::move(saslClient), {}, *response };
    } else {
        return error(u"SASL initial response failed"_s,
                     AuthenticationError { AuthenticationError::ProcessingError, {}, {} });
    }
}

// The server reported success, but it could not prove that it knows the credentials.
static SaslManager::AuthError serverNotAuthenticated()
{
    return { u"The server could not be authenticated"_s,
             AuthenticationError { AuthenticationError::ProcessingError, {}, {} } };
}

static AuthenticationError::Type mapSaslCondition(std::optional<Sasl::ErrorCondition> condition)
{
    using Auth = AuthenticationError;
    using Sasl = Sasl::ErrorCondition;

    switch (condition.value_or(Sasl::NotAuthorized)) {
    case Sasl::AccountDisabled:
        return Auth::AccountDisabled;
    case Sasl::CredentialsExpired:
        return Auth::CredentialsExpired;
    case Sasl::EncryptionRequired:
        return Auth::EncryptionRequired;
    case Sasl::IncorrectEncoding:
    case Sasl::InvalidAuthzid:
    case Sasl::InvalidMechanism:
    case Sasl::MalformedRequest:
    case Sasl::MechanismTooWeak:
        return Auth::ProcessingError;
    case Sasl::Aborted:
    case Sasl::NotAuthorized:
    case Sasl::TemporaryAuthFailure:
        return Auth::NotAuthorized;
    }
    return Auth::NotAuthorized;
}

QXmppTask<SaslManager::AuthResult> SaslManager::authenticate(const QXmppConfiguration &config, const QList<QString> &availableMechanisms, bool encrypted, QXmppLoggable *parent)
{
    Q_ASSERT(!m_promise.has_value());

    auto result = initSaslAuthentication(config, availableMechanisms, encrypted, parent);
    if (result.error) {
        return makeReadyTask<AuthResult>(std::move(*result.error));
    }

    m_socket->sendData(serializeXml(Sasl::Auth { result.saslClient->mechanism().toString(), result.initialResponse }));

    m_promise = QXmppPromise<AuthResult>();
    m_saslClient = std::move(result.saslClient);
    return m_promise->task();
}

HandleElementResult SaslManager::handleElement(const QDomElement &el)
{
    using namespace Sasl;

    auto finish = [this](auto &&value) {
        auto p = std::move(*m_promise);
        m_promise.reset();
        p.finish(value);
    };

    if (!m_promise.has_value()) {
        return Rejected;
    }

    if (auto success = Success::fromDom(el)) {
        if (!m_saslClient->verifySuccess(success->additionalData)) {
            finish(serverNotAuthenticated());
            return Finished;
        }
        finish(QXmpp::Success());
        return Finished;
    } else if (auto challenge = Challenge::fromDom(el)) {
        if (auto response = m_saslClient->respond(challenge->value)) {
            m_socket->sendData(serializeXml(Response { *response }));
            return Accepted;
        } else {
            finish(AuthError {
                u"Could not respond to SASL challenge"_s,
                AuthenticationError { AuthenticationError::ProcessingError, {}, {} },
            });
            return Finished;
        }
    } else if (auto failure = Failure::fromDom(el)) {
        auto text = failure->text.isEmpty()
            ? Enums::toString(failure->condition.value_or(ErrorCondition::NotAuthorized))
            : failure->text;

        finish(AuthError {
            u"Authentication failed: %1"_s.arg(text),
            AuthenticationError { mapSaslCondition(failure->condition), failure->text, std::move(*failure) },
        });
        return Finished;
    }
    return Rejected;
}

bool Sasl2Manager::hasAvailableMechanism(const QXmppConfiguration &config, const QList<QString> &mechanisms, bool encrypted)
{
    return std::get<0>(chooseMechanism(config, mechanisms, encrypted)).has_value();
}

QXmppTask<Sasl2Manager::AuthResult> Sasl2Manager::authenticate(Sasl2::Authenticate &&auth, const QXmppConfiguration &config, const Sasl2::StreamFeature &feature, bool encrypted, QXmppLoggable *loggable)
{
    Q_ASSERT(!m_state.has_value());

    // collect mechanisms
    auto mechanisms = feature.mechanisms;

    // additional mechanisms from extensions
    bool fastAvailable = feature.fast && FastTokenManager::isFastEnabled(config);
    if (fastAvailable) {
        copy(feature.fast->mechanisms, std::back_inserter(mechanisms));
    }

    auto result = initSaslAuthentication(config, mechanisms, encrypted, loggable);
    if (result.error) {
        return makeReadyTask<AuthResult>(std::move(*result.error));
    }

    // create request
    auth.mechanism = result.saslClient->mechanism().toString();
    auth.initialResponse = result.initialResponse;
    // indicate usage of FAST
    m_fastUsed = fastAvailable && contains(feature.fast->mechanisms, auth.mechanism);
    if (m_fastUsed) {
        auth.fast = FastRequest {};
    }

    // set user-agent if enabled
    if (auto userAgent = config.sasl2UserAgent()) {
        // ID is mandatory
        if (userAgent->deviceId().isNull()) {
            return makeReadyTask<AuthResult>(AuthError {
                u"Invalid user-agent: device ID must be set."_s,
                AuthenticationError { AuthenticationError::ProcessingError, {}, {} },
            });
        }
        auth.userAgent = { userAgent->deviceId(), userAgent->softwareName(), userAgent->deviceName() };
    }

    // send request
    m_socket->sendData(serializeXml(auth));

    m_state = State();
    m_state->sasl = std::move(result.saslClient);
    return m_state->p.task();
}

HandleElementResult Sasl2Manager::handleElement(const QDomElement &el)
{
    using namespace Sasl2;

    auto finish = [this](AuthResult &&value) {
        Q_ASSERT(m_state);
        auto state = std::move(*m_state);
        m_state.reset();
        state.p.finish(value);
    };

    if (!m_state) {
        return Rejected;
    }

    if (auto challenge = Challenge::fromDom(el)) {
        if (auto response = m_state->sasl->respond(challenge->data)) {
            m_socket->sendData(serializeXml(Response { *response }));
            return Accepted;
        } else {
            finish(AuthError {
                u"Could not respond to SASL challenge"_s,
                AuthenticationError { AuthenticationError::ProcessingError, {}, {} },
            });
            return Finished;
        }
    } else if (auto success = Success::fromDom(el)) {
        if (!m_state->sasl->verifySuccess(success->additionalData)) {
            finish(serverNotAuthenticated());
            return Finished;
        }
        finish(std::move(*success));
        return Finished;
    } else if (auto failure = Failure::fromDom(el)) {
        auto text = failure->text.isEmpty()
            ? Enums::toString(failure->condition)
            : failure->text;

        if (failure->condition == Sasl::ErrorCondition::Aborted && m_state->unsupportedContinue) {
            finish(AuthError {
                u"Required authentication tasks not supported."_s,
                AuthenticationError {
                    AuthenticationError::RequiredTasks,
                    m_state->unsupportedContinue->text,
                    *m_state->unsupportedContinue,
                },
            });
        } else {
            finish(AuthError {
                u"Authentication failed: %1"_s.arg(text),
                AuthenticationError { mapSaslCondition(failure->condition), failure->text, std::move(*failure) },
            });
        }
        return Finished;
    } else if (auto continueElement = Continue::fromDom(el)) {
        // no SASL 2 tasks are currently implemented
        m_state->unsupportedContinue = continueElement;
        m_socket->sendData(serializeXml(Abort { u"SASL 2 tasks are not supported."_s }));
        return Accepted;
    }
    return Rejected;
}

FastTokenManager::FastTokenManager(QXmppConfiguration &config)
    : config(config)
{
}

bool FastTokenManager::isFastEnabled(const QXmppConfiguration &config)
{
    return config.useFastTokenAuthentication() && config.sasl2UserAgent().has_value();
}

bool FastTokenManager::hasToken() const
{
    return config.credentialData().htToken.has_value();
}

void FastTokenManager::onSasl2Authenticate(Sasl2::Authenticate &auth, const Sasl2::StreamFeature &feature)
{
    auto selectMechanism = [](const auto &availableMechanisms) {
        // find mechanisms supported by us
        auto mechanisms = availableMechanisms |
            views::transform(&SaslHtMechanism::fromString) |
            views::filter([](const auto &v) { return v.has_value(); }) |
            views::transform([](const auto &v) { return *v; }) |
            views::filter([](const auto &m) { return m.channelBindingType == SaslHtMechanism::None; });

        return empty(mechanisms) ? std::optional<SaslHtMechanism>() : max(mechanisms);
    };

    requestedMechanism.reset();
    m_tokenChanged = false;

    // Request a new token when we don't have a usable one
    bool requestToken = !hasToken() || m_fastFailed;
    m_fastFailed = false;

    if (feature.fast && isFastEnabled(config) && requestToken) {
        if (auto mechanism = selectMechanism(feature.fast->mechanisms)) {
            requestedMechanism = mechanism;
            auth.tokenRequest = FastTokenRequest { mechanism->toString() };
        }
    }
}

void FastTokenManager::onSasl2Failure()
{
    m_fastFailed = true;
}

void FastTokenManager::onSasl2Success(const Sasl2::Success &success)
{
    if (success.token && (requestedMechanism || config.credentialData().htToken)) {
        // use requested mechanism (new) or the one from the old token (token rotation)
        config.credentialData().htToken = HtToken {
            requestedMechanism ? *requestedMechanism : config.credentialData().htToken->mechanism,
            success.token->token,
            success.token->expiry,
        };
        m_tokenChanged = true;
    }
}

}  // namespace QXmpp::Private
