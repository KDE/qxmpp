// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "MlsGroup.h"

#include "StringLiterals.h"

#include <hpke/random.h>
#include <tls/tls_syntax.h>

#include <QCryptographicHash>

using namespace QXmpp;

namespace QXmpp::Mls::Private {

// States of older epochs are deleted for forward secrecy. A commit for an older epoch can not be
// applied anymore and a message sent in it can not be decrypted.
constexpr mls::epoch_t MAX_EPOCH_AGE = 4;
// The plaintext is padded to a multiple of this size.
constexpr size_t PADDING_BLOCK_SIZE = 64;
constexpr qsizetype DEVICE_ID_SIZE = 8;
constexpr QStringView CREDENTIAL_PREFIX = u"xmpp:";

QByteArray toByteArray(const Bytes &bytes)
{
    const auto &vector = bytes.as_vec();
    return QByteArray(reinterpret_cast<const char *>(vector.data()), qsizetype(vector.size()));
}

Bytes toBytes(const QByteArray &data)
{
    return Bytes(std::vector<uint8_t>(data.cbegin(), data.cend()));
}

QByteArray serialize(const mls::MLSMessage &message)
{
    return toByteArray(mls::tls::marshal(message));
}

template<typename T>
static std::optional<T> parse(const QByteArray &data)
{
    try {
        return mls::tls::get<T>(toBytes(data));
    } catch (const std::exception &) {
        return {};
    }
}

std::optional<mls::MLSMessage> parseMessage(const QByteArray &data)
{
    return parse<mls::MLSMessage>(data);
}

QByteArray serializeKeyPackage(const mls::KeyPackage &keyPackage)
{
    return toByteArray(mls::tls::marshal(keyPackage));
}

std::optional<mls::KeyPackage> parseKeyPackage(const QByteArray &data)
{
    return parse<mls::KeyPackage>(data);
}

QString deviceId(const mls::LeafNode &leaf)
{
    const auto hash = QCryptographicHash::hash(toByteArray(leaf.signature_key.data), QCryptographicHash::Sha256);
    return QString::fromLatin1(hash.first(DEVICE_ID_SIZE).toHex());
}

QString credentialJid(const mls::Credential &credential)
{
    if (credential.type() != mls::CredentialType::basic) {
        return {};
    }
    const auto identity = QString::fromUtf8(toByteArray(credential.get<mls::BasicCredential>().identity));
    return identity.startsWith(CREDENTIAL_PREFIX) ? identity.mid(CREDENTIAL_PREFIX.size()) : QString();
}

Identity Identity::generate(mls::CipherSuite suite, const QString &jid)
{
    auto signaturePrivateKey = mls::SignaturePrivateKey::generate(suite);
    auto initPrivateKey = mls::HPKEPrivateKey::generate(suite);
    auto leafPrivateKey = mls::HPKEPrivateKey::generate(suite);
    const auto credential = mls::Credential::basic(toBytes((CREDENTIAL_PREFIX + jid).toUtf8()));
    mls::LeafNode leaf {
        suite,
        leafPrivateKey.public_key,
        signaturePrivateKey.public_key,
        credential,
        mls::Capabilities::create_default(),
        mls::Lifetime::create_default(),
        {},
        signaturePrivateKey,
    };
    mls::KeyPackage keyPackage { suite, initPrivateKey.public_key, leaf, {}, signaturePrivateKey };
    return Identity {
        .suite = suite,
        .signaturePrivateKey = std::move(signaturePrivateKey),
        .initPrivateKey = std::move(initPrivateKey),
        .leafPrivateKey = std::move(leafPrivateKey),
        .keyPackage = std::move(keyPackage),
    };
}

QByteArray Group::commitHash(const mls::CipherSuite &suite, const mls::MLSMessage &commit)
{
    static const auto label = [] {
        const std::string_view text = "urn:qxmpp:mls:0 Commit Reference";
        return Bytes(std::vector<uint8_t>(text.begin(), text.end()));
    }();
    return toByteArray(suite.raw_ref(label, toBytes(serialize(commit))));
}

static size_t paddingSize(size_t size)
{
    return (PADDING_BLOCK_SIZE - size % PADDING_BLOCK_SIZE) % PADDING_BLOCK_SIZE;
}

// Whether the commit removes the leaf, only proposals sent by value are checked.
static bool removesLeaf(const mls::Commit &commit, mls::LeafIndex index)
{
    return std::ranges::any_of(commit.proposals, [&](const mls::ProposalOrRef &proposalOrRef) {
        const auto *proposal = var::get_if<mls::Proposal>(&proposalOrRef.content);
        if (!proposal) {
            return false;
        }
        const auto *remove = var::get_if<mls::Remove>(&proposal->content);
        return remove && remove->removed == index;
    });
}

Group::Group(Bytes id, mls::State state, QByteArray commitHash)
    : m_id(std::move(id)), m_suite(state.cipher_suite())
{
    const auto epoch = state.epoch();
    m_canonical = addNode(Node { .state = std::move(state), .epoch = epoch, .commitHash = std::move(commitHash), .parent = {} });
}

Group Group::create(const Identity &identity, Bytes id)
{
    mls::State state { id, identity.suite, identity.leafPrivateKey, identity.signaturePrivateKey, identity.keyPackage.leaf_node, {} };
    return Group(std::move(id), std::move(state));
}

Result<std::optional<Group>> Group::join(const Identity &identity, const mls::Welcome &welcome, const QByteArray &commitHash)
{
    if (!welcome.find(identity.keyPackage)) {
        return std::optional<Group>();
    }
    try {
        // the tree is part of the Welcome
        mls::State state { identity.initPrivateKey, identity.leafPrivateKey, identity.signaturePrivateKey, identity.keyPackage, welcome, std::nullopt, {} };
        auto id = state.group_id();
        return std::optional(Group(std::move(id), std::move(state), commitHash));
    } catch (const std::exception &error) {
        return QXmppError { u"Could not join MLS group: "_s + QString::fromUtf8(error.what()), {} };
    }
}

void Group::merge(Group &&other)
{
    std::map<uint64_t, uint64_t> ids;
    for (auto &[id, node] : other.m_nodes) {
        if (std::ranges::any_of(m_nodes, [&](const auto &entry) { return !node.commitHash.isEmpty() && entry.second.commitHash == node.commitHash; })) {
            continue;
        }
        ids[id] = addNode(std::move(node));
    }
    // the parents of the added states
    for (const auto &[otherId, id] : ids) {
        auto &node = m_nodes.at(id);
        if (node.parent) {
            const auto parent = ids.find(*node.parent);
            node.parent = parent != ids.end() ? std::optional(parent->second) : std::nullopt;
        }
    }
    updateCanonical();
    prune();
}

std::vector<Member> Group::members() const
{
    std::vector<Member> members;
    if (isMember()) {
        state().tree().all_leaves([&](mls::LeafIndex index, const mls::LeafNode &leaf) {
            members.push_back(Member { index, leaf });
            return true;
        });
    }
    return members;
}

Result<Group::Commit> Group::commit(const std::vector<mls::KeyPackage> &adds, const std::vector<mls::LeafIndex> &removes)
{
    if (!isMember()) {
        return QXmppError { u"This device is no member of the MLS group"_s, {} };
    }
    auto &node = m_nodes.at(m_canonical);
    auto &state = *node.state;
    const auto hasRecipients = members().size() > 1;
    try {
        mls::CommitOpts options;
        for (const auto &keyPackage : adds) {
            options.extra_proposals.push_back(state.add_proposal(keyPackage));
        }
        for (const auto index : removes) {
            options.extra_proposals.push_back(state.remove_proposal(index));
        }
        // the Welcome contains the tree, it is not distributed otherwise
        options.inline_tree = true;
        // updates the own leaf for post-compromise security
        options.force_path = true;

        const auto leafSecret = mls::hpke::random_bytes(state.cipher_suite().secret_size());
        auto [message, welcome, next] = state.commit(leafSecret, options, mls::MessageOpts { .encrypt = true, .authenticated_data = {}, .padding_size = 0 });

        const auto epoch = next.epoch();
        addNode(Node { .state = std::move(next), .epoch = epoch, .commitHash = commitHash(m_suite, message), .parent = m_canonical });
        updateCanonical();
        prune();

        Commit result { .message = std::move(message), .welcome = {}, .hasRecipients = hasRecipients };
        if (!adds.empty()) {
            result.welcome = std::move(welcome);
        }
        return result;
    } catch (const std::exception &error) {
        return QXmppError { u"Could not create MLS commit: "_s + QString::fromUtf8(error.what()), {} };
    }
}

Result<Group::CommitHandling> Group::handleCommit(const mls::MLSMessage &commit)
{
    if (commit.group_id() != m_id) {
        return QXmppError { u"The MLS commit is for another group"_s, {} };
    }
    const auto hash = commitHash(m_suite, commit);
    if (std::ranges::any_of(m_nodes, [&](const auto &entry) { return entry.second.commitHash == hash; })) {
        return CommitHandling::Duplicate;
    }

    // The commit is based on one of the states of its epoch, only that one can decrypt it.
    for (auto &[id, node] : m_nodes) {
        if (!node.state || node.epoch != commit.epoch()) {
            continue;
        }
        auto &state = *node.state;
        std::optional<mls::ValidatedContent> content;
        try {
            content = state.unwrap(commit);
        } catch (const std::exception &) {
            continue;
        }

        const auto &authenticated = content->authenticated_content();
        const auto *commitContent = var::get_if<mls::Commit>(&authenticated.content.content);
        if (!commitContent) {
            return QXmppError { u"The MLS handshake message is no commit"_s, {} };
        }

        Node next { .state = {}, .epoch = node.epoch + 1, .commitHash = hash, .parent = id };
        if (!removesLeaf(*commitContent, state.index())) {
            try {
                auto nextState = state.handle(*content);
                if (!nextState) {
                    return QXmppError { u"The MLS commit could not be applied"_s, {} };
                }
                next.state = std::move(*nextState);
            } catch (const std::exception &error) {
                return QXmppError { u"Invalid MLS commit: "_s + QString::fromUtf8(error.what()), {} };
            }
        }
        addNode(std::move(next));
        updateCanonical();
        prune();
        return CommitHandling::Applied;
    }
    return CommitHandling::UnknownEpoch;
}

mls::MLSMessage Group::protect(const QByteArray &plaintext)
{
    auto &state = *m_nodes.at(m_canonical).state;
    return state.protect({}, toBytes(plaintext), paddingSize(size_t(plaintext.size())));
}

Result<Group::Decrypted> Group::unprotect(const mls::MLSMessage &message)
{
    if (message.group_id() != m_id) {
        return QXmppError { u"The MLS message is for another group"_s, {} };
    }
    if (message.wire_format() != mls::WireFormat::mls_private_message) {
        return QXmppError { u"The MLS message is not encrypted"_s, {} };
    }

    // The canonical state first, the message may also have been sent in another branch.
    std::vector<uint64_t> candidates { m_canonical };
    for (const auto &[id, node] : m_nodes) {
        if (id != m_canonical) {
            candidates.push_back(id);
        }
    }
    for (const auto id : candidates) {
        auto &node = m_nodes.at(id);
        if (!node.state || node.epoch != message.epoch()) {
            continue;
        }
        auto &state = *node.state;
        try {
            const auto content = state.unwrap(message);
            const auto &authenticated = content.authenticated_content();
            const auto *data = var::get_if<mls::ApplicationData>(&authenticated.content.content);
            const auto *sender = var::get_if<mls::MemberSender>(&authenticated.content.sender.sender);
            if (!data || !sender) {
                return QXmppError { u"The MLS message contains no application data of a member"_s, {} };
            }
            auto leaf = state.tree().leaf_node(sender->sender);
            if (!leaf) {
                return QXmppError { u"The sender of the MLS message is unknown"_s, {} };
            }
            return Decrypted {
                .plaintext = toByteArray(data->data),
                .sender = std::move(*leaf),
                .sentByThisDevice = sender->sender == state.index(),
            };
        } catch (const std::exception &) {
            continue;
        }
    }
    return QXmppError { u"The MLS message could not be decrypted with the known epochs"_s, {} };
}

uint64_t Group::addNode(Node node)
{
    const auto id = m_nextNodeId++;
    m_nodes.emplace(id, std::move(node));
    return id;
}

void Group::updateCanonical()
{
    // highest epoch reached in the branch starting at each state
    std::map<uint64_t, mls::epoch_t> heights;
    for (const auto &[id, node] : m_nodes) {
        auto ancestor = std::optional(id);
        while (ancestor && m_nodes.contains(*ancestor)) {
            auto &height = heights[*ancestor];
            height = std::max(height, node.epoch);
            ancestor = m_nodes.at(*ancestor).parent;
        }
    }
    // Of sibling branches (or roots, whose parents are unknown) the longer one wins, of equally
    // long ones the one with the lower commit hash.
    const auto isBetter = [&](uint64_t id, uint64_t other) {
        const auto &node = m_nodes.at(id);
        const auto &otherNode = m_nodes.at(other);
        if (heights.at(id) != heights.at(other)) {
            return heights.at(id) > heights.at(other);
        }
        return std::tie(node.epoch, node.commitHash) < std::tie(otherNode.epoch, otherNode.commitHash);
    };
    const auto isRoot = [this](const Node &node) {
        return !node.parent || !m_nodes.contains(*node.parent);
    };

    std::optional<uint64_t> current;
    for (const auto &[id, node] : m_nodes) {
        if (isRoot(node) && (!current || isBetter(id, *current))) {
            current = id;
        }
    }
    while (true) {
        std::optional<uint64_t> winner;
        for (const auto &[id, node] : m_nodes) {
            if (node.parent == current && (!winner || isBetter(id, *winner))) {
                winner = id;
            }
        }
        if (!winner) {
            break;
        }
        current = winner;
    }
    m_canonical = *current;
}

void Group::prune()
{
    const auto epoch = this->epoch();
    if (epoch < MAX_EPOCH_AGE) {
        return;
    }
    const auto oldest = epoch - MAX_EPOCH_AGE;
    std::erase_if(m_nodes, [&](const auto &entry) { return entry.second.epoch < oldest; });
}

}  // namespace QXmpp::Mls::Private
