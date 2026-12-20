// SPDX-FileCopyrightText: 2026 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef MLSGROUP_H
#define MLSGROUP_H

#include "QXmppError.h"
#include "QXmppGlobal.h"

#include <map>
#include <mls/state.h>
#include <optional>
#include <vector>

#include <QByteArray>
#include <QString>

namespace QXmpp::Mls::Private {

using Bytes = mls::bytes_ns::bytes;

QByteArray toByteArray(const Bytes &bytes);
Bytes toBytes(const QByteArray &data);

QByteArray serialize(const mls::MLSMessage &message);
std::optional<mls::MLSMessage> parseMessage(const QByteArray &data);
QByteArray serializeKeyPackage(const mls::KeyPackage &keyPackage);
std::optional<mls::KeyPackage> parseKeyPackage(const QByteArray &data);

// The device ID: the first bytes of the SHA-256 hash of the signature key, hex encoded.
QString deviceId(const mls::LeafNode &leaf);
// The bare JID of a basic credential with the identity "xmpp:<bare JID>", empty otherwise.
QString credentialJid(const mls::Credential &credential);

// The keys of this device. The key package is published and used for all groups (like a last
// resort key package), so its private keys are kept.
struct Identity {
    mls::CipherSuite suite;
    mls::SignaturePrivateKey signaturePrivateKey;
    mls::HPKEPrivateKey initPrivateKey;
    mls::HPKEPrivateKey leafPrivateKey;
    mls::KeyPackage keyPackage;

    static Identity generate(mls::CipherSuite suite, const QString &jid);
    QString deviceId() const { return Private::deviceId(keyPackage.leaf_node); }
};

struct Member {
    mls::LeafIndex index;
    mls::LeafNode leaf;
};

// An MLS group whose commits are not ordered by a server.
//
// Concurrent commits create forks: several commits for the same epoch. Every device resolves
// them in the same way: the branch reaching the highest epoch wins, of equally long ones the one
// with the lowest commit hash. A long branch is never rolled back by a commit for an old epoch
// received late, e.g. from a device that was offline. The states of the other branches are kept
// for decrypting messages already sent in them, the states of the last epochs for applying
// commits received late. The canonical state is the one reached by following the winning
// commits; new commits and messages are created there.
class Group
{
public:
    // A new group with only this device.
    static Group create(const Identity &identity, Bytes id);
    // Joins via a Welcome; nullopt if it is not for this device. The hash of the commit creating
    // the Welcome identifies the branch of the joined state.
    static Result<std::optional<Group>> join(const Identity &identity, const mls::Welcome &welcome, const QByteArray &commitHash);
    // Adds the states of a group joined again, e.g. via the Welcome of another branch.
    void merge(Group &&other);

    // Identifies a commit for the resolution of forks: RefHash (RFC 9420, section 5.2) with the
    // hash function of the cipher suite.
    static QByteArray commitHash(const mls::CipherSuite &suite, const mls::MLSMessage &commit);

    const Bytes &id() const { return m_id; }
    // Epoch of the canonical state.
    mls::epoch_t epoch() const { return m_nodes.at(m_canonical).epoch; }
    // False if this device has been removed in the canonical branch.
    bool isMember() const { return m_nodes.at(m_canonical).state.has_value(); }
    const mls::State &state() const { return *m_nodes.at(m_canonical).state; }
    std::vector<Member> members() const;

    struct Commit {
        mls::MLSMessage message;
        std::optional<mls::Welcome> welcome;
        // whether other devices are in the epoch the commit is based on and need the commit
        bool hasRecipients = false;
    };
    // Commits on the canonical state with an update of the own leaf.
    Result<Commit> commit(const std::vector<mls::KeyPackage> &adds, const std::vector<mls::LeafIndex> &removes);

    enum class CommitHandling {
        // applied, either in the canonical branch or in another one
        Applied,
        // known already, e.g. an own commit
        Duplicate,
        // based on an epoch whose state is not known (anymore)
        UnknownEpoch,
    };
    Result<CommitHandling> handleCommit(const mls::MLSMessage &commit);

    mls::MLSMessage protect(const QByteArray &plaintext);

    struct Decrypted {
        QByteArray plaintext;
        mls::LeafNode sender;
        bool sentByThisDevice = false;
    };
    Result<Decrypted> unprotect(const mls::MLSMessage &message);

    size_t stateCount() const { return m_nodes.size(); }

private:
    struct Node {
        // nullopt if this device has been removed by the commit
        std::optional<mls::State> state;
        mls::epoch_t epoch;
        // empty for the state the device started with
        QByteArray commitHash;
        std::optional<uint64_t> parent;
    };

    Group(Bytes id, mls::State state, QByteArray commitHash = {});
    uint64_t addNode(Node node);
    void updateCanonical();
    void prune();

    Bytes m_id;
    mls::CipherSuite m_suite;
    std::map<uint64_t, Node> m_nodes;
    uint64_t m_nextNodeId = 0;
    uint64_t m_canonical = 0;
};

}  // namespace QXmpp::Mls::Private

#endif  // MLSGROUP_H
