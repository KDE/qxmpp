# XEP draft: MLS Delivery Service

Status: early draft of the core concepts.
Working namespace: `urn:xmpp:mls:ds:0`.
Related drafts: `mls.md`, `e2ee-device-directory.md`.

## 1. Introduction

MLS (RFC 9420) needs a delivery service (DS, RFC 9750) that orders the commits of a group. This
specification lets XMPP servers act as DS with as little MLS knowledge as possible, so it can be
implemented in Prosody and ejabberd without an MLS library:

- Ordering is implicit: the server checks messages it routes anyway and rejects a commit for an
  epoch that already has one. Senders and receivers use the normal messages of `mls.md`.
- Key packages are handed out once (no two senders using the same one).
- The ratchet tree and GroupInfo are stored by the DS, so Welcomes stay small and devices can join
  on their own via external commit.

The server never parses MLS: it only reads XML attributes and stores opaque data.

## 2. Discovery and addressing

- A server supporting this specification for its accounts announces `urn:xmpp:mls:ds:0` in the
  disco#info of its domain. Clients cache it per domain, not per contact.
- A MUC service supporting it announces the feature in the disco#info of its rooms.
- The JID of a DS is the bare JID of the account whose server acts as DS (like PEP), or the room
  JID. It is stored in the group context of each group (`mls.md` section 5) and in the `ds`
  attribute of messages with commits.

## 3. Groups at the DS

- The DS keeps per group ID: the last accepted epoch, the accounts taking part (the DS account and
  the peers it routed commits of this group to or from; for rooms the room members), and the
  stored GroupInfos (section 6).
- A group is created at the DS with its first accepted commit. There is no registration.
- State of groups without commits for a long time (e.g. a year) may be removed; members then
  create a new group.

## 4. Ordering

Messages with a commit carry the group, the epoch, the DS and a hash of the commit:

```xml
<mls xmlns='urn:xmpp:mls:0' group='base64' epoch='5' ds='bob@example.org'>
  <commit>
    <hash xmlns='urn:xmpp:hashes:2' algo='sha-256'>base64</hash>
    <data>base64</data>
  </commit>
  <payload>base64</payload>
</mls>
```

A server only orders commits whose `ds` is one of its accounts (or rooms). It checks them when
routing the message:
- outgoing messages of its account, before carbon copies and archiving;
- incoming messages to its account, before delivery and archiving;
- messages to its rooms, before reflection.

Rules:
- If the epoch is higher than the last accepted epoch of the group (or the group is unknown), the
  commit is accepted, the epoch stored and the message routed normally.
- Otherwise the message is bounced to the sender (RFC 6120 section 8.3):

```xml
<message type='error' from='bob@example.org' to='alice@example.com/laptop' id='...'>
  <error type='cancel'>
    <conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>
    <epoch-conflict xmlns='urn:xmpp:mls:ds:0' group='base64' epoch='6'/>
  </error>
</message>
```

  `epoch` is the next epoch, so the sender knows which commits it still has to receive. The sender
  applies the accepted commit when it arrives and resends the content in the new epoch.

Receivers drop commits whose `ds` differs from the DS in the group context or whose `epoch` or hash
does not match the commit. A sender lying about these only loses its own commit.

### 4.1 Confirmation

Devices of the committing account can see a commit before the DS checked it: carbon copies and the
archive of the sender if the DS is the server of the recipient. Therefore the DS confirms each
accepted commit to the bare JID of the committing account:

```xml
<message from='bob@example.org' to='alice@example.com' type='chat'>
  <accepted xmlns='urn:xmpp:mls:ds:0' group='base64' epoch='5'>
    <hash xmlns='urn:xmpp:hashes:2' algo='sha-256'>base64</hash>
  </accepted>
  <store xmlns='urn:xmpp:hints'/>
</message>
```

- Devices apply commits sent by their own account (own sent messages, carbons, own archive) only
  after the matching confirmation. Commits of other accounts reach them only via the DS, so these
  are accepted already.
- Until then the committing device does not send further commits; it may queue messages and send
  them after the confirmation or resend them after a rejection.
- In rooms the reflection of the message by the room is the confirmation, no extra message is sent.
- Confirmations are stored in the archive, so devices catching up via MAM see the commit and the
  confirmation in order.

## 5. Key packages

Each device stores its key packages at the DS of its own account:

```xml
<iq type='set' to='alice@example.com'>
  <key-packages xmlns='urn:xmpp:mls:ds:0' device='3f2a9c01d4e5b6a78c9d0e1f2a3b4c5d'>
    <key-package suite='8'>base64</key-package>
    <key-package suite='8'>base64</key-package>
    <last-resort suite='8'>base64</last-resort>
  </key-packages>
</iq>
```

Others claim one per device and suite:

```xml
<iq type='get' to='alice@example.com'>
  <claim xmlns='urn:xmpp:mls:ds:0' device='3f2a9c01d4e5b6a78c9d0e1f2a3b4c5d' suite='8'/>
</iq>
```

- The result contains one key package, which the DS deletes, or the last resort key package if
  none is left.
- The DS informs the device when few are left (e.g. a headline message or a PEP notification on a
  counter), so it uploads new ones.
- Abuse: anyone can drain the one-time key packages. The DS rate limits claims per requesting
  account and may only allow accounts with a presence subscription (open).
- Large key packages (PQ) are uploaded in several IQs, each below the stanza size limit.

## 6. GroupInfo and ratchet tree

The ratchet tree is not sent in messages. After a commit has been accepted, the committer uploads
the GroupInfo of the new epoch with the ratchet_tree extension:

```xml
<iq type='set' to='bob@example.org'>
  <group-info xmlns='urn:xmpp:mls:ds:0' group='base64' epoch='6' index='0' count='3'>base64</group-info>
</iq>
```

- Uploaded in chunks below the stanza size limit (`index`, `count`).
- The DS only accepts GroupInfos for the last accepted epoch of the group and from accounts taking
  part in the group. Any member may upload it, e.g. if the committer went offline; the GroupInfo is
  signed by a member, which fetching devices verify.
- The DS keeps the GroupInfos of the last few epochs, so devices added by a Welcome can still fetch
  the tree of their epoch when further commits followed.
- Fetching: `<iq type='get'><group-info group='base64' epoch='6' index='1'/></iq>`, without epoch
  for the latest. Only for accounts taking part in the group.
- New devices of a member account and devices that lost their state use the latest GroupInfo for
  an external commit (RFC 9420), which the DS orders like any commit.

## 7. Rooms

- The room is the DS of its groups. Accounts taking part are the members (affiliations) and
  occupants with real JIDs; the room must be non-anonymous.
- Later: the room as external sender (RFC 9420 external_senders extension), proposing the removal
  of banned or departed members itself.

## 8. Implementation notes for servers

- No MLS parsing: the DS reads `group`, `epoch`, `ds` and the hash from XML and stores opaque Base64
  data.
- State per group: last epoch, participating accounts, a few GroupInfos. State per device: key
  packages.
- The checks of section 4 hook into the routing of messages: outgoing before carbons, incoming
  before delivery and archiving. In Prosody `pre-message/bare` and `message/bare` style events, in
  ejabberd the `user_send_packet` and `user_receive_packet` hooks; to be verified.

## 9. Security considerations

- The DS can reject or withhold commits and key packages and can hand out a key package twice
  (denial of service or weaker forward secrecy for that key package). It can not read or forge
  messages, GroupInfos or key packages.
- The DS learns group IDs, epochs, the timing of membership changes and which accounts take part;
  servers know who talks to whom anyway.
- A client must not fall back to OMEMO silently when the DS disappears (`mls.md` section 10).

## 10. Open questions

- Whether the confirmation should be a message or the result of a small IQ the committer sends
  after routing (would not reach the other own devices).
- Moving the DS state when an account moves (XEP-0283, QXmpp migration hooks).
- Limits: maximum stored GroupInfo size, number of key packages.
- Whether the DS should also store handshake messages for devices that missed them, instead of
  relying on MAM.
