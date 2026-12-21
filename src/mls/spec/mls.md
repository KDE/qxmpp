# XEP draft: Messaging Layer Security in XMPP

Status: early draft of the core concepts. Prototype: QXmpp branch `work/lnj/mls`
(namespace `urn:qxmpp:mls:0`, see `src/mls/README.md`; still with the decentralized fork
resolution of appendix A).
Working namespace: `urn:xmpp:mls:0`.
Related drafts: `e2ee-device-directory.md`, `mls-delivery-service.md`.

## 1. Introduction

Messaging Layer Security (MLS, RFC 9420, architecture RFC 9750) provides end-to-end encryption
for groups of devices with forward secrecy and post-compromise security for the whole group, and
with the cipher suites of draft-ietf-mls-pq-ciphersuites post-quantum confidentiality via hybrid
KEMs with ML-KEM.

This specification uses MLS for 1:1 chats and MUC rooms. MLS assumes a delivery service (DS)
ordering the handshake messages of a group. This specification requires one: a MUC service for
rooms, the server of one of the two accounts for 1:1 chats (`mls-delivery-service.md`). The DS
is implicit for ordering: servers reject a commit for an epoch that already has one, the messages
themselves are unchanged. Without a DS, clients use OMEMO.

MLS is introduced next to OMEMO 2 and OMEMO 0, not as a replacement: the sender chooses the method
per device from the beginning (section 10). Without this, users would only migrate once all their
contacts have, which never happens.

### 1.1 Why another encryption method

XMPP already has OMEMO 0 and OMEMO 2. Adding a third method is costly for the ecosystem, so the
gains have to be clear:

- Post-quantum confidentiality: hybrid suites with ML-KEM exist and are implemented
  (harvest now, decrypt later). OMEMO has no PQ variant; specifying one would mean designing a new
  ratchet ourselves.
- Message size independent of the number of devices: OMEMO encrypts the message key for every
  recipient device in every message. MLS application messages have a constant overhead; only
  commits grow with the group, typically logarithmically.
- Post-compromise security for the whole group: one update of a device heals its keys for all
  members. With OMEMO, each pairwise session heals separately and only when both sides send.
- Agreed group state: all members share the same view of the membership and can verify it (epoch
  authenticator). With OMEMO every sender chooses its recipients on its own.
- No pairwise sessions: no broken sessions to repair. Key packages are handed out once by the DS,
  unlike OMEMO prekeys which two senders can pick at the same time.
- New devices and devices that lost their state can join on their own (external commit), without
  waiting for another member to add them.
- Built-in cipher agility: cipher suites and the upgrade via ReInit are part of the protocol.
- IETF standard with several independent implementations under permissive licenses (MLSpp BSD,
  OpenMLS MIT, mls-rs Apache/MIT), designed and reviewed by many cryptographers. The XSF does not
  have to design cryptography itself.
- A common base with other ecosystems: MIMI is built on MLS with the same delivery service model,
  which makes bridged end-to-end encryption possible in principle.

Costs and drawbacks:

- Requires server support (the DS). Conversations without it fall back to OMEMO.
- With PQ suites, commits and Welcomes are large (several KB, up to hundreds of KB in big groups)
  and need the transport of section 7 and the tree storage of the DS.
- Larger and more complex state per group; libraries partly lack persistence.
- During the transition, messages to devices still using OMEMO have only the security of OMEMO
  (section 10).

## 2. Dependencies

- E2EE Device Directory, mandatory
- MLS Delivery Service, mandatory
- XEP-0384 (OMEMO 2) and OMEMO 0 for devices without MLS
- XEP-0060 / XEP-0163, XEP-0420 (SCE), XEP-0300 (hashes), XEP-0045 (MUC), XEP-0313 (MAM),
  XEP-0280 (carbons), XEP-0334 (hints), XEP-0380 (EME)

## 3. Devices

- Each device publishes its item in the E2EE Device Directory with an MLS entry. Clients sending
  with MLS read the directory; the legacy OMEMO device lists only for the mixing of section 10.
- A device supporting OMEMO in addition also publishes the OMEMO entries in its directory item and
  endorses the MLS key with its OMEMO identity key, so trust can be transferred.
- MLS entry:
  ```xml
  <entry xmlns='urn:xmpp:mls:0' key='base64' suites='8 1'>
    <signature xmlns='urn:xmpp:e2ee-devices:0'>base64</signature>
  </entry>
  ```
  - `key`: the MLS signature public key of the device.
  - `suites`: the supported cipher suites by preference.
  - Signed with SignWithLabel (RFC 9420 section 5.1.2), content: the signature key and the suites.
- Credential: basic credential with the identity `xmpp:<bare JID>`.
- The leaf node contains the application_id extension (RFC 9420) with the device ID of the
  directory, and its signature key is the one of the entry. This binds the leaf to the directory
  item; leaves without a matching entry are not added.

## 4. Key packages

Key packages are published to and claimed from the DS of the own account
(`mls-delivery-service.md` section 5): each key package is handed out once, a last resort key
package when none is left. Clients check claimed key packages against the directory: signature
key, application_id, credential JID and suite.

Open: devices whose server has no DS can not receive one-time key packages. They could publish a
last resort key package in PEP (node `urn:xmpp:mls:0:key-packages`), so they can still be added to
groups hosted by the DS of the contact.

## 5. Groups

- A 1:1 chat uses a group with all MLS devices of both accounts, a room one with all MLS devices of
  all members. Rooms must be non-anonymous (members-only recommended), like OMEMO in rooms.
- Group IDs are 16 random bytes.
- The group context contains the extension `xmpp_delivery_service` with the JID of the DS (the
  bare JID of the account whose server hosts it, or the room JID). All members agree on it since
  the group context is part of the key schedule. A group moves to another DS via ReInit.
- Choice of the DS for a new 1:1 group: the server of the own account if it supports the DS,
  otherwise the one of the contact, otherwise no MLS (section 10).
- Several groups may exist for a chat, e.g. created concurrently. Devices send in the group with
  the best cipher suite, of equal ones the lowest group ID, in which they are member.
- Before sending, a device adds MLS devices of the directory missing in the group (claiming their
  key packages from their DS) and removes members without a directory entry. It updates its own
  leaf after a number of messages for post-compromise security.
- Devices without a trusted key are not added (section 11).

## 6. Messages

```xml
<message to='bob@example.org' type='chat' id='...'>
  <mls xmlns='urn:xmpp:mls:0' group='base64' epoch='5'>
    <commit>base64</commit>
    <welcome>base64</welcome>
    <payload>base64</payload>
  </mls>
  <encryption xmlns='urn:xmpp:eme:0' namespace='urn:xmpp:mls:0'/>
  <body>fallback text</body>
  <store xmlns='urn:xmpp:hints'/>
</message>
```

- `group`: the group the payload is encrypted for.
- `epoch`: only with a commit: the epoch the commit applies to. The DS orders commits by `group`
  and `epoch` without parsing MLS. Receivers drop commits whose real epoch differs.
- `commit`: at most one commit, applied before decrypting the payload. `welcome`: for the devices
  added by it. The Welcome does not contain the ratchet tree; new members fetch it from the DS.
- `payload`: an SCE envelope (XEP-0420) as MLS PrivateMessage. MLS padding replaces `<rpad/>`.
  The `to` of the envelope is the room in rooms.
- Commits are encrypted as PrivateMessage, so only members learn the changes.
- Messages from the sending device itself (MUC reflection, MAM) are recognized and not decrypted.
- In rooms, the sender must be the real JID of the occupant and match the credential of the MLS
  sender.
- A message with a commit rejected by the DS (section 9) is bounced as a whole. The sender applies
  the accepted commit when it arrives and sends the content again in the new epoch.

## 7. Large handshake messages

Servers only need to accept stanzas of 10000 bytes (RFC 6120 section 13.12), on every connection on
the way including s2s and the c2s connections of all recipients. The limit announced by the own
server (XEP-0478) says nothing about the others, so a fixed limit applies:

- If the MLS data of a message exceeds 7000 bytes in Base64, Welcomes and commits are sent in parts
  of at most 5200 bytes, each in a message of its own before the referencing message.
- References and parts carry XEP-0300 hashes of the complete MLS message. Receivers use the
  strongest secure algorithm they support, so the algorithm can be replaced.
- The ratchet tree is never sent in messages but stored by the DS, which removes the largest part
  (about 10 KB per device with large PQ suites).

```xml
<message to='bob@example.org' type='chat'>
  <mls xmlns='urn:xmpp:mls:0' group='base64'>
    <part index='0'>
      <hash xmlns='urn:xmpp:hashes:2' algo='sha-256'>base64</hash>
      <data>base64</data>
    </part>
  </mls>
  <store xmlns='urn:xmpp:hints'/>
</message>

<mls xmlns='urn:xmpp:mls:0' group='base64' epoch='5'>
  <commit parts='2'><hash xmlns='urn:xmpp:hashes:2' algo='sha-256'>base64</hash></commit>
  <payload>base64</payload>
</mls>
```

- Parts are stored where the messages are: the archives of the recipients or the room. A single
  member can not delete them.
- Servers keep the order of messages between two entities, so the parts arrive first, also via
  carbons and MAM.
- Parts of a rejected commit are never referenced by an accepted one and expire.

## 8. Cipher suites

- Mandatory to implement: MLKEM768X25519_AES256GCM_SHA384_Ed25519 (draft-ietf-mls-pq-ciphersuites,
  provisional code point 0x0008 in MLSpp), so all devices share a suite. Open: a suite with X448
  or ML-KEM-1024 as recommended one, given the doubts about 256 bit ECC discussed on standards@ in
  December 2026.
- A new group uses the best suite supported by all devices to add, by the preference of this
  specification.
- Upgrade: if all members support a better suite (capabilities of their leaves), a member sends a
  ReInit (RFC 9420 section 12.1.5) and the group continues as a new group with the better suite,
  linked by the resumption PSK. The DS orders concurrent ReInits like commits.
- Downgrade protection: a device does not create or join a group with a worse suite if the signed
  capabilities in the leaves or the directory entries show that all devices support a better one.
- A change of the signature algorithm (e.g. Ed25519 to a hybrid with ML-DSA for PQ
  authentication) changes the signature keys: the old key endorses the new one in the directory,
  so trust is kept.
- The specification lists suites as recommended, deprecated or removed.

## 9. Ordering

The DS of the group accepts one commit per epoch (`mls-delivery-service.md` section 4):

- In rooms the room is the DS. It rejects a commit for an epoch that already has one with an error
  bounced to the sender. All members, including the other devices of the sender, receive commits
  only via the room, so they only see accepted ones. Room history and MAM of the room only contain
  accepted commits.
- In 1:1 chats the DS is the server of one of the two accounts. Commits pass it on the way from
  sender to recipient in both directions. It rejects conflicting commits the same way.
  - If the DS is the server of the sender, it rejects before carbon copies and archiving, so the
    other devices of the sender only see accepted commits.
  - If it is the server of the recipient, the other devices of the sender and the archive of the
    sender already have the commit when it is checked. The DS therefore confirms accepted commits
    to the bare JID of the sender, and devices of the sender apply commits received via carbons or
    their own archive only after the confirmation (delivery service draft, section 4.2).
- A commit whose epoch is not the next one of the receiving device is kept until the missing
  commits arrive; devices that can not catch up rejoin via external commit (section 12).

There is no fork resolution: the decentralized approach of the prototype (appendix A) is not
needed with a DS.

## 10. Mixing with OMEMO 2 and OMEMO 0

From the beginning, a message can be encrypted with several methods at once:

- The sender reads the directory and, for devices of contacts without directory support, the
  legacy OMEMO device lists.
- Each device gets the best method it supports and whose key is trusted: MLS, then OMEMO 2, then
  OMEMO 0. Entries in the same directory item are the same device and are encrypted once.
- MLS is only used if a DS is available for the conversation (section 5). Otherwise all devices get
  OMEMO.
- The stanza contains `<mls/>` and the OMEMO elements. EME names the best method used; the fallback
  body is the same.
- With OMEMO 0, only the body is encrypted for those devices (like QXmpp's automatic OMEMO
  selection today), so OMEMO 0 devices get less than the others.
- The message is only as secure as the weakest method used: OMEMO copies have no PQ
  confidentiality. Clients show which methods a message was sent with and allow excluding legacy
  methods per conversation.
- Receivers with several methods decrypt the element of the best method they are addressed in and
  fall back to the next one.

No silent downgrade: once a conversation used MLS, the client does not fall back to OMEMO only
because the DS is unavailable or no longer announced (a server could hide it to force OMEMO). It
warns the user instead. Devices that lose MLS support appear as such in the directory.

## 11. Trust

- The keys of MLS are the signature keys of the devices; fingerprints are derived from them.
- Trust can be established by fingerprint verification, XEP-0450 (ATM) and endorsements by trusted
  keys of other methods of the same device (OMEMO to MLS during migration).
- Only trusted devices (by the policy of the client, e.g. blind trust before verification) are
  added to groups.

## 12. Joining and recovery

- New devices of an account in a group can join via external commit with the GroupInfo stored by
  the DS, without waiting for another member. The external commit is ordered by the DS like any
  commit. Other members check that the joining device is in the directory and trusted, else remove
  it.
- A device that lost its state or missed commits that are no longer available rejoins the same way.
- Missing commits are fetched from the archive (MAM of the account or room) in order.

## 13. Security considerations

- The DS can withhold or reject commits (denial of service). It can not read or forge messages.
- The DS sees group IDs, epochs and the timing of changes; servers see who talks to whom anyway.
- Members can disturb the group (insider denial of service). MLS does not protect against this
  either.
- External joins allow anyone with the GroupInfo to attempt joining; members must remove devices
  that are not in the directory of a member or not trusted. Open: whether the DS should only hand
  out the GroupInfo to accounts that are members.
- Ed25519 signatures are not PQ secure: authentication stays classical until suites with PQ
  signatures are used.

## 14. Open questions

- Persistence of the group state (MLSpp can not serialize it yet).
- Last resort key packages of devices whose server has no DS (section 4).
- Removal of stale devices.
- Checking the members of a received Welcome against the room members.

## Appendix A: Decentralized ordering (not used)

The prototype resolves forks without a DS: the branch reaching the highest epoch wins, of equally
long ones the one with the lowest commit hash (RefHash with the hash function of the suite); states
of the last epochs are kept. It works, but has no consensus in the MLS community and could make
XMPP incompatible with other systems later, and clients would need two mechanisms. It is kept here
only as reference.
