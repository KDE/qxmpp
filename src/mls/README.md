# Experimental MLS encryption

Draft of end-to-end encryption for 1:1 chats and MUC rooms with Messaging Layer Security
([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)), based on
[MLSpp](https://github.com/cisco/mlspp). Build with `-DBUILD_MLS=ON`.

The protocol is not specified in a XEP and uses the namespace `urn:qxmpp:mls:0`.

Drafts of the planned specifications are in `spec/`: an E2EE device directory shared by all
encryption methods (`e2ee-device-directory.md`), MLS in XMPP (`mls.md`) and a delivery service
implemented by servers (`mls-delivery-service.md`). They differ from this prototype: they require
a delivery service ordering the commits instead of the decentralized fork resolution below, store
the ratchet tree at the delivery service and mix MLS with OMEMO per device.

## Protocol

Each device publishes one key package in the PEP node `urn:qxmpp:mls:0:devices`. The item ID is
the device ID: the first 8 bytes of the SHA-256 hash of its signature key, hex encoded. The
credential is a basic credential with the identity `xmpp:<bare JID>`.

```xml
<item id='3f2a9c01d4e5b6a7'>
  <device xmlns='urn:qxmpp:mls:0'><key-package>base64</key-package></device>
</item>
```

A chat uses an MLS group containing all devices of both JIDs, a MUC room one containing all
devices of its members. Commits and Welcomes are sent with the messages, so carbon copies and MAM
(of the account or the room) deliver them to all devices:

```xml
<message to='bob@example.org' type='chat'>
  <mls xmlns='urn:qxmpp:mls:0' group='base64'>
    <welcome>base64</welcome>
    <commit>base64</commit>
    <payload>base64</payload>
  </mls>
</message>
```

The payload is an SCE envelope (XEP-0420) encrypted as MLS application message, its recipient is
the room in group chats. Before sending, a device adds missing devices of the device lists and
removes others, and updates its own leaf every 50 messages.

### Large handshake messages

Servers only need to accept stanzas of 10000 bytes (RFC 6120, section 13.12), on every connection
on the way: the own c2s connection, s2s and the c2s connections of the recipients. The limit
announced by the own server (XEP-0478) does not tell anything about the others, so a fixed limit
is used: if the MLS messages of a stanza exceed 7000 bytes in Base64, the largest Welcomes and
commits are sent in parts of 5200 bytes (6936 in Base64), each in a message of its own, before the
message referencing them. With post-quantum keys this is the case for most Welcomes and many
commits.

```xml
<message to='bob@example.org' type='chat'>
  <mls xmlns='urn:qxmpp:mls:0' group='base64'>
    <part index='0'>
      <hash xmlns='urn:xmpp:hashes:2' algo='sha-256'>base64</hash>
      <data>base64</data>
    </part>
  </mls>
  <store xmlns='urn:xmpp:hints'/>
</message>
<message to='bob@example.org' type='chat'>
  <mls xmlns='urn:qxmpp:mls:0' group='base64'>
    <welcome parts='2'>
      <hash xmlns='urn:xmpp:hashes:2' algo='sha-256'>base64</hash>
    </welcome>
    <payload>base64</payload>
  </mls>
</message>
```

The hashes (XEP-0300) are those of the complete MLS message, there may be several with different
algorithms. Receivers use the strongest secure algorithm they support to identify and verify the
parts, so the algorithm can be replaced later. QXmpp sends SHA-256. The parts are stored where the messages
are: in the archives of the recipients or of the room, a single member can not delete them. They
are written to the stream before the message referencing them and servers keep the order, so the
parts are received first, also via carbons and MAM.

### MUC rooms

The room is the delivery service: it distributes the handshake messages to all members and keeps
them in its archive. The room must be non-anonymous, the members are those of the
`ResolveRecipients` hook (members and occupants, like with OMEMO); members without devices can not
read the messages. Messages are only accepted from the real JID of the occupant, resolved by
QXmppMucManagerV2.

## Forks

There is no server ordering the commits. Concurrent commits create forks, which every device
resolves in the same way: the branch reaching the highest epoch wins, of equally long ones the one
with the lowest commit hash. The commit hash is the RefHash (RFC 9420, section 5.2) with the label
`urn:qxmpp:mls:0 Commit Reference`, its hash function is the one of the cipher suite of the group.
The states of the last epochs are kept, so commits received late can still be applied and
messages sent in a losing branch decrypted. A device added in several
branches at once joins all of them; the commit sent with a Welcome identifies its branch.

If both sides create a group at the same time, the one with the lowest ID is used.

## Limitations

- The state is only kept in memory: MLSpp can not serialize groups. A restarted client is a new
  device and its old key package stays published.
- The key package is reused for all groups (like a last resort key package).
- No trust management: all devices of the device lists are added.
- Device lists are cached until a PEP notification, which requires a presence subscription.
- The members of a room in a received Welcome are not checked against the room.
- Missing parts are not requested again (e.g. via MAM), the message can not be decrypted then.
- Concurrent commits in rooms are resolved like in 1:1 chats, not by the order of the room. This
  also works with several rooms or archives delivering them in different orders.
