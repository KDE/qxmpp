# Experimental MLS encryption

Draft of end-to-end encryption for 1:1 chats with Messaging Layer Security
([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)), based on
[MLSpp](https://github.com/cisco/mlspp). Build with `-DBUILD_MLS=ON`.

The protocol is not specified in a XEP and uses the namespace `urn:qxmpp:mls:0`.

## Protocol

Each device publishes one key package in the PEP node `urn:qxmpp:mls:0:devices`. The item ID is
the device ID: the first 8 bytes of the SHA-256 hash of its signature key, hex encoded. The
credential is a basic credential with the identity `xmpp:<bare JID>`.

```xml
<item id='3f2a9c01d4e5b6a7'>
  <device xmlns='urn:qxmpp:mls:0'><key-package>base64</key-package></device>
</item>
```

A chat uses an MLS group containing all devices of both JIDs. Commits and Welcomes are sent with
the messages, so carbon copies and MAM deliver them to all devices:

```xml
<message to='bob@example.org' type='chat'>
  <mls xmlns='urn:qxmpp:mls:0' group='base64'>
    <welcome>base64</welcome>
    <commit>base64</commit>
    <payload>base64</payload>
  </mls>
</message>
```

The payload is an SCE envelope (XEP-0420) encrypted as MLS application message. Before sending, a
device adds missing devices of the device lists and removes others, and updates its own leaf
every 50 messages.

## Forks

There is no server ordering the commits. Concurrent commits create forks, which every device
resolves in the same way: the branch reaching the highest epoch wins, of equally long ones the one
with the lowest commit hash. The states of the last epochs are kept, so commits received late can
still be applied and messages sent in a losing branch decrypted. A device added in several
branches at once joins all of them; the commit sent with a Welcome identifies its branch.

If both sides create a group at the same time, the one with the lowest ID is used.

## Limitations

- The state is only kept in memory: MLSpp can not serialize groups. A restarted client is a new
  device and its old key package stays published.
- The key package is reused for all groups (like a last resort key package).
- No trust management: all devices of the device lists are added.
- Device lists are cached until a PEP notification, which requires a presence subscription.
- No group chats.
