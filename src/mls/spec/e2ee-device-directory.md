# XEP draft: E2EE Device Directory

Status: early draft of the core concepts, not yet in XEP XML format.
Working namespace: `urn:xmpp:e2ee-devices:0`.

## 1. Introduction

Every end-to-end encryption method of XMPP publishes its own device list today: OMEMO 0
(`eu.siacs.conversations.axolotl.devicelist`), OMEMO 2 (`urn:xmpp:omemo:2:devices`) and the
MLS draft. A client supporting several methods fetches several nodes per contact and can not
tell which entries of the different lists belong to the same physical device. The lists of
OMEMO consist of a single item written by all devices, so concurrent updates by two devices can
lose one of them.

This specification defines one PEP node listing all devices of an account with all encryption
methods they support:

- One node per JID is enough to learn all devices and their methods.
- One item per device, written only by that device: no concurrent updates of the same item.
- Each method entry is signed by the key of that method. A server can not modify the entries of
  trusted keys (label, device association, supported versions) without detection.
- Entries of methods unknown to a client are ignored, new methods need no changes here.
- Only long-lived data is in the directory. Key material that changes often (prekeys, key
  packages) is published by each method in nodes of its own and fetched on demand.

The directory is the basis for encrypting each device with the best method it supports and for
transferring trust from an old method to a new one.

## 2. Requirements

- Fetching the directory of a JID needs one request and fits into the stanza size every server
  must accept (10000 bytes, RFC 6120 section 13.12) for a usual number of devices.
- Unknown methods and unknown elements are ignored.
- Signatures cover a defined byte string, never XML, so no XML canonicalization is needed.
- Changing one method does not require new signatures of the other methods.
- Rollback of an entry to an older version is detected.

## 3. Glossary

- Device: one installation of a client, with one device ID for its lifetime.
- Method: an end-to-end encryption protocol, identified by its namespace (e.g. `urn:xmpp:omemo:2`).
- Entry: the element of one method in the item of a device.
- Directory: the PEP node defined here.

## 4. The node

- Node `urn:xmpp:e2ee-devices:0` in the PEP service of the account (XEP-0163).
- Configuration: `pubsub#access_model` `open`, `pubsub#max_items` `max`,
  `pubsub#persist_items` true. Clients use publish options (XEP-0060 section 7.1.5) and
  reconfigure the node on a conflict.
- Contacts receive changes via `urn:xmpp:e2ee-devices:0+notify`.
- Item ID: the device ID, 16 random bytes in lowercase hex. It is independent of the method
  specific device IDs and stays the same when methods are added or removed.

```xml
<item id='3f2a9c01d4e5b6a78c9d0e1f2a3b4c5d'>
  <device xmlns='urn:xmpp:e2ee-devices:0' version='7' label='Laptop'>
    <entry xmlns='urn:xmpp:omemo:2' id='12345' key='base64'>
      <signature xmlns='urn:xmpp:e2ee-devices:0'>base64</signature>
    </entry>
    <entry xmlns='urn:xmpp:mls:0' key='base64' suites='8 1'>
      <signature xmlns='urn:xmpp:e2ee-devices:0'>base64</signature>
      <endorsement xmlns='urn:xmpp:e2ee-devices:0' by='urn:xmpp:omemo:2'>base64</endorsement>
    </entry>
  </device>
</item>
```

- `label`: optional, shown to users to identify the device.
- `version`: unsigned 64 bit integer, increased with every publication of the item.
- One `entry` per method, in the namespace of the method. The attributes and child elements
  besides the signatures are defined by the method (its device ID, public identity key,
  supported versions or cipher suites). Each method specification defines the entry and its
  signed content.

## 5. Signatures

Each entry contains a signature by the identity key of its method over this byte string, each
field prefixed by its length as 32 bit unsigned big endian integer:

```
"urn:xmpp:e2ee-devices:0 entry"
bare JID of the account (normalized, RFC 7622)
device ID (the item ID)
label (UTF-8, empty if none)
version (8 bytes, big endian)
namespace of the method
public identity key of the method
content of the entry as defined by the method
```

- The signature algorithm and any domain separation are those of the method, e.g. Ed25519 for
  OMEMO 2, XEdDSA for OMEMO 0, SignWithLabel for MLS.
- Each entry covers only the common fields and its own content. A changed key of one method only
  needs a new signature of that method. A changed label needs new signatures of all methods of
  the device, which are all local to the device.
- The public key is part of the signed data, so it is bound to the signature for algorithms
  without that property.
- PQ signatures (e.g. ML-DSA-65, 3309 bytes) make entries much larger. One signature per method
  keeps an item below the stanza size limit.

What a signature protects: it does not make a key trustworthy, anyone can sign their own key.
For keys trusted by other means (fingerprint verification, XEP-0450, endorsements) it protects
the other data: the label, the association with the device and JID, the supported versions
(downgrade protection) and the version (rollback). It also prevents publishing the key of
another account as one's own device (unknown key share).

## 6. Endorsements

An entry may contain endorsements: signatures by the identity key of another method of the same
device over the byte string of section 5 with the context `"urn:xmpp:e2ee-devices:0 endorsement"`
and the namespace of the endorsing method appended.

- Created once when a method is added to a device that already has a trusted key.
- A client may transfer the trust in the endorsing key to the endorsed key. Without an
  endorsement it must not: a server could add an entry with its own key to the item of a trusted
  device.

## 7. Processing

Publishing:
- A device only publishes its own item. It republishes it when a method is enabled or disabled,
  an identity key changes or the label changes; the version is increased each time.
- Changes are collected and published once.
- A device may retract the items of other devices of its account, e.g. when the user removes a
  device. Rules for removing stale devices automatically are left open (see section 11).

Reading:
- Clients fetch all items of the node, cache them and update them via notifications.
- Entries with an invalid signature are ignored.
- Clients remember the highest version per device and ignore items with a lower one.
- Entries of methods a client does not support are ignored, but devices without any supported
  method can be shown to the user (e.g. "this device can not receive your messages").

## 8. Key material

The directory contains no key material that changes with use. Each method defines a node of its
own for it (bundles of OMEMO, key packages of MLS), using the device ID of the directory or its
own device ID as item ID, and clients fetch it per device when needed. These nodes have no
`+notify`, so contacts do not receive the key material on every change.

## 9. Devices only using the legacy device lists

Devices of clients not implementing this specification only publish to the legacy device lists
of their methods. A client that only finds the directory does not know them.

- Clients implementing this specification and a legacy method keep publishing to the legacy list
  of that method, so clients without directory support still find them.
- A client sending with a method that has a legacy device list (OMEMO 0, OMEMO 2) has to read that
  list as well, unless the directory is known to be complete.
- A client only sending with methods that require the directory (e.g. MLS) only reads the
  directory.

Server side synchronization (optional, like the compatibility of XEP-0402 with XEP-0048):

- A server keeping the directory in sync adds an item for each device of a legacy list that has no
  item yet, with unsigned entries marked as legacy:
  `<entry xmlns='urn:xmpp:omemo:2' id='12345' legacy='true'/>`.
- It marks the node as complete with a special item in the node itself, so readers do not need a
  disco#info request to the account of every contact:
  `<item id='synchronized'><synchronized xmlns='urn:xmpp:e2ee-devices:0' legacy='urn:xmpp:omemo:2 eu.siacs.conversations.axolotl'/></item>`
  The item ID can not collide with device IDs, which are 32 hex characters.
- The item is published by the server, but clients can not tell it apart from one published by a
  device of the account, which is acceptable: a wrong marker only hides devices, which the server
  can do anyway by not delivering the lists.
- Without the marker, readers fall back to reading the legacy lists.

Open: whether a client could do the synchronization instead. It can not sign entries of other
devices and only updates the directory while online, so the directory could be incomplete for a
while without anyone noticing.

## 10. Security considerations

- The server can hide devices or the whole directory: denial of service, also possible today.
- Entries of untrusted keys can be replaced by the server; only trust established by other means
  protects them.
- With `open` access, everyone can read the device count, labels and supported methods. Clients
  should not put personal data into labels by default.
- Rollback of items is only detected by clients that have seen a newer version.

## 11. Open questions

- Removal of stale devices: time stamp in the item, retraction by other own devices, or both.
- Whether the version should be a time stamp to also order items of reinstalled devices.
- Exact entry formats of OMEMO 0 and OMEMO 2 (defined here as appendix or in those XEPs).
- Size budget for PQ signatures; possibly a hash of a large key in the directory and the key in
  the key material node.
