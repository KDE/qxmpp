<!--
SPDX-FileCopyrightText: 2010 Jeremy Lainé <jeremy.laine@m4x.org>

SPDX-License-Identifier: CC0-1.0
-->

QXmpp 1.18.0 (UNRELEASED)
-------------------------

 - Allow setting up `QXmppDiscoIdentity` with `QXmpp::Disco::Category` and `QXmpp::Disco::Type` (@lnj, !889)
 - Add `QXmpp::Jid` for parsing, validating and comparing JIDs according to RFC 7622 (PRECIS, IDNA2008), with access to localpart, domainpart and resourcepart, XEP-0106: JID Escaping and `fromUserInput()` for JIDs entered by users; a `QXmpp::Jid` is always valid, `std::optional<QXmpp::Jid>` is used where the JID may be missing (@lnj, !857, !910)
 - Compare JIDs according to RFC 7622 when checking senders and recipients (IQ responses, carbon copies, roster pushes, SCE affixes, MUC, Jingle, file transfers) (@lnj, !857)
 - Ignore received stanzas with malformed `from` or `to` addresses (@lnj, !857)
 - JIDs determined by QXmpp (e.g. `QXmpp::Messages::Context::senderJid()`, `QXmppConfiguration::user()` and `domain()` after `setJid()`) are in canonical form now (@lnj, !857)
 - Fix `QXmppUtils::jidToUser()` for JIDs with an '@' in the resourcepart (@lnj, !857)
 - Deprecate `QXmppUtils::jidToBareJid()`, `jidToDomain()`, `jidToUser()` and `jidToResource()`, use `QXmpp::Jid` (@lnj, !857)
 - Use `QXmpp::Jid` in the APIs added in 1.18 (e.g. `QXmpp::Iq::Stanza`, `QXmpp::Iq::Context::from()`, `QXmpp::Messages::Context`, `QXmpp::E2ee` requests, `QXmpp::Mam::Query`, `QXmpp::PubSub::EventReceived`); `QXmpp::Iq::Context::from()` is the own bare JID for requests without sender (@lnj, !857)
 - Sending messages and end-to-end encrypted IQs to invalid JIDs, and joining MUC rooms with invalid JIDs, fails with a `jid-malformed` error now; MUC room JIDs are used in their canonical form (@lnj, !857)
 - Add hooks: extensions define hooks and add handlers via `QXmppClientExtension::hooks()`, also in their constructor; hooks can be asynchronous, have keys, a single responder or be adapted to another hook (@lnj, !839)
   - `QXmpp::Disco::CollectInfo`: features and identities of the client
   - `QXmpp::PubSub::EventReceived`: PubSub event notifications, per node
 - Deprecate `QXmppClientExtension::discoveryFeatures()`/`discoveryIdentities()`, use `QXmpp::Disco::CollectInfo` (@lnj, !839)
 - Deprecate `QXmppPubSubEventHandler`, use `QXmpp::PubSub::EventReceived` (@lnj, !839)
 - AccountMigration: Add the hooks `QXmpp::AccountMigration::Export` and `Import`; the tasks of their handlers run in parallel and the manager no longer needs to be added before the other extensions; deprecate `QXmppAccountMigrationManager::registerExportData()` and `unregisterExportData()`, use the hooks (@lnj)
 - AccountMigration: Export and import all PEP nodes with their configuration, affiliations, subscriptions and items (`QXmppPubSubManager`), e.g. the XEP-0402: PEP Native Bookmarks, except the device lists and bundles of OMEMO, and the XEP-0048: Bookmarks from the private XML storage (`QXmppBookmarkManager`), in the format of XEP-0227: Portable Import/Export Format for XMPP-IM Servers (@lnj)
 - Calls and rooms of `QXmppMucManager` are kept when the stream is resumed, they end with the session (`QXmpp::Connection::SessionEnded`) now (@lnj)
 - Add the `QXmpp::Connection::StanzaReceived` hook; deprecate `QXmppClientExtension::handleStanza()`, use the hook, and `QXmppMessageHandler`, use `QXmpp::Messages::Received` (@lnj, !839)
 - Deprecate `QXmppClient::sendSensitive()` and `reply()`, use `send()` with the `SelectEncryption` hook; deprecate `QXmppClient::setEncryptionExtension()`/`encryptionExtension()`, use `QXmpp::E2ee::Provider` (@lnj, !839)
 - Add a pipeline for incoming messages (`QXmpp::Messages`) with the hooks `ResolveSender` (asynchronous) and `Received` and the state in `QXmpp::Messages::Context`, e.g. the end-to-end encryption metadata of decrypted messages and the namespace of the encryption also of messages that could not be decrypted (@lnj, !839, !879)
 - Deprecate `QXmppStanza::extensions()`/`setExtensions()`, use `QXmppMessage::extensions()`, `QXmppPresence::extensions()` or an own payload type with `QXmpp::Iq::Stanza`; the elements are never end-to-end encrypted (@lnj, !893)
 - Deprecate `QXmppStanza::e2eeMetadata()`/`setE2eeMetadata()`, use `QXmpp::Messages::Context::e2eeMetadata()` or `QXmpp::Iq::Context::e2eeMetadata()` (@lnj, !879)
 - Add `QXmpp::E2ee::Provider` for end-to-end encryptions, registered via `QXmpp::E2ee::Providers`, OMEMO is a provider now (@lnj, !839)
 - Add the `QXmpp::Messages::PrepareBodyOnly` hook: for recipients of an encryption of only the body (OMEMO 0), the other sensitive elements are dropped unless the hook allows their namespaces in the clear (`BodyOnlyMessage::allowLowRiskElements()` for chat states, corrections, receipts, chat markers, retractions, fallbacks and replies), and the hook can replace them by a fallback in the body for those recipients only; providers can override how a message is encrypted, have a priority for received messages with elements of several encryptions and can be disabled (@lnj, !852)
 - Add `QXmpp::E2ee` namespace constants identifying encryptions, also custom ones can be added by their namespace (@lnj, !839)
 - Add `QXmppE2eeMetadata::encryptionNamespace()`, also for encryptions unknown to QXmpp (@lnj, !839)
 - Add `QXmppE2eeMetadata::contentEncryption()`: whether all sensitive elements of a received message have been encrypted or only its body (@lnj, !858)
 - ATM: Only use trust messages that have been encrypted completely with the encryption of their keys, not next to a body encrypted with OMEMO 0 or unencrypted (@lnj, !858)
 - XmlRegistry: Add the SCE sensitivity of elements (`QXmpp::Xml::Sensitivity`) and encrypted containers (@lnj, !839)
 - Message: Add `publicExtensions()` for elements sent in the public part of encrypted messages (@lnj, !839)
 - MUC: Decrypt OMEMO messages with the keys of the real sender, also of messages from the archive of the room (@lnj, !839)
 - MAM: Process retrieved messages in the message pipeline, with the new attachment `QXmpp::Messages::ArchiveInfo` (@lnj, !839)
 - CarbonManagerV2: Process carbon copies in the message pipeline with the origins `CarbonSent` and `CarbonReceived` (@lnj, !839)
 - Add a pipeline for outgoing messages sent via `QXmppClient::send()`, `sendSensitive()` and `reply()` with the hooks `SelectEncryption` (asynchronous), `Prepare` and `ResolveRecipients` (asynchronous), which can make sending fail with `OutgoingMessage::setError()`; OMEMO encrypts as provider (@lnj, !839)
 - Add `QXmppSendStanzaParams::setEncryptionRequired()` and `QXmpp::SendError::Cancelled` (@lnj, !839)
 - Add the asynchronous `ConfirmDelivery` hook; `QXmppClient::send()` of messages to joined MUC rooms finishes after the reflection (@lnj, !839)
 - Add `QXmppClient::sendMessage()` reporting how a message has been processed in `QXmpp::Messages::Sent`: the prepared message, the encryption actually used, what it has encrypted, the recipients, information of the encryption provider (`QXmpp::E2ee::Encrypted::setInfo()`), whether the delivery has been acknowledged by the server or confirmed by the recipient (`DeliveryState`) and the ID of the message in the archive of a MUC room (`archiveId()`); handlers of `ConfirmDelivery` set a `QXmpp::Result<Confirmation>` (@lnj, !852)
 - MIX: `QXmppClient::sendMessage()` and `send()` of messages to channels in the roster finish after the reflection of the channel, `QXmpp::Messages::Sent::archiveId()` is the ID of the message in the archive of the channel; a missing reflection of a channel or MUC room makes sending fail with `QXmpp::SendError::ConfirmationTimeout` (@lnj, !852)
 - MUC, MIX: Messages to rooms and channels get the same `id` and origin ID, so errors bounced without the original payload make sending fail with the error instead of a timeout (@lnj, !852)
 - MUC: Encrypt messages for the real JIDs of the occupants and in members-only rooms for all members, admins and owners, also offline ones; their lists are retrieved before the first encrypted message after joining and kept up to date (@lnj, !839)
 - Muc: Add `UserQuery::items()` (@lnj, !839)
 - Encrypt IQs via the e2ee providers (`encryptIq`, `decryptIq`), selected by `SelectEncryption`; this keeps the payload of `QXmppIq` subclasses and decrypts encrypted error responses (@lnj, !839)
 - Fix `isIqElement<QXmppBitsOfBinaryIq>()` (@lnj, !839)
 - E2EE providers can encrypt only the body (`QXmpp::E2ee::ContentEncryption::BodyOnly`), e.g. for OMEMO 0; fallback markers in the clear are only applied to reply quotes in the decrypted body (@lnj, !839, !900)
 - Fallback markers: Count the character ranges in Unicode code points as defined by XEP-0426: Character counting in message bodies instead of in UTF-16 code units, they differed for characters like emojis; add `QXmppFallback::characterCount()` (@lnj, !903)
 - Message: Parse delays and MUC status codes also in the public part of encrypted messages (@lnj, !839)
 - Message: Add `stampBy()` for the entity that delayed the delivery (`from` of XEP-0203: Delayed Delivery), e.g. the MUC room for its history; also set for messages retrieved via MAM (@lnj, !894)
 - Add the typed IQ stanzas `QXmpp::Iq::Stanza` with `QXmpp::Iq::Get`, `Set`, `Result` and `Error` (@lnj, !841)
 - Add the hook `QXmpp::Iq::Received` for incoming IQ requests, handlers are added per type and payload and can reply asynchronously; replies to encrypted requests are encrypted (@lnj, !841)
 - Deprecate `QXmpp::handleIqRequests()`, use `QXmpp::Iq::Received` (@lnj, !841)
 - MessageReceiptManager: Add `handleMessage(const QXmpp::Messages::Context &)` for received messages with their decryption, e.g. retrieved via MAM, deprecate `handleMessage(const QXmppMessage &)` (@lnj, !879)
 - Add overloads of `QXmppClient::sendIq()` for typed requests (`QXmpp::Iq::Get`, `Set`) returning only the payload of the response, defined by `QXmpp::Iq::ResponseTraits`; end-to-end encryption is opt-in via `QXmpp::Iq::SendOptions` (@lnj, !841)
 - Add the hook `QXmpp::Iq::SelectEncryption` selecting the end-to-end encryption of IQs (@lnj, !841)
 - Fix the payload of `QXmppIq` subclasses getting lost when encrypted by the encryption extension, e.g. via `sendSensitiveIq()` (@lnj, !841)
 - MucManager: Add `QXmpp::Muc::Room::state()`, e.g. to distinguish rooms waiting to be rejoined or configured from left ones (@lnj, !909)
 - MUC: Fix decrypting the discussion history of rooms with occupant IDs: messages received while joining wait for the room's disco#info result before their sender is resolved (@lnj)
 - MucManager: Rejoin joined rooms automatically after a connection loss without stream resumption and when MUC Self-Ping detects a ghosted room; room handles stay valid, only the changes of the occupants are reported, the history is requested since the last message and `QXmpp::Muc::Room::waitForJoined()` waits for a running rejoin (@lnj)
 - Add the hooks `QXmpp::Connection::SessionStarted` and `SessionEnded`, run when a session starts or ends; a session continues on streams resumed via Stream Management (@lnj, !848)
 - RosterManager: Keep the presences of contacts while the stream can be resumed (@lnj, !848)
 - UploadRequestManager: Keep the upload services on stream resumption, they were not discovered again (@lnj, !848)
 - Blocking, Carbons, Disco, MucManagerV2, OMEMO: Reset the state of the session also when the stream can't be resumed with Stream Management enabled, and when the client is disconnected via `disconnectFromServer()` while waiting for resumption (@lnj, !848)
 - MAM: Add `retrieve()` returning the `QXmpp::Messages::Context` of the messages (decryption state, real sender) and the `QXmpp::Mam::QueryResult` for paging, and the `QXmpp::Mam::MessageReceived` hook to process them while the query is running; `ArchiveInfo` has the query ID; `QXmpp::Messages::Received` is not run for archived messages (@lnj, !847, !850)
 - MAM: Add the IQ payloads `QXmpp::Mam::QueryRequest` and `QXmpp::Mam::QueryResult`; deprecate `QXmppMamQueryIq` and `QXmppMamResultIq`, use the payloads, and `QXmppMamManager::retrieveMessages()`, use `retrieve()` (@lnj, !850)
 - MAM: `retrieve()` and `retrieveArchivedMessages()` ignore results not sent by the queried archive (@lnj, !851)
 - Add the MAM features `Mam2Extended`, `Mam2GroupchatField` and `Mam2GroupchatAvailable` to `QXmpp::Namespace` (@lnj, !851)
 - MAM: Add `QXmpp::Mam::Query::flipPage` to retrieve the messages of a page in reverse order and `QXmpp::Mam::QueryResult::stable` (@lnj, !851)
 - MAM: Add the query fields `beforeId`, `afterId`, `ids`, `includeGroupchat` and `additionalFields` to `QXmpp::Mam::Query`; the `with` field is sent as `jid-single` (@lnj, !851)
 - MAM: Add `QXmppMamManager::requestQueryForm()` to discover the query fields of an archive (@lnj, !851)
 - MAM: Add `QXmppMamManager::requestMetadata()` with the payload `QXmpp::Mam::ArchiveMetadata` for the first and last message of an archive (@lnj, !851)
 - MAM: `retrieve()` and `retrieveArchivedMessages()` use random query IDs, which are no longer the IQ IDs (@lnj, !851)
 - ATM: Trust messages are encrypted with the encryption they refer to, independent of the `SelectEncryption` hook; it must encrypt the whole content (OMEMO 2), else sending fails (@lnj, !846)
 - ATM: Add the store hint to trust messages (@lnj, !846)
 - Uri: Add OMEMO fingerprints in the format of Conversations (`omemo-sid-<device ID>=<key ID>`) via `QXmppUri::omemoFingerprints()`; URIs with only fingerprints and no query type can be parsed now (@lnj, !849)
 - MixManager: Encrypt messages to joined channels for all participants, also offline ones; they are retrieved before the first encrypted message of a session and kept up to date via the participants node (@lnj, !845)
 - Add `QXmpp::Messages::DecryptionState::SentByThisDevice` for encrypted messages of this device received again, e.g. reflected by a MUC room or retrieved via MAM, reported by E2EE providers via `E2ee::NoEnvelope::sentByThisDevice` (@lnj, !842)
 - Add `QXmpp::Messages::DecryptionState::AlreadyDecrypted` for messages decrypted before, e.g. received twice or retrieved again via MAM, reported by E2EE providers via `E2ee::AlreadyDecrypted`; OMEMO reports duplicate messages this way instead of as failed (@lnj, !874)
 - Add `QXmpp::SendError::NoEncryptionRecipients` for messages that can not be encrypted for any of the recipients, e.g. if none of their devices is trusted (@lnj, !842)
 - Add `QXmppSendStanzaParams::setForcedEncryption()` to force the end-to-end encryption of a message or IQ instead of selecting it via the `SelectEncryption` hooks, also for sending it unencrypted (@lnj, !842)
 - Add `QXmpp::E2ee::name()` returning the name of an encryption by its namespace (@lnj, !842)
 - Add `QXmpp::E2ee::toMethod()` and `fromMethod()` converting between the namespaces of encryptions and `QXmpp::EncryptionMethod`, e.g. to store it as a number (@lnj, !860)
 - OMEMO: Add the storage `QXmpp::OmemoStorage` with `OmemoMemoryStorage` for the new manager (@lnj, !842)
 - OMEMO: Add the new manager `QXmpp::OmemoManager` supporting OMEMO 2 and OMEMO 0 (`eu.siacs.conversations.axolotl`) with one device and one identity key for both versions, whose trust levels are shared between the versions; it sets itself up on login, and a `DeviceWatch` keeps the devices (a device using both versions once), trust levels and supported versions of a contact up to date, subscribes to its device lists if needed until the next login and fetches the bundles in advance, building the sessions right before sending; the application selects the version or `QXmpp::Omemo::Automatic`, which encrypts for each device with the best version it supports and keeps using OMEMO 2 for devices known to use it (@lnj, !842)
 - OMEMO: Report the devices a message has been encrypted for and the skipped ones with the reason via `QXmpp::Omemo::EncryptionInfo` in `QXmpp::Messages::Sent::encryptionInfo()` (@lnj, !842)
 - OMEMO: Add `DeviceWatch::usableVersions()` telling whether messages to a contact can be encrypted, with the devices selected like when sending, also while being disconnected (@lnj, !842)
 - OMEMO: Add authentication of keys via URIs and fingerprints for both versions: `DeviceWatch::authenticationUri()` with the authenticated and distrusted keys for QR codes, also readable by Conversations, `OmemoManager::authenticate()` for scanned URIs and entered fingerprints, authenticating OMEMO 2 keys via ATM, and `Device::fingerprint`, `isAuthenticatable()` and `isDistrusted()` (@lnj, !842)
 - OMEMO: Deprecate `QXmppOmemoManager`, `QXmppOmemoDevice`, `QXmppOmemoOwnDevice`, `QXmppOmemoStorage` and `QXmppOmemoMemoryStorage`, use `QXmpp::OmemoManager`, `QXmpp::OmemoStorage` and `QXmpp::OmemoMemoryStorage` (@lnj, !842)
 - OMEMO: Update to XEP-0384 version 0.9.1: `QXmpp::OmemoManager` signs the device label with the identity key and shows labels of other devices only with a valid signature (`OmemoStorage::Device::labelSignature`) (@lnj, !868)
 - OMEMO: Fingerprints are in the Curve25519 form recommended by XEP-0384 for both versions (`QXmpp::Omemo::Device::fingerprint`, `OmemoManager::ownFingerprint()`, `QXmpp::Uri::OmemoFingerprint::fingerprint`), the identity keys in the form of their version are keys (`Device::key`, `Device::omemo0Key`, `OmemoStorage::Device::key`), `OmemoManager::authenticate()` authenticates both keys of a device by its fingerprint (@lnj, !874, !879)
 - OMEMO: Ignore device IDs outside of 1 to 2^31 - 1, as defined by XEP-0384 (@lnj, !874)
 - OMEMO: Add `OmemoManager::replaceSessions()` for replacing broken sessions with the devices of a JID, as required by XEP-0384 (@lnj, !874)
 - OMEMO: Add the message extension `QXmpp::Omemo::OptOut` (`<opt-out/>` of XEP-0384), sent in the encrypted content via `QXmppMessage::extensions()`; applications handle it (@lnj, !874)
 - Add `QXmppColorGeneration::generateRgb()` and `generateColor()` with a custom HSLuv saturation and lightness, e.g. for adapting colors to the background (@lnj, !874)
 - OMEMO: Allow publishing no device label: `OmemoManager::setDeviceLabel()` takes `DefaultDeviceLabel`, `NoDeviceLabel` or a custom label, `effectiveDeviceLabel()` returns the published label (@lnj, !869)
 - Disable Nagle's algorithm on the XMPP socket, which delayed requests by up to the server's delayed ACK (e.g. 40 ms) (@lnj, !862)
 - SASL: Authenticate the server with SCRAM and DIGEST-MD5 also via the additional data of the success, authentication fails if the server could not be authenticated; verify the responder data of HT mechanisms (FAST) if sent (@lnj, !878)
 - Drop IQ responses that were not sent by the recipient of the request (@lnj, !878)
 - BookmarkManager, ArchiveManager, RegistrationManager, VCardManager: Only use responses to own requests from the recipient of the request (@lnj, !878)
 - MamManager: `archivedMessageReceived()` is only emitted for unknown queries if the message is from the own archive (@lnj, !878)
 - RosterManager: Only accept roster pushes from the own bare JID, not from full JIDs of the own account (@lnj, !878)
 - PubSubManager: Ignore events from full JIDs (@lnj, !878)
 - CallInviteManager: Use the sender of the message as call partner instead of the JID of the Jingle element, ignore carbon copies of messages sent by other own clients (@lnj, !878)
 - MessageReceiptManager: Do not send receipts for group chat messages and carbon copies, do not report carbon copies of own receipts as delivery (@lnj, !878)
 - JingleMessageInitiationManager: Ignore carbon copies of messages sent by other own clients (@lnj, !878)
 - CallManager: Fix crash when receiving HEVC video (@lnj, !911)
 - CallManager: Encode and decode video with the hardware if possible (VideoToolbox, VA-API, Direct3D 11, NVENC/NVDEC, Quick Sync, AMF and Media Foundation), the software is used if it is not available or does not work; send video always in 4:2:0 (@lnj, !911)
 - CallManager: Mark audio sinks and sources of calls as voice communication (`media.role` of PulseAudio and PipeWire, OpenSL ES stream type and preset), so that sound servers apply their call policies, e.g. switch Bluetooth headsets to their headset profile (@lnj, !896)
 - BlockingManager: Unblock all JIDs on unblock pushes without items (@lnj, !878)
 - MixManager: Fix crash on configuration and information events without items (@lnj, !878)
 - HttpUpload: Strip newlines from the header values of upload slots (@lnj, !878)
 - Deprecate `QXmppUploadRequestManager` and `QXmppUploadService`, use `QXmppHttpUploadManager` (@lnj, !878)
 - MucManager: Add `QXmpp::Muc::Room::invite()` selecting the kind of invitation so that the invitee can enter the room, `sendDirectInvitation()` granting membership of members-only rooms to the invitee first, and `sendMediatedInvitation()`, which all return the sent message, and `canInvite()`; banned users are only unbanned with `QXmpp::Muc::InviteOptions::allowUnban`, otherwise the task fails with `QXmpp::Muc::Error::InviteeBanned` (@lnj, !876, !909)
 - Add `QXmpp::Muc::RoomInfo::canMembersInvite()` (@lnj, !876)
 - Add `continue` of mediated MUC invitations to `QXmpp::Muc::Invite` (`isContinue()`, `thread()`), like for direct invitations (@lnj, !899)
 - Add `QXmpp::Muc::RoomConfig::enableArchiving()` for `muc#roomconfig_enablearchiving` and `mam` of ejabberd (@lnj, !876, !883)
 - MUC: `QXmpp::Muc::RoomConfig` parsed from the form of a service only serializes the fields offered by it, `QXmpp::Muc::Room::setRoomConfig()` also for other configurations; ejabberd rejected configurations with other fields (@lnj, !883)
 - MucManager: Add `QXmpp::Muc::Room::hasArchive()` telling whether the room provides a MAM archive (@lnj, !876)
 - MucManager: Use the password set via `QXmpp::Muc::Room::setRoomConfig()` or received while watching the room configuration for rejoining the room, it was only the one used for joining (@lnj, !876)
 - MucManager: Ignore mediated invitations not sent by a room, invitation declines and voice requests sent by occupants instead of the room, and room destructions and anonymity changes (status codes 172 and 173) sent by other occupants, they could fake them (@lnj, !876)
 - MixManager: Add `isMixChannel()`, e.g. to tell together with `QXmpp::MucManager::isMucRoom()` whether a JID can be joined (@lnj, !883)
 - DOAP: Bump XEP-0045 (Multi-User Chat) to 1.35.6 (@lnj, !876)
 - FileSharingManager: Fix a crash when cancelling an upload or download while the file is hashed (@lnj, !887)
 - FileSharingManager: Hash each file in a single task of an own thread pool, which is not delayed by other tasks and needs less CPU time; fix an endless loop with files shorter than their reported size and the application not exiting before large files have been hashed (@lnj, !887)
 - Calculate SHA-2 hashes of files with OpenSSL if available, which is several times faster than with Qt (@lnj, !887)
 - FileSharingManager: Stop hashing files when an upload has failed or been destroyed or the manager has been destroyed (@lnj, !887)
 - MucManager: Add `QXmpp::Muc::Error` to errors not sent by the service, e.g. to offer creating a room that does not exist; timeouts are reported as `QXmpp::TimeoutError` and connection losses as `QXmpp::SendError::Disconnected` (@lnj, !909)
 - MucManager: `QXmpp::Muc::Room` and `QXmpp::Muc::Occupant` can be compared and hashed, their actions are `const`, and they can be used after the manager has been destroyed or removed from the client (@lnj, !909)
 - MucManager: Add `QXmpp::Muc::Room::isLogged()` telling whether the room is logged publicly and `requestRoleList()` for the voice and moderator lists (@lnj, !909)
 - MucManager: Add `QXmpp::Muc::Room::role()` and `affiliation()` of the own user and `QXmpp::Muc::Occupant::presence()` (@lnj, !909)
 - MUC: Add `QXmpp::Muc::Destroy::password()` for the password of the alternate room (@lnj, !909)
 - MucManager: Keep the presence set via `QXmpp::Muc::Room::setPresence()` when changing the nickname (@lnj, !909)
 - MucManager: Fix results of avatar and configuration requests being applied after leaving and joining the room again, and the own room avatar not being requested again (@lnj, !909)
 - MucManager: Don't emit `removedFromRoom()` for the own `cancelRoomCreation()` (@lnj, !909)
 - MucManager: Handle being removed from a room by services not sending status code 110 (@lnj, !909)
 - MucManager: Only send bare JIDs when changing affiliations, and never a role and an affiliation in one item (@lnj, !909)
 - MUC: Always submit required and hidden fields of the room configuration form (@lnj, !909)
 - MUC: Fix `QXmpp::Muc::RoomInfo::subjectChangeable()` for services using `muc#roominfo_changesubject` or `muc#roomconfig_changesubject` (@lnj, !909)
 - MUC: Ignore `muc#user` and `occupant-id` elements of stanzas containing several of them, one of them may be forged (@lnj, !909)
 - FileSharingManager: Add `sendFiles()` to upload files and send them in a message, with fallbacks for clients without stateless file sharing (see `setFallbacksEnabled()`); `SendOptions` choose e.g. `SendMode::AttachSources`, which sends the message before the files have been uploaded and attaches their sources afterwards, `attachSources()` continues that after a restart for the stored `AttachTarget` of the sent message (`AttachTarget::fromSent()`); `QXmpp::FileSharing::Sending` reports the state and progress of each file via `QBindable`, `SendingFile::cancel()` cancels single files; errors are reported as `QXmpp::FileSharing::TransferError` (`toError()` converts it into a `QXmppError`, `DeliveryUnconfirmed` means the message may have been delivered, see `Sending::unconfirmedMessage()`); `FileToSend::filename` sets the name shown to the recipients, `FileToSend::disposition` whether the file is shown inline (@lnj, !875)
 - Deprecate `QXmppFileShare::setEncryptedSourecs()`, use `setEncryptedSources()` (@lnj, !875)
 - FileShare: Leave out the `<sources/>` element of files without sources, as specified by XEP-0447 (@lnj, !875)
 - FileSharingManager: Add `setUploadFilename()`; uploaded files get a random name with the extension of the file by default, unencrypted ones kept their name before (@lnj, !875)
 - FileSharing: `QXmppFileUpload::FileResult` is now an alias of `QXmpp::FileSharing::Uploaded` with `toXml()` and `fromDom()` for storing uploads and `addThumbnail()` (@lnj, !875)
 - FileSharing: Add `QXmpp::FileSharing::receivedFiles()` returning the files of a received message, also those sent via Out of Band Data (XEP-0066) with HTTPS URLs, its text without the URLs of files and the sources attached to earlier messages, and no files for messages that could not be decrypted if the `QXmpp::Messages::Context` is passed (@lnj, !875)
 - FileSharingManager: Downloads of files without a supported source fail instead of never finishing (@lnj, !875)
 - FileSharingManager: Files encrypted with AES-256-CBC are only downloaded if the file has a strong hash, since the encryption does not authenticate the data (@lnj, !875)
 - FileSharingManager: Sources using HTTP without TLS are ignored for files without a strong hash, as required by XEP-0447 (@lnj, !875)
 - FileSharingManager: Downloads of unencrypted files fail as soon as they exceed the size in the metadata (@lnj, !875)
 - FileSharingManager: Add `downloadFile()` downloading a file into a directory with a safe and unused name, marked as downloaded from the internet on Windows and macOS, `DownloadOptions::filename` for a name chosen by the application, `DownloadOptions::maxSize` and `maxSizeIfUnknown` for limiting the size, `DownloadOptions::requireTls` for ignoring sources without TLS, `DownloadOptions::useThirdPartySources` for using sources of others than the sender, `safeFilename()` returning that name for showing it before the download, `downloadToDevice()` downloading into a `QIODevice` (e.g. into memory) and `fetchSize()` fetching the size of a file from its HTTP source; deprecate the `downloadFile()` writing into a `QIODevice` and `QXmppFileDownload` (@lnj, !875)
 - FileShare: Add `thumbnailData()` (@lnj, !875)
 - FileSharing: Add `QXmpp::FileSharing::acceptedSources()` for checking sources attached to a received file, and `StoredFile` for storing a file with its sources via `toXml()` and `fromDom()`, separately from those attached by third parties (@lnj, !875)
 - Add `operator==` to `QXmppHash`, `QXmppThumbnail`, `QXmppFileMetadata`, `QXmppHttpFileSource`, `QXmppEncryptedFileSource`, `QXmppFileSourcesAttachment` and `QXmppFileShare` (@lnj, !875)
 - FileSharingManager: Add `uploadFile()` selecting the provider by the encryption and returning the handle `QXmpp::FileSharing::Upload`, with `UploadOptions` for the description and names; deprecate the one taking a provider and `QXmppFileUpload` (@lnj, !875)
 - Add `QXmpp::Messages::Context::isFullyEncrypted()` (@lnj, !875)
 - Add `QXmpp::Required` for members of aggregates that must be initialized (@lnj, !875)
 - FileSharingManager: Add the hook `QXmpp::FileSharing::GenerateMetadata` for generating e.g. thumbnails of sent files; deprecate `setMetadataGenerator()` (@lnj, !875)
 - FileSharingManager: Uploads of files changed while uploading them fail (@lnj, !875)
 - FileSharingManager: Upload and download at most three files each and generate the metadata of at most two files at the same time; open files only when hashing, uploading or downloading them (@lnj, !875)
 - FileSharingManager: Advertise the supported hash algorithms via service discovery (XEP-0300) (@lnj, !875)
 - HttpFileSharingProvider: Report cancelled downloads as cancelled instead of failed (@lnj, !875)
 - HttpFileSharingProvider, HttpUploadManager: Fail on unexpected HTTP responses, e.g. redirections that have not been followed; the body of error responses is not written into downloaded files anymore (@lnj, !875)
 - HttpUploadManager, HttpFileSharingProvider: Abort downloads without progress for 20 seconds and uploads without progress for 5 minutes, unless the `QNetworkAccessManager` has a transfer timeout, and when the network changes or is lost (@lnj, !875)
 - HttpUploadManager, HttpFileSharingProvider: Do not send or store cookies of the `QNetworkAccessManager`, servers could recognize the user with them (@lnj, !875)
 - FileMetadata: Ignore parameters of media types and handle unknown media types and invalid numbers as missing (@lnj, !875)
 - HttpUploadManager: Files larger than the size limit of the upload service fail with `QXmpp::FileSharing::TransferError::Type::FileTooLarge` without requesting a slot (@lnj, !875)
 - HttpFileSharingProvider: Continue interrupted downloads where they stopped, via range requests if supported by the server and the file has a strong validator (otherwise they are started again), also after the network has changed or was lost (@lnj, !875)

Breaking changes:
 - FileSharingManager: Uploaded files get a random name with their extension by default, see `setUploadFilename()` (@lnj, !875)
 - FileSharingManager: Files without a strong hash are not downloaded from sources without TLS (XEP-0447) or if encrypted with AES-256-CBC; unencrypted files fail as soon as they exceed the size in the metadata (@lnj, !875)
 - HttpFileSharingProvider, HttpUploadManager: Fail on unexpected HTTP responses without writing their body into files, and abort transfers without progress (downloads after 20 seconds, uploads after 5 minutes) and when the network changes (@lnj, !875)
 - HttpFileSharingProvider, HttpUploadManager: Requests use no cookies, cache or stored credentials of the `QNetworkAccessManager` and no languages of the user; downloads from the internet are not redirected or continued into the local network (@lnj, !875)
 - HttpUploadManager: Files larger than the limit of the upload service fail without requesting a slot, with `QXmpp::HttpUpload::Error`, also for HTTP status 413 (@lnj, !875)
 - FileShare: The protected members of `QXmppFileShare` are private now (@lnj, !875)
 - MUC: Rename the new MUC API, which was not finalized yet: `QXmppMucManagerV2` to `QXmpp::MucManager`, `QXmppMucRoomV2` to `QXmpp::Muc::Room` and `QXmppMucParticipant` to `QXmpp::Muc::Occupant`; participants are called occupants, e.g. `occupants()`, `occupantJoined()` and `self()` instead of `selfParticipant()`. The header is still `QXmppMucManagerV2.h` (@lnj, !909)
 - MUC: Rename `QXmppMucRoomInfo`, `QXmppMucRoomConfig` and `QXmppMucVoiceRequest` to `QXmpp::Muc::RoomInfo`, `RoomConfig` and `VoiceRequest`; the old names are deprecated (@lnj, !909)
 - MucManager: `setPresence()`, `requestVoice()` and `declineInvitation()` return a `QXmpp::Result<>` instead of a `QXmpp::SendResult`; `answerVoiceRequest()` is replaced by `approveVoiceRequest()` and `denyVoiceRequest()` (@lnj, !909)
 - MucManager: `QXmpp::Muc::Room::destroyRoom()` takes a `QXmpp::Muc::Destroy`, which can also contain the password of the alternate room (@lnj, !909)
 - MucManager: `occupantLeft()` and `removedFromRoom()` have a `QXmpp::Muc::Removal` as parameter, which also contains the reason text, who has removed the occupant and the error if rejoining failed; `QXmpp::Muc::LeaveReason::RejoinFailed` is used for failed rejoins without a more specific reason (@lnj, !909)
 - MucManager: `roomHistoryReceived()` has a `QXmpp::Muc::History` as parameter, which contains the `QXmpp::Messages::Context` of the messages, e.g. with the real sender and whether decrypting them failed (@lnj, !909)
 - MucManager: `isPublic()` is `false` until the features of the room are known (@lnj, !909)
 - MUC: `QXmpp::Muc::HistoryOptions::seconds()` uses `std::chrono::seconds` (@lnj, !909)
 - `QXmppClient::addExtension()`/`insertExtension()` fail for an extension added to another client (@lnj, !839)
 - MixManager: The real sender stamped by a channel is only used for channels in the roster, which requires the QXmppRosterManager; messages of MUC rooms joined via QXmpp::MucManager with the JID of a channel are left to the MUC manager (@lnj, !845)
 - The managers of QXmpp no longer override `discoveryFeatures()`/`discoveryIdentities()` and `handleStanza()` and no longer implement `QXmppPubSubEventHandler` and `QXmppMessageHandler`; calling `handleStanza()` of a manager directly has no effect anymore, the `handleMessage()` functions stay (@lnj, !839)
 - Handlers of the `StanzaReceived` hook, i.e. the managers of QXmpp, run before implementations of `handleStanza()` (@lnj, !839)
 - XmlRegistry: The logging category is now `org.qxmpp.xml.registry` (@lnj, !839)
 - XmlRegistry: Registered elements are sensitive by default, i.e. only sent encrypted in encrypted messages; in the public part of received ones they are added to `publicExtensions()` (@lnj, !839)
 - `QXmppClient::injectMessage()` always returns true and may deliver the message later (@lnj, !839)
 - `QXmppClient::send()` encrypts messages if an encryption is selected by a `SelectEncryption` handler (@lnj, !839)
 - `QXmppMamManager::retrieveMessages()` no longer returns messages consumed by a `QXmpp::Mam::MessageReceived` hook or encrypted messages without content, e.g. OMEMO key exchanges (@lnj, !839, !847)
 - IQ requests with a handler of `QXmpp::Iq::Received` (e.g. disco, version, entity time, roster and blocking pushes, Jingle) are no longer passed to `StanzaReceived` and `handleStanza()` (@lnj, !841)
 - Roster pushes from other entities than the own server are answered with `service-unavailable` (@lnj, !841)
 - Unsupported IQ requests are answered with `service-unavailable` instead of `feature-not-implemented` as required by RFC 6120 (@lnj, !841)
 - IQ requests without exactly one child element are answered with `bad-request`, IQ requests without an id are ignored (@lnj, !841)
 - The encryption of IQs is selected via `QXmpp::Iq::SelectEncryption` instead of `QXmpp::Messages::SelectEncryption`, IQs requiring encryption (`QXmppSendStanzaParams::isEncryptionRequired()`) fail without encryption (@lnj, !841)
 - Disco, version and entity time requests are also answered if end-to-end encrypted (@lnj, !841)
 - MucManager: Messages of joined rooms are delivered via `QXmppClient::messageReceived()`; `QXmppMucManagerV2::messageReceived()` has been removed. Subject changes and status notifications without text are not delivered (@lnj)
 - MucManager: `QXmppMucRoomV2::sendMessage()` has been removed, messages to rooms are sent via `QXmppClient::sendMessage()`, which also waits for the reflection and reports the ID of the message in the archive of the room (@lnj, !852)
 - MucManager: `removedFromRoom()` is no longer emitted with `ConnectionLost` when the connection is lost or a room is ghosted, but only when rejoining fails or after `QXmppClient::disconnectFromServer()` (@lnj)
 - MucManager: `QXmppMucManagerV2::sendDirectInvitation()` and `QXmppMucRoomV2::inviteUser()` have been removed, use `QXmpp::Muc::Room::sendDirectInvitation()` and `sendMediatedInvitation()` (@lnj, !876)
 - MucManager: `handleMessage()` is private now, messages are handled via the `QXmpp::Messages::Received` hook (@lnj, !876)
 - MUC: All fields of `QXmpp::Muc::RoomConfig` are `std::optional` now, `std::nullopt` marks fields not offered by the service; empty values are submitted and clear the field, which was not possible before (@lnj, !883)
 - MUC: `QXmpp::Muc::Item`, `Destroy`, `DirectInvitation`, `Invite`, `Decline`, `RoomInfo`, `RoomConfig` and `VoiceRequest` use `QXmpp::Jid` instead of `QString`, as `std::optional` if the JID may be missing or invalid (@lnj, !909)
 - MucManager: Use `QXmpp::Jid` instead of `QString` for all JIDs; `createRoom()` still takes the localpart of the room as `QString` (@lnj, !909)
 - MUC: `QXmpp::Muc::Item::nick()` is a `std::optional<QString>` now, an empty nickname unsets the reserved nickname of a member (@lnj, !876)
 - MucManager: `invitationReceived()` is emitted for direct and mediated invitations with a `QXmpp::Muc::Invitation`, `directInvitationReceived()` has been removed; `declineInvitation()` takes the invitation (@lnj, !909)
 - MucManager: `invitationReceived()`, `invitationDeclined()` and `messageRetracted()` have the message as additional parameter, e.g. for checking the sender of a retraction (@lnj, !876)
 - Update XEP-0424 (Message Retraction) to 0.6.0: add `QXmppMessageRetraction::reason()` and `QXmppMessageRetracted::reason()`, add the id of the retraction message to tombstones (`QXmppMessageRetracted::retractionId()`) and make the id of `<retract/>` optional (@lnj, !866)
 - Deprecate `QXmppMessageModeration::reason()`/`setReason()`, use `QXmppMessageRetraction::reason()` or `QXmppMessageRetracted::reason()` (@lnj, !866)
 - DOAP: Bump XEP-0425 (Moderated Message Retraction) to 0.3.2 (@lnj, !866)
 - `QXmppConfiguration::TLSRequired` is the default stream security mode and Non-SASL authentication is disabled by default; on unencrypted streams SASL PLAIN, HT mechanisms, FAST tokens and Non-SASL plaintext authentication are only used with the new `QXmppConfiguration::setAllowInsecureAuthentication()`, also with `TLSDisabled` (@lnj, !878)
 - DiscoveryManager: Add `state()`, `resolve()` and `refresh()` to `QXmppDiscoServicesWatch` and the template `QXmpp::Disco::ServicesWatch` for converted services; services are kept as stale services until a new discovery has finished; deprecate `loaded()`; rename `discoverServices()` to `watchServices()`, which takes the features as `QXmpp::Namespace` (@lnj, !881)
 - BlockingManager: Add `watchReportingSupport()` for the support of XEP-0377: Spam Reporting by the own server (@lnj, !881)
 - HttpUploadManager: Add `watchServices()`; deprecate `services()`, `servicesChanged()`, `support()` and `supportChanged()`; uploads wait for a running service discovery (@lnj, !881)
 - MixManager: Add `watchServices()`; deprecate `services()` and `servicesChanged()` (@lnj, !881)
 - MucManager: Add `room()` returning a handle of any room and `QXmpp::Muc::Room::join()`, `waitForJoined()` and `requestRoomInfo()`, e.g. for previews of rooms that are not joined; `joinRoom()` and `findRoom()` have been removed (@lnj, !909)
 - MucManager: Add `QXmpp::Muc::Room::requestRegistration()` telling whether the user is registered, replacing `requestRegistrationForm()`, and `removeRegistration()`; the reserved nickname is no longer cached (@lnj, !909)
 - MucManager: Add `createRoom()` with a `QXmpp::Muc::RoomConfig` creating, configuring and joining a room at once (@lnj, !909)
 - MucManager: Add `QXmpp::Muc::Room::watchConfig()` and `watchAvatar()`, which watch as long as the returned object exists; remove `setWatchRoomConfig()`, `setWatchAvatar()` and the parameter of `requestRoomConfig()` (@lnj, !909)
 - MucManager: Add `watchServices()`; deprecate `mucServices()`, `mucServiceInfos()` and `mucServicesLoaded()` (@lnj, !881)

QXmpp 1.17.2 (November 9, 2026)
-------------------------------

 - Client: Fix connecting to the server after disconnectFromServer() was called during the DNS lookup of the server. state() now reports the connecting state during the lookup (@lnj, !837)
 - OMEMO: Do not request already subscribed device lists again (@lnj, !832)
 - PubSub: Fix the form type of node metadata, which was not the one defined by XEP-0060 (@lnj, !835)
 - PubSub: Add the missing implementation of QXmppPubSubPublishOptions::fromDataForm(), which failed at link time (@lnj, !836)

QXmpp 1.17.1 (November 3, 2026)
-------------------------------

 - MUC: Fix destroying a room without reason or alternate JID, which sent no destroy request (@melvo, @lnj, !827)
 - MUC: Fix handling a room destruction without status code 110 (as sent by ejabberd), which left the room joined (@lnj, !827)
 - MUC: Don't emit removedFromRoom() for the own destroyRoom(), which depended on the order of the server's responses (@lnj, !827)
 - MUC: Fix occupant IDs received before the room's disco#info, e.g. the own one after createRoom(), which were dropped. joinRoom() now also waits for the disco#info result (@lnj, !827)
 - MUC: setRoomConfig() for a created room now resolves after the room's disco#info result, so its occupant IDs are final once joined() is true, like after joinRoom() (@lnj, !827)
 - MUC: Fix pending tasks never finishing when the room session ended, e.g. joinRoom() or setRoomConfig() after being removed from the room while joining (@lnj, !827)
 - MUC: Fix leave() while joining before the own presence, which only finished after the timeout (@lnj, !827)
 - MUC: Fail pending tasks when the manager is removed from the client (@lnj, !827)
 - MUC: Emit removedFromRoom() with ConnectionLost for joined rooms when the stream is not resumed after a disconnect, instead of leaving them silently (@lnj, !827)
 - MUC: Ignore presences from the bare room JID, e.g. ejabberd's entity capabilities, which were handled as a participant without nickname (@lnj, !827)
 - Bookmarks: Fix signals for own changes depending on whether the IQ result or the event notification arrives first: bookmarksChanged() instead of bookmarksAdded() and bookmarksRemoved() with an empty list (@lnj, !827)
 - MUC: Support the password of a destroy request for a password-protected alternate room (@lnj, !827)
 - MUC: Report "Cannot create MUC" for a rejected createRoom() and fall back to the error condition if there is no error text (@lnj, !827)
 - OMEMO: Fix subscribing to the same device lists multiple times and resubscribe to manually subscribed device lists after a reconnection without stream resumption (@melvo, @lnj, !822)
 - Roster: Fix the account migration export containing no roster items and no MIX channels with servers supporting roster versioning (@lnj, !829)
 - Muji: Send contents in the Jingle namespace, which Dino requires (@lnj, !828)
 - Fix ODR violation of XmlElementId, which broke builds with LTO and could break hash map lookups (@lnj, !825)
 - DOAP: Bump XEP-0424 (Message Retraction) to 0.5.0 (@lnj, !830)
 - DOAP: Mark XEP-0237 (Roster Versioning) as complete and add OMEMO 0 to XEP-0384 (OMEMO Encryption) (@lnj)

QXmpp 1.17.0 (October 6, 2026)
------------------------------

 - DiscoveryManager: Add reactive watches on the info of entities (@lnj, !819)
   - `QXmppDiscoInfoWatch` via `watchInfo()`, `watchServerInfo()` and
     `watchAccountInfo()`: watches on the same entity share one request and
     keep the previous info as stale until the new info has been received
   - `QXmppDiscoFeatureWatch` for whether an entity supports features, with
     `resolve()` for awaiting the result
   - Use [XEP-0115: Entity Capabilities](https://xmpp.org/extensions/xep-0115.html)
     from presences, so the info of other entities with the same capabilities
     requires no request
   - `QXmppEntityCapsStorage` interface for keeping verified entity
     capabilities between sessions
 - Client: Event-driven reconnection aware of stream resumption (@lnj, !818)
   - Keep the stream resumable after a ping timeout and don't consider it
     resumable anymore after resumption failed
   - Retry more often while the server's resumption window is still open
   - Add `setNetworkAvailable()`/`isNetworkAvailable()`, `reconnectNow()`
     and `checkConnection()` to react to network changes immediately
   - Add opt-in `QXmppNetworkMonitor` extension feeding `QNetworkInformation`
     changes into the client
   - Reconnect after the server ended the stream temporarily, don't retry on
     a timer after a failed TLS handshake and use the backoff after ping
     timeouts
   - Only ping when no data has been received for a while and use very
     coarse timers for pings and reconnection
   - Servers on the local machine are not affected by the network availability
 - Implement [XEP-0424: Message Retraction](https://xmpp.org/extensions/xep-0424.html)
   (`QXmppMessage::retraction()`/`retracted()`) and add
   `QXmppMessageRetractionLimits` data form for the advertised retraction
   limits (@lnj, !799, !811)
 - Implement [XEP-0425: Moderated Message Retraction](https://xmpp.org/extensions/xep-0425.html),
   including `QXmppMucManagerV2` support for retracting messages as a
   moderator (@lnj, !798)
 - Implement [XEP-0377: Spam Reporting](https://xmpp.org/extensions/xep-0377.html)
   (`QXmppSpamReport`, `QXmppBlockingManager::reportAndBlock()`)
   (@lnj, !787, !808)
 - AccountMigration: Add [XEP-0227: Portable Import/Export Format for XMPP-IM Servers](https://xmpp.org/extensions/xep-0227.html)
   as configurable export format with native roster and vCard serialization;
   the format is auto-detected on import (@lnj, !797, !800)
 - Add `watchServerSupport()`/`watchAccountSupport()` feature watches to the
   Blocking, CarbonsV2, External Service Discovery, MAM, Moved, Registration
   and vCard managers and `watchParticipantSupport()`/
   `watchMessageArchivingSupport()` to the MIX manager (@lnj, !819)
 - Deprecate `supportedByServer` of the Moved and Registration managers and
   `participantSupport`/`messageArchivingSupport` of the MIX manager in favour
   of the new feature watches; their values are now kept on reconnection
   until the new info has been received (@lnj, !819)
 - MucManagerV2: Add `mucServiceInfos()` and `isMucRoom()`, publish the
   config form fetched during room creation (@lnj, !813)
 - Add `QXmpp::Namespace` enum for all known namespaces with
   `namespaceUri()` and `namespaceFromUri()` (@lnj, !819)
 - Add `operator==` to `QXmppDataForm`, `QXmppDiscoIdentity`,
   `QXmppDiscoInfo`, `QXmppDiscoService` and `QXmppHttpUploadService`
   (@lnj, !819)
 - Logger: Add `OutputMode` (Auto/Raw/Readable) to control formatting of
   logged XML, replacing `setPrettyXml()`/`enablePrettyXml()` which are now
   deprecated (@lnj, !814)
 - Logger: Optionally elide very long messages (@lnj, !807)
 - Logger: Filter out Stream Management ack messages (@lnj, !791)
 - AccountMigration: Deprecate format-less `QXmppExportData::toXml()`
   (@lnj, !801)
 - Client: Generate resources with a random postfix for Bind 1 (@lnj, !786)
 - CarbonManagerV2: Only enable carbons if the server supports them (@lnj, !819)
 - HttpUploadManager: Report support as soon as an upload service has been
   found (@lnj, !819)
 - Client: Fix reconnection backoff never being applied (@lnj, !817)
 - DiscoveryManager: Fix service watches created while connected not starting
   discovery (@lnj, !813)
 - Bookmarks: Fix `bookmarksReset()` not always being emitted when a fetch
   fails (@lnj, !810)
 - DiscoInfo: Fix the entity capabilities hash of data forms without a hidden
   `FORM_TYPE` field and of strings sorted differently in UTF-16 and UTF-8
   (@lnj, !819)
 - Task: Fix assigning to a `QXmppPromise` with an attached task and make
   moves of promises and tasks `noexcept` (@lnj, !819)

QXmpp 1.16.3 (July 23, 2026)
----------------------------

 - Utils: Fix installed private header QXmppUtils_p.h including the non-installed Algorithms.h, which broke building against the installed QXmpp headers (@lnj)

QXmpp 1.16.2 (July 11, 2026)
----------------------------

 - Docs: Skip API documentation generation when Qt6::qdoc is unavailable, fixing the build on platforms where Qt ships without qdoc (@lnj)

QXmpp 1.16.1 (June 25, 2026)
----------------------------

 - OMEMO: Report encryption as failed when no recipient device (other than the own ones) could be encrypted for, instead of silently "succeeding" (@lnj, !794)
 - OMEMO: Fix undecryptable messages by setting the 'kex' attribute based on the actual ciphertext message type instead of an application-level assumption (@lnj, !789)
 - Stream: Fix dropped default namespace on incoming stanzas with Qt 6.12, which broke authentication, file transfers and stream parsing (@lnj, !793)

QXmpp 1.16.0 (June 23, 2026)
----------------------------

 - New MUC implementation `QXmppMucManagerV2` with a modern, reactive,
   coroutine-based API (API not finalized yet) (@lnj, !746)
   - Room joining with history options, join timeout and password support
     (XEP-0045 §7.2)
   - Message handling: `messageReceived` signal, `sendMessage()` with
     reflection matching and `sendPrivateMessage()`
   - Presence/state control: `setPresence()` (§7.7), `setNickname()`,
     `setSubject()` and `leave()` (§7.14)
   - `QXmppMucParticipant` handle with `participantJoined`/`Left` signals,
     nickname-change tracking and `selfParticipant()`
   - Roles and affiliations: `setRole()`, `setAffiliation()`,
     `requestAffiliationList()` and batch `setRoles()`/`setAffiliations()`
     (§8.5) via the new `QXmpp::Muc::Item` type
   - Reactive room properties (`QBindable`): permissions, description,
     language, contact JIDs, full `muc#roominfo` form and room type
   - Room creation, configuration and destruction (`QXmpp::Muc::Destroy`,
     §10.9) with config caching and `subscribeToRoomConfig()`
   - Kick/ban handling for status codes 301/307/321/332 with a typed
     `QXmpp::Muc::LeaveReason`
   - Mediated (§7.8.2) and direct (XEP-0249) invitations
   - Voice requests via `QXmppMucVoiceRequest` (§7.13/§8.6)
   - Reserved nickname discovery (§7.12) and room registration (§7.10)
   - Self-ping (XEP-0410), occupant ID (XEP-0421), unique room names
     (XEP-0307) and message activity indicator (XEP-0502)
   - Reactive avatar API and memory-safe shared-ownership handles
   - Add `muc_bot` example
 - Message: Add `hasSubject()`, `setSubject(std::optional<QString>)` and
   the `mucVoiceRequest()` accessor (@lnj, !746)
 - DiscoveryManager: Add generic service discovery watch API
   (`QXmppDiscoServicesWatch`), used by the HTTP upload, MIX and MUC
   managers (@lnj, !766)
 - MixManager: Remove ejabberd conference/text identity workaround (@lnj, !766)
 - RosterManager: Implement roster versioning cache (XEP-0237 / RFC 6121
   §2.6) (@lnj, !774)
 - RosterManager: Add method to update roster groups (@lnj, !782)
 - Add dynamic XML extension support: `QXmpp::Xml::Element` generic element
   type, `Xml::Registry`/`Xml::Extensions` and stanza hooks (@lnj, !777)
 - FileSharing: Make the `disposition` attribute optional (@lnj, !779) and
   serialize QUrls percent-encoded (@lnj, !780)
 - Logger: Pretty-print and ANSI-syntax-highlight XML debug output and style
   log headers with a colored type chip, direction arrows and timestamp
   (@lnj, !773)
 - XmppSocket: Log received XML per complete stanza and skip whitespace
   pings (@lnj, !783)
 - Migrate the API documentation from Doxygen to QDoc and enable
   documentation generation by default (@lnj, !776)
 - Examples: Add OMEMO echo client example (@shibe, !750)

QXmpp 1.15.1 (April 10, 2026)
-----------------------------

 - Fix use-after-free in sendSensitive() coroutine lambdas causing encryption results to be silently lost (@lnj)
 - Move sendSensitive() coroutine lambdas to QXmppClientPrivate methods to avoid closure lifetime issues (@lnj)
 - QXmppTask::then(): co_return continuation result so chaining with non-void continuations compiles (@lnj)
 - Fix QXmppPromise::finish() to construct T instead of assigning (@lnj)

QXmpp 1.15.0 (April 5, 2026)
----------------------------

 - Make QXmppTask `co_await`-able and migrate all async code to C++20 coroutines (@lnj, !711)
 - Replace QCA dependency with direct OpenSSL 3.0+ usage (@lnj, !756)
 - Use constant-time comparison for OMEMO HMAC verification fixing timing attacks on OMEMO (@lnj, !756)
 - Send client locale in XMPP stream open to server (@lnj, !754)
 - CarbonManagerV2: Add bindable enabled() property (@lnj)
 - Add QXmppBitsOfBinaryDataList::find() convenience method (@lnj, !755)
 - Docs: Add option to generate docbook (@kbkmde, !743)
 - CMake: Auto-enable OMEMO and GStreamer support when dependencies are found (@lnj, !760)
 - CMake: Make PkgConfig usage optional (@skunkoss @lnj, !751)
 - CMake: Rename `BUILD_TESTS` option to `BUILD_TESTING` (@lnj, !738)
 - Drop Qt 5 support, require Qt 6.4 (@lnj, !759)

QXmpp 1.14.7 (April 10, 2026)
-----------------------------

 - Fix `Sasl2Manager` listener being replaced after FAST→password fallback retry (@lnj)

QXmpp 1.14.6 (April 3, 2026)
----------------------------

 - Fix parsing of XML namespace prefixes in extension elements (@lnj, !762)
 - JMI: Fix finish() emitting closed() with empty reason/migratedTo (@lnj)
 - JMI: Fix duplicate closed() signal in handleExistingSession (@lnj)
 - JMI: Echo `<finish/>` back when receiving one per XEP-0353 §3.7 (@lnj)

QXmpp 1.14.5 (March 29, 2026)
-----------------------------

 - Fall back to password auth when FAST token is rejected (@lnj)
 - Fix memory leak in OmemoLibPtr::ptrRef() (@lnj)
 - CMake: Fix static build failing due to unexported internal OBJECT library (@lnj)

QXmpp 1.14.4 (March 26, 2026)
------------------------------

 - Fix Windows CI test failures (@lnj, !749)

QXmpp 1.14.3 (February 26, 2026)
--------------------------------

 - JMI: Fix regressions introduced by auto-removal of closed JMIs (@lnj, !747)
 - OutgoingIqManager: Fix potential double-finish of IQ promises (@lnj, !748)

QXmpp 1.14.2 (February 21, 2026)
--------------------------------

 - OmemoManager: Abort building session without public pre keys (@melvo, !742)
 - JMI: Fix JMI objects not being removed (@melvo, !737)

QXmpp 1.14.1 (February 10, 2026)
--------------------------------

 - Fix build with Qt 5 (@lnj, !380)

QXmpp 1.14.0 (January 28, 2026)
-------------------------------

 - Updated and completed audio/video calls implementation (@lnj, !702, !734)
   - Fetch STUN/TURN configuraiton from server
   - Fix crashes in TURN implementation
   - Fix injection into other calls
   - Add IQ error descriptions
   - Fix memory leaks on errors
   - New API with explicit ownership of calls (unique_ptr)
   - Check Jingle features on remote entities
   - Expose in API whether adding video is possible
   - Refactor and fix parsing of Jingle IQs and elements
   - Fix Jingle Message Initiation implementation
   - Fixes in codec selection (opus with conversations/dino)
 - Enable visibility=hidden on linux (@lnj, !732, !733)
   - Drop internal unit tests: all tests can access all symbols on all platforms

QXmpp 1.13.1 (February 10, 2026)
--------------------------------

 - Fix build with Qt 5 (@lnj, !379)

QXmpp 1.13.0 (December 26, 2025)
--------------------------------

 - Implement XEP-0402: PEP Native Bookmarks (@lnj, !712)
 - Implement XEP-0421: MUC Occupant IDs (@lnj, !727)
 - Implement XEP-0486: MUC Avatars (@lnj, !728)
 - MixManager: New service discovery API, request discovery info and items on our own (@melvo, !725)
 - HttpUploadManager: Upload component discovery changes (@fazevedo, !724)
   - Add support and services properties
   - Request discovery info and items on our own with new API
   - Move functionality from UploadRequestManager into HttpUploadManager
   - Remove dependency on UploadRequestManager
 - Use new service discovery API in MovedManager, RegistrationManager (@lnj, !729)
 - Result<T>: Make T QXmpp::Success by default (@lnj, !712)
 - Result<T>: Add new hasValue/hasError/getValue/getError helper functions (@lnj, !730)

QXmpp 1.12.0 (November 9, 2025)
-------------------------------

 - Deprecate old APIs and finalize new APIs (@lnj, !716)
 - Implement XEP-0157: Contact Addresses for XMPP Services (@lnj, !715)
 - Modernize DiscoveryManager: Split up QXmppDiscoveryIq, add request deduplication and caching of disco info features (@lnj, !717)
 - HttpFileSharingProvider: Fix early finished uploads hanging (@fazevedo, !722)

Breaking changes:
 - JingleMessageInitiation: Constructor is now private (must only be used by manager) (@lnj, !702)

QXmpp 1.11.3 (October 13, 2025)
-------------------------------

 - Fixes for Apple Clang (@lnj, !719)
 - HttpUploadManager: Add Content-Type header when uploading via HTTP (@melvo, !721)
 - EncryptedFileSharingProvider: Fix crash on cancellation (@fazevedo, !720)

QXmpp 1.11.2 (September 2, 2025)
--------------------------------

 - Fix build with g++ 12 (@lnj)

QXmpp 1.11.1 (August 13, 2025)
------------------------------

 - Fix behaviour change in DiscoveryIq: Continue to parse multiple form elements into one
   QXmppDataForm object (@lnj)

QXmpp 1.11.0 (August 7, 2025)
-----------------------------

 - RpcIq: Fix only-whitespace strings are stripped (@lnj, !694)
 - CMake: Add `BUILD_WITH_QT6` option instead of `QT_VERSION_MAJOR` (@lnj)
 - JingleIq: Replace reason attribute with optional<Reason> (@lnj, !696)
 - New voice call example (@lnj, !696)
 - Implement XEP-0320: Use of DTLS-SRTP in Jingle Sessions (@lnj, !696)
 - Security and stability improvements by parsing whole stream through QXmlStreamReader internally and creating QDomElements manually (@lnj, !700)
 - Client/Server: Close connection on unexpected element received (@lnj, !700)
 - OutgoingClient: Re-create socket on connection errors to avoid race conditions (@lnj, !700)
 - Big parsing/serialization overhaul (@lnj, !705)
   - abstraction for parsing of sub-elements and implicitly checking for tag name/xmlns
   - enum parsing/serialization with compile-time registry
   - declarative XML serialization using new XmlWriter
 - New internal Iq<T> type, separating parsing of IQ and payload (@lnj, !708)
 - Task: Inline TaskData and use std::optional to avoid additional heap allocation (@lnj, !709)
 - PubSubIq: Add notify attribute for retraction (@lnj, !713)

Breaking changes:
 - JingleIq::RtpSessionStateMuting: 'isMute' is not default initialized anymore like 'creator' is
   not initialized, too (@lnj, !701)
 - ExternalServiceDiscoveryIq: Change port type from `int` to `quint16` to match XEP-0215 (@lnj, !702)

QXmpp 1.10.4 (May 17, 2025)
---------------------------

 - Client: Fix not accepting stanzas immediately after connecting if enabling of stream management
   still runs (did not happen with SASL 2) (@lnj, !703)

QXmpp 1.10.3 (March 21, 2025)
-----------------------------

 - OmemoManager: Clear complete in-memory cache on local own device reset (@melvo, !692)

QXmpp 1.10.2 (March 19, 2025)
-----------------------------

 - RosterManager: Do not auto-accept Moved subscription requests to comply with XEP (@melvo, #691)

QXmpp 1.10.1 (February 25, 2025)
--------------------------------

 - ColorGeneration: Fix MSVC linkage of header-only generateColor() (@lnj, #686)
 - Fix comparison for checking validity of fallback markers sections (@lnj, #678)
 - Stun: Include QSet to fix incomplete type with some Qt versions (@melvo, #681) 

QXmpp 1.10.0 (February 22, 2025)
--------------------------------

 - Implement XEP-0392: Consistent Color Generation (@lnj, #672)

QXmpp 1.9.4 (February 2, 2025)
------------------------------

 - MixManager: Account export: Fix not finishing task when nothing to export (@pasnox, #677)

QXmpp 1.9.3 (January 23, 2025)
------------------------------

 - OutgoingClient: Fix ssl connection/setting invalid ssl config (@pasnox, #675)
 - FileEncryption: Fix wrong Cipher::ok() assert (@pasnox, #676)
 - OmemoManager: Fix removing old signed pre key pairs (@melvo, #674)
 - OmemoManager: Do not try to renew signed pre key pairs while loading (@melvo, #674)

QXmpp 1.9.2 (December 07, 2024)
-------------------------------

 - Fix build of unit tests with MSVC (@lnj)

QXmpp 1.9.1 (November 27, 2024)
-------------------------------

 - MixManager: Fix update node subscriptions adds *and* removes all nodes with default parameters
   (@melvo, #670)

QXmpp 1.9.0 (November 17, 2024)
-------------------------------

 - Implement XEP-0461: Message Replies parsing (@lnj, #645)
 - Prevent unencrypted fallback markers are applied to encrypted body (@lnj, #647)
 - Implement XEP-0283: Moved (@pasnox, #621)
 - AccountMigration: Implement restoring of joined MIX channels (@pasnox, #657)

QXmpp 1.8.3 (October 29, 2024)
------------------------------

 - MamManager: Fix some unencrypted are not parsed when end-to-end-encryption is enabled (@lnj, #662)

QXmpp 1.8.2 (October 21, 2024)
------------------------------

 - StreamError: Fix parsing of stream error conditions and missing "invalid-id" condition (@lnj)
 - Omemo: Fix windows/msvc build (@lnj, #658)

QXmpp 1.8.1 (August 21, 2024)
-----------------------------

 - Fix other DNS records are not tried if host does not exist (@lnj)
 - Fix clang build (@lnj)

QXmpp 1.8.0 (July 30, 2024)
---------------------------

 - QXmpp now requires C++20
 - Fix connection to next SRV record if connection to first address fails (@lnj, #644)
 - Implement XMPP over TLS ("direct TLS" instead of STARTTLS, XEP-0368) (@lnj, #642)
   - Support of protocol/server name multiplexing, ALPN and SNI extensions
 - New Bind 2 support (XEP-0386) (@lnj, #614)
   - Client and server support of resource binding through SASL2 + Bind2
   - Resource prefix can be configured in QXmppConfiguration
   - Setting of Client State Indication (CSI) initial state on connection
   - Enabling of Stream Management (through Bind 2) and stream resumption (through SASL 2)
   - Enabling of Message Carbons (through Bind 2)
 - Support FAST, token-based authentication (XEP-0484) (@lnj, #630)
   - Offers single round trip authentication (but doesn't replace strong authentication methods
     like SCRAM+password)
   - FAST tokens (and other credentials) can be stored permanently via QXmppCredentials
   - Tokens are generated if a SASL 2 user agent is set and FAST is not disabled in the config
 - New QXmppUri for parsing XMPP URIs (XEP-0147) (@lnj, #641)
 - New AccountMigrationManager for importing and exporting account data (@lnj, @pasnox, #623)
 - Message: Parse all stanza IDs (XEP-0359) (@lnj, #638)
 - CSI state is automatically restored across reconnects, also without Bind 2 or stream management (@lnj, #622)
 - Use smaller stream management acks instead of ping IQs if possible (@lnj, #625)
 - Moved STARTTLS handling into the core client again (was in client extension) (@lnj, #627)
 - VCardManager: New task-based API (@lnj, #623)

QXmpp 1.7.1 (July 07, 2024)
---------------------------

 - OMEMO: Fix messages are dropped if decryption fails (@melvo, #634)
 - Fix build issue with MSVC: missing export of utility functions (@lnj)

QXmpp 1.7.0 (May 19, 2024)
--------------------------

 - Complete support of MIX groupchats and add new QXmppMixManager (@melvo, #589)
 - Support of new SASL 2 authentication from XEP-0388: Extensible SASL Profile (@lnj, #607)
 - Update support of XEP-0428: Fallback Indication to v0.2 (@lnj, #608)
 - Update support of XEP-0447: Stateless file sharing to v0.3.1 (@lnj, #613)
 - ClientExtension: New onRegistered() and onUnregistered() virtual functions, called when the
   extension is added to or removed from a client. (@lnj, #599)
 - Client: New error handling: New errorOccurred() signal with QXmppError based API (@lnj)
 - New StreamError, AuthenticationError and BindError offering more details about connection
   errors (@lnj)
 - The 'from' attribute of the &lt;stream:stream&gt; open is set if a JID is configured (@lnj)
 - Security improvements in the internals of QXmppClient by terminating the connection when
   unexpected packets are received (@lnj)

**Breaking** changes:
 - Drop support for RFC3920 servers requiring a &lt;session/&gt; IQ to be sent. (@lnj)
   Feel free to open an issue if this is a problem to you.
 - PLAIN authentication is disabled by default, but can be enabled in QXmppConfiguration again.
   (@lnj, #607)

QXmpp 1.6.1 (May 16, 2024)
--------------------------

Fixes:
 - Fix handling of XMPP redirects (introduced in aaa6497) (@lnj)
 - Fix compilation with Qt 6 + C++17 (not C++20) in OmemoData (@lnj)
 - Fix OMEMO decryption of group chat messages (@melvo, #617)
 - Fix stream resumption (@lnj)<br/>
   This has been an issue since the initial implementation of stream mangement. The xmlns was
   missing in the &lt;resume/&gt; element and the stream ID was not parsed in the &lt;enabled/&gt;
   element.

QXmpp 1.6.0 (Feb 6, 2024)
-------------------------

QXmpp requires Qt 5.15 or 6.0+ now, the previous release was still compatible with Qt 5.9.

New features:
 - First QXmpp logo (#528, @raghu-kamath)
 - Implement XEP-0215: External Service Discovery (#542, @taiBsu)
 - Implement XEP-0353: Jingle Message Initiation (#570, @taiBsu)
 - Implement XEP-0482: Call Invites (#575, @taiBsu)
 - Implement XEP-0191: Blocking Command (#577, @lnj)
 - Client: New constructor for creating without any extensions (@lnj)

QXmpp 1.5.6 (Feb 4, 2024)
-------------------------

Changes:
 - Behaviour change: sendIq() automatically parses stanza errors (returned as QXmppError) (@lnj)
 - CMake: "QXmpp" legacy cmake package is now only installed for Qt 5 builds (@lnj)
 - Fix unit test with Qt 6! (@lnj)
 - EncryptedFileSharingProvider: Fix wrong cipher set in sent file share element (@lnj)
 - Fix SCE parsing mode when parsing encrypted messages (@lnj)
 - Fix file encryption with QCA issues (@lnj)
 - Fix picking by strength of hashing algorithms (@lnj)
 - Fix github ci (@lnj)
 - Add unit tests for all file encryption ciphers (@lnj)

QXmpp 1.5.5 (Apr 30, 2023)
--------------------------

Fixes:
 - Fix dependencies in generated pkg-config files (@krop)
 - Fix compilation with android/clang (@lnj)

QXmpp 1.5.4 (Apr 07, 2023)
--------------------------

Fixes:
 - OMEMO fixes (@melvo)
 - Fix use-after-move in EntityTimeManager (@lnj)
 - EME: Always send encryption name text (@melvo)
 - Fix interpretation of empty to/from address in the client (@lnj)
 - MSVC related build fixes (@JBBgameich)

Misc:
 - Support installing QXmpp with Qt 5 and Qt 6 in parallel (@lnj)
 - Support building QXmppOmemo statically (@lnj)

QXmpp 1.5.3 (Mar 11, 2023)
--------------------------

Fixes:
 - MAM: Fix task is never finished when none of the messages is encrypted but
   e2ee is enabled (@lnj)
 - SaslDigestMd5: Fix undefined behaviour with Qt 6 when parsing empty property
   at the end of the input (@lnj)
 - CarbonManagerV2: Fix enable IQ sending (@melvo)
 - Fix various OMEMO issues and update to libomemo-c 0.5 (@melvo)
 - Fix compilation (inclunding omemo module) with MSVC 2019 (@JBBgameich)
 - Fix library files installation directory on windows (@lnj)

Misc:
 - Add CMake option to manually specify Qt major version (@TheBluestBird)
 - Readd old PubSubIq and PubSubItem after justified complaints (@lnj)

QXmpp 1.5.2 (Feb 23, 2023)
--------------------------

Fixes:
 - Fix undefined behaviour in OmemoManager and FileSharingManager (@lnj)
 - STUN: Fix nonce attribute is not padded (@Choochmeque)

QXmpp 1.5.1 (Feb 01, 2023)
--------------------------

Fixes:
 - Fix build with clang (usage of auto in template argument) (@lnj)

QXmpp 1.5.0 (Jan 31, 2023)
--------------------------

New features:
 - New asynchronous APIs:
   - New QXmppTask/Promise for asynchronous APIs (@lnj, @JBBgameich)
   - Packet sending result reporting (sent, stream management acks) (@lnj)
   - IQ response recognition and mapping to requests via QXmppTask (@lnj)
   - Add QXmppTask-based APIs to most of the managers (@lnj)
 - PubSub:
   - Implement XEP-0060: Publish-Subscribe (nearly complete) (@lnj)
   - Implement XEP-0118: User Tune (@lnj)
   - Implement XEP-0080: User Location (@lnj, @c-cesar)
   - Rewrite MIX items with new PubSubItem (@lnj)
   - Add specified data forms parsing utilities (@lnj)
 - Encryption:
   - Implement XEP-0384: OMEMO Encryption (@melvo)
   - Implement XEP-0434: Trust Messages (TM) (@melvo)
   - Implement XEP-0450: Automatic Trust Management (ATM) (@melvo)
   - Implement XEP-0420: Stanza Content Encryption (@lnj)
   - Add new Message Carbons manager capable of end-to-end-encryption (@lnj)
   - Adapt QXmppClient to support end-to-end-encryptions (@lnj)
 - File sharing:
   - Implement XEP-0446: File metadata element (@JBBgameich)
   - Implement XEP-0300: Use of Cryptographic Hash Functions in XMPP (@lnj)
   - Implement XEP-0264: Jingle Content Thumbnails (@lnj)
   - Implement XEP-0447: Stateless file sharing (@lnj, @JBBgameich)
   - Implement XEP-0448: Encryption for stateless file sharing (@lnj, @JBBgameich)
   - Add new HTTP File Upload Manager for slot requesting and uploading (@lnj, @JBBgameich)
 - Implement stanza parsing for modern audio-video calls (@melvo)
 - Implement XEP-0444: Message Reactions (@melvo)
 - Add QXmppNonza as base for stanzas and nonzas (@lnj)
 - RosterManager: Add subscription request signal with full presence (#346, @melvo)

Breaking changes:
 - Removed old unused MIX items
 - Removed old unfinished PubSubIq

QXmpp 1.4.0 (Mar 15, 2021)
--------------------------

QXmpp now requires a C++17 compliant compiler. Qt 6 support has been added. The
new compliance suites for 2021 are fulfilled without any changes being required.

New features:
 - Qt 6 port, including many undeprecations and some refactoring (@lnj)
 - Add XEP-0224: Attention manager (@lnj)
 - Implement MIX-MISC XEP-0407: Invitation message extension (#329, @melvo)
 - New SCRAM-SHA3-512 and SCRAM-SHA-512 SASL algorithms (#320, @lnj)
 - Client: Advertise stream management state (#309, @lnj)
 - RosterManager: Cache roster if stream can be resumed (#309, @lnj)
 - RosterManager: Enable MIX annotation for roster items (#331, @melvo)

Fixes:
 - Bind IQ errors are now handled properly (@Bonnie080)
 - Fix cached stream management packets are resent with the wrong account (#335, @lnj)

QXmpp 1.3.2 (Jan 09, 2021)
--------------------------

This release only contains some little bug-fixes.

Fixes:
 - TransferManager: Fix undefined behaviour when parsing features (#322, @lichtzeichner)
 - OutgoingServer: Add missing 'to' and 'from' stream attributes (#324, @Kaffeine)

QXmpp 1.3.1 (Jul 20, 2020)
--------------------------

The most important change of this release is the fix of CVE-2017-5603. QXmpp is
not vulnerable to roster push attacks (CVE-2016-9928).

Fixes:
 - QXmppRosterIq: Set subscriptionType to NotSet correctly (#293, @melvo)
 - Fix `QXMPP_EXPORT` define when linking statically (#299, @leobasilio)
 - QXmppMessageReceiptManager: Ignore all error messages (#300, @lnj)
 - QXmppCarbonManager: Fix CVE-2017-5603 (missing sender check) (#304, @lnj)

QXmpp 1.3.0 (Apr 06, 2020)
--------------------------

QXmpp complys with the XMPP Compliance Suites 2020 (XEP-0423) for client
development in the Core, IM and Advanced Mobile suites now. For this prupose it
has been updated to RFC6120 and RFC6121. ABI compatibility was kept with this
release (apart from classes marked as 'NOT FINALIZED').

New features:
 - Port QXmppCallManager to GStreamer (#207, @olesalscheider)
 - Add XEP-0245: The /me Command (#276, @lnj)
 - Add XEP-0357: Push Notifications: Enable/disable IQ (#271, @jbb,
   @zatroxde)
 - Add XEP-0359: Unique and Stable Stanza IDs (#256, @lnj)
 - Add XEP-0428: Fallback Indication (#253, @lnj)
 - Update from RFC3920 to RFC6120:
   * Deprecate PaymentRequired stanza error condition as it was not adopted in
     RFC6120 (#277, @lnj)
   * Add PolicyViolation stanza error condition added in RFC6120 (#279, @lnj)
   * Add redirection URI from RFC6120 for Gone and Redirect conditions (#280,
     @lnj)
   * Add 'by' attribute to QXmppStanza::Error from RFC6120 (#283, @lnj)
 - Update from RFC3921 to RFC6121:
   * Add pre-approved presence subscriptions (#285, @lnj):
     - Add 'approved' attribute to QXmppRosterIq
     - Add stream feature for pre-approved presence subscriptions
   * Add stream feature for roster versioning (#286, @lnj)
 - Use QUuid by default to generate unique stanza IDs (#255, @lnj)
 - Add roster extension for MIX-PAM (XEP-0405) (#175, @lnj)
 - Update MAM to v0.6 (including namespace bump to `urn:xmpp:mam:2`) (#254,
   #257, @lnj)
 - Add not-authorized stream error condition in QXmppOutgoingClient (#191,
   @henry61024)
 - Add missing static service discovery features for supported message
   extensions (#287, @lnj)
 - Add utility constructor to QXmppDataForm and QXmppDataForm::Field to make
   creation of forms easier (#273, @lnj)

Misc:
 - Make QXmpp work with projects using `QT_NO_KEYWORDS` (#258, @tomcucinotta)
 - Add hyperlinks to XEP references in the documentation (@lnj)
 - Move from Travis-CI to GitHub Actions (#265, @jlaine)
 - Replace deprecated `qsrand()` and `qrand()` by QRandomGenerator (#267,
   @melvo)
 - Add tests for QXmppStanza::Error parsing (#279, @lnj)

Deprecations:
 - `QXmppStanza::Error::Condition::PaymentRequired`: The error condition was
   unused and not adopted in RFC6120

QXmpp 1.2.1 (Apr 01, 2020)
--------------------------

This release contains some bug fixes that have been found in the last two
months. Also, the coverage has slightly improved due to new unit tests for the
bug fixes.

Fixes:
 - QXmppRegistrationManager: Fix failed and succeeded signals are both emitted
   on success (#260, @melvo)
 - QXmppMessageReceiptManager: Fix receipts are sent on error messages
   (#269, @TheBluestBird)
 - QXmppVCardManager: Fix clientVCardReceived() not emitted when IQ is from the
   bare JID of the user (#281, @melvo, @lnj)
 - QXmppRosterManager: Fix 'ask' attribute is included when renaming item
   (#262, @melvo, @lnj)
 - QXmppRosterIq: Add missing implementation of the copy constructor (@lnj)

QXmpp 1.2.0 (Feb 06, 2020)
--------------------------

QXmpp now requires Qt 5.7 or later. Unfortunately ABI compatibility was not
kept this release again. Code coverage has been improved from 68.93% to 69.55%.

New features:
 - Implement XEP-0077: In-band registration:
   - Add registration manager with full unit tests (#248, @lnj)
   - Add `registered` and `remove` to the IQ (#240, @lnj)
 - Implement XEP-0231: Bits of Binary (#230, @lnj)
 - Add `QXmppClient::indexOfExtension<T>()` (#241, @lnj)
 - Add QXmppStartTlsPacket to replace fixed XML data (#236, @lnj)
 - Move TLS code to private QXmppTlsManager (#236, @lnj)
 - Add private QXmppInternalClientExtensions to access private part of the
   client (#243, @lnj)
 - Add utility methods to QXmppRegisterIq to create common requests (#247, @lnj)

Fixes:
 - QXmppMucManager: Make it possible to handle stanzas not handled by the
   manager (#226, @kollix)
 - Only send Client State Indication (CSI) states when connected (#232, @lnj)
 - Fix no documentation is generated for QXmppStanza::Error and
   QXmppStreamFeatures (@lnj)
 - Fix some doxygen warnings and undocumented Q_PROPERTYs (@lnj)

Misc:
 - Replace deprecated Q_FOREACH (#210, @lnj)
 - Replace deprecated Q_ENUMS with Q_ENUM (#227, @lnj)
 - Replace deprecated signal/slots syntax (#237, @jbb)
 - Switch to Ubuntu Bionic for Travis-CI builds (#210, @lnj)
 - Use QSharedDataPointers for QXmppRegisterIq, QXmppPubSubIq,
   QXmppDiscoveryIq, QXmppMam{Query,Result}Iq, QXmppStreamFeatures
   (#230, #235, #252, @lnj)
 - Refactor QXmppPubSubIq and add missing tests (#235, @lnj)
 - Refactor QXmppPresence and add missing tests (#231, @lnj)
 - Replace manual xmlns writing by writeDefaultNamespace() (#244, @lnj)
 - Use QT_VERSION_CHECK to generate QXMPP_VERSION (#238, @lnj)
 - Add clang-format file (#239, @0xd34df00d)

QXmpp 1.1.0 (Oct 23, 2019)
--------------------------

All new classes and methods in this release are marked in the documentation
with *since QXmpp 1.1*.

New features:
 - Add support for SCRAM-SHA-1 and SCRAM-SHA-256 (#183, @jlaine)
 - Order SASL mechanisms to prefer the most secure (#187, @jlaine)
 - Add XEP-0334: Message Processing Hints (v0.3.0) (#212, @lnj, @jaragont,
   @sam-truscott)
 - Add XEP-0363: HTTP File Upload (v0.9.0) (#188, @lnj)
 - Add XEP-0367: Message Attaching (v0.3.0) (#196, @lnj)
 - Add XEP-0369: Mediated Information eXchange (MIX) (v0.14.2) (partially):
   * Add QXmppMixIq to manage/join channels (#174, @lnj)
   * Add QXmppMessage and QXmppPresence extensions for MIX (#175, @lnj)
   * Add channel info and participant PubSub/PEP items (#179, @lnj)
 - Add XEP-0380: Explicit Message Encryption (v0.3.0) (#199, @lnj)
 - Add XEP-0382: Spoiler messages (v0.2.0) (#195, @lnj)

Fixes:
 - Do not accept receipts from other resources of the used account (#192, lnjX)
 - cmake: Set minimum version before creating project() and bump to 3.3 (#205, @jbb)

Deprecations:
 - Deprecate QXmppClient extension getters (#214, @lnj):
   * `QXmppClient::rosterManager()`:
     Use `QXmppClient::findExtension<QXmppRosterManager>()` instead
   * `QXmppClient::vCardManager()`:
     Use `QXmppClient::findExtension<QXmppVCardManager>()` instead
   * `QXmppClient::versionManager()`:
     Use `QXmppClient::findExtension<QXmppVersionManager>()` instead
 - Refactor data form media element, deprecate `QXmppDataForm::Media` (#222, @lnj):
   * `QXmppDataForm::Media`:
     Use a list of the new `QXmppDataForm::MediaSource` in combination with a `QSize`
   * `QXmppDataForm::Field::media()` / `QXmppDataForm::Field::setMedia()`:
     Use `QXmppDataForm::Field::mediaSources()` and `QXmppDataForm::Field::mediaSize()`

Misc:
 - Replace deprecated `qSort()` by `std::sort()` (#206, @jbb)
 - Do not use deprecated `QSslSocket::setCaCertificates()` (#206, @jbb)
 - Modernize code by using `nullptr`, `override`, etc. (#204, @jbb)
 - Move attributes into private d-pointer for future ABI compatibility:
   * QXmppRosterIq (#175, @lnj)
   * QXmppStanza::Error (#203, @lnj)
 - Use raw literals, range based loops and `auto` (#224, @jbb)

QXmpp 1.0.1 (Oct 14, 2019)
--------------------------

 - Fix potential SEGFAULT on connection error (#216, @0xd34df00d)
 - Fix `SO_VERSION` to 1: ABI has changed since last minor release (#185, @tehnick)
 - Add CMake option for internal tests (`BUILD_INTERNAL_TESTS`) (#184, @jlaine)

QXmpp 1.0.0 (Jan 8, 2019)
-------------------------

New features:
 - Add XEP-0066: Out of Band Data (partially) (#167, @lnj)
 - Add XEP-0198: Stream Management (#99, @olesalscheider)
 - Add XEP-0237: Roster Versioning (#142, @LightZam)
 - Add XEP-0280: Message Carbons (#88, @fbeutel)
 - Add XEP-0308: Last Message Correction (#170, @lnj)
 - Add XEP-0313: Message Archive Management (#120, @olesalscheider)
 - Add XEP-0319: Last User Interaction in Presence (#171, @lnj)
 - Add XEP-0352: Client State Indication (#159, @fbeutel, @lnj)
 - Auto-connect to next DNS-SRV record server on connection failure
   (#105, @kollix)
 - QXmppVersionManager: Use QSysInfo to determine default OS (#168, @lnj)
 - QXmppDiscoveryManager: Default to `phone` type on mobile platforms
   (#168, @lnj)
 - CMake based build system (#131, @olesalscheider)
 - Add BUILD_SHARED option (#160, @LightZam)
 - Use C++11 compiler standard (@jlaine)

Fixes:
 - Do not ignore SSL errors by default (#113), if you need to deal with
   broken SSL configurations, set QXmppConfiguration::ignoreSslErrors to true.
   (@jlaine)
 - Disable tests that require QXMPP_AUTOTEST_EXPORT (fixes #149) (@jlaine)
 - Fix QXmppSslServer::incomingConnection signature (#131, @olesalscheider)
 - Add missed variables initialization in constructors of few classes
   (#122, @tehnick)

Tests:
 - travis: Test builds with clang (@0xd34df00d)
 - travis: Switch to Ubuntu Xenial (#151, @tehnick)
 - tests: Generate coverage repot (@jlaine)
 - Build examples by default

Deprecations:
 - Drop Qt4 support (#131, @olesalscheider)
 - Remove example_4 / GuiClient (#131, @olesalscheider)

QXmpp 0.9.3 (Dec 3, 2015)
-------------------------

  - Add QXmppIceConnection::gatheringState property.
  - Improve QXmppTransferManager::sendFile's handling of QIODevice ownership.
  - Fix QXmppTransferManagerFix convering filename to a QUrl.

QXmpp 0.9.2 (Sep 2, 2015)
-------------------------

  - Fix build error for debug builds.
  - Allow QXmppJingleIq to have multiple contents.

QXmpp 0.9.1 (Aug 30, 2015)
--------------------------

  - Fix build error when VPX support is enabled (issue 71).

QXmpp 0.9.0 (Aug 28, 2015)
--------------------------

  - Fix phone numbers incorrectly read from / written to vCard as "PHONE"
    element instead of "TEL" (issue 65).
  - Make QXmppClient::connectToServer(QXmppConfiguration, QXmppPresence) a
    slot (issue 63).
  - Correctly receive data immediately following a SOCKS5 message (issue 64).
  - Make QXmppStream handle end of incoming stream (issue 70).
  - Add unit tests for QXmppCallManager and QXmppTransferManager.
  - Improve ICE implementation to follow RFC 5245 more closely and hide
    implementation details from public API.

QXmpp 0.8.3 (Mar 13, 2015)
--------------------------

  - Add a QXmppClient::sslErrors signal to report SSL errors.
  - Handle broken servers which send "bad-auth" instead of "not-authorized".
  - Fix a compilation issue with Qt 5.5 due to a missing header include.
  - Do not install test cases.
  - Remove trailing comma after last item in enums.

QXmpp 0.8.2 (Jan 7, 2015)
-------------------------

  - The previous release was missing an update to the VERSION definition,
    resulting in stale pkg-config files. This release fixes this issue.
  - Refactor HTML documentation so that "make docs" works in out-of-source
    builds.
  - Add support for Opus audio codec.
  - Enable error concealment for VPX video codec.

QXmpp 0.8.1 (Dec 19, 2014)
--------------------------

  - Use QString() instead of "" for default methods arguments, to enable
    building project which use QT_NO_CAST_FROM_ASCII.
  - Add support for legacy SSL.
  - Add XEP-0333: Chat Markers attributes to QXmppMessage.
  - Add QXmppClient::socketErrorString to retrieve socket error string.
  - Add equality/inequality operators for QXmppVCardIq.
  - Add "make check" command to run tests.

QXmpp 0.8.0 (Mar 26, 2014)
--------------------------

  - Fix QXmppServer incoming connections with Qt5 (issue 175).
  - Support for QXmppMessage extensions having tag names other than 'x'.
  - Support for retrieving the source QDomElement that has been used to
    initialize a QXmppElement.
  - Add organizations info interface to QXmppVCardIq.
  - Remove deprecated QXmppPresence::Status type.

QXmpp 0.7.6 (Mar 9, 2013)
-------------------------

  - Add QXmppClient::insertExtension to insert an extension at a given index.
  - Disable Facebook / Google / Facebook specific mechanisms if we do not
    have the corresponding credentials.

QXmpp 0.7.5 (Jan 11, 2013)
--------------------------

  - Replace toAscii/fromAscii with toLatin1/fromLatin1 for Qt 5 compatibility.
  - Fix build using clang in pedantic mode.

QXmpp 0.7.4 (Oct 1, 2012)
-------------------------

  - Add XEP-0249: Direct MUC Invitations attributes to QXmppMessage.
  - Add XEP-0045: Multi-User Chat attributes to QXmppPresence.
  - Improve GuiClient, stop using deprecated APIs.
  - Improve QXmppServer:
    * Move statistics to a counter / gauge system.
    * Make it possible to call listenForClients and listenForServers
      multiple times to supported multiple IP address / ports.
  - Improve QXmppTransferManager:
    * Change third argument of QXmppTransferManager::sendFile to a description.
    * Enable file transfer using IPv6.
    * Allow StreamHost::host to contain a host name.

QXmpp 0.7.3 (Sep 7, 2012)
-------------------------

  - Fix QXmppMucRoom::name(), only consider discovery IQs from the room.

QXmpp 0.7.2 (Sep 6, 2012)
-------------------------

  - Handle Error replies in QXmppDiscoveryManager so that library users can know
    about errors.
  - If building with Qt 5, use Qt's QDnsLookup instead of our backport.
  - Improve MUC scriptability:
    * Add QXmppMucRoom::ban() to ban users.
    * Add QXmppMucRoom::name() to get the room's human-readable name.
    * Add QXmppMucRoom::participantFullJid() to lookup an occupant full JID.
  - With Qt >= 4.8, verify peer SSL certificate against domain name as specified by RFC 3920.
  - Add support for X-OAUTH2 authentication for Google Talk.
  - Add links to RFCs in generated HTML documentation.

QXmpp 0.7.1 (Sep 3, 2012)
-------------------------

  - Fix export of QXmppVCardPhone class.

QXmpp 0.7.0 (Sep 3, 2012)
-------------------------

  - New XEPs:
    * XEP-0033: Extended Stanza Addressing

  - Remove deprecated APIs:
    * QXmppRosterManager::rosterChanged()
    * QXmppConfiguration::sASLAuthMechanism()

  - Improve vCard support:
    * Add support for free-form descriptive text.
    * Make it possible to have several addresses.
    * Make it possible to have several e-mail addresses.
    * Make it possible to have several phone numbers.
  - Make it possible to set the client's extended information form (XEP-0128).
  - Make sure QXmppDiscoveryManager only emits results.
  - Fix XEP-0115 verification strings (remove duplicate features, sort form values)
  - Fix issues:
    * Issue 144: QXmppBookmarkConference autojoin parsing
  - Add support for see-other-host server change.
  - Add support for X-MESSENGER-OAUTH2 authentication for Windows Live Messenger.
  - Make it possible to disable non-SASL authentication.
  - Add QXmppClient::isAuthenticated() to query whether authentication has been
    performed.

QXmpp 0.6.3 (Jul 24, 2012)
--------------------------

  - Fix regression in X-FACEBOOK-PLATFORM authentication.

QXmpp 0.6.2 (Jul 22, 2012)
--------------------------

  - New XEPs
    * XEP-0071: XHTML-IM

  - Improve SASL code test coverage.
  - Improve QXmppMessage test coverage.
  - Add a "reason" argument to QXmppRosterManager's subscription methods.
  - Refactor QXmppPresence:
    * add availableStatusType(), priority(), statusText()
    * deprecate QXmppPresence::Status
  - Remove deprecated QXmppRosterManager::removeRosterEntry().

QXmpp 0.6.1 (Jul 20, 2012)
--------------------------

  - New XEPs
    * XEP-0221: Data Forms Media Element

  - Fix data form title/instructions XML serialization.
  - Remove confusing QXmppPresence::Status::Offline status type.
  - Deprecate QXmppConfiguration::setSASLAuthMechanism(), replaced by
    the string-based QXmppConfiguration::setSaslAuthMechanism().

  - Fix issues:
    * Issue 111: QXmppPresence::Status::getTypeStr() gives warning if type is invisible
    * Issue 126: Modularize SASL mechanisms

QXmpp 0.5.0 (Jul 18, 2012)
--------------------------

  - New XEPs
    * XEP-0059: Result Set Management

  - Build a shared library by default.
  - Advertise support for XEP-0249: Direct MUC Invitations
  - Make QXmppTransferManager fully asynchronous.
  - Remove QXmppPacket class.
  - Move utility methods to a QXmppUtils class.
  - Remove QXmppReconnectionManager, QXmppClient handles reconnections.
  - Improve QXmppArchiveManager to allow paginated navigation (Olivier Goffart).
  - Only emit QXmppVersionManager::versionReceived() for results.
  - Remove deprecated QXmppClient::discoveryIqReceived() signal.

  - Fix issues:
    * Issue 64: Compile qxmpp as shared library by default
    * Issue 79: Export classes for Visual C++ Compiler
    * Issue 140: Proper XEP-0115 ver string generation with dataforms
    * Issue 142: qxmpp does not build in Qt5

QXmpp 0.4.0 (Apr 12, 2012)
--------------------------

  - New XEPs
    * XEP-0048: Bookmarks
    * XEP-0184: Message Delivery Receipts
    * XEP-0224: Attention

  - Remove deprecated  "get*" getter accessors from:
    QXmppClient
    QXmppConfiguration
    QXmppMessage
    QXmppPresence
    QXmppIq
    QXmppStanza
	QXmppVCardIq
	QXmppRosterIq

  - Remove deprecated headers:
    * QXmppRoster.h
    * QXmppVCard.h

  - Add TURN support for VoIP calls to use a relay in double-NAT network topologies.
  - Overhaul Multi-User Chat support to make it easier and more fully featured.
  - Improve QXmppServer packet routing performance.
  - Add support for X-FACEBOOK-PLATFORM SASL method.
  - Improve XEP-0136 support to enable archive deletion.
  - Set default keep-alive timeout to 20 seconds, enables detection of broken connections.
  - Make install path configurable using the PREFIX variable instead of Qt's installation path.
  - Make it possible to build a shared library by invoking "qmake QXMPP_LIBRARY_TYPE=lib".

  - Fix issues:
    * Issue 95: Patch for several utility methods in RosterManager
    * Issue 103: Does not compile for Symbian^3 with NokiaQtSDK 1.1 Beta
    * Issue 105: Initial presence is set before the roster request
    * Issue 106: QXmppClient can't override Qt's set of trusted SSL CAs
    * Issue 109: Patch for XEP-0224 (Attention)
    * Issue 113: qxmpp.pc sets incorrect include path
    * Issue 116: sessionStarted not set for non-SASL connections
    * Issue 119: ICE negotiation time out after successful ICE check
    * Issue 120: QXmppIceComponent doesn't accept interfaces with 255.255.255.255 netmask as a local candidate
    * Issue 132: [FreeBSD]: build error
    * Issue 135: qxmpp won't reconnect when disconnected

QXmpp 0.3.0 (Mar 05, 2011)
------------------------
  - New XEPs
    * XEP-0153: vCard-Based Avatars
    * XEP-0202: Entity Time

  - New Classes
    * QXmppClientExtension: base class for QXmppClient extensions (managers)
    * QXmppServer: base class for building XMPP servers
    * QXmppServerExtension: base class for QXmppServer extensions
    * QXmppDiscoveryManager: manager class for XEP-0030: Service Discovery
    * QXmppVersionManager: manager class for XEP-0092: Software Version
    * QXmppIceConnection: class representing an Interactive Connectivity
      Establishment (ICE) over UDP "connection"
    * QXmppRtpChannel: class representing an RTP audio channel for VoIP calls
  
  - Refactor QXmppVCardManager to use QXmppClientExtension
    
  - New Examples
    * example_9_vCard: vCard handling example
    * GuiClient: Graphical chat client, test bench for QXmpp functionalities

  - Deprecation
    * QXmppVCard class name changed to QXmppVCardIq
    * Signal QXmppClient::discoveryIqReceived in favour of 
      QXmppDiscoveryManager::infoReceived and QXmppDiscoveryManager::itemsReceived
  
  - Removal
    Extensions QXmppArchiveManager, QXmppMucManager, QXmppCallManager, QXmppTransferManager
    will not load by default. Therefore following functions to provide the reference 
    have been removed.
    QXmppClient::transferManager()
    QXmppClient::archiveManager()
    QXmppClient::callManager()
    QXmppClient::mucManager()
    Note: Once should use QXmppClient::addExtension() and QXmppClient::findExtension()
          to load or enable these extensions.
  
  - Add support for DNS SRV lookups, meaning you can connect to nearly all
    servers using only a JID and a password.
  - Improve support for SASL authentication, with a verification of the second
    challenge message sent by the server.
  - Add support for the birthday and URL attributes in vCards.
  - Improve STUN support for VoIP calls by detecting server-reflexive address.
  - Add QXMPP_VERSION and QXmppVersion() for compile and run time version checks. 
  - Improve code documentation coverage and quality.
  - Remove dependency on QtGui, making it easier to write console applications.
  - Fix MSVC 2005 and 2008 build issues.
  - Fix Symbian build issues, add DNS SRV support for Symbian devices.
  
QXmpp 0.2.0 (Aug 22, 2010)
--------------------------
  - New XEPs
    * XEP-0030: Service Discovery
    * XEP-0045: Multi-User Chat 
    * XEP-0047: In-Band Bytestreams
    * XEP-0054: vcard-temp
    * XEP-0065: SOCKS5 Bytestreams
    * XEP-0078: Non-SASL Authentication
    * XEP-0082: XMPP Date and Time Profiles
    * XEP-0085: Chat State Notifications
    * XEP-0091: Legacy Delayed Delivery
    * XEP-0092: Software Version
    * XEP-0095: Stream Initiation
    * XEP-0096: SI File Transfer
    * XEP-0115: Entity Capabilities
    * XEP-0128: Service Discovery Extensions
    * XEP-0166: Jingle
    * XEP-0167: Jingle RTP Sessions
    * XEP-0199: XMPP Ping
    * XEP-0203: Delayed Delivery 
    * XEP-0009: Jabber-RPC
    * XEP-0004: Data Forms
    
  - New XEPs (Initial Support) 
    * XEP-0136: Message Archiving
    * XEP-0176: Jingle ICE-UDP Transport Method [Experimental]

  - New authentication schemes
      * DIGEST-MD5
      * SASL
      * NonSASL
      * Anonymous

  - Add doxygen documentation
  - Add targets in *.pro file for packaging, installing and generating documentation
  - Use QXmlStreamWriter while creating stanzas to be sent to the server 
  - Clean up getter accessors from "getFoo" to "foo"
  - Add proper file transfer management
  - Add support for keep-alive pings
  - Report authentication errors
  - Automatic reconnection mechanism
  - Test suite for stanza parsing/serialisation
  - Refactor the logging code
  - Add proxy support
  - Fixed compile time warning messages
  - New examples
  - Support for attaching an extension element to messages and presences (QXmppElement)
  - Move parsing to the stanzas itself QXmppStanza::parse()
  - QXMPP_NO_GUI define to remove dependency on QtGui
  - Change QXmppRoster to QXmppRosterManager to have a consistent API
  
QXmpp 0.1 (Jun 14, 2009)
------------------------
  - First public release
