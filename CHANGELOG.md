# Changelog

## Unreleased

Fixes:

- Save the tracked users of `matrix_crypto` in one transaction, not one per user. The first sync of an account in encrypted rooms with thousands of members, a join of such a room and the answers to `/keys/query` no longer wait for the disk once per user. A failure or crash now saves all users of a call or none. The build uses a patched copy of `matrix-sdk-sqlite` 0.20.0 in [crypto/ffi/vendor](crypto/ffi/vendor/README.md).
- `matrix_sqlite.Store.open` no longer waits for a `save` on another connection. It takes the write lock only to create or upgrade the database, or to set its account. Before, it waited for the whole save and failed with `Busy` after 5 seconds.

## [v1.5.0] - 2026-12-29

Additions:

- Add the Experimental `matrix_bot` module. `run` takes an access token and calls handlers for messages, reactions, removed reactions, member changes, invites and any other event, and `Context.reply` answers with a notice. It keeps its state in memory.
- Add actions to `matrix_bot.Context`: `react`, `edit`, `redact`, `send` to any joined room, `upload` and `sendMedia`. `lastEventId` returns the event that the last action sent. Repeated actions keep their transaction IDs, and only a rate limited upload is repeated. `send`, `edit` and `sendMedia` send nothing to encrypted rooms, and `upload` checks the room before it uploads. `ActionError` gains `MissingEventId`.
- Add room actions to `matrix_bot.Context`: `createRoom`, `createSpace`, `findRoom`, `invite`, `kick`, `ban`, `setName`, `setTopic`, `setAvatar`, `setUserLevel` and `moveRoom`. A new room accepts messages and media before the next sync. They repeat only rate limited requests. A creation with an unknown outcome returns `CreationUnknown`, and `findRoom` finds the room that an alias names now, if the bot created it and is in it. A move that stops halfway returns `PartialMove`.
- Add polls and choice menus to `matrix_bot`. `Context.startPoll` ends a poll at its deadline and passes votes and winners to `Handlers.poll_ended`. `Context.offerChoices` adds reactions to a message and passes the first choice, optionally of one user only, to `Handlers.choice`. `runWithStore` keeps open polls with their votes across restarts, and ends one that expired in the meantime once it has recovered the votes. Menus stay in memory, so a restart loses them.
- Add `created_room` to `matrix.send.Options`, to send to a room that the session created before a sync lists it. The server is still asked about encryption.
- Add `matrix.messages.getFirst`, which requests the first page of the room history from either end without a token.
- Add typed commands to `matrix_bot`. The last argument of `run` and the fourth of `runWithStore` take a table that is checked at compile time, and the arguments follow the struct of each function. Messages call a command with `Options.prefix`, `!` by default, or a mention of the bot. Wrong arguments get the usage in reply. `RunError` gains `InvalidPrefix`.
- Add permissions to the commands of `matrix_bot`: `min_level`, `level_room`, `member_of`, `users` and `allow` in the command table. The bot asks the homeserver for the current membership and power levels and denies a command when it cannot confirm them. A `!help` command lists what the sender can run, unless the table is empty or has its own `help`.
- Add `matrix_bot.runWithStore`, which keeps the state of a bot in a `matrix_sqlite` database. The bot resumes after a restart or crash, recovers events left out of a limited timeline and skips recovered events older than `Options.max_recovered_age_ms`, 5 minutes by default.
- Add `Context.data` to `matrix_bot`, which keeps typed values as JSON by namespace and key, with `get`, `put` and `delete`. `run` keeps them in memory until it returns, and `runWithStore` in its database, which is not encrypted, across restarts. A missing value is null, and one that does not fit the type returns `UnreadableValue`. If the database fails, the bot stops, and the next start handles the event again within `Options.max_recovered_age_ms`.
- Add schedules to `matrix_bot`. `Context.schedule` passes a value to `Handlers.scheduled` at a time, once or at a fixed interval, and `Context.cancelSchedule` removes it. `Timing.catch_up` decides about times that passed while the bot was stopped: run once, run for each, or skip old ones. `runWithStore` keeps schedules in its database, which is not encrypted, and `run` until it returns.
- Add `matrix_bot.runWithEncryption`, which runs the same commands, handlers and actions in encrypted rooms. It takes a `matrix_sqlite.Store`, the `matrix_crypto` module and `EncryptionOptions`. Events whose keys come late are handled then, also after a restart, within `Options.max_recovered_age_ms`. Plaintext commands, choices and votes do not count in encrypted rooms, and `Context.was_encrypted` tells handlers how an event arrived. `EncryptionOptions.decrypted_data` decides whether handlers may write to the unencrypted database in these rooms: without consent `Data.put`, `schedule` and `startPoll` return the new `UnencryptedStorage`. `RunError` gains `EncryptionFailed`.
- Add `setUpIdentity`, `recoverIdentity` and `verifyUser` to `matrix_bot`. The first gives a bot a cross-signing identity and a key backup, the second takes both over on a new device with the recovery key, and the third signs the identity of a user. They run only when called and never replace an identity, backup or recovery key of the account.
- Add `matrix_crypto.Machine.isUserOutdated`, which tells whether the known devices and identity of a tracked user can be out of date, also while the backend waits before it asks their homeserver again.
- Add `EncryptionOptions.senders` to `matrix_bot`, which decides whether the bot accepts encrypted events from every device, only from devices that their owner has signed, or only from verified users. The default accepts every device, as before.
- Add `claimBotMessage` to `matrix_sqlite.Store`, which records encrypted messages so that a bot can detect a replay, and the kind `encrypted` to `BotTimer`.
- Add `matrix_bot.InvitePolicy` and `Options.invites`, which let a bot accept invites from listed users or from one homeserver. The default is nobody. The bot decides once per invite, and `runWithStore` remembers that across restarts. After a restart with a database, saved invites now wait for the first sync. `RunError` gains `InvalidInvitePolicy`.
- Test `matrix_bot.runWithEncryption` on live Synapse 1.167.0 and Tuwunel 2.1.1 homeservers. `zig build test-bot-live -Dcrypto=true` runs both without Docker.
- Add [Build a bot](docs/bots.md), a guide from an empty project to the first command, with a comparison of Discord and Matrix. Add `examples/bot_ping.zig`, `examples/bot_team.zig` and, with `-Dcrypto=true`, `examples/bot_team_encrypted.zig`.
- Add `examples/bot_echo.zig`, a bot that repeats messages and resumes from a database.
- Add `startBot`, `nextBotItem`, `finishBotItem` and `markBotPartial` to `matrix_sqlite.Store`, for applications that must handle each saved event, gap and invite once across restarts. `matrix_bot.runWithStore` uses them.
- Add `settleInvite` and `isInviteSettled` to `matrix_sqlite.Store`, which remember the decision about an invite until the room has another membership or another user sends the invite.
- Add `getBotValue`, `putBotValue` and `deleteBotValue` to `matrix_sqlite.Store`, which keep values of an application apart from the data of the SDK. `matrix_bot.runWithStore` uses them.
- Add `botTimers`, `putBotTimer`, `deleteBotTimer`, `botVotes` and `putBotVotes` to `matrix_sqlite.Store`, which keep the schedules and polls of `matrix_bot.runWithStore`.
- Add `replyContentAlloc`, `reactionContentAlloc`, `threadContentAlloc` and `editContentAlloc` to `matrix.relations`. They build event content for `SyncClient.sendEvent` and `matrix_crypto.Client.sendEncryptedEvent`, with optional HTML and mentions.
- Add `matrix.FormattedText`, which renders text, bold, code, links, lists and mentions into plain text, escaped HTML and `m.mentions` together, for `matrix.relations.Message` and `matrix.send.TextMessage`.
- Add `matrix.spaces.addChild` and `removeChild` to change the rooms of a Space.
- Add `matrix.rooms.setUserLevel` to change the power level of one user and keep all other content of `m.room.power_levels`. It refuses the creators of room version 12.
- Add `matrix.polls` for the polls of MSC3381: content to start, vote in and end a poll, and `count` to read a poll and its votes from room events. It supports the unstable format, which Element uses, and the proposed stable one.
- Add `matrix.rtc` for MatrixRTC calls: memberships, slots, transports and LiveKit tokens. Discovery returns the `rtc_foci` of a homeserver, and `matrix.community_events.Create.isCallRoom` recognizes a call room.
- Add `matrix.openid.requestToken` to prove the identity of the user to another service.
- Add `matrix.delayed_events` to schedule, restart, cancel and inspect delayed events. For encrypted rooms, add `matrix_crypto.Client.prepareEncryptedDelayedEvent`.
- Add sticky events: `matrix.sticky`, `sticky` in `matrix.sync.JoinedRoom`, `matrix.SyncStore.Room` and `RoomChange`, `matrix.SyncStore.applyAt`, and `sticky_duration_ms` in `matrix.send.EventMessage` and `matrix_crypto.Client.RoomEvent`.
- Add `capabilities` to call invites and answers, and `matrix.calls.resolveGlare`, `isForUser` and `matchesParty`.
- Add `matrix.account.get3pids`, `requestEmailToken`, `requestMsisdnToken`, `add3pid` and `delete3pid` to manage the email addresses and phone numbers of the account. Adding supports user-interactive authentication.
- Verify users and devices with QR codes: `setQrMethods`, `verificationQrCode` and `scanVerificationQrCode` of `matrix_crypto.Client` and `matrix_crypto.Machine`, and `matrix_crypto.verification.QrCode`, which renders any payload. If a scanned code has other keys, the scan returns `.key_mismatch` and cancels the flow. `State.Phase` gains `qr_scanned` and `qr_reciprocated`, and `Action` gains `confirm_scanning`, so a `switch` over them needs the new cases. QR codes are off until `setQrMethods`.
- Add `matrix.qr_login` to log in a new device with a QR code, after the 2024 text of MSC4108.
- Add the OAuth 2.0 device authorization grant (RFC 8628): `matrix.oauth.requestDeviceAuthorization`, `pollDeviceToken`, `AuthMetadata.device_authorization_endpoint` and `supportsDeviceAuthorization`, and `ClientMetadata.device_authorization` to register for it.
- Add `matrix.devices.exists`, which tells a missing device from an inconclusive answer.
- Add `matrix.ZeroingAllocator` to parse data that contains secrets.
- Add `etag` to `matrix.HttpClient.Response` and `StreamResponse`.
- `matrix_sqlite` upgrades a database to version 6 when it opens it. Earlier SDK versions then refuse the database.

## [v1.4.0] - 2026-12-27

Additions:

- Add `matrix.devices` to list, read, rename and remove your devices. Removal supports user-interactive authentication.
- Add `matrix.presence` to read the presence of any user and to set your own, with a status message.
- Add `matrix.account` to change the password and to deactivate the account. Both support user-interactive authentication.
- Add `matrix.uia.UiaAuth.session_only`, which continues after a stage that the user finished in the browser, and `matrix.uia.fallbackUrlAlloc` for the page of such a stage. A `switch` over `UiaAuth` needs the new case.
- Add `matrix.oauth.accountManagementUrlAlloc` to open the account page of an OAuth 2.0 server for one action, such as removing a device.
- Add `matrix.account_data.getRoom` and `matrix.account_data.setRoom` for account data of one room, such as `m.tag`.
- Add `matrix.report` to report events, rooms and users to the homeserver administrators.
- Add `matrix.rooms.upgrade` to replace a room with one of another version.

## [v1.3.0] - 2026-12-24

Additions:

- Add `matrix.profile` to read the profile of any user, and to set or delete the display name, avatar, time zone and custom fields of your own.

## [v1.2.0] - 2026-12-24

Additions:

- Send HTML with `formatted_body` and notify users with `mentions`, two optional fields of `matrix.send.TextMessage`. `sendText`, `sendEncryptedText`, `matrix.Outbox` and the outbox of `matrix_sqlite.Store` support both. Add `matrix.send.Mentions` and `matrix.send.textContentAlloc`.
- `matrix_sqlite` upgrades a database to version 4 when it opens it. Earlier SDK versions then refuse the database.

## [v1.1.1] - 2026-12-23

Fixes:

- A room seen for the first time with a truncated timeline now has a gap for its earlier history, such as after signing in on a new device or accepting an invite. `Gap.from` is empty for it, and `messages.get` treats an empty `to` as none, so existing gap filling works unchanged. Callers that fill every gap eagerly now download the whole visible history of each room.
- Rooms saved by an older version get no such gap. 1.0 and 1.1 can open a database that holds one, but their `messages.get` refuses the empty `to` with `invalid_request`, so they cannot fill it.

## [v1.1.0] - 2026-12-23

Additions:

- Add `SyncClient.sendEvent` and `matrix.send.sendEvent` to send an unencrypted message event of any type, such as a reaction, an edit, a reply or a thread message. It refuses encrypted rooms like `sendText`.
- Add `matrix.rooms.redact` to redact an event.

## [v1.0.0] - 2026-12-23

First stable release. The public API follows [SemVer](docs/features.md#compatibility) from here on. No independent party has audited the security of the SDK.

Breaking changes since v0.5.0-rc.1:

- Add `matrix.errors` with the only definitions of `MatrixHttpError`, `HttpStatus` and `TransportFailure`. Replace the names of `auth`, `oauth`, `discovery`, `send` and `matrix_crypto.endpoints` with it.
- Every `http_status` failure is now an `errors.HttpStatus`. Replace `status` with `status.status` in `auth`, `oauth`, `discovery`, `sync` and `messages`. Call `deinit` on a `discovery.PromptReason` or `discovery.ErrorReason` that you take out of its outcome.
- A 200 response that the SDK rejects is always `invalid_response`. This replaces `invalid_login_flows`, `invalid_versions`, `invalid_metadata` and the `invalid_login_response`, `invalid_whoami_response`, `invalid_logout_response`, `invalid_refresh_response`, `invalid_register_response`, `invalid_token_response`, `invalid_sync_response`, `invalid_send_response` and `invalid_messages_response` variants.
- `matrix_crypto.endpoints` is internal, because its functions send what they get without checking the room's encryption. Use `Client`. For account data, use the new `matrix.account_data`. `HttpFailure`, `GetOptions` and `BackupVersion` are now declared in `matrix_crypto`.
- `matrix_crypto.Client` queues the requests that the machine returns only once. Pass an allocator to `Client.init` and call `Client.deinit`. `setDeviceTrust`, `setUserTrust` and `verificationAction` no longer take an allocator or return requests, and `requestVerification` returns the flow ID. `flushOutgoingRequests` sends the queue first. Replace `sendRequests` with `sendQueuedRequests`, after `queueRequests` for the output of a `Machine` function.
- `sendEncryptedText`, `sendEncryptedMedia`, `sendEncryptedEvent` and `sendRoomVerificationRequest` take a struct instead of consecutive strings. The `sent` outcome is a `matrix.send.Sent`: replace `sent` with `sent.event_id`. Replace `matrix_crypto.Outbox.sendMessage` with `sendEncryptedText`.
- `matrix_crypto.Client.decryptRoomEvent` takes `io` and waits for the other operations on the client, so it is safe to call concurrently. It can return `error.Canceled`. `DecryptError` is now `StateError`.
- Every function that takes a `Session` borrows it: pass `&session`. This includes `matrix.sync.sync`, which replaces its base URL, access token and scheme policy arguments with the session.
- Parsed `sync` and `messages` structs have plain field types. Remove `.bytes` from `next_batch`, `prev_batch`, `m.heroes`, `device_lists`, `device_unused_fallback_key_types`, `start` and `end`, and `.value` from member, unread and one-time key counts. Parsing stays as strict as before.
- `matrix.rooms.putState` returns a `matrix.send.Sent`: replace `event_id` with `sent.event_id`.
- `deinit` of `LogoutOutcome`, `AvailabilityOutcome` and `SessionRefreshOutcome` takes an allocator, like every other outcome.
- `matrix.media` calls the limit of a JSON response `max_body_bytes`, like the other modules, instead of `max_response_bytes`. `default_max_response_bytes` is now `default_max_body_bytes`. `max_error_body_bytes` stays, because it limits only the error body of a streamed download.
- `RetryPolicy` no longer exposes the decisions of `HttpClient`: `Operation`, `ResponseDecision`, `isRetryableStatus`, `shouldRetryError`, `decideResponse` and `parseMatrixRetryAfterMs`. `matrix_crypto.Machine` no longer exposes `handle`, `bytes`, `freeBytes`, `copyBytes` and `check`.

Additions:

- Add `matrix.account_data` to read and write the account data of the user.
- Add `matrix.directory` to resolve, create, delete and list room aliases, get and set whether a room is published, and page through a published room list.
- Add `matrix.notifications` to page through the events that the user was notified about.
- Add `matrix.oauth.registerClient` for OAuth 2.0 dynamic client registration of a public client.
- Add `DecryptedRoomEvent.sender_trust`, a typed `verification.SenderTrust`. Use it instead of the raw `encryption_info`.

Fixes:

- Security: a room that was seen encrypted stays encrypted. A homeserver could send an invite and a join for a known room, which replaced its state, and then deny the encryption, so `SyncClient.sendText`, `sendMedia` and `sendCall` sent plaintext. `SyncStore` now keeps `m.room.encryption` when stripped state replaces the state of a room.
- Security: `matrix_crypto.Client` no longer sends a verification event as plaintext to a room whose keys it holds when the homeserver denies the encryption. It fails with `not_encrypted`. Add `matrix_crypto.Machine.hasRoomKeys`.
- Security: `matrix_sqlite.Store.open` limits an existing database and its journals to their owner on POSIX. It refuses a symlink with `error.CannotOpen`; pass the path of the file instead.
- Security: a response can no longer take a hundred times its size in memory. A homeserver could fill a `sync`, `search`, `spaces`, `directory` or other JSON response with tiny entries: 4 MiB took 400 MiB. A decoded response now gets 16 MiB plus 16 times its size, at most 144 MiB, and is an `invalid_response` beyond that. `matrix.parseJson` fails with `error.ValueTooLong`.
- Security: `matrix_crypto.Client.processSyncChanges` refuses more than 65,536 to-device events with `error.InvalidArgument`. The crypto backend aborts the process when it runs out of memory, which 8 MiB of tiny events could cause on a device with little memory.
- `matrix_sqlite.Store` keeps a saved batch across power loss on macOS too. SQLite left it in the cache of the drive, although the server had already deleted the to-device messages. A save takes longer there.
- Failures of `sync`, `SyncClient.next`, `messages`, `auth`, `oauth` and `discovery` keep the HTTP `Retry-After` header, which was dropped.
- A response with a mismatched bracket in a list of events, such as `{"next_batch":"s","to_device":{"events":[1}}`, is an `invalid_response`. It aborted the process in `sync`, `messages`, `search` and `spaces.hierarchy`, so a hostile or broken homeserver could stop the application.
- `matrix.push_rules.roomContext` no longer keeps every decoded member event of a room without a member count in its summary. For 10,000 members it held 55 MB.

## [v0.5.0-rc.1] - 2026-12-22

First prerelease. Every API is experimental and can change before 1.0. No version has received a security audit.

- Add M11 `matrix.search` for server-side room event search, `matrix.push_rules` to manage push rules and evaluate events locally, and `matrix.calls` with `SyncClient.sendCall` for `m.call.*` signaling and TURN credentials.
- Add M10 `matrix.spaces` (server hierarchy pages, local Space trees and validated parents), `matrix.community_events` and `matrix.permissions` for room versions 1-12. Extend `matrix.rooms` with knocks, kicks, bans, member lists, state access and Space creation. Timeline redactions now strip the matching current state event.
- Add M9 `matrix.RelationView` and `matrix.relations`, which reconcile replies, edits, redactions, reactions and threads. `matrix_crypto.Client.decryptRoomEvent` takes `m.relates_to` only from the cleartext content.
- Add M8 media support: streaming HTTP (`HttpClient.getStream`, `postStream`, `putStream` with caller-thread progress callbacks, `Content-Disposition`, non-2xx `error_body`, and retry-before-first-byte gating), `matrix.MxcUri` (with fuzz corpus), `matrix.encrypted_media` v2 (AES-256-CTR with 64-bit big-endian counter, SHA-256 verification, streaming `EncryptingReader`, and zeroing cleanup), typed `matrix.media_events` (`m.image`, `m.file`, `m.audio`, `m.video`), authenticated Matrix v1.19 `matrix.media` endpoints (`getConfig`, `create`, `upload`, `uploadCreated`, `uploadEncrypted`, `uploadCreatedEncrypted`, `download`, `thumbnail`, `downloadEncrypted`, `downloadEncryptedAlloc`), plain `SyncClient.sendMedia` and optional `-Dcrypto=true` `matrix_crypto.Client.sendEncryptedMedia`, and bounded disk `matrix.MediaCache` (atomic staging, constant-time SHA-256 verification, LRU eviction, POSIX `0700`/`0600` + `O_NOFOLLOW`, Windows inherited ACLs). Add offline suites (`tests/http_stream.zig`, `tests/encrypted_media.zig`, `tests/media.zig`, `tests/media_cache.zig`, and `sendEncryptedMedia` coverage in `tests/crypto_client.zig`) and live Synapse media probes (`tests/synapse_media.zig`, `tests/synapse_crypto_media.zig`).
- Support native `x86_64` and `aarch64` builds of `matrix_crypto` (`-Dcrypto=true`) across GNU/Linux, macOS, and Windows (GNU and MSVC ABIs) via the portable `crypto/build_ffi.zig` helper (replacing `crypto/build.sh`), expose `matrix_crypto_import_library` on Windows, and add a cross-OS `crypto` job to GitHub Actions CI.
- Add `matrix.HttpClient.delete` for single-attempt HTTP `DELETE` requests without redirects.
- Add M7.4 room key backup (`m.megolm_backup.v1.curve25519-aes-sha2`), SSSS secret storage and recovery (`m.secret_storage.v1.aes-hmac-sha2`, recovery-key-only), user account data endpoints, encrypted room key file export/import (`matrix_crypto.backup`), `keys_backup` flushing in `matrix_crypto.Client`, offline suite (`tests/crypto_backup.zig`), and live Synapse recovery probe (`tests/synapse_crypto_backup.zig`) when `-Dcrypto=true`.
- Add `matrix_crypto.Outbox` (opt-in bounded encrypted retries and failure classification over `matrix.Outbox` without plaintext fallback) and `matrix_crypto.replay` (two-store sync commit ordering preserving decrypted to-device payloads on commit failures and capturing post-commit flush errors) when `-Dcrypto=true`. Add offline outbox/replay/rotation suites (`tests/crypto_outbox.zig`, `tests/crypto_replay_sqlite.zig`) and a live Synapse replay/rotation probe (`tests/synapse_crypto_replay.zig`).
- Add M7.3 cross-signing bootstrap/reset (with UIA and forced own-user key query), locked device/user trust inspection and mutation, to-device and in-room SAS verification (`matrix_crypto.verification`), `matrix.uia.UiaAuth.password`, and offline/live Synapse verification suites (`tests/crypto_verification.zig`, `tests/synapse_crypto_verification.zig`).
- Add `matrix.messages.get` for remote room history, with opt-in retries.
- Add `matrix_sqlite.Store.fillGap`, which saves a page of missing events in chronological order and shrinks or removes the gap in one transaction. `Store.save` can now return `PositionOverflow`. Databases upgrade to version 3 and older SDK versions refuse them. The upgrade changes the values of `TimelineEvent.position` and `Gap.position`, so discard positions kept outside the database.
- Add `matrix.rooms` to create, join, leave and invite, and to send typing notifications, receipts and read markers. `rooms.uploadFilter` returns a filter ID for sync.
- Add `sync.RawEvent.eventIdAlloc`.
- Add `matrix_crypto.endpoints` (keys upload/query/claim, `sendToDevice`, `joined_members`, `send/m.room.encrypted`) and `matrix_crypto.Client` (caller-driven sync processing, outgoing request flushing that acknowledges only after HTTP 200, encrypted sends without plaintext fallback, and decryption with `encryption_info`) when `-Dcrypto=true`. Add offline loopback tests (`tests/crypto_client.zig`) and a disposable Synapse E2EE probe (`zig build test-integration-crypto -Dcrypto=true`).
- Add the optional `matrix_crypto` module and C ABI on native GNU/Linux. The offline suite exercises a two-device encrypted exchange, passphrase-protected SQLite persistence and duplicate delivery after restart.
- Reconcile local echoes by room and transaction ID or recorded event ID. `matrix_sqlite.Store.save` now takes an allocator and commits outbox removal with the timeline and sync checkpoint.
- Add opt-in `Outbox.sendWithRetry` and `Outbox.retryDelayMs` with Retry-After precedence, jitter, deadlines and cancellation. Expired tokens return immediately for caller refresh. The `send.Failure.http_status` and `send.CheckFailure.http_status` payloads now expose `.status` and optional `.retry_after`.

- Add `SyncClient.sendText` for unencrypted `m.text`, `m.notice` and `m.emote` messages with reusable transaction IDs. It refuses rooms known to be encrypted or not joined before any network request, and asks the server whether the room is encrypted before every send.
- Add `HttpClient.put`.
- The sync example saves the account to SQLite and resumes it. It now takes a database path.
- Add the optional `matrix_sqlite` module, enabled with the `sqlite` build option. `Store` saves each sync batch in one transaction and restores the last checkpoint.
- `SyncStore.Changes` lists every change of a batch, and `SyncStore` can be rebuilt from saved changes with its `restore` functions. Timeline entries now carry their event ID.
- Add experimental Matrix v1.19 sync: `matrix.sync`, `Session.sync`, the in-memory `SyncStore` and the caller-driven `SyncClient`.
- Expose `state_key` on `Event` and accept redacted messages, which decode with `unknown` content.
- Use the Zig SDK to check client versions and missing-token errors against local Synapse. The host no longer needs curl or Python.
- Add experimental Matrix v1.19 homeserver discovery (`/.well-known/matrix/client` and `/_matrix/client/versions`) and explicit homeserver validation with opt-in loopback HTTP.
- Add an experimental HTTP GET client with connection pooling, response limits, deadlines and opt-in redirects.

- Parse borrowed Matrix identifiers and serialize them as JSON strings.
- Decode event envelopes, room messages and structured server errors.
- Exercise UserId with Zig fuzzing and decode a real Synapse error in integration tests.

- Expose the package version through the Zig module `matrix`.
- Add an isolated Synapse and PostgreSQL test environment.
