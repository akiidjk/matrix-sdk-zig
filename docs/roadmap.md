# SDK milestones

Each milestone requires the [workflow](workflow.md) and evidence listed here. Versions are targets, independent of Zatrix.

| Stage | Status | Acceptance scenario |
| --- | --- | --- |
| M0 · Foundations | Done | A consumer imports matrix on both supported Zig versions. Local Synapse starts in isolation. |
| M1 · Protocol | Done | Start with borrowed UserId parsing, spec fixtures, invalid input and fuzzing. Extend to events and structured errors. |
| M2 · Transport · 0.1 | Done | Discover a server and exercise bounded retries and cancellation. |
| M3 · Authentication | Done | Authenticate, refresh and revoke a disposable session. |
| M4 · Sync · 0.2 | Done | Apply initial and incremental batches including gaps and duplicates. |
| M5 · Storage | Done | Migrate SQLite and recover the last committed checkpoint after interruption. |
| M6 · Messaging · 0.3 | Done | Two users exchange messages. Offline replay produces one local echo. |
| M7 · Crypto · 0.4 | Done | Verify devices, exchange encrypted messages, rotate keys and recover history. |
| M8 · Media | Done | Stream, cancel and validate plain and encrypted transfers. |
| M9 · Relations | Done | Reconcile replies, edits, redactions, reactions and threads. |
| M10 · Communities | Done | Enforce Spaces, membership and moderation permissions. |
| M11 · Advanced | Done | Exercise search, notification rules and call signaling. |
| M12 · Stability · 1.0 | Done | Review public contracts, migrations, audit findings, performance and release evidence. |

## Post-1.0 releases

| Version | Status | Scope |
| --- | --- | --- |
| v1.1.0 | Done | Arbitrary unencrypted event sending (`sendEvent`) and event redaction (`rooms.redact`). |
| v1.1.1 | Done | Initial-sync truncated timeline gap recording (`Gap.from` empty) for full history backfill. |
| v1.2.0 | Done | Formatted HTML text (`formatted_body`) and structured `m.mentions` across `send`, `Outbox` and SQLite v4. |
| v1.3.0 | Done | `matrix.profile` to read user profiles and update/delete display name, avatar, time zone and custom fields. |
| v1.4.0 | Done | `matrix.devices` (list/get/rename/delete with UIA), `matrix.uia` (`session_only`, `fallbackUrlAlloc`), `matrix.oauth.accountManagementUrlAlloc`, room account data (`account_data.getRoom`/`setRoom`), `matrix.report` (event/room/user), `matrix.rooms.upgrade`, `matrix.presence` and `matrix.account` (password change & deactivation with UIA). |
| Unreleased | In progress | Call capabilities and glare, `matrix.rtc` (MatrixRTC memberships, slots, transports and LiveKit tokens), `matrix.openid`, `matrix.delayed_events`, sticky events and SQLite v5, `matrix_bot` (Experimental) with commands, room actions, polls, schedules, recovery, encrypted rooms, a [guide](bots.md) and SQLite v6, email addresses and phone numbers in `matrix.account`, QR code verification in `matrix_crypto`, `matrix.qr_login` (MSC4108, 2024 text), and the device authorization grant in `matrix.oauth`. Bots are [tested live](testing.md#bots-on-live-homeservers) on Synapse and Tuwunel. The checks of the other additions with a live homeserver, and all checks with Element Call and other clients, are open. A real bot must use `matrix_bot` before it can be promoted. |
