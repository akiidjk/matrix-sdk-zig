# SDK milestones

Each milestone requires the [workflow](workflow.md) and evidence listed here. Versions are targets, independent of Zatrix.

| Stage | Acceptance scenario |
| --- | --- |
| M0 · Foundations | A consumer imports matrix on both supported Zig versions. Local Synapse starts in isolation. |
| M1 · Protocol | Start with borrowed UserId parsing, spec fixtures, invalid input and fuzzing. Extend to events and structured errors. |
| M2 · Transport · 0.1 | Discover a server and exercise bounded retries and cancellation. |
| M3 · Authentication | Authenticate, refresh and revoke a disposable session. |
| M4 · Sync · 0.2 | Apply initial and incremental batches including gaps and duplicates. |
| M5 · Storage | Migrate SQLite and recover the last committed checkpoint after interruption. |
| M6 · Messaging · 0.3 | Two users exchange messages. Offline replay produces one local echo. |
| M7 · Crypto · 0.4 | Verify devices, exchange encrypted messages, rotate keys and recover history. |
| M8 · Media | Stream, cancel and validate plain and encrypted transfers. |
| M9 · Relations | Reconcile replies, edits, redactions, reactions and threads. |
| M10 · Communities | Enforce Spaces, membership and moderation permissions. |
| M11 · Advanced | Exercise search, notification rules and call signaling. |
| M12 · Stability · 1.0 | Review public contracts, migrations, audit findings, performance and release evidence. |
