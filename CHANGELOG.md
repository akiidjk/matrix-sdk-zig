# Changelog

## Unreleased

- Add `matrix.send.sendText` and `Session.sendText` for unencrypted `m.text`, `m.notice` and `m.emote` messages with reusable transaction IDs. They refuse encrypted rooms and rooms whose state is unknown before any network request.
- Add `SyncStore.encryption` and `HttpClient.put`.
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
