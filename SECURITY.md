# Security

Version 1.0 had two internal security reviews. No independent party has audited the SDK. The encryption itself comes from the Matrix Rust SDK. Take this into account before you trust it with sensitive conversations.

Security fixes go to the latest 1.x release only.

Report vulnerabilities via [GitHub private reporting](https://github.com/akiidjk/matrix-sdk-zig/security/advisories/new) instead of a public issue. Include affected revision, impact and a minimal sanitized reproduction.

Coordinate disclosure with the maintainer. Prepare a private fix and regression test, review it independently, then publish an advisory and upgrade guidance.

Never record credentials, tokens, keys, message bodies, full payloads or unnecessary identifiers in diagnostics. Test redaction. No analytics, automatic crash uploads or silent plaintext credential fallback. Treat server content, media and local files as untrusted. Bound memory, time and input sizes. Never downgrade an encrypted send to plaintext.

A homeserver decides what the SDK learns about a room. `SyncClient` never sends plaintext to a room whose `m.room.encryption` its store has seen, and `matrix_crypto.Client` never does to a room whose keys it holds, whatever the homeserver answers later. Neither can detect a homeserver that hides the encryption of a room from the start.

A homeserver can waste memory and time up to the limits. `max_body_bytes` bounds a response, and decoding it takes at most 144 MiB more. The crypto backend accepts at most 65,536 to-device events and 16 MiB of them per sync. A single hostile event of 8 MiB still takes it about 180 MiB and several seconds, during which other calls on the client wait. The backend aborts the process if an allocation fails. A lower `max_body_bytes` for sync lowers all of these. `SyncStore` keeps every room that the homeserver reports.

`matrix_sqlite` stores its database **unencrypted**, with the messages of unencrypted rooms and the text of unsent ones. On POSIX it limits the files to `0600` and refuses a symlink as the file itself. Put it in a directory that only the user can write to, on an encrypted filesystem if the device can be lost. Never store access tokens in it. Store decrypted E2EE content there only after an explicit decision about encryption at rest.

`MediaCache` stores cached entries **unencrypted** on disk. On POSIX it uses `0700` directory and `0600` file permissions, exclusive staging creates, and `O_NOFOLLOW` symlink refusal on the cache directory's final component and `<hex>.entry` files; ancestor parent symlinks remain the caller's responsibility. On Windows, files inherit directory ACLs. Open each cache directory with at most one `MediaCache` instance at a time (no cross-instance or cross-process locking). Do not store decrypted E2EE attachments in a plaintext cache without an explicit application-level encryption-at-rest decision; cache verified **ciphertext** under `MediaCache.Key.encrypted_blob` and decrypt on read (or store the cache on an encrypted filesystem).

`media.downloadEncrypted` streams unauthenticated plaintext to `staging_writer` until EOF SHA-256 verification completes; callers must discard staging output on any failure, especially `.failed.hash_mismatch`. Use `media.downloadEncryptedAlloc` for small blobs to verify ciphertext SHA-256 before decrypting. Authenticated media endpoints never follow redirects, preventing `Authorization` header disclosure. Never send plaintext `url` or `thumbnail_url` in encrypted rooms: `matrix_crypto.Client.sendEncryptedMedia` rejects them before locking or connecting, and `SyncClient.sendMedia` rejects encrypted media and encrypted thumbnails so keys are never leaked in plaintext rooms. Encrypted uploads always use `application/octet-stream` with no `filename`.
