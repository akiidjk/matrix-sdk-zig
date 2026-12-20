# Security

This project is pre-release. No version has received a security audit. Use synthetic data for testing.

Report vulnerabilities via [GitHub private reporting](https://github.com/akiidjk/matrix-sdk-zig/security/advisories/new) when enabled. If unavailable, request a private contact from the maintainer without disclosing details publicly. Include affected revision, impact and a minimal sanitized reproduction.

Coordinate disclosure with the maintainer. Prepare a private fix and regression test, review it independently, then publish an advisory and upgrade guidance.

Never record credentials, tokens, keys, message bodies, full payloads or unnecessary identifiers in diagnostics. Test redaction. No analytics, automatic crash uploads or silent plaintext credential fallback. Treat server content, media and local files as untrusted. Bound memory, time and input sizes. Never downgrade an encrypted send to plaintext.

`MediaCache` stores cached entries **unencrypted** on disk. On POSIX it uses `0700` directory and `0600` file permissions, exclusive staging creates, and `O_NOFOLLOW` symlink refusal on the cache directory's final component and `<hex>.entry` files; ancestor parent symlinks remain the caller's responsibility. On Windows, files inherit directory ACLs. Open each cache directory with at most one `MediaCache` instance at a time (no cross-instance or cross-process locking). Do not store decrypted E2EE attachments in a plaintext cache without an explicit application-level encryption-at-rest decision; cache verified **ciphertext** under `MediaCache.Key.encrypted_blob` and decrypt on read (or store the cache on an encrypted filesystem).

`media.downloadEncrypted` streams unauthenticated plaintext to `staging_writer` until EOF SHA-256 verification completes; callers must discard staging output on any failure, especially `.failed.hash_mismatch`. Use `media.downloadEncryptedAlloc` for small blobs to verify ciphertext SHA-256 before decrypting. Authenticated media endpoints never follow redirects, preventing `Authorization` header disclosure. Never send plaintext `url` or `thumbnail_url` in encrypted rooms: `matrix_crypto.Client.sendEncryptedMedia` rejects them before locking or connecting, and `SyncClient.sendMedia` rejects encrypted media and encrypted thumbnails so keys are never leaked in plaintext rooms. Encrypted uploads always use `application/octet-stream` with no `filename`.
