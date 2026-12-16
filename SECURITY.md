# Security

This project is pre-release. No version has received a security audit. Use synthetic data for testing.

Report vulnerabilities via [GitHub private reporting](https://github.com/akiidjk/matrix-sdk-zig/security/advisories/new) when enabled. If unavailable, request a private contact from the maintainer without disclosing details publicly. Include affected revision, impact and a minimal sanitized reproduction.

Coordinate disclosure with the maintainer. Prepare a private fix and regression test, review it independently, then publish an advisory and upgrade guidance.

Never record credentials, tokens, keys, message bodies, full payloads or unnecessary identifiers in diagnostics. Test redaction. No analytics, automatic crash uploads or silent plaintext credential fallback. Treat server content, media and local files as untrusted. Bound memory, time and input sizes. Never downgrade an encrypted send to plaintext.
