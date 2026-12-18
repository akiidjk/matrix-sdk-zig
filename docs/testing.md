# Verification

Run `zig build check` for formatting and compilation, `zig build test` for offline tests, and `zig build ci` in Debug and with `-Doptimize=ReleaseSafe` for both. Run `zig build test-unit` for inline SDK tests. The full offline suite also checks the public module from a separate consumer. It covers identifier boundaries, malformed events, ownership, extension preservation, allocation failures, JSON encoding, deterministic loopback HTTP GET/POST behavior (connection reuse, borrowed POST bodies, JSON content types, validated custom headers and plaintext credential rejection, bounded fixed/chunked/gzip responses, non-2xx preservation, GET-only redirects without custom-header forwarding, no automatic POST retries or redirects, deadlines, cancellation and opt-in bounded GET retries with `Retry-After`/`retry_after_ms` precedence, jittered backoff, intermediate cleanup and non-retry enforcement), homeserver discovery (HTTPS well-known classification, base-path preservation, `/_matrix/client/versions` decoding, opt-in loopback HTTP validation, forwarded retries and no-plaintext-fallback verification), legacy login flow discovery (unauthenticated `GET /_matrix/client/v3/login`, base-path preservation, HTTPS default with explicit loopback opt-in, disabled redirects, known password/token/SSO metadata, unknown flows, Matrix HTTP error vs malformed/transport classification, deadlines, cancellation, retry forwarding, ownership and allocation failures), password and token login (`POST /_matrix/client/v3/login` validation before I/O, exact JSON bodies, response decoding, Matrix errors, no redirects or retries, deadlines, cancellation, redacted formatting, zeroed secret buffers and allocation failures), legacy SSO (redirect URL construction, `loginToken` extraction and an end-to-end loopback flow into token login), User-Interactive Authentication and legacy registration (401 challenge parsing, stage `auth` objects, `register/available`, user and guest `register`, a multi-stage flow over loopback, pre-I/O validation, secret wiping and allocation failures), the OAuth 2.0 API (metadata parsing and discovery including `404 M_UNRECOGNIZED` fallback, the RFC 7636 PKCE vector, authorization URL and callback checks, code exchange, refresh and revocation, secret wiping and allocation failures; run `zig build test-unit -Doptimize=ReleaseFast` to check wiping without Debug and ReleaseSafe poisoning of freed memory), session management, token refresh, `whoami` and `logout`/`logout/all` (`Session.init`/`fromLogin`/`refresh`, `POST /_matrix/client/v3/refresh`, `GET /_matrix/client/v3/account/whoami`, `POST /_matrix/client/v3/logout{,/all}`, exact-sized request and Bearer header zeroing, opt-in GET retries on `whoami`, no redirects or POST retries, redacted formatting, zeroed session and parser secrets, deadlines, cancellation and allocation failures), text messages (exact requests, refusal of encrypted or not joined rooms and invalid input before connecting, the encryption check with filtered, malformed or restored stores, no `PUT` after a failed check, a single attempt without redirects, failures, a shared deadline, cancellation and allocation failures), sync (batch parsing, malformed event isolation, endpoint behavior, atomic store application, gaps, duplicates and resuming after failure or cancellation), and loopback contract tests for the Synapse integration probe.

Run `zig build fuzz --fuzz=10000` for a bounded LLVM fuzz campaign on UserId. Add `-Dfuzz-filter="fuzz batch"` to target the sync batch parser; one bounded run mutates a single test. Plain `zig build test` exercises the seed corpus without mutation. The dedicated fuzz target selects LLVM because the native Debug backend produced an empty coverage table on Linux x86_64 with Zig 0.17.1.

Run `zig build test-sqlite` for the optional `matrix_sqlite` module. Builds of this repository include it by default, so the first one downloads the pinned SQLite source. Pass `-Dsqlite=false` to work without it, which also drops the Synapse probe and the sync example. One test repeatedly kills a process while it saves and checks that the database reopens at a complete batch. It does not simulate power loss. When updating the pin, compare the archive with the SHA3-256 published on sqlite.org, then take the package hash from the mismatch error of `zig build`. Avoid `zig fetch`: in Zig 0.17.1 it caches zip archives with an extra directory, which breaks later builds.

## Disposable homeserver

Run `zig build test-integration` on Linux with Docker Compose v2 or newer, sh and OpenSSL. The script starts digest-pinned PostgreSQL 18.6 and Synapse 1.167.0, provisions two disposable non-admin accounts, passes their random passwords to the probes on stdin (never argv, environment or logs) and removes its own project and volumes on exit. The Synapse healthcheck uses curl inside the container.

The [SDK probe](../tests/synapse.zig) uses one `HttpClient` and a shared 10-second deadline. It validates the explicit loopback URL through `/_matrix/client/versions`, requires `matrix.oauth.getAuthMetadata` to report `404 M_UNRECOGNIZED` (`oauthUnsupported`) before falling back to legacy auth, requires `m.login.password` from `matrix.auth.getLoginFlows` (other advertised types are tolerated), logs in as `alice` with `matrix.auth.login` (`refresh_token = true`) into a `matrix.auth.Session` and expects `@alice:matrix.test` with a refresh token, expects 403 `M_FORBIDDEN` for a wrong synthetic password, rotates tokens via `session.refresh`, verifies authenticated `session.whoami` (`@alice:matrix.test`, matching `device_id`, `is_guest == false`) using the rotated token, drives `matrix.SyncClient` through an initial sync, a new room, a gap (an invite and a kick of `bob` with a timeline limit of one) and leaving the room, saving each batch with `matrix_sqlite.Store` and reopening the database before the gap and at the end, revokes the session with `session.logout`, confirms post-logout `session.whoami` returns 401 `M_UNKNOWN_TOKEN`, calls `/_matrix/client/v3/account/whoami` without credentials and checks for HTTP 401 with `M_MISSING_TOKEN`, and finally requires `matrix.auth.register` to fail with 403 `M_FORBIDDEN` because registration is disabled.

The [messaging probe](../tests/synapse_messaging.zig) then logs in as both users. It checks that bob cannot send before joining, that alice's message reaches bob, that resending it with the same transaction ID after a token refresh returns the same event ID, that only alice's device sees the transaction ID, that bob's notice and emote, sent during his own long poll, reach alice, and that sending is refused once the room is encrypted, even if bob has not synced the event or his sync filter hides it.

For persistent local debugging, run these from the root in one shell, keeping the same private password for subsequent restarts.

```sh
export POSTGRES_PASSWORD="$(openssl rand -hex 32)"
docker compose -f infra/synapse/compose.yml -p matrix-local up -d --wait
docker compose -f infra/synapse/compose.yml -p matrix-local port synapse 8008
docker compose -f infra/synapse/compose.yml -p matrix-local down
```

Only loopback HTTP is published on a dynamic port. The database is private to Compose. Use synthetic data. Never use this configuration for deployment. Live tests involving accounts require a separately authorized TLS homeserver, isolated users, devices, private rooms, run IDs and cleanup. Do not send live credentials to fork builds. Destructive and load tests stay local to isolated environments.

## Public discovery

Run either command manually to print the discovered homeserver URL and advertised versions. These examples make unauthenticated HTTPS requests to `/.well-known/matrix/client` and `/_matrix/client/versions`. Keep public network requests out of the offline test and CI suites.

```sh
zig build example-discover -- matrix.org
zig build example-discover -- mozilla.org
```

On 2026-12-17, `matrix.org` delegated to `https://matrix-client.matrix.org`. The well-known request to `mozilla.org` returned a 301 redirect to `www.mozilla.org`, which delegated to `https://mozilla.modular.im`. The SDK follows up to five well-known redirects by default.

Both servers advertised 25 versions through `v1.17`. This check confirmed HTTPS discovery on both servers. Neither advertised the SDK target, `v1.19`. Public server responses can change.

## Adding coverage

Keep Zig unit tests beside their code. Add external contract, regression and integration tests as behaviors land. Include valid, malformed and unknown events, round trips, cancellation, allocation failures, timeouts, rate limits, interrupted commits and local echo ordering. Use deterministic clocks, deadlines and reproducible fuzz seeds. Promote minimized failures to regressions. Never retry a flaky test to mask failure. Document owner and exit criteria for quarantines.

Study [libQuotient](https://github.com/quotient-im/libQuotient/blob/0.9.6.1/quotest/quotest.cpp), [mtxclient](https://github.com/Nheko-Reborn/mtxclient/blob/v0.10.1/tests/events.cpp) and [mautrix-go](https://github.com/mautrix/go/blob/v0.33.0/client_retry_test.go) for those cases. Use [Complement](https://github.com/matrix-org/complement) for scenario research. Evaluate [Complement-Crypto](https://github.com/matrix-org/complement-crypto) at M7. Interoperability is incremental and optional. No federation suite.

As capabilities land, add live checks on trusted main, nightly and release runs. Add extended fuzzing, benchmarks and 24–72 hour soak runs periodically and before release. Track allocation counts, sync cost and memory growth. Target 95% lines for codecs and types, 90% for state, storage and overall, 85% for networking once tooling is validated. Require behavioral evidence independently of percentages.

## Planned build steps

Expose suites through Zig only when their first cases exist. Keep `test` offline. Add `test-regression`, `test-live`, `test-crypto`, `test-interop` and `bench` at the corresponding milestones. Require explicit configuration for live runs and fail clearly if it is missing.
