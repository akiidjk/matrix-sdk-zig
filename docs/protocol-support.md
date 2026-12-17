# Client-Server conformance

M1–M3 target Matrix v1.19. The local Synapse probe uses the SDK over loopback HTTP.

| Scope | Implementation | Offline evidence | Local Synapse | Live |
| --- | --- | --- | --- | --- |
| [Users and servers](https://spec.matrix.org/v1.19/appendices/#user-identifiers) | Strict and historical user parsing, DNS, IPv4, bracketed IPv6 and optional port | [UserId](../src/UserId.zig), [ServerName](../src/ServerName.zig) | Inapplicable | Inapplicable |
| [Rooms, aliases and event IDs](https://spec.matrix.org/v1.19/appendices/#room-ids) | Borrowed identifiers including domainless forms | [Consumer tests](../tests/package.zig) | Inapplicable | Inapplicable |
| [Events](https://spec.matrix.org/v1.19/client-server-api/#events) | Generic envelope, optional sender and event ID, m.room.message body and msgtype, unknown content | [Mixed batch](../tests/fixtures/events.json) | Missing | Missing |
| [Standard errors](https://spec.matrix.org/v1.19/client-server-api/#standard-error-response) | HTTP status, errcode, error, optional retry_after_ms, raw metadata and `Retry-After` precedence over `retry_after_ms` in `RetryPolicy` | [Consumer tests](../tests/package.zig), [Retry tests](../tests/retry.zig) | [Missing token (401)](../tests/synapse.zig) | Missing |
| [Homeserver discovery](https://spec.matrix.org/v1.19/client-server-api/#server-discovery) | HTTPS well-known lookup, `IGNORE`/`FAIL_PROMPT`/`FAIL_ERROR`, `base_url` validation preserving base path, `GET /_matrix/client/versions` and opt-in loopback HTTP validation | [discovery](../src/discovery.zig), [Discovery tests](../tests/discovery.zig) | [Explicit loopback /versions](../tests/synapse.zig) (no well-known HTTPS) | [Manual HTTPS discovery](testing.md#public-discovery) on `matrix.org` and `mozilla.org`. Neither advertised `v1.19`. |
| [Login flow discovery](https://spec.matrix.org/v1.19/client-server-api/#get_matrixclientv3login) | Unauthenticated `GET /_matrix/client/v3/login`, base-path preservation, HTTPS default with opt-in loopback HTTP, no redirects, `m.login.password`, `m.login.token` (`get_login_token`), `m.login.sso` (`identity_providers`, `oauth_aware_preferred`), unknown flows and Matrix HTTP errors including `404 M_UNRECOGNIZED` | [auth](../src/auth.zig), [Auth tests](../tests/auth.zig) | [Explicit loopback `m.login.password`](../tests/synapse.zig) | Missing |
| Login submission, sessions and sync | Planned | Missing | Missing | Missing |

Server parsing requires nonempty DNS labels up to 63 bytes, ports that fit u16 and valid numeric IPv4 octets. Room and event IDs are opaque to clients. No room-version hash verification is performed. DeviceId wraps a nonempty UTF-8 string without NUL. The generic envelope does not enforce timeline-only fields, handle redacted message content or validate individual media subtypes. Homeserver discovery covers `m.homeserver` only (ignoring `m.identity_server` and unknown fields), requires HTTPS for well-known lookups and discovered base URLs, and inherits `HttpClient`'s lack of IPv6 literal support. Login flow discovery covers unauthenticated legacy `GET /_matrix/client/v3/login` only, with no login submission, credentials or OAuth support.

Record failures, skipped checks and missing evidence separately. Interoperability is optional. Federation and Application Service APIs are out of scope.
