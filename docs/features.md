# Feature status

The offline protocol layer, raw HTTP GET/POST transport, homeserver discovery, legacy login flow discovery, password/token login, `whoami`, `logout` and `Session` handles are experimental. Use [milestones](roadmap.md) for priorities and [protocol coverage](protocol-support.md) for endpoint evidence. Zatrix tracks its own UI.

| Capability | SDK | Evidence or limitation |
| --- | --- | --- |
| Module import and version | Experimental | Offline consumer test |
| Identifiers, event envelopes and Matrix errors | Experimental | Offline fixtures and a local Synapse 401 `M_MISSING_TOKEN` probe |
| Raw HTTP | Experimental | Loopback tests cover GET/POST reuse, borrowed POST bodies, JSON content types, validated custom headers and `Authorization` plaintext guards, response limits, redirects (GET only, no custom-header forwarding), deadlines, cancellation and opt-in bounded GET retries. The local Synapse probe reuses one client for all eight requests. Timed requests require concurrent `std.Io`. IPv6 literals are unsupported. |
| Homeserver discovery | Experimental | Offline tests cover Matrix v1.19 discovery outcomes, base paths and retry forwarding. Local Synapse covers explicit loopback HTTP validation. [Manual HTTPS checks](testing.md#public-discovery) covered direct and redirected well-known requests. Identity servers are out of scope. |
| Legacy login flow discovery | Experimental | Offline parser and loopback tests cover unauthenticated `GET /_matrix/client/v3/login`, base-path preservation, HTTPS default with explicit loopback opt-in, disabled redirects, known password/token/SSO metadata, unknown flow preservation, Matrix HTTP errors vs malformed and transport failures, retry forwarding and allocation failures. Local Synapse advertises `m.login.password`. |
| Password and token login | Experimental | Offline tests cover `POST /_matrix/client/v3/login` request validation before I/O, `m.id.user`/`m.id.thirdparty`/`m.id.phone` identifiers, exact JSON bodies, response decoding (`refresh_token`, `expires_in_ms`, advisory `well_known`), Matrix errors, no redirects or retries, deadlines, cancellation, redacted formatting, zeroed secret buffers and allocation failures. Local Synapse accepts a disposable password and rejects a wrong one with 403 `M_FORBIDDEN`. Token login is offline-only. |
| Session, whoami and logout | Experimental | Offline tests cover `Session` creation/restoration, normalized base URLs, `GET /_matrix/client/v3/account/whoami` (Bearer auth, optional `device_id` and `is_guest`, opt-in retries, no redirects), `POST /_matrix/client/v3/logout` and `/logout/all` (`{}` JSON body, no redirects or retries, `404 M_UNRECOGNIZED`), Matrix errors, deadlines, cancellation, redacted formatting, zeroed token/header buffers and allocation failures. Local Synapse verifies authenticated `whoami`, `logout` and post-logout `401 M_UNKNOWN_TOKEN`. `logout/all` is offline-only. |
| Refresh, OAuth, SSO, stateful account clients, sync, local history and outbox | Planned | M3–M6 |
| Encryption and media | Planned | M7–M8, crypto ABI proof only |
| Relations, communities, search, push and calls | Planned | M9–M11 |

Experimental contracts can change. Preview denotes usable behavior with listed gaps. Stable requires documented, tested contracts and live verification where applicable. Deprecated features need migration guidance.
