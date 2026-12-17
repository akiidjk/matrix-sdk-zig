# Feature status

The offline protocol layer, raw HTTP GET/POST transport and homeserver discovery are experimental. Use [milestones](roadmap.md) for priorities and [protocol coverage](protocol-support.md) for endpoint evidence. Zatrix tracks its own UI.

| Capability | SDK | Evidence or limitation |
| --- | --- | --- |
| Module import and version | Experimental | Offline consumer test |
| Identifiers, event envelopes and Matrix errors | Experimental | Offline fixtures and a local Synapse 401 `M_MISSING_TOKEN` probe |
| Raw HTTP | Experimental | Loopback tests cover GET/POST reuse, borrowed POST bodies, JSON content types, validated custom headers and `Authorization` plaintext guards, response limits, redirects (GET only, no custom-header forwarding), deadlines, cancellation and opt-in bounded GET retries. The local Synapse probe reuses one client for both requests. Timed requests require concurrent `std.Io`. IPv6 literals are unsupported. |
| Homeserver discovery | Experimental | Offline tests cover Matrix v1.19 discovery outcomes, base paths and retry forwarding. Local Synapse covers explicit loopback HTTP validation. [Manual HTTPS checks](testing.md#public-discovery) covered direct and redirected well-known requests. Identity servers are out of scope. |
| Account sessions, sync, local history and outbox | Planned | M3–M6 |
| Encryption and media | Planned | M7–M8, crypto ABI proof only |
| Relations, communities, search, push and calls | Planned | M9–M11 |

Experimental contracts can change. Preview denotes usable behavior with listed gaps. Stable requires documented, tested contracts and live verification where applicable. Deprecated features need migration guidance.
