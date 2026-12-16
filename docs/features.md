# Feature status

The offline protocol layer and raw HTTP GET transport are experimental. Use [milestones](roadmap.md) for priorities and [protocol coverage](protocol-support.md) for endpoint evidence. Zatrix tracks its own UI.

| Capability | SDK | Evidence or limitation |
| --- | --- | --- |
| Module import and version | Experimental | Offline consumer test |
| Identifiers, event envelopes and Matrix errors | Experimental | Offline fixtures and a Synapse error response |
| Raw HTTP | Experimental | Loopback tests cover reuse, response limits, redirects and deadlines. Timed requests require concurrent `std.Io`. IPv6 literals are unsupported. |
| Account sessions, sync, local history and outbox | Planned | M3–M6 |
| Encryption and media | Planned | M7–M8, crypto ABI proof only |
| Relations, communities, search, push and calls | Planned | M9–M11 |

Experimental contracts can change. Preview denotes usable behavior with listed gaps. Stable requires documented, tested contracts and live verification where applicable. Deprecated features need migration guidance.
