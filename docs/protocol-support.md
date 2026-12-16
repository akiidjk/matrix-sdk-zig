# Client-Server conformance

M1 targets Matrix v1.19. These are experimental codecs. The integration probe uses curl until the SDK has a transport.

| Scope | Implementation | Offline evidence | Local Synapse | Live |
| --- | --- | --- | --- | --- |
| [Users and servers](https://spec.matrix.org/v1.19/appendices/#user-identifiers) | Strict and historical user parsing, DNS, IPv4, bracketed IPv6 and optional port | [UserId](../src/UserId.zig), [ServerName](../src/ServerName.zig) | Inapplicable | Inapplicable |
| [Rooms, aliases and event IDs](https://spec.matrix.org/v1.19/appendices/#room-ids) | Borrowed identifiers including domainless forms | [Consumer tests](../tests/package.zig) | Inapplicable | Inapplicable |
| [Events](https://spec.matrix.org/v1.19/client-server-api/#events) | Generic envelope, optional sender and event ID, m.room.message body and msgtype, unknown content | [Mixed batch](../tests/fixtures/events.json) | Missing | Missing |
| [Standard errors](https://spec.matrix.org/v1.19/client-server-api/#standard-error-response) | HTTP status, errcode, error, optional retry_after_ms and raw metadata | [Consumer tests](../tests/package.zig) | [Missing token](../tests/synapse.zig) | Missing |
| Discovery, authentication and sync | Planned | Missing | Missing | Missing |

Server parsing requires nonempty DNS labels up to 63 bytes, ports that fit u16 and valid numeric IPv4 octets. Room and event IDs are opaque to clients. No room-version hash verification is performed. DeviceId wraps a nonempty UTF-8 string without NUL. The generic envelope does not enforce timeline-only fields, handle redacted message content or validate individual media subtypes.

Record failures, skipped checks and missing evidence separately. Interoperability is optional. Federation and Application Service APIs are out of scope.
