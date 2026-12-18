# SDK architecture

M1 provides offline protocol types. M2 adds the reusable HTTP GET transport (`HttpClient`), opt-in bounded retry policy (`RetryPolicy`) and homeserver discovery (`discovery`). M3 adds HTTP POST, validated custom headers, legacy login flow discovery, password/token login submission, legacy registration and username availability (`auth`), a reusable User-Interactive Authentication codec (`uia`), token refresh, authenticated `whoami`, `logout`/`logout/all`, validated `Session` handles and legacy SSO redirect helpers (`auth`), plus the native OAuth 2.0 protocol steps (`oauth`: server metadata discovery, PKCE, authorization URL and callback, code exchange, refresh and revocation). UIA is a pure codec: the caller picks a flow, completes its stages and repeats the request. The SDK does not drive the loop or render fallback pages. The SDK does not run a user agent or a redirect listener, does not register OAuth clients and does not yet bind OAuth tokens to a `Session`. M4 adds `/sync`: a batch codec and endpoint (`sync`), an in-memory account state (`SyncStore`) and a caller-driven step that joins them (`SyncClient`). Persistence, message sending and gap filling remain planned. See [principles](docs/philosophy.md) and [ADR 1](docs/adr/001-boundaries.md).

## Public layers

- Protocol owns typed identifiers, event envelopes, tagged content and endpoint codecs. Decode content lazily when useful. Preserve valid unknown extensions, isolate malformed input, and keep borrowed bytes alive. No network or storage.
- Raw client adds discovery, authentication and HTTP. Use caller-supplied std.Io and a reusable std.http.Client with a thread-safe allocator. Preserve HTTP status, Matrix errcode and relevant metadata separately from local errors. Discover supported login flows, including OAuth, SSO, legacy login and existing tokens.
- Client owns one account and device session. Serialize state mutations and run independent work concurrently. Expose bounded, cancellable updates and coherent snapshots for lagging consumers. Never call subscribers under internal locks. Distinguish SDK support, build options, server capabilities, permissions and experiments.

## Recovery

`SyncClient.next` requests and applies one batch. The application owns the loop, so there are no SDK threads, callbacks or queues. Events stay undecoded JSON until read, so one hostile event cannot block the account. `SyncStore.apply` stages every allocation before changing visible state and refuses a batch that does not follow its checkpoint. It requests `state_after` and falls back to `state` plus timeline state. Until M5 the store keeps no timeline and reports gaps without recording them.

Start with stable /sync. Validate each batch, process device messages, persist events, room state, account data and next_batch in one transaction, then publish. Record gaps from limited timelines. Reopening after failure must expose a coherent checkpoint. Prove replay across the separate crypto store before enabling encrypted sessions.

The timeline reconciles local echoes with remote events, applies relations and redactions, and tracks receipts. Persist the outbox per device. Reuse a transaction ID only for the same operation. Respect Retry-After, jitter and deadlines. Retry only when both the operation and its body are safe to repeat. Cancellation interrupts backoff.

Use in-memory storage for transient clients and SQLite for persistent accounts. Version migrations, test interrupted writes and refuse incompatible downgrades. Never reset keys implicitly. Let the caller supply a secret store. Decide local history, search index and attachment protection before storing decrypted data. Stream authenticated media with progress, cancellation, integrity checks and bounded eviction.
