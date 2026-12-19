# matrix-sdk-zig

A general-purpose Zig SDK for the [Matrix Client-Server API](https://spec.matrix.org/latest/client-server-api/). Apache-2.0.

**M6 · Messaging in progress.** Parse identifiers, inspect events, decode Matrix errors, make bounded HTTP GET/POST/PUT requests with `HttpClient` (including validated custom headers and opt-in `RetryPolicy` for GET), and discover or validate Matrix homeservers with `discovery`. Log in with `auth` or `oauth` and follow an account with `SyncClient`. Save and resume that account with the optional `matrix_sqlite` module. Send unencrypted text messages with `SyncClient.sendText`. The outbox and encryption are planned. [Zatrix](https://github.com/akiidjk/zatrix) will be its first desktop consumer.

## Build

Use Zig 0.17.1 or the supported minimum 0.17.0. Offline checks use loopback sockets and require no external server, Rust toolchain or credentials.

```sh
zig build test
zig build ci
zig build ci -Doptimize=ReleaseSafe
zig build test-integration  # optional locally on Linux, needs Docker Compose, sh and OpenSSL
```

The package is named `matrix_sdk`. In a consumer's build function, given a dependency of that name and a root module called `app`, expose the public module with

```zig
const sdk = b.dependency("matrix_sdk", .{ .target = target, .optimize = optimize });
app.addImport("matrix", sdk.module("matrix"));
```

## Examples

Compile all examples or run them individually:

```sh
zig build examples
zig build example-event
zig build example-discover -- matrix.org
zig build example-sync -- https://matrix.example.org @alice:example.org sync.db < access-token-file
```

- [examples/event.zig](examples/event.zig) runs completely offline on synthetic JSON to show `parseJson` ownership, typed `Event` handling and malformed item isolation without printing message bodies.
- [examples/discover.zig](examples/discover.zig) accepts a Matrix server name (for example `matrix.org`), runs HTTPS homeserver discovery with a finite deadline, and prints the normalized homeserver URL and sanitized versions. Pass only the server name. Avoid entering a full Matrix user ID because `zig build` can repeat the command and its arguments on failure.
- [examples/sync.zig](examples/sync.zig) follows an account, saves it to a SQLite database and prints event counts. It reads the access token from stdin. Run it again with the same database to resume.

## Sync

```zig
var client = matrix.SyncClient.init(allocator, &http, &session);
defer client.deinit();
while (running) {
    var outcome = try client.next(.{});
    defer outcome.deinit(allocator);
    switch (outcome) {
        .updated => |update| for (update.changes.rooms) |room| {
            // room.timeline holds new events. client.store.room(room.room_id) holds current state.
        },
        .failed => {}, // Check the reason and wait before the next call.
    }
}
```

Handle `update.response.batch().to_device` before calling `next` again, because the next request makes the server delete those messages. State is kept in memory, so without storage a restart begins with a new initial sync.

## Storage

The optional `matrix_sqlite` module saves each batch to a SQLite database. Enable it in your `build.zig`. Without the option your build neither downloads nor compiles SQLite.

```zig
const sdk = b.dependency("matrix_sdk", .{ .target = target, .optimize = optimize, .sqlite = true });
exe.root_module.addImport("matrix", sdk.module("matrix"));
exe.root_module.addImport("matrix_sqlite", sdk.module("matrix_sqlite"));
```

```zig
var db = try Store.open(io, allocator, path, .{ .user_id = user_id, .device_id = device_id });
defer db.close();
client.store = try db.load(allocator); // Right after SyncClient.init.

// For every updated outcome, before the next call:
try db.save(allocator, update.changes);
```

`save` is one transaction, so an interrupted process resumes from the last saved batch. If it fails, retry it or stop, but do not call `next`. Saved to-device messages stay in `db.toDevice` until `db.deleteToDevice`. Read history with `db.timeline`.

`db.gaps` lists ranges that sync skipped. Fetch each one backward and save it, until `fillGap` reports `closed`:

```zig
var outcome = try matrix.messages.get(&http, allocator, session, .{
    .room_id = room_id,
    .from = gap.to orelse return, // The server gave no token, so this gap cannot be fetched.
    .to = gap.from,
    .dir = .backward,
}, .{});
defer outcome.deinit(allocator);
if (outcome == .received) _ = try db.fillGap(allocator, room_id, gap, outcome.received.page().*);
```

The database contains message bodies and is **not encrypted**. New files are readable only by their owner on Linux and macOS. It never contains access tokens. See [ADR 2](docs/adr/002-storage.md).

## Rooms

`matrix.rooms` creates, joins and leaves rooms, invites users, and sends typing notifications, receipts and read markers. Each call makes one attempt.

```zig
var created = try matrix.rooms.create(&http, allocator, session, .{ .name = "Plans", .invite = &.{"@bob:example.org"} }, .{});
defer created.deinit(allocator);
```

## Send text

```zig
const transaction_id = matrix.send.newTransactionId(io);
var outcome = try client.sendText(allocator, .{ // A SyncClient.
    .room_id = room_id,
    .transaction_id = &transaction_id,
    .body = "Hello",
}, .{});
defer outcome.deinit(allocator);
switch (outcome) {
    .sent => |sent| std.log.info("sent {s}", .{sent.event_id}),
    .failed => |reason| std.log.err("not confirmed: {t}", .{reason}),
}
```

Rooms that `client.store` lists as encrypted or not joined are refused before any request. For other rooms each call first asks the server whether the room is encrypted, and sends nothing if the answer is yes or unclear (`encryption_check`). A room that becomes encrypted between that answer and the send still receives plaintext. `timeout` covers both requests, 30 seconds by default.

After a timeout or connection failure of the send itself (`transport`) the message may have been sent. Repeat the call with the same transaction ID and content, and the server returns the original event ID. How long it remembers transaction IDs depends on the server.

You may call `sendText` from another thread while `next` runs, with a thread-safe allocator. Do not call `Session.refresh` during either, and read `client.store` only when `next` is not running.

## HTTP retries

GET requests make one attempt unless you enable retries. Pass `.retry = matrix.RetryPolicy.default` to allow up to three additional attempts per GET, including during discovery.

```zig
var client = matrix.HttpClient.init(allocator, io);
defer client.deinit();
var response = try client.get(allocator, url, .{ .retry = matrix.RetryPolicy.default });
defer response.deinit(allocator);
```

All attempts and waits share the request deadline. A server delay above the policy cap returns the original response. A wait that cannot fit within the remaining time returns `error.Timeout`.

## Protocol

```zig
const matrix = @import("matrix");

const user = try matrix.UserId.parse("@alice:example.org");
const server = user.server.bytes;
```

All identifiers borrow the original bytes. Use `UserId.parse` for newly issued identifiers and `UserId.parseHistorical` when reading existing users. Both preserve case. Identifiers serialize as JSON strings.

```zig
const doc = try matrix.parseJson(allocator, input);
defer doc.deinit();
const event = try matrix.Event.fromValue(doc.value);
```

The document owns the data. Keep it alive while using events and errors. For an array, decode each item independently. Unknown event types retain their JSON fields. For error responses use `matrix.MatrixError.fromValue(status, doc.value)`. Bound the input size before decoding. The decoder rejects duplicate keys and nesting above 128 containers and preserves numeric tokens in `std.json.Value.number_string`.

[Architecture](ARCHITECTURE.md) · [Roadmap](docs/roadmap.md) · [Features](docs/features.md) · [Protocol coverage](docs/protocol-support.md) · [Tests](docs/testing.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [License](LICENSE)
