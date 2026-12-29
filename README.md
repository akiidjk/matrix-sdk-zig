<div align="center">

<img src="docs/logo.svg" alt="" width="220">

<h1>Matrix Zig SDK</h1>

<em>Build Matrix clients in Zig, from small bots to full desktop apps.</em>

<p>
  <a href="https://github.com/akiidjk/matrix-sdk-zig/releases"><img alt="Release" src="https://img.shields.io/github/v/release/akiidjk/matrix-sdk-zig?style=flat-square&labelColor=1C1C1F&color=F7A41D&logo=github&logoColor=white"></a>
  <a href="https://github.com/akiidjk/matrix-sdk-zig/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/akiidjk/matrix-sdk-zig/ci.yml?branch=main&label=CI&style=flat-square&labelColor=1C1C1F&color=F7A41D&logo=githubactions&logoColor=white"></a>
  <a href="https://ziglang.org/download/"><img alt="Zig 0.17" src="https://img.shields.io/badge/Zig-0.17-F7A41D?style=flat-square&labelColor=1C1C1F&color=F7A41D&logo=zig&logoColor=F7A41D"></a>
  <a href="https://spec.matrix.org/v1.19/"><img alt="Matrix v1.19" src="https://img.shields.io/badge/Matrix-v1.19-F7A41D?style=flat-square&labelColor=1C1C1F&color=F7A41D&logo=matrix&logoColor=white"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/License-Apache--2.0-F7A41D?style=flat-square&labelColor=1C1C1F&color=F7A41D"></a>
</p>

[Quick start](#quick-start) · [Bots](docs/bots.md) · [Guide](docs/guide.md) · [Features](docs/features.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

</div>

---

## Why this SDK

- **Pay for what you use.** The core is pure Zig. SQLite and encryption are opt-in, and nothing of them is downloaded or compiled until you enable them.
- **End-to-end encryption.** Built on the [Matrix Rust SDK](https://github.com/matrix-org/matrix-rust-sdk). An encrypted send never falls back to plaintext.
- **Built for bad days.** Timeouts, cancellation and size limits are part of every request. Saved sync batches survive crashes and power loss.
- **Explicit by design.** You pass the allocator and the `std.Io`. Failures are typed values that you can `switch` over.

## Modules

| Module | What it does | Enable with |
| --- | --- | --- |
| `matrix` | Login, sync, rooms, messages, media, threads, Spaces, search, push rules, call signaling | Always on |
| `matrix_bot` | Bots with typed commands, permissions, rooms, polls, schedules and stored data. [Experimental](docs/bots.md), newer than v1.4.0 | Import it. Restarts need `matrix_sqlite`, encrypted rooms also `matrix_crypto` |
| `matrix_sqlite` | Saves an account and its outbox, and resumes them after a restart | `.sqlite = true` |
| `matrix_crypto` | End-to-end encryption, device verification, key backup | `.crypto = true` and [rustup](https://rustup.rs) |

## Quick start

Add the SDK to a project that uses Zig 0.17:

```sh
zig fetch --save https://github.com/akiidjk/matrix-sdk-zig/archive/refs/tags/v1.4.0.tar.gz
```

Import it in `build.zig`:

```zig
const sdk = b.dependency("matrix_sdk", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("matrix", sdk.module("matrix"));
```

Then follow an account and count its new events:

```zig
const std = @import("std");
const matrix = @import("matrix");

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;

    var http = matrix.HttpClient.init(gpa, init.io);
    defer http.deinit();

    var session = try matrix.auth.Session.init(gpa, .{
        .base_url = "https://matrix.example.org",
        .user_id = "@alice:example.org",
        .access_token = init.environ_map.get("MATRIX_TOKEN") orelse return error.MissingToken,
    });
    defer session.deinit(gpa);

    var client = matrix.SyncClient.init(gpa, &http, &session);
    defer client.deinit();

    while (true) {
        var outcome = try client.next(.{});
        defer outcome.deinit(gpa);
        switch (outcome) {
            .updated => |update| for (update.changes.rooms) |room| {
                std.log.info("{s}: {d} new events", .{ room.room_id, room.timeline.len });
            },
            .failed => |reason| {
                std.log.err("sync failed: {t}", .{reason});
                return error.SyncFailed;
            },
        }
    }
}
```

To write a bot, follow [Build a bot](docs/bots.md) from an empty directory to the first command. It also compares Discord with Matrix.

The [guide](docs/guide.md) continues with storage, sending, encryption and media. The [examples](examples) are complete programs, and [Zatrix](https://github.com/akiidjk/zatrix) is a desktop client built on the SDK.

## Status

The public API is stable and follows [SemVer](docs/features.md#compatibility), except for the Experimental `matrix_bot`. [Feature status](docs/features.md) lists what is tested and what is missing.

> [!IMPORTANT]
> No independent party has [audited the security](SECURITY.md) of the SDK. The `matrix_sqlite` database holds message bodies and is **not encrypted**.

## Development

```sh
zig build test              # Offline: no server, Rust or credentials
zig build ci                # What every change must pass
zig build test-integration  # Real Synapse, needs Docker Compose and OpenSSL
```

Read [Contributing](CONTRIBUTING.md) first. [Architecture](ARCHITECTURE.md), [protocol coverage](docs/protocol-support.md), [tests](docs/testing.md) and the [roadmap](docs/roadmap.md) go deeper.

## License

[Apache-2.0](LICENSE)
