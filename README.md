# matrix-sdk-zig

A general-purpose Zig SDK for the [Matrix Client-Server API](https://spec.matrix.org/latest/client-server-api/). Apache-2.0.

**M0 · Foundations.** The package exports its semantic version. Discovery, login, messaging and encryption are planned. [Zatrix](https://github.com/akiidjk/zatrix) will be its first desktop consumer.

## Build

Use Zig 0.17.1 or the supported minimum 0.17.0. Offline checks require no server, Rust toolchain or credentials.

```sh
zig build test
zig build ci
zig build ci -Doptimize=ReleaseSafe
zig build test-integration  # optional locally, needs Docker Compose and host tools
```

The package is named `matrix_sdk`. In a consumer's build function, given a dependency of that name and a root module called `app`, expose the public module with

```zig
const sdk = b.dependency("matrix_sdk", .{ .target = target, .optimize = optimize });
app.addImport("matrix", sdk.module("matrix"));
```

Use `@import("matrix").version` in the consumer.

[Architecture](ARCHITECTURE.md) · [Roadmap](docs/roadmap.md) · [Features](docs/features.md) · [Protocol coverage](docs/protocol-support.md) · [Tests](docs/testing.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [License](LICENSE)
