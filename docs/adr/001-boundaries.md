# 1. Keep the protocol and crypto backend separable

Accepted for design. The base package must serve bots and desktop clients without a GUI or Rust toolchain. Keep endpoint codecs in Zig and inject transport at the network boundary. Generate repetitive definitions only when deterministic generation saves substantial maintenance.

For E2EE, isolate Matrix SDK Crypto behind a narrow optional C ABI. An isolated Linux x86_64 probe called a Rust cdylib from Zig 0.17.1 and created an in-memory OlmMachine with matrix-sdk-crypto 0.20.0 and Rust 1.97.1. That crate requires Rust 1.96 or later. This probe is outside the package.

Before integration, verify ownership across the ABI, runtime shutdown, error mapping, persistent restart, device messages and cross-platform linking. Review independently. A build without crypto must reject encrypted sends. Zatrix releases must enable crypto.
