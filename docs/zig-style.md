# Zig conventions

Target Zig 0.17.0 and verify on 0.17.1. Upgrade the toolchain separately. Follow zig fmt and the standard library. Use TitleCase for types, type factories and errors, camelCase for functions, snake_case for values, namespaces, enum tags and directories. Use HttpClient and RoomId. Name files with fields after the type and bind the concrete name to @This(). Keep small related types together.

Prefer const, slices, tagged unions and concrete functions. Make dependencies explicit. Use comptime when it removes real duplication without obscuring diagnostics. Avoid global state and generic helper buckets.

Accept allocators and std.Io from the caller where needed. Pair init/deinit and create/destroy. Use defer and errdefer, scoped arenas and streaming for large inputs. Document borrowed lifetimes, transfers and invalidation. Use clone for independent copies and Alloc when a returned allocation needs clarification.

Use explicit public error sets, inferred internal errors and typed diagnostics. Propagate allocation failure. Reserve assertions and unreachable for proven internal invariants. Never silence recoverable failures. Use scoped logs with sanitized fields.

Document only what callers cannot infer, especially cancellation, failure, thread safety and ownership. Explain a surprising constraint once. Omit narration, banners and redundant docstrings.

Decode known Matrix response shapes into typed structs. Keep dynamic JSON for unknown content and raw extensions that callers need to retain. Check token types where Zig accepts more representations than the protocol allows.
