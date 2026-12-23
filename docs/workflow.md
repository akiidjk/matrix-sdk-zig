# Workflow

1. Read the issue and inspect the relevant code and tests. For Matrix behavior, check the [stable specification](https://spec.matrix.org/latest/client-server-api/), accepted decisions, conformance tests, upstream implementations and known issues in that order. Record the applicable version.
2. Reproduce the failure through a public boundary. Check the reason, implement, run targeted tests and simplify. Infrastructure, documentation and exploratory prototypes may use direct verification instead.
3. Run the required checks, inspect the diff for scope, compatibility, cleanup and disclosure risks, and update relevant contracts and feature status. Report actual results and blockers. A blocked required check leaves work incomplete. `main` requires the `CI passed` check. A pull request that changes only documentation skips the test jobs. Any other file runs all of them.

Agents may implement, test, fix related defects, refactor locally and update docs within scope. Reuse prior approvals. Seek approval for new dependencies, major architecture or public compatibility changes, license changes, destructive actions and publication. Split independent work by file ownership only when useful. Keep coordination proportional to the task.

When available, require an independent review for authentication, secrets, cryptography, FFI, migrations and complex ownership or concurrency. Escalate unresolved risks. Recommend review for important public APIs. Automated review cannot certify security.

To keep parallel worktree workflows fast without weakening verification:
- During intermediate implementation and fix passes in isolated worktrees, run Debug checks and targeted suites (`zig build test-unit`, `zig build test-crypto -Dcrypto=true`, etc.). Run `-Doptimize=ReleaseSafe` and Docker Synapse integration suites once on the integrated branch before opening a PR (and rely on CI for cross-OS matrix verification).
- Keep independent cross-reviews read-only and static against the diff and source unless an execution check is explicitly requested, avoiding cold Rust/LLVM rebuilds inside reviewer worktrees.
- When working across multiple local worktrees with `-Dcrypto=true`, set an absolute `CARGO_TARGET_DIR` environment variable so `crypto/build_ffi.zig` shares one Cargo build cache instead of rebuilding upstream Rust crates from scratch per worktree.

Record durable trade-offs in ADRs. Use dedicated dependency PRs. Verify source, license, transitive costs, pinned revisions and hashes, target support and removal strategy. CI should use immutable action revisions, least privilege and isolated credentials. Never expose live credentials to fork builds.

ReleaseSafe is the distribution default. Exercise Debug and ReleaseSafe on each PR, and periodically check the fast and small release modes. Use a dedicated update for any new compiler version. Keep experimental features labeled until contracts, examples, compatibility and server evidence support promotion.
