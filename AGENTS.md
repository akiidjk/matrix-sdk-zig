# Working agreement

Read [architecture](ARCHITECTURE.md) and the [roadmap](docs/roadmap.md) for the affected area. Follow [Zig conventions](docs/zig-style.md), [testing](docs/testing.md) and the [workflow](docs/workflow.md). Use English for project artifacts.

- Work on one observable behavior at a time. Verify uncertain APIs against the installed Zig standard library. Check Matrix requirements against the stable specification and relevant upstream tests.
- Write a failing behavioral test first, implement the smallest fix, then simplify. Preserve unrelated work. Never weaken a test to get green results.
- Run `zig build ci` and relevant additional suites. Inspect the final diff. Report changed behavior, evidence and unverified items briefly. Skipped checks never count as passes.
- Keep comments for non-obvious contracts or rationale. Avoid speculative abstractions, filler documentation and session diaries.
- Keep secrets, message bodies and real account data out of source, logs and fixtures. Follow [security policy](SECURITY.md).
- Work on a short-lived branch. Local commits are fine. Push or open a PR only when authorized by the task. Merge and release require human approval.
