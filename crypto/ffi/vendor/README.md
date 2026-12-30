# Patched crates

`matrix-sdk-sqlite` is the crate [published as 0.20.0](https://crates.io/crates/matrix-sdk-sqlite/0.20.0) (SHA-256 `e81a34018055086a255e208ed861d0421ae9136685ecc1912fabcef33caaed4a`, from [matrix-rust-sdk](https://github.com/matrix-org/matrix-rust-sdk) at `bc1c5da3fbd63c4e9eaa8679bb60c36a8ec58c3b`, Apache-2.0, copyright The Matrix.org Foundation C.I.C.) with [this patch](matrix-sdk-sqlite.patch). [Cargo.toml](../Cargo.toml) puts it in place of the published crate.

`add_tracked_users` saves all users in one transaction. The published crate commits each user on its own, and each commit waits for the disk. The first sync of an account with 7,000 users in encrypted rooms took over a minute. Releases 0.20.1 and 0.21.0 have the same loop. `tracked_users_are_saved_together_or_not_at_all` in [lib.rs](../src/lib.rs) fails without the change.

The patch also silences the `dead_code` lint. Cargo hides the lints of a published crate but not of a local copy, and we build only the crypto store. The files of the other stores, which their features leave out of the build, are not copied.

Change nothing else here. To compare the copy with the published crate, run in this folder:

```sh
curl -fsSL https://static.crates.io/crates/matrix-sdk-sqlite/matrix-sdk-sqlite-0.20.0.crate | tar -xz -C /tmp
patch -d /tmp/matrix-sdk-sqlite-0.20.0 -p1 <matrix-sdk-sqlite.patch
diff -r /tmp/matrix-sdk-sqlite-0.20.0 matrix-sdk-sqlite # Only files that are not copied
```

When you update the crate while upstream still has the loop, replace the copy, apply the patch again and update this file.

When upstream has fixed it:

1. Set the fixed version in `Cargo.toml` and remove `[patch.crates-io]`.
2. Run `cargo update -p matrix-sdk-sqlite --precise <version>` in `crypto/ffi`.
3. Delete this folder and its two paths in `build.zig`.
4. Keep the test and check that it passes.
