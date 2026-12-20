//! Safe two-store sync and crash-recovery ordering across the SDK store and `matrix_crypto.Client`.
//!
//! Enforces:
//!   1. `Client.processSyncChanges` — persists incoming Olm/Megolm to-device room keys and
//!      device-list changes into the crypto store first.
//!   2. Caller commit (for example `matrix_sqlite.Store.save`) — atomically persists timeline,
//!      room state, outbox echo reconciliation, and the `next_batch` checkpoint.
//!   3. Optional `Client.flushOutgoingRequests` — dispatches outgoing crypto requests (OTK
//!      uploads, key queries for changed users, etc.).
//!
//! Crash and failure safety:
//! - Room keys: a crash or commit failure between steps 1 and 2 leaves the SDK checkpoint at the
//!   previous `since` token while the crypto store already persisted the batch's Megolm room keys.
//!   On restart, replaying the exact same `/sync` batch into both reopened SQLite stores is safe
//!   for room keys: the crypto store reports duplicate Olm to-device events as `unable_to_decrypt`
//!   without corrupting stored Megolm sessions, and step 2 commits timeline rows, reconciles
//!   outbox echoes, and advances `next_batch` once.
//! - Other Olm to-device events (verification, secret gossip, custom payloads): Olm cannot decrypt
//!   the same ciphertext twice, so replaying the batch after step 1 yields `unable_to_decrypt`.
//!   To avoid losing those payloads on a recoverable commit failure (such as a busy SQLite DB),
//!   `processAndCommit` returns `.commit_failed` with the already-decrypted `processed_to_device`
//!   JSON intact, and also accepts a 4-argument `commitFn(ctx, allocator, changes, processed)` so
//!   callers can persist decrypted to-device events inside the same transaction.
//! - Never commit the SDK checkpoint before step 1: advancing `since` causes the server to delete
//!   to-device room keys, risking permanent undecryptable messages if step 1 never ran.
//! - Once step 2 commits, step 3 never turns the call into an error: both `.failed` outcomes and
//!   Zig errors from `flushOutgoingRequests` are returned inside `CommitResult.flush`, preserving
//!   `processed_to_device` and letting the caller retry `flushOutgoingRequests` later.
const std = @import("std");
const matrix = @import("matrix");
const Client = @import("Client.zig");

pub const FlushTarget = struct {
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    options: Client.RequestOptions = .{},
};

pub const FlushResult = union(enum) {
    /// No `FlushTarget` was supplied.
    skipped,
    /// Post-commit `Client.flushOutgoingRequests` returned a `Client.FlushOutcome` (`.flushed`
    /// or `.failed`, e.g. HTTP 401 `M_UNKNOWN_TOKEN` or 503).
    outcome: Client.FlushOutcome,
    /// Post-commit `Client.flushOutgoingRequests` returned a Zig error (such as `error.Canceled`,
    /// `error.OutOfMemory`, `error.InvalidJson`, or `error.InvalidState`). Steps 1 and 2 have
    /// already committed; retry `flushOutgoingRequests` later without re-committing the batch.
    err: Client.FlushError,

    pub fn deinit(self: *FlushResult, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .outcome => |*outcome| outcome.deinit(allocator),
            .skipped, .err => {},
        }
        self.* = undefined;
    }
};

pub const CommitResult = struct {
    /// Owned JSON returned by `Client.processSyncChanges`, preserving provenance tags
    /// (`decrypted`, `unable_to_decrypt`, `plain_text`, `invalid`).
    processed_to_device: []u8,
    /// Result of the optional post-commit `Client.flushOutgoingRequests`.
    flush: FlushResult = .skipped,

    pub fn deinit(self: *CommitResult, allocator: std.mem.Allocator) void {
        allocator.free(self.processed_to_device);
        self.flush.deinit(allocator);
        self.* = undefined;
    }
};

pub fn CommitFailure(comptime CommitError: type) type {
    return struct {
        /// Error returned by `commitFn` in step 2. Step 3 was skipped.
        err: CommitError,
        /// Owned JSON already decrypted by step 1 (`Client.processSyncChanges`). Preserved so
        /// callers do not lose non-room-key Olm to-device events (verification, secrets, custom
        /// payloads) on recoverable commit errors.
        processed_to_device: []u8,

        pub fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
            allocator.free(self.processed_to_device);
            self.* = undefined;
        }
    };
}

pub fn Outcome(comptime CommitError: type) type {
    return union(enum) {
        committed: CommitResult,
        commit_failed: CommitFailure(CommitError),

        pub fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
            switch (self.*) {
                .committed => |*res| res.deinit(allocator),
                .commit_failed => |*fail| fail.deinit(allocator),
            }
            self.* = undefined;
        }
    };
}

fn CommitFnError(comptime Fn: type) type {
    const info = @typeInfo(Fn);
    if (info != .@"fn") @compileError("commitFn must be a function");
    const ret = info.@"fn".return_type orelse @compileError("commitFn must have a concrete return type");
    return switch (@typeInfo(ret)) {
        .error_union => |eu| eu.error_set,
        else => error{},
    };
}

fn commitFnParamCount(comptime Fn: type) usize {
    const info = @typeInfo(Fn);
    if (info != .@"fn") @compileError("commitFn must be a function");
    const count = info.@"fn".param_types.len;
    if (count != 3 and count != 4) {
        @compileError("commitFn must take (ctx, allocator, changes) or (ctx, allocator, changes, processed_to_device)");
    }
    return count;
}

/// Executes the safe two-store sync commit order:
/// `processSyncChanges(batch)` -> `commitFn` -> optional `flushOutgoingRequests`.
///
/// `commitFn` may take either `(commit_ctx, allocator, changes)` (matching `matrix_sqlite.Store.save`
/// directly, without coupling `matrix_crypto` to `matrix_sqlite`) or
/// `(commit_ctx, allocator, changes, processed_to_device)` to persist decrypted to-device events
/// inside the same transaction.
///
/// Returns a Zig error only if step 1 (`processSyncChanges`) fails before anything is committed.
/// If step 2 (`commitFn`) returns an error, step 3 is skipped and `.commit_failed` is returned
/// with the already-decrypted `processed_to_device` JSON intact. Once step 2 succeeds, this
/// function always returns `.committed`, capturing any step 3 error or failure in `.flush`.
pub fn processAndCommit(
    crypto_client: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    batch: *const matrix.sync.Batch,
    changes: matrix.SyncStore.Changes,
    commit_ctx: anytype,
    comptime commitFn: anytype,
    flush_target: ?FlushTarget,
) Client.ProcessSyncError!Outcome(CommitFnError(@TypeOf(commitFn))) {
    const Fn = @TypeOf(commitFn);
    const param_count = comptime commitFnParamCount(Fn);
    const Ret = @typeInfo(Fn).@"fn".return_type.?;

    const processed = try crypto_client.processSyncChanges(io, allocator, batch);

    const commit_result = if (param_count == 3)
        commitFn(commit_ctx, allocator, changes)
    else
        commitFn(commit_ctx, allocator, changes, processed);

    if (@typeInfo(Ret) == .error_union) {
        commit_result catch |commit_err| {
            return .{ .commit_failed = .{
                .err = commit_err,
                .processed_to_device = processed,
            } };
        };
    }

    const flush_result: FlushResult = if (flush_target) |target|
        if (crypto_client.flushOutgoingRequests(io, allocator, target.http, target.session, target.options)) |flush_outcome|
            .{ .outcome = flush_outcome }
        else |flush_err|
            .{ .err = flush_err }
    else
        .skipped;

    return .{ .committed = .{
        .processed_to_device = processed,
        .flush = flush_result,
    } };
}

/// Convenience wrapper for `matrix.SyncClient.Update`.
///
/// Note: `matrix.SyncClient.next` advances its in-memory `SyncStore` (`next_batch`) before
/// returning `Update`. Do NOT call `SyncClient.next()` again after a failure until the batch is
/// committed (otherwise advancing `since` causes the server to delete unacknowledged to-device
/// messages):
/// - If step 1 (`processSyncChanges`) failed with an error, retry `applyUpdate` with the same
///   `Update` (or reload `syncer.store` from the last committed checkpoint before syncing again).
/// - If step 2 returned `.commit_failed`, retry the commit itself directly using `update.changes`
///   and the preserved `commit_failed.processed_to_device` (then call `flushOutgoingRequests`).
///   Re-calling `applyUpdate` or reloading the checkpoint is only safe for room keys, because Olm
///   cannot decrypt the same to-device ciphertext twice and will report `unable_to_decrypt` on
///   replay.
pub fn applyUpdate(
    crypto_client: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    update: *const matrix.SyncClient.Update,
    commit_ctx: anytype,
    comptime commitFn: anytype,
    flush_target: ?FlushTarget,
) Client.ProcessSyncError!Outcome(CommitFnError(@TypeOf(commitFn))) {
    return processAndCommit(
        crypto_client,
        io,
        allocator,
        update.response.batch(),
        update.changes,
        commit_ctx,
        commitFn,
        flush_target,
    );
}
