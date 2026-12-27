//! Keeps a `SyncStore` up to date for one session. The caller owns the loop.
const std = @import("std");
const SyncClient = @This();
const HttpClient = @import("HttpClient.zig");
const Session = @import("auth.zig").Session;
const sync = @import("sync.zig");
const SyncStore = @import("SyncStore.zig");

http: *HttpClient,
/// Borrowed. Do not call `Session.refresh` while `next`, `sendText`, `sendMedia`, `sendCall` or
/// `sendEvent` runs.
session: *const Session,
/// `next` changes it, so do not read it from other threads while `next` runs.
store: SyncStore,
/// Lets `sendText`, `sendMedia`, `sendCall` and `sendEvent` read `store` while `next` runs.
store_mutex: std.Io.Mutex = .init,

/// See `matrix.send.sendText`.
pub const sendText = @import("send.zig").sendText;
/// See `matrix.send.sendMedia`.
pub const sendMedia = @import("send.zig").sendMedia;
/// See `matrix.send.sendCall`.
pub const sendCall = @import("send.zig").sendCall;
/// See `matrix.send.sendEvent`.
pub const sendEvent = @import("send.zig").sendEvent;

/// Slices are borrowed for the duration of the call.
pub const NextOptions = struct {
    /// Long-poll duration. The initial sync never waits.
    timeout_ms: u32 = 30_000,
    /// See `sync.Options.filter`. Keep it constant, or rooms can miss state that the old filter excluded.
    filter: ?[]const u8 = null,
    set_presence: ?sync.Presence = null,
    max_body_bytes: usize = sync.default_max_body_bytes,
    /// See `sync.Options.timeout`.
    timeout: ?std.Io.Timeout = null,
    retry: HttpClient.RetryPolicy = .default,
};

pub const Update = struct {
    /// Holds what the store does not keep: to-device, presence, ephemeral and device list data.
    response: sync.Response,
    /// Borrows `response`.
    changes: SyncStore.Changes,

    pub fn deinit(self: *Update, allocator: std.mem.Allocator) void {
        self.changes.deinit();
        self.response.deinit(allocator);
        self.* = undefined;
    }
};

pub const Outcome = union(enum) {
    updated: Update,
    /// The store is unchanged and the next call resumes from the same point. Wait before retrying.
    failed: sync.Failure,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .updated => |*update| update.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// The allocator also backs the store.
pub fn init(allocator: std.mem.Allocator, http: *HttpClient, session: *const Session) SyncClient {
    return .{ .http = http, .session = session, .store = .init(allocator) };
}

pub fn deinit(self: *SyncClient) void {
    self.store.deinit();
    self.* = undefined;
}

/// Requests and applies one batch. Call it again after handling the update, never concurrently.
/// Handle `response.batch().to_device` first: the next call makes the server delete those messages.
/// On error or cancellation the store is unchanged. Free the outcome with the allocator passed to `init`.
pub fn next(self: *SyncClient, options: NextOptions) sync.Error!Outcome {
    const allocator = self.store.allocator;
    const since = self.store.next_batch;
    var outcome = try self.session.sync(self.http, allocator, .{
        .since = since,
        .timeout_ms = if (since == null) 0 else options.timeout_ms,
        .filter = options.filter,
        .set_presence = options.set_presence,
        .use_state_after = true,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .retry = options.retry,
    });
    switch (outcome) {
        .failed => |reason| return .{ .failed = reason },
        .synced => |*response| {
            errdefer response.deinit(allocator);
            const io = self.http.client.io;
            const now_ms: u64 = @intCast(@max(0, std.Io.Clock.real.now(io).toMilliseconds()));
            try self.store_mutex.lock(io);
            defer self.store_mutex.unlock(io);
            const changes = self.store.applyAt(since, response.batch(), now_ms) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.StaleBatch => unreachable, // `since` is the checkpoint.
            };
            return .{ .updated = .{ .response = response.*, .changes = changes } };
        },
    }
}
