//! In-memory per-device outbox for queued text messages.
//!
//! Enforces monotonic insertion order and binds each `transaction_id` to one immutable message
//! payload. Persist entries durably (for example with `matrix_sqlite.Store`) before sending so
//! crashes or uncertain transport failures reuse the same `transaction_id` on restart.
//! Not thread-safe; serialize mutations externally.
const std = @import("std");
const HttpClient = @import("HttpClient.zig");
const identifiers = @import("identifiers.zig");
const RetryPolicy = @import("RetryPolicy.zig");
const send = @import("send.zig");
const SyncClient = @import("SyncClient.zig");
const SyncStore = @import("SyncStore.zig");
const errors = @import("errors.zig");
const Outbox = @This();

allocator: std.mem.Allocator,
/// Next position for `enqueue`, or `null` once `std.math.maxInt(i64)` has been used.
next_position: ?i64 = 1,
items: std.ArrayList(StoredEntry) = .empty,
/// Maps borrowed `StoredEntry.transaction_id` to its index in `items`.
by_txn: std.StringHashMapUnmanaged(usize) = .empty,

pub const Status = enum {
    /// Queued to send or repeat with the same `transaction_id`.
    pending,
    /// Accepted by the homeserver with a validated `event_id`.
    sent,
    /// Rejected permanently; do not retry with this `transaction_id`.
    failed,
};

pub const FailureDisposition = enum {
    /// The message may still be sent (or retried after backoff or token refresh) with the same `transaction_id`.
    retryable,
    /// Repeating the same request will not succeed without changing the message or room state.
    terminal,
};

/// Borrowed view of an outbox entry. Valid until the next mutation or `deinit`.
pub const Entry = struct {
    /// Strictly increasing insertion order (>= 1).
    position: i64,
    room_id: []const u8,
    transaction_id: []const u8,
    msgtype: send.MessageType,
    body: []const u8,
    formatted_body: ?[]const u8 = null,
    mentions: ?send.Mentions = null,
    status: Status,
    /// Non-null if and only if `status == .sent`. Validated with `EventId.parse`.
    event_id: ?[]const u8 = null,

    pub fn textMessage(self: Entry) send.TextMessage {
        return .{
            .room_id = self.room_id,
            .transaction_id = self.transaction_id,
            .msgtype = self.msgtype,
            .body = self.body,
            .formatted_body = self.formatted_body,
            .mentions = self.mentions,
        };
    }
};

pub const EnqueueError = error{
    InvalidMessage,
    DuplicateTransactionId,
    PositionExhausted,
    OutOfMemory,
};

pub const RestoreError = error{
    InvalidEntry,
    DuplicateTransactionId,
    DuplicatePosition,
    OutOfMemory,
};

pub const TransitionError = error{
    UnknownTransactionId,
    InvalidTransition,
    InvalidEventId,
    OutOfMemory,
};

const StoredEntry = struct {
    position: i64,
    room_id: []u8,
    transaction_id: []u8,
    msgtype: send.MessageType,
    body: []u8,
    formatted_body: ?[]u8,
    mentions: ?send.Mentions,
    status: Status,
    event_id: ?[]u8,

    fn deinit(self: *StoredEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.room_id);
        allocator.free(self.transaction_id);
        allocator.free(self.body);
        if (self.formatted_body) |html| allocator.free(html);
        if (self.mentions) |mentions| freeUserIds(allocator, mentions.user_ids);
        if (self.event_id) |id| allocator.free(id);
        self.* = undefined;
    }

    fn view(self: StoredEntry) Entry {
        return .{
            .position = self.position,
            .room_id = self.room_id,
            .transaction_id = self.transaction_id,
            .msgtype = self.msgtype,
            .body = self.body,
            .formatted_body = self.formatted_body,
            .mentions = self.mentions,
            .status = self.status,
            .event_id = self.event_id,
        };
    }
};

pub fn init(allocator: std.mem.Allocator) Outbox {
    return .{ .allocator = allocator };
}

pub fn deinit(self: *Outbox) void {
    for (self.items.items) |*item| item.deinit(self.allocator);
    self.items.deinit(self.allocator);
    self.by_txn.deinit(self.allocator);
    self.* = undefined;
}

/// Validates an `Entry` for storage or restore: message fields must be valid, `position >= 1`,
/// and `event_id` must be a valid `EventId` if and only if `status == .sent`.
pub fn isValidEntry(entry: Entry) bool {
    if (entry.position < 1) return false;
    if (!send.isValid(entry.textMessage())) return false;
    return switch (entry.status) {
        .sent => if (entry.event_id) |id| blk: {
            _ = identifiers.EventId.parse(id) catch break :blk false;
            break :blk true;
        } else false,
        .pending, .failed => entry.event_id == null,
    };
}

/// Classifies a `send.Failure` into retryable (keep `pending` and reuse `transaction_id`)
/// or terminal (mark `failed`).
pub fn classifyFailure(failure: send.Failure) FailureDisposition {
    return switch (failure) {
        .encrypted_room,
        .not_joined,
        .invalid_request,
        .invalid_base_url,
        .insecure_base_url,
        .invalid_access_token,
        => .terminal,
        .transport,
        .response_too_large,
        .invalid_response,
        => .retryable,
        .http_status => |status| classifyHttpStatus(status.status),
        .matrix_error => |err| classifyMatrixError(err.value.status, err.value.errcode),
        .encryption_check => |check| switch (check) {
            .transport, .response_too_large => .retryable,
            .http_status => |status| classifyHttpStatus(status.status),
            .matrix_error => |err| classifyMatrixError(err.value.status, err.value.errcode),
        },
    };
}

pub fn classifyHttpStatus(status: u16) FailureDisposition {
    return if (status == 429 or (status >= 500 and status <= 599)) .retryable else .terminal;
}

pub fn classifyMatrixError(status: u16, errcode: []const u8) FailureDisposition {
    if (status == 429 or (status >= 500 and status <= 599)) return .retryable;
    if (status == 401 and std.mem.eql(u8, errcode, "M_UNKNOWN_TOKEN")) return .retryable;
    return .terminal;
}

pub const RetryOptions = struct {
    /// The timeout spans every attempt and all backoff waits.
    send_options: send.Options = .{},
    policy: RetryPolicy = .default,
};

/// Returns the delay before another attempt, or null to return the failure to the application.
/// A 401 M_UNKNOWN_TOKEN leaves the entry pending for caller refresh and replay.
pub fn retryDelayMs(failure: send.Failure, policy: RetryPolicy, retries_used: u8, now_epoch_ms: i64, random_u64: u64) ?u64 {
    if (retries_used >= policy.max_retries or classifyFailure(failure) != .retryable) return null;
    const matrix_error: ?errors.MatrixHttpError = switch (failure) {
        .matrix_error => |err| err,
        .encryption_check => |check| if (check == .matrix_error) check.matrix_error else null,
        else => null,
    };
    if (matrix_error) |err| {
        if (err.value.status == 401 and std.mem.eql(u8, err.value.errcode, "M_UNKNOWN_TOKEN")) return null;
    }
    const header = if (matrix_error) |err| err.retry_after else switch (failure) {
        .http_status => |status| status.retry_after,
        .encryption_check => |check| if (check == .http_status) check.http_status.retry_after else null,
        else => null,
    };
    const http_delay = if (header) |value| RetryPolicy.parseRetryAfterMs(value, now_epoch_ms) else null;
    const matrix_delay = if (matrix_error) |err|
        if (err.value.status == 429 and std.mem.eql(u8, err.value.errcode, "M_LIMIT_EXCEEDED")) err.value.retry_after_ms else null
    else
        null;
    if (http_delay orelse matrix_delay) |delay| {
        return if (delay <= policy.max_server_delay_ms) delay else null;
    }
    return policy.backoffDelayMs(retries_used, random_u64);
}

/// Opt-in replay of one immutable message from the calling task. Each attempt rechecks encryption
/// and reuses the same transaction ID. Keep the borrowed message alive across attempts and waits.
/// The caller owns the final outcome and any outbox mutations. If the delay cannot fit inside the
/// deadline, returns the last outcome. Cancellation interrupts the wait.
pub fn sendWithRetry(client: *SyncClient, allocator: std.mem.Allocator, message: send.TextMessage, options: RetryOptions) send.Error!send.Outcome {
    const io = client.http.client.io;
    var attempt = options.send_options;
    attempt.timeout = attempt.timeout.toDeadline(io);
    const deadline = attempt.timeout.toTimestamp(io);
    var retries_used: u8 = 0;
    while (true) : (retries_used += 1) {
        try io.checkCancel();
        var outcome = try client.sendText(allocator, message, attempt);
        errdefer outcome.deinit(allocator);
        if (outcome == .sent) return outcome;
        if (retries_used >= options.policy.max_retries or classifyFailure(outcome.failed) != .retryable) return outcome;
        var random: u64 = undefined;
        io.random(std.mem.asBytes(&random));
        const delay = retryDelayMs(outcome.failed, options.policy, retries_used, std.Io.Clock.real.now(io).toMilliseconds(), random) orelse return outcome;
        HttpClient.sleepBeforeRetry(io, deadline, delay, null) catch |err| switch (err) {
            error.Timeout => return outcome,
            error.Canceled => return error.Canceled,
        };
        outcome.deinit(allocator);
    }
}

/// Enqueues a new pending text message and returns its monotonic position.
/// On error the outbox is unchanged.
pub fn enqueue(self: *Outbox, message: send.TextMessage) EnqueueError!i64 {
    if (!send.isValid(message)) return error.InvalidMessage;
    if (self.by_txn.contains(message.transaction_id)) return error.DuplicateTransactionId;
    const position = self.next_position orelse return error.PositionExhausted;
    try self.insertStaged(.{
        .position = position,
        .room_id = message.room_id,
        .transaction_id = message.transaction_id,
        .msgtype = message.msgtype,
        .body = message.body,
        .formatted_body = message.formatted_body,
        .mentions = message.mentions,
        .status = .pending,
        .event_id = null,
    });
    self.next_position = std.math.add(i64, position, 1) catch null;
    return position;
}

/// Restores a previously persisted entry, preserving its `position`, `status` and `event_id`.
/// Entries are kept in ascending `position` order. On error the outbox is unchanged.
pub fn restore(self: *Outbox, entry: Entry) RestoreError!void {
    if (!isValidEntry(entry)) return error.InvalidEntry;
    if (self.by_txn.contains(entry.transaction_id)) return error.DuplicateTransactionId;
    if (self.next_position == null or entry.position < self.next_position.?) {
        for (self.items.items) |existing| {
            if (existing.position == entry.position) return error.DuplicatePosition;
        }
    }
    try self.insertStaged(entry);
    if (self.next_position) |next| {
        if (entry.position >= next) {
            self.next_position = std.math.add(i64, entry.position, 1) catch null;
        }
    }
}

fn insertStaged(self: *Outbox, entry: Entry) error{OutOfMemory}!void {
    const room_id = try self.allocator.dupe(u8, entry.room_id);
    errdefer self.allocator.free(room_id);
    const transaction_id = try self.allocator.dupe(u8, entry.transaction_id);
    errdefer self.allocator.free(transaction_id);
    const body = try self.allocator.dupe(u8, entry.body);
    errdefer self.allocator.free(body);
    const formatted_body: ?[]u8 = if (entry.formatted_body) |html| try self.allocator.dupe(u8, html) else null;
    errdefer if (formatted_body) |html| self.allocator.free(html);
    const mentions: ?send.Mentions = if (entry.mentions) |mentions| .{
        .user_ids = try dupeUserIds(self.allocator, mentions.user_ids),
        .room = mentions.room,
    } else null;
    errdefer if (mentions) |value| freeUserIds(self.allocator, value.user_ids);
    const event_id: ?[]u8 = if (entry.event_id) |id| try self.allocator.dupe(u8, id) else null;
    errdefer if (event_id) |id| self.allocator.free(id);

    try self.items.ensureUnusedCapacity(self.allocator, 1);
    try self.by_txn.ensureUnusedCapacity(self.allocator, 1);

    // Find sorted insertion index by ascending `position` (usually the end).
    var index = self.items.items.len;
    while (index > 0 and self.items.items[index - 1].position > entry.position) : (index -= 1) {}

    self.items.insertAssumeCapacity(index, .{
        .position = entry.position,
        .room_id = room_id,
        .transaction_id = transaction_id,
        .msgtype = entry.msgtype,
        .body = body,
        .formatted_body = formatted_body,
        .mentions = mentions,
        .status = entry.status,
        .event_id = event_id,
    });
    // Re-index shifted entries if inserted before the end.
    var i = index + 1;
    while (i < self.items.items.len) : (i += 1) {
        self.by_txn.putAssumeCapacity(self.items.items[i].transaction_id, i);
    }
    self.by_txn.putAssumeCapacity(transaction_id, index);
}

fn dupeUserIds(allocator: std.mem.Allocator, user_ids: []const []const u8) error{OutOfMemory}![]const []const u8 {
    const copies = try allocator.alloc([]const u8, user_ids.len);
    errdefer allocator.free(copies);
    for (copies, user_ids, 0..) |*copy, user, i| {
        errdefer for (copies[0..i]) |done| allocator.free(done);
        copy.* = try allocator.dupe(u8, user);
    }
    return copies;
}

fn freeUserIds(allocator: std.mem.Allocator, user_ids: []const []const u8) void {
    for (user_ids) |user| allocator.free(user);
    allocator.free(user_ids);
}

/// Transitions a `pending` entry to `sent` with a validated `event_id`.
/// On error the outbox is unchanged.
pub fn markSent(self: *Outbox, transaction_id: []const u8, event_id: []const u8) TransitionError!void {
    _ = identifiers.EventId.parse(event_id) catch return error.InvalidEventId;
    const index = self.by_txn.get(transaction_id) orelse return error.UnknownTransactionId;
    const item = &self.items.items[index];
    if (item.status != .pending) return error.InvalidTransition;
    item.event_id = try self.allocator.dupe(u8, event_id);
    item.status = .sent;
}

/// Transitions a `pending` entry to `failed`.
/// On error the outbox is unchanged.
pub fn markFailed(self: *Outbox, transaction_id: []const u8) TransitionError!void {
    const index = self.by_txn.get(transaction_id) orelse return error.UnknownTransactionId;
    const item = &self.items.items[index];
    if (item.status != .pending) return error.InvalidTransition;
    item.status = .failed;
}

/// Applies a `send.Outcome` to a `pending` entry and returns its resulting status.
/// Retryable failures leave the entry `pending` so the caller can repeat it with the same `transaction_id`.
pub fn recordOutcome(self: *Outbox, transaction_id: []const u8, outcome: send.Outcome) TransitionError!Status {
    switch (outcome) {
        .sent => |sent| {
            try self.markSent(transaction_id, sent.event_id);
            return .sent;
        },
        .failed => |reason| {
            const index = self.by_txn.get(transaction_id) orelse return error.UnknownTransactionId;
            if (self.items.items[index].status != .pending) return error.InvalidTransition;
            if (classifyFailure(reason) == .terminal) {
                self.items.items[index].status = .failed;
                return .failed;
            }
            return .pending;
        },
    }
}

/// Removes the entry with `transaction_id`, preserving relative order of remaining entries.
/// Returns `true` if an entry was removed.
pub fn remove(self: *Outbox, transaction_id: []const u8) bool {
    const kv = self.by_txn.fetchRemove(transaction_id) orelse return false;
    const index = kv.value;
    var removed = self.items.orderedRemove(index);
    removed.deinit(self.allocator);
    var i = index;
    while (i < self.items.items.len) : (i += 1) {
        self.by_txn.putAssumeCapacity(self.items.items[i].transaction_id, i);
    }
    return true;
}

/// Removes local echoes confirmed by the accepted timeline events in `changes`. A transaction ID
/// confirms any status in that room. An event ID confirms only a sent entry in that room.
/// Returns the number removed and preserves the order of the remaining entries.
/// On error the outbox is unchanged.
pub fn reconcileChanges(self: *Outbox, allocator: std.mem.Allocator, changes: SyncStore.Changes) error{OutOfMemory}!usize {
    if (self.items.items.len == 0) return 0;
    var matched = try std.DynamicBitSetUnmanaged.initEmpty(allocator, self.items.items.len);
    defer matched.deinit(allocator);

    for (changes.rooms) |room| {
        if (room.timeline.len == 0 or !self.hasRoom(room.room_id)) continue;
        for (room.timeline) |event| {
            const transaction_id = try event.event.transactionIdAlloc(allocator);
            defer if (transaction_id) |id| allocator.free(id);
            if (transaction_id) |id| {
                if (self.by_txn.get(id)) |index| {
                    if (std.mem.eql(u8, self.items.items[index].room_id, room.room_id)) matched.set(index);
                }
            }
            for (self.items.items, 0..) |item, index| {
                const event_id = item.event_id orelse continue;
                if (std.mem.eql(u8, event_id, event.event_id) and std.mem.eql(u8, item.room_id, room.room_id)) matched.set(index);
            }
        }
    }

    const removed = matched.count();
    if (removed == 0) return 0;
    var kept: usize = 0;
    for (self.items.items, 0..) |*item, index| {
        if (matched.isSet(index)) {
            _ = self.by_txn.remove(item.transaction_id);
            item.deinit(self.allocator);
        } else {
            self.items.items[kept] = item.*;
            self.by_txn.getPtr(item.transaction_id).?.* = kept;
            kept += 1;
        }
    }
    self.items.shrinkRetainingCapacity(kept);
    return removed;
}

fn hasRoom(self: *const Outbox, room_id: []const u8) bool {
    for (self.items.items) |item| {
        if (std.mem.eql(u8, item.room_id, room_id)) return true;
    }
    return false;
}

pub fn get(self: *const Outbox, transaction_id: []const u8) ?Entry {
    const index = self.by_txn.get(transaction_id) orelse return null;
    return self.items.items[index].view();
}

pub fn count(self: *const Outbox) usize {
    return self.items.items.len;
}

/// Returns all entries in ascending `position` order. Caller frees the returned slice.
pub fn list(self: *const Outbox, allocator: std.mem.Allocator) error{OutOfMemory}![]Entry {
    const out = try allocator.alloc(Entry, self.items.items.len);
    for (self.items.items, 0..) |item, i| out[i] = item.view();
    return out;
}

/// Returns pending entries in ascending `position` order. Caller frees the returned slice.
pub fn pending(self: *const Outbox, allocator: std.mem.Allocator) error{OutOfMemory}![]Entry {
    var total: usize = 0;
    for (self.items.items) |item| {
        if (item.status == .pending) total += 1;
    }
    const out = try allocator.alloc(Entry, total);
    var idx: usize = 0;
    for (self.items.items) |item| {
        if (item.status == .pending) {
            out[idx] = item.view();
            idx += 1;
        }
    }
    return out;
}

/// Returns entries for `room_id` in ascending `position` order. Caller frees the returned slice.
pub fn forRoom(self: *const Outbox, allocator: std.mem.Allocator, room_id: []const u8) error{OutOfMemory}![]Entry {
    var total: usize = 0;
    for (self.items.items) |item| {
        if (std.mem.eql(u8, item.room_id, room_id)) total += 1;
    }
    const out = try allocator.alloc(Entry, total);
    var idx: usize = 0;
    for (self.items.items) |item| {
        if (std.mem.eql(u8, item.room_id, room_id)) {
            out[idx] = item.view();
            idx += 1;
        }
    }
    return out;
}
