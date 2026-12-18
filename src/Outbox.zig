//! In-memory per-device outbox for queued text messages.
//!
//! Enforces monotonic insertion order and binds each `transaction_id` to one immutable message
//! payload. Persist entries durably (for example with `matrix_sqlite.Store`) before sending so
//! crashes or uncertain transport failures reuse the same `transaction_id` on restart.
//! Not thread-safe; serialize mutations externally.
const std = @import("std");
const identifiers = @import("identifiers.zig");
const send = @import("send.zig");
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
    status: Status,
    /// Non-null if and only if `status == .sent`. Validated with `EventId.parse`.
    event_id: ?[]const u8 = null,

    pub fn textMessage(self: Entry) send.TextMessage {
        return .{
            .room_id = self.room_id,
            .transaction_id = self.transaction_id,
            .msgtype = self.msgtype,
            .body = self.body,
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
    status: Status,
    event_id: ?[]u8,

    fn deinit(self: *StoredEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.room_id);
        allocator.free(self.transaction_id);
        allocator.free(self.body);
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
        .invalid_send_response,
        => .retryable,
        .http_status => |status| classifyHttpStatus(status),
        .matrix_error => |err| classifyMatrixError(err.value.status, err.value.errcode),
        .encryption_check => |check| switch (check) {
            .transport, .response_too_large => .retryable,
            .http_status => |status| classifyHttpStatus(status),
            .matrix_error => |err| classifyMatrixError(err.value.status, err.value.errcode),
        },
    };
}

fn classifyHttpStatus(status: u16) FailureDisposition {
    return if (status == 429 or (status >= 500 and status <= 599)) .retryable else .terminal;
}

fn classifyMatrixError(status: u16, errcode: []const u8) FailureDisposition {
    if (status == 429 or (status >= 500 and status <= 599)) return .retryable;
    if (status == 401 and std.mem.eql(u8, errcode, "M_UNKNOWN_TOKEN")) return .retryable;
    return .terminal;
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
