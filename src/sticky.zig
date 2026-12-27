//! Matrix v1.20 sticky events: message events that the server delivers to everyone in a room until they
//! expire, regardless of gaps in syncing. `SyncStore` keeps the unexpired ones of each room.
//!
//! Sticky events with a `sticky_key` in their content form a map in which later events replace earlier
//! ones. The key is encrypted together with the content, so the caller decrypts the events, turns each
//! into an `Entry` and calls `resolve`.
const std = @import("std");
const Event = @import("Event.zig");
const json = @import("json.zig");
const RawEvent = @import("sync.zig").RawEvent;

/// Servers keep no event sticky for longer.
pub const max_duration_ms = 60 * 60 * 1000;

/// The query of a send request, including `?`, or nothing when `duration_ms` is null.
pub const Query = struct {
    /// Positive. The server shortens it to `max_duration_ms`.
    duration_ms: ?u64,

    pub fn isValid(self: Query) bool {
        const duration = self.duration_ms orelse return true;
        return duration != 0 and duration < 1 << 53;
    }

    /// Has both the stable and the MSC4354 name. A server ignores the one it does not know, and one
    /// without sticky events sends an ordinary event.
    pub fn format(self: Query, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const duration = self.duration_ms orelse return;
        try w.print("?sticky_duration_ms={0d}&org.matrix.msc4354.sticky_duration_ms={0d}", .{duration});
    }
};

/// A sticky event as the server sent it, possibly encrypted.
pub const StickyEvent = struct {
    event_id: []const u8,
    sender: []const u8,
    event: RawEvent,
    /// In milliseconds of the local wall clock, like `expires_at_ms`.
    received_at_ms: u64,
    expires_at_ms: u64,

    /// Also false when the clock was set back to before the arrival, because the time that passed is
    /// then unknown.
    pub fn isActive(self: StickyEvent, now_ms: u64) bool {
        return self.received_at_ms <= now_ms and now_ms < self.expires_at_ms;
    }

    /// Null when `event` is not sticky, or no longer. Results may borrow the arena and `event`.
    pub fn parse(arena: std.mem.Allocator, event: RawEvent, now_ms: u64) error{OutOfMemory}!?StickyEvent {
        const envelope = try parseEnvelope(arena, event) orelse return null;
        if (envelope.type.bytes.len == 0 or envelope.event_id.bytes.len == 0 or envelope.state_key != null or envelope.duration() == 0) return null;
        // Only the server knows when the event arrived there, so nothing else tells the remaining time.
        const metadata = envelope.unsigned orelse return null;
        const stated: json.Unsigned = metadata.sticky_duration_remaining_ms orelse metadata.msc4354_sticky_duration_ttl_ms orelse return null;
        const remaining = stated.value;
        if (remaining == 0 or metadata.redacted_because != null) return null;
        return .{
            .event_id = envelope.event_id.bytes,
            .sender = envelope.sender.bytes,
            .event = event,
            .received_at_ms = now_ms,
            .expires_at_ms = now_ms +| @min(remaining, max_duration_ms),
        };
    }
};

const Envelope = struct {
    type: json.String,
    event_id: json.String,
    sender: json.String,
    origin_server_ts: json.Unsigned,
    state_key: ?json.String = null,
    sticky: ?Duration = null,
    msc4354_sticky: ?Duration = null,
    unsigned: ?struct {
        sticky_duration_remaining_ms: ?json.Unsigned = null,
        msc4354_sticky_duration_ttl_ms: ?json.Unsigned = null,
        redacted_because: ?struct {} = null,
    } = null,

    const Duration = struct { duration_ms: json.Unsigned };

    fn duration(self: Envelope) u64 {
        const stated: Duration = self.sticky orelse self.msc4354_sticky orelse return 0;
        return stated.duration_ms.value;
    }
};

fn parseEnvelope(arena: std.mem.Allocator, event: RawEvent) error{OutOfMemory}!?Envelope {
    return std.json.parseFromSliceLeaky(Envelope, arena, event.bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

/// A decrypted sticky event of one room that has a `sticky_key`.
pub const Entry = struct {
    sender: []const u8,
    /// After decryption.
    event_type: []const u8,
    sticky_key: []const u8,
    event_id: []const u8,
    /// `origin_server_ts` plus the full duration. Orders the events of one key and nothing else: the
    /// sender chose it, so it does not say when the event expires.
    intended_expiry_ms: u64,
    /// Whether the event arrived encrypted. In an encrypted room, ignore an entry that did not.
    encrypted: bool,
    /// The decrypted event.
    event: Event,

    /// Null when the event has no string `sticky_key`, or when `decrypted` is from another sender.
    /// `decrypted` is the parsed event itself when it was not encrypted. The result borrows both.
    pub fn init(allocator: std.mem.Allocator, sticky: StickyEvent, decrypted: Event) error{OutOfMemory}!?Entry {
        const sender = decrypted.sender orelse return null;
        if (!std.mem.eql(u8, sender.bytes, sticky.sender)) return null;
        const content = decrypted.raw.object.get("content") orelse return null;
        if (content != .object) return null;
        const key = content.object.get("sticky_key") orelse content.object.get("msc4354_sticky_key") orelse return null;
        if (key != .string) return null;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const envelope = try parseEnvelope(arena.allocator(), sticky.event) orelse return null;
        return .{
            .sender = sticky.sender,
            .event_type = decrypted.event_type,
            .sticky_key = key.string,
            .event_id = sticky.event_id,
            .intended_expiry_ms = envelope.origin_server_ts.value +| envelope.duration(),
            .encrypted = std.mem.eql(u8, envelope.type.bytes, "m.room.encrypted"),
            .event = decrypted,
        };
    }

    fn keyOrder(a: Entry, b: Entry) std.math.Order {
        return std.mem.order(u8, a.sender, b.sender)
            .differ() orelse std.mem.order(u8, a.event_type, b.event_type)
            .differ() orelse std.mem.order(u8, a.sticky_key, b.sticky_key);
    }

    /// Puts the winner of each key first.
    fn lessThan(_: void, a: Entry, b: Entry) bool {
        const order = keyOrder(a, b)
            .differ() orelse std.math.order(b.intended_expiry_ms, a.intended_expiry_ms)
            .differ() orelse std.mem.order(u8, b.event_id, a.event_id);
        return order == .lt;
    }
};

/// Keeps the current entry of each sender, type and key: the one intended to expire last, then the one
/// with the highest event ID. Reorders `entries` and returns the part with the winners. The result does
/// not depend on the order of arrival. Pass only active events of one room.
pub fn resolve(entries: []Entry) []Entry {
    std.mem.sortUnstable(Entry, entries, {}, Entry.lessThan);
    var count: usize = 0;
    for (entries) |entry| {
        if (count != 0 and entries[count - 1].keyOrder(entry) == .eq) continue;
        entries[count] = entry;
        count += 1;
    }
    return entries[0..count];
}

test "fuzz sticky events" {
    try @import("fuzz.zig").fuzz(struct {
        fn check(input: []const u8) !void {
            var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
            defer arena.deinit();
            const doc = json.parse(std.json.Value, std.testing.allocator, input) catch return;
            defer doc.deinit();
            const event = Event.fromValue(doc.value) catch return;
            const found = try StickyEvent.parse(arena.allocator(), .{ .bytes = input }, 1) orelse return;
            try std.testing.expect(found.isActive(1) and !found.isActive(1 + max_duration_ms));
            const entry = try Entry.init(std.testing.allocator, found, event) orelse return;
            var entries = [_]Entry{ entry, entry };
            try std.testing.expectEqual(1, resolve(&entries).len);
        }
    }.check, &.{
        "{\"type\":\"x\",\"event_id\":\"$1\",\"sender\":\"@a:x\",\"origin_server_ts\":1,\"sticky\":{\"duration_ms\":5},\"unsigned\":{\"sticky_duration_remaining_ms\":5},\"content\":{\"sticky_key\":\"k\"}}",
    });
}
