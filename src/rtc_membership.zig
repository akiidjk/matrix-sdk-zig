//! MatrixRTC memberships and slots. Public through `rtc`.
const std = @import("std");
const DeviceId = @import("identifiers.zig").DeviceId;
const Event = @import("Event.zig");
const json = @import("json.zig");
const rtc = @import("rtc.zig");
const UserId = @import("UserId.zig");
const LiveKit = rtc.LiveKit;
const Transport = rtc.Transport;
const Value = std.json.Value;

/// Four hours, which clients assume when a legacy membership states no expiry.
pub const default_legacy_expires_ms = 4 * 60 * 60 * 1000;
const max_integer = (1 << 53) - 1;
const max_id_bytes = 255;

/// The presence of one device in a call. The sender wrote everything except `sender`, so do not trust
/// `device_id` beyond that user, and expect `created_ts` to be wrong.
pub const Membership = struct {
    mode: rtc.MembershipMode,
    sender: []const u8,
    /// Always set for `legacy_state`.
    device_id: ?[]const u8,
    /// Identifies the member together with `sender`.
    member_id: []const u8,
    /// `m.call#ROOM` for the call of the whole room.
    slot_id: []const u8,
    created_ts: u64,
    /// After `created_ts`. Null for `sticky`, which ends with the stickiness of its event.
    expires_ms: ?u64,
    transports: []const Transport,

    pub fn isExpired(self: Membership, now_ms: u64) bool {
        return now_ms >= self.created_ts +| (self.expires_ms orelse return false);
    }
};

/// Borrows the event it was parsed from.
pub const MembershipList = struct {
    arena: std.heap.ArenaAllocator,
    items: []const Membership,

    pub fn deinit(self: *MembershipList) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

const Kind = enum {
    @"m.rtc.member",
    @"org.matrix.msc4143.rtc.member",
    @"org.matrix.msc3401.call.member",
    @"m.call.member",
};

/// Null when the event is no membership event. An empty list means that the sender left with this event.
/// Pass a decrypted event, and only after checking that it was encrypted when its room is. The caller
/// also checks that the slot is open and, for `sticky`, that the event is still sticky.
pub fn parseMembership(allocator: std.mem.Allocator, event: Event) rtc.ParseError!?MembershipList {
    const kind = std.meta.stringToEnum(Kind, event.event_type) orelse return null;
    const sender = (event.sender orelse return error.InvalidRtc).bytes;
    const content = event.raw.object.get("content") orelse return error.InvalidRtc;
    const created = unsigned(event.raw, "origin_server_ts") orelse return error.InvalidRtc;
    try checkEncryption(content);

    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    var items: std.ArrayList(Membership) = .empty;
    switch (kind) {
        .@"m.rtc.member", .@"org.matrix.msc4143.rtc.member" => {
            if (event.state_key != null) return error.InvalidRtc;
            if (try parseSticky(a, sender, created, content)) |found| try items.append(a, found);
        },
        .@"org.matrix.msc3401.call.member", .@"m.call.member" => {
            if (event.state_key == null) return error.InvalidRtc;
            if (content.object.get("memberships")) |list| {
                if (list != .array) return error.InvalidRtc;
                // One broken entry must not hide the other devices of the user.
                for (list.array.items) |item| {
                    const found = parseLegacy(a, sender, created, item) catch |err| switch (err) {
                        error.InvalidRtc => continue,
                        else => return err,
                    };
                    try items.append(a, found);
                }
            } else if (content.object.count() != 0) try items.append(a, try parseLegacy(a, sender, created, content));
        },
    }
    return .{ .arena = arena, .items = items.items };
}

fn parseSticky(a: std.mem.Allocator, sender: []const u8, created: u64, content: Value) rtc.ParseError!?Membership {
    const member = content.object.get("member") orelse return error.InvalidRtc;
    const id = text(member, "id") orelse return error.InvalidRtc;
    const slot_id = text(content, "slot_id") orelse return error.InvalidRtc;
    if (!isId(id) or !isId(slot_id)) return error.InvalidRtc;
    // The key decides which event replaces which, so another key could end someone else's membership.
    var keyed = false;
    for ([_][]const u8{ "sticky_key", "msc4354_sticky_key" }) |name| {
        if (content.object.get(name) == null) continue;
        if (!std.mem.eql(u8, text(content, name) orelse return error.InvalidRtc, id)) return error.InvalidRtc;
        keyed = true;
    }
    if (!keyed) return error.InvalidRtc;
    if (member.object.get("user_id") != null and !std.mem.eql(u8, text(member, "user_id") orelse "", sender)) return error.InvalidRtc;

    const status = text(member, "membership") orelse return error.InvalidRtc;
    if (std.mem.eql(u8, status, "leave")) return null;
    if (!std.mem.eql(u8, status, "join")) return error.InvalidRtc;
    const application = content.object.get("application") orelse return error.InvalidRtc;
    if (!isAligned(slot_id, text(application, "type") orelse return error.InvalidRtc)) return error.InvalidRtc;
    const transports = content.object.get("transports");
    return .{
        .mode = .sticky,
        .sender = sender,
        .device_id = text(member, "device_id"),
        .member_id = id,
        .slot_id = slot_id,
        .created_ts = created,
        .expires_ms = null,
        .transports = try Transport.parseList(a, if (transports) |value| if (value == .object) value.object.get("published") else null else null),
    };
}

fn parseLegacy(a: std.mem.Allocator, sender: []const u8, created: u64, content: Value) rtc.ParseError!Membership {
    try checkEncryption(content);
    const device_id = text(content, "device_id") orelse return error.InvalidRtc;
    const call_id = text(content, "call_id") orelse return error.InvalidRtc;
    const application = text(content, "application") orelse return error.InvalidRtc;
    if (device_id.len == 0 or application.len == 0) return error.InvalidRtc;
    for ([_][]const u8{ "created_ts", "expires" }) |name| if (content.object.get(name) != null and unsigned(content, name) == null) return error.InvalidRtc;
    const transports = try Transport.parseList(a, content.object.get("foci_preferred") orelse content.object.get("foci_active"));
    // Older clients put the room on the active focus instead of each preferred one.
    if (content.object.get("focus_active")) |active| if (text(active, "livekit_alias")) |alias| for (transports) |*transport| {
        if (transport.* == .livekit and transport.livekit.alias == null) transport.livekit.alias = alias;
    };
    return .{
        .mode = .legacy_state,
        .sender = sender,
        .device_id = device_id,
        .member_id = text(content, "membershipID") orelse try std.fmt.allocPrint(a, "{s}:{s}", .{ sender, device_id }),
        .slot_id = try std.fmt.allocPrint(a, "{s}#{s}", .{ application, if (call_id.len == 0) "ROOM" else call_id }),
        .created_ts = unsigned(content, "created_ts") orelse created,
        .expires_ms = unsigned(content, "expires") orelse default_legacy_expires_ms,
        .transports = transports,
    };
}

pub const Slot = struct {
    /// The state key of the event, for `Membership.slot_id`.
    id: []const u8,
    /// Null when the slot is closed. Malformed content counts as closed.
    application: ?[]const u8 = null,
    encryption: Encryption = .none,

    pub const Encryption = enum { none, per_member, unknown };

    /// How to encrypt the media of the slot. Do not connect on an error.
    pub fn mechanism(self: Slot, room_is_encrypted: bool) error{ SlotClosed, UnsupportedEncryption }!Encryption {
        if (self.application == null) return error.SlotClosed;
        if (self.encryption == .unknown) return error.UnsupportedEncryption;
        // Neither plain media in an encrypted room nor the reverse is allowed.
        if (room_is_encrypted != (self.encryption == .per_member)) return error.SlotClosed;
        return self.encryption;
    }
};

/// Null when the event is no `m.rtc.slot` state event. Borrows the event.
pub fn parseSlot(event: Event) rtc.ParseError!?Slot {
    if (!std.mem.eql(u8, event.event_type, "m.rtc.slot") and !std.mem.eql(u8, event.event_type, "org.matrix.msc4143.rtc.slot")) return null;
    const id = event.state_key orelse return error.InvalidRtc;
    const closed: Slot = .{ .id = id };
    const content = event.raw.object.get("content") orelse return error.InvalidRtc;
    if (!std.mem.eql(u8, text(content, "status") orelse return closed, "open")) return closed;
    const application = text(content.object.get("application") orelse return closed, "type") orelse return closed;
    if (!isAligned(id, application)) return closed;
    const encryption: Slot.Encryption = if (content.object.get("encryption")) |value|
        if (isPerMember(text(value, "type") orelse return closed)) .per_member else .unknown
    else
        .none;
    return .{ .id = id, .application = application, .encryption = encryption };
}

fn isPerMember(kind: []const u8) bool {
    return std.mem.eql(u8, kind, "m.per_member") or std.mem.eql(u8, kind, "org.matrix.msc4143.per_member");
}

/// Memberships need no `encryption`, but one that names an unknown mechanism is not to be joined.
fn checkEncryption(content: Value) error{UnsupportedEncryption}!void {
    if (content != .object) return;
    const value = content.object.get("encryption") orelse return;
    if (!isPerMember(text(value, "type") orelse "")) return error.UnsupportedEncryption;
}

/// The LiveKit server of the oldest member that has one. Ties go to the lesser sender, then member ID,
/// so every client chooses the same. Pass only current members of one slot.
pub fn selectOldestFocus(members: []const Membership) ?LiveKit {
    var oldest: ?Membership = null;
    var focus: ?LiveKit = null;
    for (members) |member| {
        const candidate = for (member.transports) |transport| {
            if (transport == .livekit) break transport.livekit;
        } else continue;
        if (oldest) |best| {
            const order = std.math.order(member.created_ts, best.created_ts)
                .differ() orelse std.mem.order(u8, member.sender, best.sender)
                .differ() orelse std.mem.order(u8, member.member_id, best.member_id);
            if (order != .lt) continue;
        }
        oldest = member;
        focus = candidate;
    }
    return focus;
}

/// The state key of a legacy membership. An empty `call_id` means the call of the whole room.
/// The leading underscore is needed because servers refuse other keys that start with a user ID.
pub fn legacyStateKeyAlloc(allocator: std.mem.Allocator, user_id: []const u8, device_id: []const u8, call_id: []const u8) rtc.EncodeError![]u8 {
    _ = UserId.parseHistorical(user_id) catch return error.InvalidRtc;
    _ = DeviceId.parse(device_id) catch return error.InvalidRtc;
    if (!isText(call_id) or user_id.len + device_id.len + call_id.len + "___m.call".len > max_id_bytes) return error.InvalidRtc;
    return std.fmt.allocPrint(allocator, "_{s}_{s}_m.call{s}", .{ user_id, device_id, call_id });
}

/// The content of an own membership event. Slices are borrowed.
pub const MembershipContent = union(enum) {
    /// For a state event `org.matrix.msc3401.call.member` with a key from `legacyStateKeyAlloc`.
    legacy_join: LegacyJoin,
    legacy_leave,
    /// For a sticky `m.rtc.member` event. Send it encrypted in an encrypted room, and again before the
    /// stickiness ends.
    sticky_join: StickyJoin,
    sticky_leave: StickyLeave,

    pub const LegacyJoin = struct {
        device_id: []const u8,
        /// As given to `legacyStateKeyAlloc`.
        call_id: []const u8 = "",
        /// Null means that others use `<user ID>:<device ID>`.
        member_id: ?[]const u8 = null,
        /// The time of the first join. Set it when repeating a join, so that the age is kept.
        created_ts: ?u64 = null,
        /// After `created_ts`.
        expires_ms: u64 = default_legacy_expires_ms,
        focus_selection: rtc.FocusSelection = .multi_sfu,
        transports: []const LiveKit,
    };

    pub const StickyJoin = struct {
        /// The state key of the open slot.
        slot_id: []const u8,
        /// Random, and new for every join. See `calls.newId`.
        member_id: []const u8,
        application: []const u8 = "m.call",
        /// Clients of the unstable event need both. The stable event has neither.
        user_id: ?[]const u8 = null,
        device_id: ?[]const u8 = null,
        transports: []const LiveKit,
        /// Transport types.
        can_subscribe: []const []const u8 = &.{ "m.livekit", "livekit" },
    };

    pub const StickyLeave = struct {
        slot_id: []const u8,
        member_id: []const u8,
        /// `leave`, `delayed_leave`, `slot_closed` or a code of the application.
        reason: ?[]const u8 = null,
    };

    fn isValid(self: MembershipContent) bool {
        switch (self) {
            .legacy_leave => return true,
            .legacy_join => |join| {
                _ = DeviceId.parse(join.device_id) catch return false;
                if (join.member_id) |id| if (!isId(id)) return false;
                if ((join.created_ts orelse 0) > max_integer or join.expires_ms == 0 or join.expires_ms > max_integer) return false;
                return isText(join.call_id) and areValid(join.transports);
            },
            .sticky_join => |join| {
                if (join.user_id) |user| _ = UserId.parseHistorical(user) catch return false;
                if (join.device_id) |device| _ = DeviceId.parse(device) catch return false;
                for (join.can_subscribe) |kind| if (!isId(kind)) return false;
                return isId(join.slot_id) and isId(join.member_id) and isAligned(join.slot_id, join.application) and areValid(join.transports);
            },
            .sticky_leave => |leave| {
                if (leave.reason) |code| if (!isId(code)) return false;
                return isId(leave.slot_id) and isId(leave.member_id);
            },
        }
    }

    pub fn jsonStringify(self: MembershipContent, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginObject();
        switch (self) {
            .legacy_leave => {},
            .legacy_join => |join| {
                try field(w, "application", "m.call");
                try field(w, "call_id", join.call_id);
                try field(w, "scope", "m.room");
                try field(w, "device_id", join.device_id);
                if (join.member_id) |id| try field(w, "membershipID", id);
                if (join.created_ts) |time| try field(w, "created_ts", time);
                try field(w, "expires", join.expires_ms);
                try field(w, "focus_active", .{ .type = "livekit", .focus_selection = join.focus_selection });
                try w.objectField("foci_preferred");
                try writeTransports(w, join.transports, .legacy_state);
            },
            .sticky_join => |join| {
                try field(w, "slot_id", join.slot_id);
                try field(w, "member", .{ .id = join.member_id, .membership = "join", .user_id = join.user_id, .device_id = join.device_id });
                try field(w, "application", .{ .type = join.application });
                try w.objectField("transports");
                try w.beginObject();
                try w.objectField("published");
                try writeTransports(w, join.transports, .sticky);
                try field(w, "can_subscribe", join.can_subscribe);
                try w.endObject();
                try writeStickyKey(w, join.member_id);
            },
            .sticky_leave => |leave| {
                try field(w, "slot_id", leave.slot_id);
                try field(w, "member", .{ .id = leave.member_id, .membership = "leave" });
                if (leave.reason) |code| try field(w, "leave_reason", .{ .code = code });
                try writeStickyKey(w, leave.member_id);
            },
        }
        try w.endObject();
    }
};

/// The content as JSON. The caller frees it.
pub fn membershipJsonAlloc(allocator: std.mem.Allocator, content: MembershipContent) rtc.EncodeError![]u8 {
    if (!content.isValid()) return error.InvalidRtc;
    return std.json.Stringify.valueAlloc(allocator, content, .{ .emit_null_optional_fields = false });
}

fn field(w: *std.json.Stringify, name: []const u8, value: anytype) std.json.Stringify.Error!void {
    try w.objectField(name);
    try w.write(value);
}

/// Both names, because servers and clients of either form read only their own.
fn writeStickyKey(w: *std.json.Stringify, key: []const u8) std.json.Stringify.Error!void {
    try field(w, "sticky_key", key);
    try field(w, "msc4354_sticky_key", key);
}

fn writeTransports(w: *std.json.Stringify, transports: []const LiveKit, mode: rtc.MembershipMode) std.json.Stringify.Error!void {
    try w.beginArray();
    for (transports) |transport| try transport.write(w, mode);
    try w.endArray();
}

fn areValid(transports: []const LiveKit) bool {
    for (transports) |transport| if (!transport.isValid()) return false;
    return true;
}

fn isText(bytes: []const u8) bool {
    return std.unicode.utf8ValidateSlice(bytes) and std.mem.findScalar(u8, bytes, 0) == null;
}

fn isId(id: []const u8) bool {
    return id.len != 0 and id.len <= max_id_bytes and isText(id);
}

/// A slot ID is `<application type>#<suffix>`.
fn isAligned(slot_id: []const u8, application: []const u8) bool {
    return application.len != 0 and slot_id.len > application.len and
        std.mem.startsWith(u8, slot_id, application) and slot_id[application.len] == '#';
}

fn text(value: Value, name: []const u8) ?[]const u8 {
    if (value != .object) return null;
    const found = value.object.get(name) orelse return null;
    return if (found == .string) found.string else null;
}

fn unsigned(value: Value, name: []const u8) ?u64 {
    const number: u64 = switch (value.object.get(name) orelse return null) {
        .integer => |n| std.math.cast(u64, n) orelse return null,
        .number_string => |digits| std.fmt.parseUnsigned(u64, digits, 10) catch return null,
        else => return null,
    };
    return if (number <= max_integer) number else null;
}

test "fuzz memberships and slots" {
    try @import("fuzz.zig").fuzz(struct {
        fn check(input: []const u8) !void {
            const doc = json.parse(Value, std.testing.allocator, input) catch return;
            defer doc.deinit();
            const event = Event.fromValue(doc.value) catch return;
            _ = parseSlot(event) catch {};
            var list = (parseMembership(std.testing.allocator, event) catch return) orelse return;
            defer list.deinit();
            _ = selectOldestFocus(list.items);
        }
    }.check, &.{
        "{\"type\":\"m.call.member\",\"state_key\":\"\",\"sender\":\"@a:x\",\"origin_server_ts\":1,\"content\":{\"memberships\":[{\"application\":\"m.call\",\"call_id\":\"\",\"device_id\":\"D\",\"foci_preferred\":[{\"type\":\"livekit\",\"livekit_service_url\":\"https://x\"}]}]}}",
        "{\"type\":\"m.rtc.member\",\"sender\":\"@a:x\",\"origin_server_ts\":1,\"content\":{\"slot_id\":\"m.call#ROOM\",\"sticky_key\":\"i\",\"member\":{\"id\":\"i\",\"membership\":\"join\"},\"application\":{\"type\":\"m.call\"},\"transports\":{\"published\":[{\"type\":\"x\"}]}}}",
        "{\"type\":\"m.rtc.slot\",\"state_key\":\"m.call#ROOM\",\"content\":{\"status\":\"open\",\"application\":{\"type\":\"m.call\"},\"encryption\":{\"type\":\"m.per_member\"}}}",
    });
}
