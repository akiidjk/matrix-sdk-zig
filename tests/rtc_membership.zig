const std = @import("std");
const matrix = @import("matrix");
const oom = @import("support/oom.zig");
const rtc = matrix.rtc;
const gpa = std.testing.allocator;

const Case = struct {
    arena: std.heap.ArenaAllocator = .init(gpa),

    fn deinit(self: *Case) void {
        self.arena.deinit();
    }

    fn event(self: *Case, head: []const u8, content: []const u8) !matrix.Event {
        const a = self.arena.allocator();
        const json = try std.fmt.allocPrint(a, "{{{s},\"sender\":\"@bob:x\",\"origin_server_ts\":1000,\"content\":{s}}}", .{ head, content });
        return matrix.Event.fromValue((try matrix.parseJson(a, json)).value);
    }

    fn members(self: *Case, head: []const u8, content: []const u8) ![]const rtc.Membership {
        return (try rtc.parseMembership(self.arena.allocator(), try self.event(head, content))).?.items;
    }
};

const legacy_head = "\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:x_DEV_m.call\"";
const sticky_head = "\"type\":\"m.rtc.member\"";
const focus = "{\"type\":\"livekit\",\"livekit_service_url\":\"https://sfu.example.org\"}";
const legacy_join = "\"application\":\"m.call\",\"call_id\":\"\",\"device_id\":\"DEV\",\"foci_preferred\":[" ++ focus ++ "]";

test "legacy state keys tell devices and calls apart" {
    for ([_]struct { []const u8, []const u8, []const u8 }{
        .{ "DEVICE", "", "_@alice:example.org_DEVICE_m.call" },
        .{ "OTHER", "", "_@alice:example.org_OTHER_m.call" },
        .{ "DEVICE", "standup", "_@alice:example.org_DEVICE_m.callstandup" },
    }) |case| {
        const key = try rtc.legacyStateKeyAlloc(gpa, "@alice:example.org", case[0], case[1]);
        defer gpa.free(key);
        try std.testing.expectEqualStrings(case[2], key);
    }
    const long: [230]u8 = @splat('c');
    try std.testing.expectError(error.InvalidRtc, rtc.legacyStateKeyAlloc(gpa, "alice", "D", ""));
    try std.testing.expectError(error.InvalidRtc, rtc.legacyStateKeyAlloc(gpa, "@alice:example.org", "", ""));
    try std.testing.expectError(error.InvalidRtc, rtc.legacyStateKeyAlloc(gpa, "@alice:example.org", "D", &long));
    const longest = try rtc.legacyStateKeyAlloc(gpa, "@alice:example.org", "D", long[0..227]);
    defer gpa.free(longest);
    try std.testing.expectEqual(255, longest.len);
}

test "a legacy membership decodes with defaults" {
    var case: Case = .{};
    defer case.deinit();
    const plain = (try case.members(legacy_head, "{" ++ legacy_join ++ ",\"focus_active\":{\"type\":\"livekit\",\"livekit_alias\":\"!r:x\"}}"))[0];
    try std.testing.expectEqualDeep(rtc.Membership{
        .mode = .legacy_state,
        .sender = "@bob:x",
        .device_id = "DEV",
        .member_id = "@bob:x:DEV",
        .slot_id = "m.call#ROOM",
        .created_ts = 1000,
        .expires_ms = 4 * 60 * 60 * 1000,
        .transports = &.{.{ .livekit = .{ .service_url = "https://sfu.example.org", .alias = "!r:x" } }},
    }, plain);
    const full = (try case.members(
        "\"type\":\"m.call.member\",\"state_key\":\"k\"",
        "{\"application\":\"m.call\",\"call_id\":\"standup\",\"device_id\":\"DEV\",\"membershipID\":\"id\",\"created_ts\":500,\"expires\":100}",
    ))[0];
    try std.testing.expectEqualStrings("m.call#standup", full.slot_id);
    try std.testing.expectEqualStrings("id", full.member_id);
    try std.testing.expectEqual(500, full.created_ts);
    try std.testing.expect(!full.isExpired(599) and full.isExpired(600));
    // Empty content is how a device leaves.
    try std.testing.expectEqual(0, (try case.members(legacy_head, "{}")).len);
}

test "an aggregate keeps the readable devices" {
    var case: Case = .{};
    defer case.deinit();
    const list = try case.members(legacy_head, "{\"memberships\":[{" ++ legacy_join ++ "},7,{\"device_id\":\"X\"},{\"application\":\"m.call\",\"call_id\":\"\",\"device_id\":\"TWO\",\"foci_active\":[" ++ focus ++ "]}]}");
    try std.testing.expectEqual(2, list.len);
    try std.testing.expectEqualStrings("DEV", list[0].device_id.?);
    try std.testing.expectEqualStrings("TWO", list[1].device_id.?);
    try std.testing.expectEqual(1, list[1].transports.len);
    try std.testing.expectEqual(0, (try case.members(legacy_head, "{\"memberships\":[]}")).len);
}

const sticky_ids = "\"slot_id\":\"m.call#ROOM\",\"sticky_key\":\"m1\",\"application\":{\"type\":\"m.call\"}";

test "a sticky membership decodes, and leaving removes it" {
    var case: Case = .{};
    defer case.deinit();
    const joined = (try case.members(sticky_head, "{" ++ sticky_ids ++ ",\"member\":{\"id\":\"m1\",\"membership\":\"join\"},\"transports\":{\"published\":[{\"type\":\"m.livekit\",\"url\":\"wss://sfu.example.org\"},{\"type\":\"org.example\"}],\"can_subscribe\":[\"m.livekit\"]}}"))[0];
    try std.testing.expectEqual(.sticky, joined.mode);
    try std.testing.expectEqualStrings("m1", joined.member_id);
    try std.testing.expectEqualStrings("m.call#ROOM", joined.slot_id);
    try std.testing.expect(joined.device_id == null and joined.expires_ms == null and !joined.isExpired(std.math.maxInt(u64)));
    try std.testing.expectEqualStrings("wss://sfu.example.org", joined.transports[0].livekit.url.?);
    try std.testing.expect(joined.transports[1] == .unknown);
    const unstable = (try case.members("\"type\":\"org.matrix.msc4143.rtc.member\"", "{\"slot_id\":\"m.call#ROOM\",\"msc4354_sticky_key\":\"m1\",\"application\":{\"type\":\"m.call\"},\"member\":{\"id\":\"m1\",\"membership\":\"join\",\"user_id\":\"@bob:x\",\"device_id\":\"DEV\"}}"))[0];
    try std.testing.expectEqualStrings("DEV", unstable.device_id.?);
    try std.testing.expectEqual(0, (try case.members(sticky_head, "{" ++ sticky_ids ++ ",\"member\":{\"id\":\"m1\",\"membership\":\"leave\"}}")).len);
}

test "malformed memberships are refused and other events ignored" {
    var case: Case = .{};
    defer case.deinit();
    const member = ",\"member\":{\"id\":\"m1\",\"membership\":\"join\"}}";
    for ([_][2][]const u8{
        .{ legacy_head, "{\"application\":\"m.call\"}" },
        .{ legacy_head, "{" ++ legacy_join ++ ",\"expires\":-1}" },
        .{ legacy_head, "{" ++ legacy_join ++ ",\"created_ts\":\"1\"}" },
        .{ legacy_head, "{\"memberships\":{}}" },
        .{ "\"type\":\"org.matrix.msc3401.call.member\"", "{" ++ legacy_join ++ "}" },
        .{ sticky_head, "{" ++ sticky_ids ++ "}" },
        .{ sticky_head ++ ",\"state_key\":\"\"", "{" ++ sticky_ids ++ member },
        .{ sticky_head, "{\"slot_id\":\"m.call#ROOM\",\"application\":{\"type\":\"m.call\"}" ++ member },
        .{ sticky_head, "{\"slot_id\":\"m.call#ROOM\",\"sticky_key\":\"m2\",\"application\":{\"type\":\"m.call\"}" ++ member },
        .{ sticky_head, "{\"slot_id\":\"other#ROOM\",\"sticky_key\":\"m1\",\"application\":{\"type\":\"m.call\"}" ++ member },
        .{ sticky_head, "{" ++ sticky_ids ++ ",\"member\":{\"id\":\"m1\",\"membership\":\"knock\"}}" },
        .{ sticky_head, "{" ++ sticky_ids ++ ",\"member\":{\"id\":\"m1\",\"membership\":\"join\",\"user_id\":\"@eve:x\"}}" },
    }) |bad| {
        std.testing.expectError(error.InvalidRtc, rtc.parseMembership(gpa, try case.event(bad[0], bad[1]))) catch |err| {
            std.debug.print("{s} {s}\n", .{ bad[0], bad[1] });
            return err;
        };
    }
    for ([_][]const u8{ "\"type\":\"m.room.message\"", "\"type\":\"m.room.encrypted\"" }) |head|
        try std.testing.expect(try rtc.parseMembership(gpa, try case.event(head, "{\"msgtype\":\"m.text\",\"body\":\"b\"}")) == null);
}

test "an unknown encryption mechanism fails closed" {
    var case: Case = .{};
    defer case.deinit();
    const member = ",\"member\":{\"id\":\"m1\",\"membership\":\"join\"}}";
    try std.testing.expectError(error.UnsupportedEncryption, rtc.parseMembership(gpa, try case.event(sticky_head, "{" ++ sticky_ids ++ ",\"encryption\":{\"type\":\"org.example\"}" ++ member)));
    try std.testing.expectError(error.UnsupportedEncryption, rtc.parseMembership(gpa, try case.event(legacy_head, "{" ++ legacy_join ++ ",\"encryption\":1}")));

    const slot_head = "\"type\":\"m.rtc.slot\",\"state_key\":\"m.call#ROOM\"";
    const open = "\"status\":\"open\",\"application\":{\"type\":\"m.call\"}";
    const sealed = (try rtc.parseSlot(try case.event(slot_head, "{" ++ open ++ ",\"encryption\":{\"type\":\"m.per_member\"}}"))).?;
    try std.testing.expectEqualStrings("m.call#ROOM", sealed.id);
    try std.testing.expectEqualStrings("m.call", sealed.application.?);
    try std.testing.expectEqual(.per_member, try sealed.mechanism(true));
    try std.testing.expectError(error.SlotClosed, sealed.mechanism(false));
    const plain = (try rtc.parseSlot(try case.event(slot_head, "{" ++ open ++ "}"))).?;
    try std.testing.expectEqual(.none, try plain.mechanism(false));
    try std.testing.expectError(error.SlotClosed, plain.mechanism(true));
    const unknown = (try rtc.parseSlot(try case.event(slot_head, "{" ++ open ++ ",\"encryption\":{\"type\":\"org.example\"}}"))).?;
    for ([_]bool{ true, false }) |encrypted| try std.testing.expectError(error.UnsupportedEncryption, unknown.mechanism(encrypted));
    for ([_][]const u8{
        "{}",
        "{\"status\":\"closed\",\"application\":{\"type\":\"m.call\"}}",
        "{\"status\":\"open\"}",
        "{\"status\":\"open\",\"application\":{\"type\":\"other\"}}",
        "{" ++ open ++ ",\"encryption\":null}",
    }) |content| {
        const closed = (try rtc.parseSlot(try case.event(slot_head, content))).?;
        for ([_]bool{ true, false }) |encrypted| try std.testing.expectError(error.SlotClosed, closed.mechanism(encrypted));
    }
    try std.testing.expectError(error.InvalidRtc, rtc.parseSlot(try case.event("\"type\":\"m.rtc.slot\"", "{}")));
    try std.testing.expect(try rtc.parseSlot(try case.event("\"type\":\"m.room.name\",\"state_key\":\"\"", "{}")) == null);
}

test "the oldest focus does not depend on the order of members" {
    const servers = [_][]const u8{ "https://a", "https://b", "https://c", "https://d" };
    var lists: [4][1]rtc.Transport = undefined;
    var members: [5]rtc.Membership = undefined;
    for (&lists, servers, members[0..4]) |*list, url, *member| {
        list.* = .{.{ .livekit = .{ .service_url = url } }};
        member.* = .{ .mode = .legacy_state, .sender = "@b:x", .device_id = "D", .member_id = "2", .slot_id = "m.call#ROOM", .created_ts = 5, .expires_ms = 1, .transports = list };
    }
    members[1].member_id = "1";
    members[2].sender = "@c:x";
    members[2].member_id = "0";
    members[3].created_ts = 6;
    // The oldest of all, but without a server to offer.
    members[4] = members[0];
    members[4].created_ts = 1;
    members[4].transports = &.{};
    for (0..members.len) |_| {
        std.mem.rotate(rtc.Membership, &members, 1);
        try std.testing.expectEqualStrings("https://b", rtc.selectOldestFocus(&members).?.service_url.?);
    }
    try std.testing.expect(rtc.selectOldestFocus(&.{}) == null);
}

const own_focus: rtc.LiveKit = .{ .url = "wss://sfu.example.org", .service_url = "https://sfu.example.org", .alias = "!r:x" };

fn expectContent(content: rtc.MembershipContent, head: []const u8, expected: []const u8, count: usize) !void {
    const json = try rtc.membershipJsonAlloc(gpa, content);
    defer gpa.free(json);
    try std.testing.expectEqualStrings(expected, json);
    var case: Case = .{};
    defer case.deinit();
    try std.testing.expectEqual(count, (try case.members(head, json)).len);
}

test "outgoing memberships have exact fields and read back" {
    try expectContent(.{ .legacy_join = .{ .device_id = "DEV", .transports = &.{own_focus}, .created_ts = 7, .focus_selection = .oldest_membership } }, legacy_head,
        \\{"application":"m.call","call_id":"","scope":"m.room","device_id":"DEV","created_ts":7,"expires":14400000,"focus_active":{"type":"livekit","focus_selection":"oldest_membership"},"foci_preferred":[{"type":"livekit","url":"wss://sfu.example.org","livekit_service_url":"https://sfu.example.org","livekit_alias":"!r:x"}]}
    , 1);
    try expectContent(.legacy_leave, legacy_head, "{}", 0);
    try expectContent(.{ .sticky_join = .{ .slot_id = "m.call#ROOM", .member_id = "m1", .transports = &.{.{ .url = "wss://sfu.example.org" }}, .can_subscribe = &.{"m.livekit"} } }, sticky_head,
        \\{"slot_id":"m.call#ROOM","member":{"id":"m1","membership":"join"},"application":{"type":"m.call"},"transports":{"published":[{"type":"m.livekit","url":"wss://sfu.example.org"}],"can_subscribe":["m.livekit"]},"sticky_key":"m1","msc4354_sticky_key":"m1"}
    , 1);
    try expectContent(.{ .sticky_leave = .{ .slot_id = "m.call#ROOM", .member_id = "m1", .reason = "delayed_leave" } }, sticky_head,
        \\{"slot_id":"m.call#ROOM","member":{"id":"m1","membership":"leave"},"leave_reason":{"code":"delayed_leave"},"sticky_key":"m1","msc4354_sticky_key":"m1"}
    , 0);
}

test "outgoing memberships are validated" {
    for ([_]rtc.MembershipContent{
        .{ .legacy_join = .{ .device_id = "", .transports = &.{} } },
        .{ .legacy_join = .{ .device_id = "D", .transports = &.{}, .expires_ms = 0 } },
        .{ .legacy_join = .{ .device_id = "D", .transports = &.{.{}} } },
        .{ .legacy_join = .{ .device_id = "D", .transports = &.{.{ .service_url = "http://sfu.example.org" }} } },
        .{ .sticky_join = .{ .slot_id = "other#ROOM", .member_id = "m", .transports = &.{} } },
        .{ .sticky_join = .{ .slot_id = "m.call#ROOM", .member_id = "", .transports = &.{} } },
        .{ .sticky_leave = .{ .slot_id = "", .member_id = "m" } },
    }) |content| try std.testing.expectError(error.InvalidRtc, rtc.membershipJsonAlloc(gpa, content));
}

test "membership parsing and encoding clean up after every allocation failure" {
    var case: Case = .{};
    defer case.deinit();
    const event = try case.event(legacy_head, "{\"memberships\":[{" ++ legacy_join ++ "},{" ++ legacy_join ++ "}]}");
    try oom.sweep(struct {
        fn run(allocator: std.mem.Allocator, input: matrix.Event) !void {
            var list = (try rtc.parseMembership(allocator, input)).?;
            defer list.deinit();
            allocator.free(try rtc.membershipJsonAlloc(allocator, .{ .legacy_join = .{ .device_id = "D", .transports = &.{own_focus} } }));
        }
    }.run, .{event});
}
