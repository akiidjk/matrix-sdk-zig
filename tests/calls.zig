const std = @import("std");
const matrix = @import("matrix");
const calls = matrix.calls;
const oom = @import("support/oom.zig");
const gpa = std.testing.allocator;

/// Synthetic session data with a documentation address.
const sdp = "v=0 o=- 1 1 IN IP4 192.0.2.1";
const candidate_line = "candidate:1 1 UDP 1 192.0.2.1 9 typ host";

const Case = struct {
    arena: std.heap.ArenaAllocator = .init(gpa),

    fn deinit(self: *Case) void {
        self.arena.deinit();
    }

    fn event(self: *Case, kind: []const u8, content: []const u8) !matrix.Event {
        const json = try std.fmt.allocPrint(self.arena.allocator(), "{{\"type\":\"{s}\",\"sender\":\"@bob:x\",\"content\":{s}}}", .{ kind, content });
        return matrix.Event.fromValue((try matrix.parseJson(self.arena.allocator(), json)).value);
    }

    fn call(self: *Case, kind: []const u8, content: []const u8) !calls.Call {
        return (try calls.Call.parse(try self.event(kind, content))).?;
    }
};

const ids = "\"call_id\":\"c1\",\"party_id\":\"p1\",\"version\":\"1\"";
const streams = "\"sdp_stream_metadata\":{\"s1\":{\"purpose\":\"m.usermedia\",\"audio_muted\":true},\"s2\":{\"purpose\":\"org.example\"},\"s3\":{\"purpose\":\"m.screenshare\",\"video_muted\":\"no\"},\"s4\":1}";

test "every call event decodes" {
    var case: Case = .{};
    defer case.deinit();
    const invite = try case.call("m.call.invite", "{" ++ ids ++ ",\"lifetime\":90000,\"invitee\":\"@alice:x\",\"offer\":{\"type\":\"offer\",\"sdp\":\"" ++ sdp ++ "\"}," ++ streams ++ "}");
    try std.testing.expectEqualStrings("c1", invite.call_id);
    try std.testing.expectEqualStrings("p1", invite.party_id.?);
    try std.testing.expectEqual(.v1, invite.version);
    try std.testing.expectEqualStrings("offer", invite.body.invite.offer.type);
    try std.testing.expectEqualStrings(sdp, invite.body.invite.offer.sdp);
    try std.testing.expectEqual(90000, invite.body.invite.lifetime_ms);
    try std.testing.expectEqualStrings("@alice:x", invite.body.invite.invitee.?.bytes);
    var metadata = invite.body.invite.streams.?.iterator();
    const first = metadata.next().?;
    try std.testing.expectEqualStrings("s1", first.id);
    try std.testing.expectEqual(.@"m.usermedia", first.purpose);
    try std.testing.expect(first.audio_muted and !first.video_muted);
    const second = metadata.next().?;
    try std.testing.expectEqualStrings("s3", second.id);
    try std.testing.expect(!second.video_muted);
    try std.testing.expect(metadata.next() == null);

    const gathered = try case.call("m.call.candidates", "{" ++ ids ++ ",\"candidates\":[{\"candidate\":\"" ++ candidate_line ++ "\",\"sdpMid\":\"audio\",\"sdpMLineIndex\":0},7,{\"sdpMid\":\"a\"},{\"candidate\":\"\"}]}");
    var list = gathered.body.candidates.iterator();
    const host = list.next().?;
    try std.testing.expectEqualStrings(candidate_line, host.candidate);
    try std.testing.expectEqualStrings("audio", host.sdp_mid.?);
    try std.testing.expectEqual(0, host.sdp_m_line_index.?);
    try std.testing.expectEqualStrings("", list.next().?.candidate);
    try std.testing.expect(list.next() == null);

    const answer = try case.call("m.call.answer", "{" ++ ids ++ ",\"answer\":{\"type\":\"answer\",\"sdp\":\"v\"}}");
    try std.testing.expectEqualStrings("v", answer.body.answer.answer.sdp);
    try std.testing.expect(answer.body.answer.streams == null);
    const selected = try case.call("m.call.select_answer", "{" ++ ids ++ ",\"selected_party_id\":\"p2\"}");
    try std.testing.expectEqualStrings("p2", selected.body.select_answer);
    try std.testing.expect((try case.call("m.call.reject", "{" ++ ids ++ "}")).body == .reject);
    const negotiate = try case.call("m.call.negotiate", "{" ++ ids ++ ",\"lifetime\":1,\"description\":{\"type\":\"answer\",\"sdp\":\"v\"}}");
    try std.testing.expectEqualStrings("answer", negotiate.body.negotiate.description.type);
    const changed = try case.call("m.call.sdp_stream_metadata_changed", "{" ++ ids ++ "," ++ streams ++ "}");
    var changes = changed.body.sdp_stream_metadata_changed.iterator();
    try std.testing.expectEqualStrings("s1", changes.next().?.id);
}

test "only the integer 0 is version 0, which needs no party" {
    var case: Case = .{};
    defer case.deinit();
    const old = try case.call("m.call.hangup", "{\"call_id\":\"c\",\"version\":0}");
    try std.testing.expectEqual(.v0, old.version);
    try std.testing.expect(old.party_id == null);
    try std.testing.expect(old.body.hangup == .user_hangup);
    for ([_][]const u8{ "\"1\"", "1", "\"0\"", "\"org.example\"", "2" }) |version| {
        const content = try std.fmt.allocPrint(case.arena.allocator(), "{{\"call_id\":\"c\",\"party_id\":\"p\",\"version\":{s}}}", .{version});
        try std.testing.expectEqual(.v1, (try case.call("m.call.reject", content)).version);
        const partyless = try std.fmt.allocPrint(case.arena.allocator(), "{{\"call_id\":\"c\",\"version\":{s}}}", .{version});
        try std.testing.expectError(error.InvalidCall, calls.Call.parse(try case.event("m.call.reject", partyless)));
    }
}

test "hangup reasons stay readable" {
    var case: Case = .{};
    defer case.deinit();
    const busy = try case.call("m.call.hangup", "{" ++ ids ++ ",\"reason\":\"user_busy\"}");
    try std.testing.expect(busy.body.hangup == .user_busy);
    const new = try case.call("m.call.hangup", "{" ++ ids ++ ",\"reason\":\"org.example\"}");
    try std.testing.expectEqualStrings("org.example", new.body.hangup.other);
    const junk = try case.call("m.call.hangup", "{" ++ ids ++ ",\"reason\":1}");
    try std.testing.expect(junk.body.hangup == .unknown_error);
}

test "other events are not calls and malformed calls are refused" {
    var case: Case = .{};
    defer case.deinit();
    for ([_][]const u8{ "m.room.message", "m.call.notify", "m.call.", "org.matrix.call.invite" }) |kind|
        try std.testing.expect(try calls.Call.parse(try case.event(kind, "{}")) == null);
    const Bad = struct { []const u8, []const u8 };
    for ([_]Bad{
        .{ "m.call.reject", "{}" },
        .{ "m.call.reject", "{\"call_id\":\"c\",\"party_id\":\"p\"}" },
        .{ "m.call.reject", "{\"call_id\":\"\",\"party_id\":\"p\",\"version\":\"1\"}" },
        .{ "m.call.reject", "{\"call_id\":1,\"party_id\":\"p\",\"version\":\"1\"}" },
        .{ "m.call.reject", "{\"call_id\":\"c\",\"party_id\":2,\"version\":\"1\"}" },
        .{ "m.call.invite", "{" ++ ids ++ ",\"lifetime\":1}" },
        .{ "m.call.invite", "{" ++ ids ++ ",\"offer\":{\"type\":\"offer\",\"sdp\":\"v\"}}" },
        .{ "m.call.invite", "{" ++ ids ++ ",\"lifetime\":-1,\"offer\":{\"type\":\"offer\",\"sdp\":\"v\"}}" },
        .{ "m.call.invite", "{" ++ ids ++ ",\"lifetime\":1.5,\"offer\":{\"type\":\"offer\",\"sdp\":\"v\"}}" },
        .{ "m.call.invite", "{" ++ ids ++ ",\"lifetime\":9007199254740992,\"offer\":{\"type\":\"offer\",\"sdp\":\"v\"}}" },
        .{ "m.call.invite", "{" ++ ids ++ ",\"lifetime\":1,\"offer\":{\"sdp\":\"v\"}}" },
        .{ "m.call.invite", "{" ++ ids ++ ",\"lifetime\":1,\"invitee\":\"bob\",\"offer\":{\"type\":\"offer\",\"sdp\":\"v\"}}" },
        .{ "m.call.invite", "{" ++ ids ++ ",\"lifetime\":1,\"sdp_stream_metadata\":[],\"offer\":{\"type\":\"offer\",\"sdp\":\"v\"}}" },
        .{ "m.call.answer", "{" ++ ids ++ "}" },
        .{ "m.call.candidates", "{" ++ ids ++ ",\"candidates\":{}}" },
        .{ "m.call.select_answer", "{" ++ ids ++ "}" },
        .{ "m.call.negotiate", "{" ++ ids ++ ",\"lifetime\":1}" },
        .{ "m.call.sdp_stream_metadata_changed", "{" ++ ids ++ "}" },
    }) |bad| {
        std.testing.expectError(error.InvalidCall, calls.Call.parse(try case.event(bad[0], bad[1]))) catch |err| {
            std.debug.print("{s} {s}\n", .{ bad[0], bad[1] });
            return err;
        };
    }
}

fn expectContent(content: calls.Content, event_type: []const u8, expected: []const u8) !void {
    try std.testing.expectEqualStrings(event_type, content.eventType());
    const json = try calls.toJsonAlloc(gpa, content);
    defer gpa.free(json);
    try std.testing.expectEqualStrings(expected, json);
    // What is written reads back.
    var case: Case = .{};
    defer case.deinit();
    const call = try case.call(content.eventType(), json);
    try std.testing.expectEqualStrings(content.call_id, call.call_id);
    try std.testing.expectEqualStrings(content.party_id, call.party_id.?);
    try std.testing.expectEqualStrings(@tagName(content.message), @tagName(call.body));
}

const head = "{\"call_id\":\"c1\",\"party_id\":\"p1\",\"version\":\"1\"";

fn outgoingContent(message: calls.Content.Message) calls.Content {
    return .{ .call_id = "c1", .party_id = "p1", .message = message };
}

const offer_description: calls.Description = .{ .type = "offer", .sdp = "v=0" };
const answer_description: calls.Description = .{ .type = "answer", .sdp = "v=0" };
const stream_list: []const calls.Stream = &.{.{ .id = "s1", .purpose = .@"m.screenshare", .video_muted = true }};
const metadata_json = "\"sdp_stream_metadata\":{\"s1\":{\"purpose\":\"m.screenshare\",\"audio_muted\":false,\"video_muted\":true}}";

test "outgoing content is version 1 with exact fields" {
    try expectContent(outgoingContent(.{ .invite = .{ .offer = offer_description, .lifetime_ms = 90000 } }), "m.call.invite", head ++ ",\"offer\":{\"type\":\"offer\",\"sdp\":\"v=0\"},\"lifetime\":90000}");
    try expectContent(outgoingContent(.{ .invite = .{ .offer = offer_description, .lifetime_ms = 1, .invitee = "@bob:x", .streams = stream_list } }), "m.call.invite", head ++ ",\"offer\":{\"type\":\"offer\",\"sdp\":\"v=0\"},\"lifetime\":1,\"invitee\":\"@bob:x\"," ++ metadata_json ++ "}");
    try expectContent(outgoingContent(.{ .candidates = &.{ .{ .candidate = "a", .sdp_mid = "audio" }, .{ .candidate = "b", .sdp_m_line_index = 1 }, .{ .candidate = "" } } }), "m.call.candidates", head ++ ",\"candidates\":[{\"candidate\":\"a\",\"sdpMid\":\"audio\"},{\"candidate\":\"b\",\"sdpMLineIndex\":1},{\"candidate\":\"\"}]}");
    try expectContent(outgoingContent(.{ .answer = .{ .answer = answer_description, .streams = stream_list } }), "m.call.answer", head ++ ",\"answer\":{\"type\":\"answer\",\"sdp\":\"v=0\"}," ++ metadata_json ++ "}");
    try expectContent(outgoingContent(.{ .select_answer = "p2" }), "m.call.select_answer", head ++ ",\"selected_party_id\":\"p2\"}");
    try expectContent(outgoingContent(.reject), "m.call.reject", head ++ "}");
    try expectContent(outgoingContent(.{ .hangup = .user_hangup }), "m.call.hangup", head ++ ",\"reason\":\"user_hangup\"}");
    try expectContent(outgoingContent(.{ .hangup = .{ .other = "org.example" } }), "m.call.hangup", head ++ ",\"reason\":\"org.example\"}");
    try expectContent(outgoingContent(.{ .negotiate = .{ .description = offer_description, .lifetime_ms = 1 } }), "m.call.negotiate", head ++ ",\"description\":{\"type\":\"offer\",\"sdp\":\"v=0\"},\"lifetime\":1}");
    try expectContent(outgoingContent(.{ .negotiate = .{ .description = answer_description, .lifetime_ms = 1 } }), "m.call.negotiate", head ++ ",\"description\":{\"type\":\"answer\",\"sdp\":\"v=0\"},\"lifetime\":1}");
    try expectContent(outgoingContent(.{ .sdp_stream_metadata_changed = stream_list }), "m.call.sdp_stream_metadata_changed", head ++ "," ++ metadata_json ++ "}");
}

test "outgoing content is validated" {
    const long = @as([256]u8, @splat('a'));
    for ([_][]const u8{ "", "a b", "a/b", "a:b", "é", &long }) |id| {
        try std.testing.expectError(error.InvalidCall, calls.toJsonAlloc(gpa, .{ .call_id = id, .party_id = "p", .message = .reject }));
        try std.testing.expectError(error.InvalidCall, calls.toJsonAlloc(gpa, .{ .call_id = "c", .party_id = id, .message = .reject }));
        try std.testing.expectError(error.InvalidCall, calls.toJsonAlloc(gpa, outgoingContent(.{ .select_answer = id })));
    }
    const valid = try calls.toJsonAlloc(gpa, .{ .call_id = long[0..255], .party_id = "A9-._~", .message = .reject });
    gpa.free(valid);
    for ([_]calls.Content.Message{
        .{ .invite = .{ .offer = answer_description, .lifetime_ms = 1 } },
        .{ .invite = .{ .offer = offer_description, .lifetime_ms = 0 } },
        .{ .invite = .{ .offer = offer_description, .lifetime_ms = 1 << 53 } },
        .{ .invite = .{ .offer = .{ .type = "offer", .sdp = "" }, .lifetime_ms = 1 } },
        .{ .invite = .{ .offer = .{ .type = "offer", .sdp = "\xff" }, .lifetime_ms = 1 } },
        .{ .invite = .{ .offer = offer_description, .lifetime_ms = 1, .invitee = "bob" } },
        .{ .invite = .{ .offer = offer_description, .lifetime_ms = 1, .streams = &.{ .{ .id = "s", .purpose = .@"m.usermedia" }, .{ .id = "s", .purpose = .@"m.usermedia" } } } },
        .{ .answer = .{ .answer = offer_description } },
        .{ .negotiate = .{ .description = .{ .type = "pranswer", .sdp = "v" }, .lifetime_ms = 1 } },
        .{ .negotiate = .{ .description = offer_description, .lifetime_ms = 0 } },
        .{ .candidates = &.{} },
        .{ .candidates = &.{.{ .candidate = "a" }} },
        .{ .candidates = &.{.{ .candidate = "\xff", .sdp_mid = "a" }} },
        .{ .hangup = .{ .other = "" } },
    }) |message| try std.testing.expectError(error.InvalidCall, calls.toJsonAlloc(gpa, outgoingContent(message)));
}

test "formatting redacts session descriptions and candidates" {
    var case: Case = .{};
    defer case.deinit();
    const invite = try case.call("m.call.invite", "{" ++ ids ++ ",\"lifetime\":1,\"offer\":{\"type\":\"offer\",\"sdp\":\"" ++ sdp ++ "\"}}");
    const candidate: calls.Candidate = .{ .candidate = candidate_line, .sdp_mid = "audio" };
    const outgoing = outgoingContent(.{ .invite = .{ .offer = .{ .type = "offer", .sdp = sdp }, .lifetime_ms = 1 } });
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try out.writer.print("{f} {f} {f} {f}", .{ invite, invite.body.invite.offer, candidate, outgoing });
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "192.0.2.1") == null);
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "c1") != null);
}

test "invite expiry uses the age the server reports plus local time" {
    try std.testing.expect(!calls.isExpired(90000, 0, 90000));
    try std.testing.expect(calls.isExpired(90000, 1, 90000));
    try std.testing.expect(!calls.isExpired(90000, -5000, 1));
    try std.testing.expect(calls.isExpired(1, std.math.maxInt(i64), std.math.maxInt(u64)));
}

test "glare keeps the lesser call ID and new IDs are valid" {
    try std.testing.expect(calls.keepsOwnCall("a", "b"));
    try std.testing.expect(!calls.keepsOwnCall("b", "a"));
    try std.testing.expect(!calls.keepsOwnCall("ab", "a"));
    try std.testing.expect(calls.keepsOwnCall("B", "a"));
    const first = calls.newId(std.testing.io);
    const second = calls.newId(std.testing.io);
    try std.testing.expect(!std.mem.eql(u8, &first, &second));
    const json = try calls.toJsonAlloc(gpa, .{ .call_id = &first, .party_id = &second, .message = .reject });
    gpa.free(json);
}

test "encoding cleans up after every allocation failure" {
    try oom.sweep(struct {
        fn run(allocator: std.mem.Allocator) !void {
            const json = try calls.toJsonAlloc(allocator, outgoingContent(.{ .invite = .{ .offer = offer_description, .lifetime_ms = 1, .streams = stream_list } }));
            allocator.free(json);
        }
    }.run, .{});
}
