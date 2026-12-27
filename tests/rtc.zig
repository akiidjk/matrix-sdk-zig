const std = @import("std");
const matrix = @import("matrix");
const Fixture = @import("support/Fixture.zig");
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const rtc = matrix.rtc;
const gpa = std.testing.allocator;

const jwt = "synthetic.livekit.jwt";
const mixed_foci =
    \\[7,{},{"type":1},{"type":"livekit"},{"type":"livekit","livekit_service_url":"http://sfu.example.org"},
    \\{"type":"livekit","livekit_service_url":"https://user:pw@sfu.example.org"},
    \\{"type":"m.livekit","url":"https://sfu.example.org"},{"type":"livekit","livekit_service_url":2},
    \\{"type":"livekit","livekit_service_url":"https://x","server_name":"x"},
    \\{"type":"livekit","livekit_service_url":"https://sfu.example.org/jwt"},
    \\{"type":"org.example.p2p","key":1},
    \\{"type":"m.livekit","url":"wss://sfu.example.org","server_name":"example.org"}]
;

fn expectFoci(items: []const rtc.Transport) !void {
    try std.testing.expectEqual(3, items.len);
    try std.testing.expectEqualDeep(rtc.LiveKit{ .service_url = "https://sfu.example.org/jwt" }, items[0].livekit);
    try std.testing.expect(items[1].unknown.object.get("key") != null);
    try std.testing.expectEqualDeep(rtc.LiveKit{ .url = "wss://sfu.example.org", .server_name = "example.org" }, items[2].livekit);
}

test "well-known foci skip malformed entries" {
    const base = "{\"m.homeserver\":{\"base_url\":\"https://hs.example.org\"}";
    inline for (.{ "org.matrix.msc4143.rtc_foci", "m.rtc_foci" }) |name| {
        const body = base ++ ",\"" ++ name ++ "\":" ++ mixed_foci ++ "}";
        var foci = try rtc.parseWellKnownFoci(gpa, body);
        defer foci.deinit();
        try expectFoci(foci.items);
        // The same document still names its homeserver.
        var server = try matrix.discovery.parseWellKnownResponse(gpa, 200, body, 64 * 1024);
        defer server.deinit(gpa);
        try std.testing.expectEqualStrings("https://hs.example.org", server.homeserver_url);
    }
    for ([_][]const u8{ base ++ "}", base ++ ",\"org.matrix.msc4143.rtc_foci\":{}}", base ++ ",\"m.rtc_foci\":null}" }) |body| {
        var none = try rtc.parseWellKnownFoci(gpa, body);
        defer none.deinit();
        try std.testing.expectEqual(0, none.items.len);
    }
    try std.testing.expectError(error.InvalidRtc, rtc.parseWellKnownFoci(gpa, "[]"));
    try oom.sweep(struct {
        fn run(allocator: std.mem.Allocator) !void {
            var foci = try rtc.parseWellKnownFoci(allocator, "{\"m.rtc_foci\":" ++ mixed_foci ++ "}");
            foci.deinit();
        }
    }.run, .{});
}

test "a call room is recognized by its type" {
    const v11 = ",\"room_version\":\"11\"}";
    for ([_]struct { []const u8, bool }{ .{ rtc.creation_content[0 .. rtc.creation_content.len - 1] ++ v11, true }, .{ "{\"type\":\"m.space\"" ++ v11, false }, .{ "{\"x\":1" ++ v11, false } }) |case| {
        const json = try std.fmt.allocPrint(gpa, "{{\"type\":\"m.room.create\",\"state_key\":\"\",\"sender\":\"@a:x\",\"content\":{s}}}", .{case[0]});
        defer gpa.free(json);
        const doc = try matrix.parseJson(gpa, json);
        defer doc.deinit();
        const create = try matrix.community_events.Create.parse(try matrix.Event.fromValue(doc.value));
        try std.testing.expectEqual(case[1], create.isCallRoom());
    }
}

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/old")) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/bad")) return TestServer.replyJson(w, "200 OK", "{\"jwt\":\"" ++ jwt ++ " \",\"transports\":{}}");
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.endsWith(u8, target, "/get_token")) return TestServer.replyJson(w, "200 OK", "{\"jwt\":\"" ++ jwt ++ "\"}");
    if (std.mem.find(u8, target, "unstable") != null) return TestServer.replyJson(w, "200 OK", "{\"rtc_transports\":" ++ mixed_foci ++ "}");
    return TestServer.replyJson(w, "200 OK", "{\"transports\":" ++ mixed_foci ++ "}");
}

test "getTransports reads both forms and reports failures" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    for ([_]struct { rtc.TransportMode, []const u8 }{
        .{ .stable, "/_matrix/client/v1/rtc/transports" },
        .{ .msc4143, "/_matrix/client/unstable/org.matrix.msc4143/rtc/transports" },
    }) |case| {
        var outcome = try rtc.getTransports(&fixture.client, gpa, &fixture.session, case[0], .{});
        defer outcome.deinit(gpa);
        try fixture.expectRequest("GET", case[1], "");
        try expectFoci(outcome.transports.items);
    }
    for ([_]struct { []const u8, std.meta.Tag(matrix.rooms.Failure) }{ .{ "/old", .matrix_error }, .{ "/bad", .invalid_response }, .{ "/redirect", .http_status } }) |case| {
        try fixture.usePath(case[0]);
        var outcome = try rtc.getTransports(&fixture.client, gpa, &fixture.session, .stable, .{});
        defer outcome.deinit(gpa);
        try std.testing.expectEqual(case[1], std.meta.activeTag(outcome.failed));
    }
}

const token_request: rtc.LiveKitTokenRequest = .{ .url = "wss://sfu.example.org", .room_id = "!r:x", .slot_id = "m.call#ROOM", .member_id = "m1" };

test "requestLiveKitToken asks only the homeserver and redacts the token" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    var outcome = try rtc.requestLiveKitToken(&fixture.client, gpa, &fixture.session, token_request, .{});
    defer outcome.deinit(gpa);
    try fixture.expectRequest("POST", "/_matrix/client/v1/rtc/livekit/get_token", "{\"url\":\"wss://sfu.example.org\",\"room_id\":\"!r:x\",\"slot_id\":\"m.call#ROOM\",\"member_id\":\"m1\"}");
    try std.testing.expectEqualStrings(jwt, outcome.token.jwt);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try out.writer.print("{f}", .{outcome.token});
    try std.testing.expect(std.mem.find(u8, out.written(), jwt) == null);

    var remote = token_request;
    remote.mode = .msc4143;
    remote.server_name = "example.org";
    var unstable = try rtc.requestLiveKitToken(&fixture.client, gpa, &fixture.session, remote, .{});
    defer unstable.deinit(gpa);
    try fixture.expectRequest("POST", "/_matrix/client/unstable/io.element.msc4195/rtc/livekit/get_token", "{\"server_name\":\"example.org\",\"url\":\"wss://sfu.example.org\",\"room_id\":\"!r:x\",\"slot_id\":\"m.call#ROOM\",\"member_id\":\"m1\"}");
}

test "requestLiveKitToken validates before connecting and reports failures" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    var bad: [10]rtc.LiveKitTokenRequest = @splat(token_request);
    bad[0].url = "ws://sfu.example.org";
    bad[1].url = "https://sfu.example.org";
    bad[2].url = "wss://";
    bad[3].url = "wss://user:pw@sfu.example.org";
    bad[4].url = "wss://sfu.example.org/?access_token=x";
    bad[5].room_id = "r";
    bad[6].slot_id = "";
    bad[7].member_id = "\xff";
    bad[8].server_name = "a b";
    bad[9].url = "";
    for (bad) |request| {
        var outcome = try rtc.requestLiveKitToken(&fixture.client, gpa, &fixture.session, request, .{});
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    try std.testing.expectEqual(0, fixture.server.requests.load(.acquire));
    for ([_]struct { []const u8, std.meta.Tag(matrix.rooms.Failure) }{ .{ "/forbidden", .matrix_error }, .{ "/bad", .invalid_response }, .{ "/redirect", .http_status } }) |case| {
        try fixture.usePath(case[0]);
        var outcome = try rtc.requestLiveKitToken(&fixture.client, gpa, &fixture.session, token_request, .{});
        defer outcome.deinit(gpa);
        try std.testing.expectEqual(case[1], std.meta.activeTag(outcome.failed));
    }
    try std.testing.expectEqual(3, fixture.server.requests.load(.acquire));
}

test "requestLiveKitToken wipes the token on success, failure and every failed allocation" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    for ([_][]const u8{ "", "/bad" }) |prefix| {
        try fixture.usePath(prefix);
        try Fixture.expectWiped(struct {
            fn run(allocator: std.mem.Allocator, f: *Fixture) !rtc.LiveKitTokenOutcome {
                return rtc.requestLiveKitToken(&f.client, allocator, &f.session, token_request, .{});
            }
        }.run, .{&fixture}, jwt);
    }
    try fixture.usePath("");
    try oom.sweep(struct {
        fn run(allocator: std.mem.Allocator, f: *Fixture) !void {
            var outcome = try rtc.getTransports(&f.client, allocator, &f.session, .stable, .{});
            outcome.deinit(allocator);
        }
    }.run, .{&fixture});
}
