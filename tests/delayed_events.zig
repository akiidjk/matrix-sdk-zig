const std = @import("std");
const matrix = @import("matrix");
const Fixture = @import("support/Fixture.zig");
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const delayed = matrix.delayed_events;
const gpa = std.testing.allocator;

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    const Refusal = struct { []const u8, []const u8, []const u8 };
    const is_check = std.mem.endsWith(u8, target, "/state/m.room.encryption/");
    if (is_check) {
        if (std.mem.startsWith(u8, target, "/encrypted")) return TestServer.replyJson(w, "200 OK", "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}");
        if (std.mem.startsWith(u8, target, "/unsure")) return TestServer.replyJson(w, "500 Internal Server Error", "");
        return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}");
    }
    for ([_]Refusal{
        .{ "/gone", "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}" },
        .{ "/old", "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"No\"}" },
        .{ "/conflict", "409 Conflict", "{\"errcode\":\"M_UNKNOWN\",\"error\":\"Already sent\"}" },
        .{ "/bareconflict", "409 Conflict", "" },
        .{ "/limit", "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":2000}" },
        .{ "/long", "400 Bad Request", "{\"errcode\":\"M_DELAY_TOO_LARGE\",\"error\":\"Long\"}" },
        .{ "/synapse", "400 Bad Request", "{\"errcode\":\"M_UNKNOWN\",\"error\":\"Long\",\"org.matrix.msc4140.errcode\":\"M_MAX_DELAY_EXCEEDED\",\"org.matrix.msc4140.max_delay\":86400000}" },
        .{ "/disabled", "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}" },
        .{ "/immediate", "200 OK", "{\"event_id\":\"$sent\"}" },
        .{ "/list", "200 OK", "[]" },
    }) |refusal| if (std.mem.startsWith(u8, target, refusal[0])) return TestServer.replyJson(w, refusal[1], refusal[2]);
    if (std.mem.endsWith(u8, target, "/capabilities")) {
        if (std.mem.startsWith(u8, target, "/none")) return TestServer.replyJson(w, "200 OK", "{\"capabilities\":{\"m.change_password\":{\"enabled\":true}}}");
        if (std.mem.startsWith(u8, target, "/off")) return TestServer.replyJson(w, "200 OK", "{\"capabilities\":{\"m.delayed_events\":{\"max_delay_ms\":0,\"max_scheduled\":5}}}");
        if (std.mem.startsWith(u8, target, "/unstable")) return TestServer.replyJson(w, "200 OK", "{\"capabilities\":{\"org.matrix.msc4140.delayed_events\":{\"max_delay_ms\":7,\"max_scheduled\":5}}}");
        return TestServer.replyJson(w, "200 OK", "{\"capabilities\":{\"m.delayed_events\":{\"max_delay_ms\":86400000,\"max_scheduled\":100}}}");
    }
    if (std.mem.eql(u8, state.lastMethod(), "GET")) {
        if (std.mem.startsWith(u8, target, "/sent")) return TestServer.replyJson(w, "200 OK", "{\"delay_id\":\"d\",\"room_id\":\"!r:x\",\"type\":\"m.rtc.member\",\"delay_ms\":1,\"delayed_since_ts\":2,\"content\":{},\"finalised\":{\"finalised_ts\":3,\"event_id\":\"$e\"}}");
        return TestServer.replyJson(w, "200 OK", "{\"delay_id\":\"d\",\"room_id\":\"!r:x\",\"type\":\"t\",\"state_key\":\"\",\"delay_ms\":60000,\"delayed_since_ts\":2,\"content\":{\"a\":1}}");
    }
    if (std.mem.eql(u8, state.lastMethod(), "PUT")) return TestServer.replyJson(w, "200 OK", "{\"delay_id\":\"syd/1\"}");
    return TestServer.replyJson(w, "200 OK", "{}");
}

const state_request: delayed.Schedule = .{
    .mode = .stable,
    .room_id = "!r:x",
    .event_type = "org.matrix.msc3401.call.member",
    .transaction_id = "t/1",
    .content_json = "{}",
    .state_key = "_@alice:x_D",
    .delay_ms = 8000,
};
const message_request: delayed.Schedule = .{
    .mode = .stable,
    .room_id = "!r:x",
    .event_type = "m.rtc.member",
    .transaction_id = "t",
    .content_json = "{\"a\":1}",
    .delay_ms = 8000,
    .sticky_duration_ms = 3600000,
};

test "schedule uses the form of each mode" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    const unstable = "/_matrix/client/unstable/org.matrix.msc4140/rooms/%21r%3Ax/delayed_event/";
    const Case = struct { delayed.Mode, delayed.Schedule, []const u8, []const u8 };
    for ([_]Case{
        .{ .stable, state_request, "/_matrix/client/v3/rooms/%21r%3Ax/delayed_event/org.matrix.msc3401.call.member/t%2F1", "{\"delay_ms\":8000,\"content\":{},\"state_key\":\"_@alice:x_D\"}" },
        .{ .stable, message_request, "/_matrix/client/v3/rooms/%21r%3Ax/delayed_event/m.rtc.member/t", "{\"delay_ms\":8000,\"content\":{\"a\":1},\"sticky_duration_ms\":3600000}" },
        .{ .msc4140, state_request, unstable ++ "org.matrix.msc3401.call.member/t%2F1", "{\"delay_ms\":8000,\"content\":{},\"state_key\":\"_@alice:x_D\"}" },
        .{ .msc4140, message_request, unstable ++ "m.rtc.member/t", "{\"delay_ms\":8000,\"content\":{\"a\":1},\"org.matrix.msc4354.sticky_duration_ms\":3600000}" },
        .{ .legacy_query, state_request, "/_matrix/client/v3/rooms/%21r%3Ax/state/org.matrix.msc3401.call.member/_%40alice%3Ax_D?org.matrix.msc4140.delay=8000", "{}" },
        .{ .legacy_query, message_request, "/_matrix/client/v3/rooms/%21r%3Ax/send/m.rtc.member/t?org.matrix.msc4140.delay=8000&org.matrix.msc4354.sticky_duration_ms=3600000", "{\"a\":1}" },
    }) |case| {
        var request = case[1];
        request.mode = case[0];
        var outcome = try delayed.schedule(&fixture.client, gpa, &fixture.session, request, .{});
        defer outcome.deinit(gpa);
        try std.testing.expectEqualStrings("syd/1", outcome.delay_id);
        try fixture.expectRequest("PUT", case[2], case[3]);
    }
}

test "schedule never sends a plaintext message to an encrypted room" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    for ([_]struct { []const u8, std.meta.Tag(matrix.send.Failure) }{ .{ "/encrypted", .encrypted_room }, .{ "/unsure", .encryption_check } }) |case| {
        try fixture.usePath(case[0]);
        for ([_]delayed.Mode{ .stable, .msc4140, .legacy_query }) |mode| {
            var request = message_request;
            request.mode = mode;
            var outcome = try delayed.schedule(&fixture.client, gpa, &fixture.session, request, .{});
            defer outcome.deinit(gpa);
            try std.testing.expectEqual(case[1], std.meta.activeTag(outcome.failed));
            try std.testing.expectEqualStrings("GET", fixture.server.lastMethod());
        }
    }
    try std.testing.expectEqual(6, fixture.server.requests.load(.acquire));
    // Ciphertext and state need no check.
    try fixture.usePath("/encrypted");
    var ciphertext = message_request;
    ciphertext.event_type = "m.room.encrypted";
    for ([_]delayed.Schedule{ ciphertext, state_request }) |request| {
        var outcome = try delayed.schedule(&fixture.client, gpa, &fixture.session, request, .{});
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome == .delay_id);
    }
    try std.testing.expectEqual(8, fixture.server.requests.load(.acquire));
}

test "schedule validates before connecting" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    var bad: [10]delayed.Schedule = @splat(message_request);
    bad[0].room_id = "r";
    bad[1].event_type = "";
    bad[2].event_type = "m.room.redaction";
    bad[3].transaction_id = "..";
    bad[4].content_json = "[]";
    bad[5].delay_ms = 0;
    bad[6].delay_ms = 1 << 53;
    bad[7].sticky_duration_ms = 0;
    bad[8].state_key = "";
    bad[9].transaction_id = "";
    for (bad) |request| {
        var outcome = try delayed.schedule(&fixture.client, gpa, &fixture.session, request, .{});
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    for ([_][]const u8{ "", ".." }) |id| {
        var managed = try delayed.manage(&fixture.client, gpa, &fixture.session, .stable, id, .send, .{});
        defer managed.deinit(gpa);
        try std.testing.expect(managed.failed == .invalid_request);
        var status = try delayed.get(&fixture.client, gpa, &fixture.session, .stable, id, .{});
        defer status.deinit(gpa);
        try std.testing.expect(status.failed == .invalid_request);
    }
    try std.testing.expectEqual(0, fixture.server.requests.load(.acquire));
}

test "manage uses the form of each mode" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    const unstable = "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/a%2Fb";
    const Case = struct { delayed.Mode, delayed.Action, []const u8, []const u8 };
    for ([_]Case{
        .{ .stable, .restart, "/_matrix/client/v1/delayed_events/a%2Fb/restart", "{}" },
        .{ .stable, .cancel, "/_matrix/client/v1/delayed_events/a%2Fb/cancel", "{}" },
        .{ .stable, .send, "/_matrix/client/v1/delayed_events/a%2Fb/send", "{}" },
        .{ .msc4140, .send, unstable ++ "/send", "{}" },
        .{ .legacy_query, .restart, unstable, "{\"action\":\"restart\"}" },
    }) |case| {
        var outcome = try delayed.manage(&fixture.client, gpa, &fixture.session, case[0], "a/b", case[1], .{});
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome == .done);
        try fixture.expectRequest("POST", case[2], case[3]);
    }
}

test "refusals of schedule, manage and get keep their meaning" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    for ([_]struct { []const u8, delayed.Problem }{
        .{ "/gone", .not_found },
        .{ "/old", .unsupported },
        .{ "/conflict", .conflict },
        .{ "/bareconflict", .conflict },
        .{ "/limit", .rate_limited },
        .{ "/long", .{ .delay_too_large = null } },
        .{ "/synapse", .{ .delay_too_large = 86400000 } },
        .{ "/disabled", .other },
    }) |case| {
        try fixture.usePath(case[0]);
        var scheduled = try delayed.schedule(&fixture.client, gpa, &fixture.session, message_request, .{});
        defer scheduled.deinit(gpa);
        try std.testing.expectEqualDeep(case[1], delayed.problem(scheduled.failed));
        var managed = try delayed.manage(&fixture.client, gpa, &fixture.session, .stable, "d", .restart, .{});
        defer managed.deinit(gpa);
        try std.testing.expectEqualDeep(case[1], delayed.problem(managed.failed));
        var status = try delayed.get(&fixture.client, gpa, &fixture.session, .stable, "d", .{});
        defer status.deinit(gpa);
        try std.testing.expectEqualDeep(case[1], delayed.problem(status.failed));
        if (case[1] == .rate_limited) try std.testing.expectEqual(2000, managed.failed.matrix_error.value.retry_after_ms.?);
    }
    // The server ignored the delay. Such an answer must not look scheduled.
    for ([_][]const u8{ "/immediate", "/list" }) |prefix| {
        try fixture.usePath(prefix);
        var outcome = try delayed.schedule(&fixture.client, gpa, &fixture.session, state_request, .{});
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome.failed == .invalid_response);
        try std.testing.expectEqualDeep(.other, delayed.problem(outcome.failed));
    }
}

test "get and getCapabilities decode their answers" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    var waiting = try delayed.get(&fixture.client, gpa, &fixture.session, .stable, "d/1", .{});
    defer waiting.deinit(gpa);
    try fixture.expectRequest("GET", "/_matrix/client/v1/delayed_events/d%2F1", "");
    const fields = waiting.status.fields();
    try std.testing.expectEqual(60000, fields.delay_ms);
    try std.testing.expectEqualStrings("", fields.state_key.?);
    try std.testing.expect(fields.finalised == null and fields.content.object.get("a") != null);
    try fixture.usePath("/sent");
    var sent = try delayed.get(&fixture.client, gpa, &fixture.session, .msc4140, "d", .{});
    defer sent.deinit(gpa);
    try fixture.expectRequest("GET", "/sent/_matrix/client/unstable/org.matrix.msc4140/delayed_events/d", "");
    try std.testing.expectEqualStrings("$e", sent.status.fields().finalised.?.event_id.?);

    for ([_]struct { []const u8, delayed.Capabilities, bool }{
        .{ "", .{ .max_delay_ms = 86400000, .max_scheduled = 100 }, true },
        .{ "/unstable", .{ .max_delay_ms = 7, .max_scheduled = 5 }, true },
        .{ "/off", .{ .max_delay_ms = 0, .max_scheduled = 5 }, false },
        .{ "/none", .{}, false },
    }) |case| {
        try fixture.usePath(case[0]);
        var outcome = try delayed.getCapabilities(&fixture.client, gpa, &fixture.session, .{});
        defer outcome.deinit(gpa);
        try std.testing.expectEqualDeep(case[1], outcome.capabilities);
        try std.testing.expectEqual(case[2], outcome.capabilities.enabled());
    }
    try fixture.usePath("/list");
    var bad = try delayed.getCapabilities(&fixture.client, gpa, &fixture.session, .{});
    defer bad.deinit(gpa);
    try std.testing.expect(bad.failed == .invalid_response);
}

test "delayed event requests clean up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    for ([_][]const u8{ "", "/conflict", "/encrypted" }) |prefix| {
        try fixture.usePath(prefix);
        try oom.sweep(struct {
            fn run(allocator: std.mem.Allocator, f: *Fixture) !void {
                var scheduled = try delayed.schedule(&f.client, allocator, &f.session, message_request, .{});
                scheduled.deinit(allocator);
                var managed = try delayed.manage(&f.client, allocator, &f.session, .stable, "d", .send, .{});
                managed.deinit(allocator);
                var status = try delayed.get(&f.client, allocator, &f.session, .stable, "d", .{});
                status.deinit(allocator);
                var capabilities = try delayed.getCapabilities(&f.client, allocator, &f.session, .{});
                capabilities.deinit(allocator);
            }
        }.run, .{&fixture});
    }
}
