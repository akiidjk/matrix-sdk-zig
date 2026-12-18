const std = @import("std");
const matrix = @import("matrix");
const TestServer = @import("support/TestServer.zig");

fn joined(comptime next_batch: []const u8, comptime event_id: []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ next_batch ++ "\",\"to_device\":{\"events\":[{\"type\":\"x\",\"content\":{}}]},\"rooms\":{\"join\":{\"!r\":{\"timeline\":{\"events\":[{\"type\":\"x\",\"event_id\":\"" ++
        event_id ++ "\",\"content\":{}}]}}}}}";
}

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    const path = "/_matrix/client/v3/sync?timeout=";
    if (std.mem.eql(u8, target, path ++ "0&use_state_after=true")) return TestServer.replyJson(w, "200 OK", joined("s1", "$1"));
    if (std.mem.eql(u8, target, path ++ "30000&since=s1&use_state_after=true")) {
        if (state.target_hits.fetchAdd(1, .acq_rel) == 0) return TestServer.replyJson(w, "500 Internal Server Error", "{}");
        return TestServer.replyJson(w, "200 OK", joined("s2", "$2"));
    }
    if (std.mem.eql(u8, target, path ++ "30000&since=s2&use_state_after=true")) {
        state.stall();
        return false;
    }
    return error.UnexpectedTarget;
}

fn testSession(allocator: std.mem.Allocator, server: *TestServer) !matrix.auth.Session {
    var buf: [64]u8 = undefined;
    return .init(allocator, .{
        .base_url = try server.url(&buf, ""),
        .scheme_policy = .allow_loopback_http,
        .user_id = "@alice:example.org",
        .access_token = "synthetic",
    });
}

test "next resumes from the last applied batch after failure and cancellation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, handle);
    defer server.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var session = try testSession(allocator, &server);
    defer session.deinit(allocator);
    var client = matrix.SyncClient.init(allocator, &http, &session);
    defer client.deinit();

    var first = try client.next(.{});
    defer first.deinit(allocator);
    try std.testing.expectEqual(1, first.updated.changes.rooms[0].timeline.len);
    try std.testing.expectEqual(1, first.updated.response.batch().to_device.events.len);

    var failed = try client.next(.{ .retry = .none });
    defer failed.deinit(allocator);
    try std.testing.expect(failed == .failed);
    try std.testing.expectEqualStrings("s1", client.store.next_batch.?);

    var second = try client.next(.{});
    defer second.deinit(allocator);
    try std.testing.expectEqualStrings("s2", client.store.next_batch.?);

    var future = try io.concurrent(matrix.SyncClient.next, .{ &client, matrix.SyncClient.NextOptions{} });
    try server.expectCanceledAfterStall(&future, allocator);
    try server.releaseStall();
    try std.testing.expectEqualStrings("s2", client.store.next_batch.?);
}

test "next cleans up after every allocation failure" {
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, handle);
    defer server.deinit();
    var http = matrix.HttpClient.init(std.testing.allocator, io);
    defer http.deinit();
    var session = try testSession(std.testing.allocator, &server);
    defer session.deinit(std.testing.allocator);
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        {
            var client = matrix.SyncClient.init(failing.allocator(), &http, &session);
            defer client.deinit();
            if (client.next(.{})) |outcome| {
                var owned = outcome;
                owned.deinit(failing.allocator());
                try std.testing.expect(!failing.has_induced_failure);
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expect(client.store.next_batch == null);
            }
        }
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) break;
    }
    try std.testing.expect(fail_index > 0);
}
