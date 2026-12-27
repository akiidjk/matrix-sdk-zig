//! A loopback server with a client and the session of `@alice:x`.
const std = @import("std");
const matrix = @import("matrix");
const TestServer = @import("TestServer.zig");
const Fixture = @This();
const gpa = std.testing.allocator;

pub const token = "synthetic-token";

server: TestServer,
client: matrix.HttpClient,
session: matrix.auth.Session,

/// Call on a stable address.
pub fn init(self: *Fixture, handler: @FieldType(TestServer, "handler")) !void {
    try self.server.start(std.testing.io, handler);
    errdefer self.server.deinit();
    self.client = .init(gpa, std.testing.io);
    errdefer self.client.deinit();
    self.session = try self.newSession("");
}

pub fn deinit(self: *Fixture) void {
    self.session.deinit(gpa);
    self.client.deinit();
    self.server.deinit();
}

fn newSession(self: *Fixture, prefix: []const u8) !matrix.auth.Session {
    var buf: [128]u8 = undefined;
    return .init(gpa, .{
        .base_url = try self.server.url(&buf, prefix),
        .scheme_policy = .allow_loopback_http,
        .user_id = "@alice:x",
        .access_token = token,
    });
}

/// Puts `prefix` before the path of later requests, so the handler can tell cases apart.
pub fn usePath(self: *Fixture, prefix: []const u8) !void {
    const session = try self.newSession(prefix);
    self.session.deinit(gpa);
    self.session = session;
}

pub fn expectRequest(self: *const Fixture, method: []const u8, target: []const u8, body: []const u8) !void {
    try std.testing.expectEqualStrings(target, self.server.lastTarget());
    try std.testing.expectEqualStrings(method, self.server.lastMethod());
    try std.testing.expectEqualStrings(body, self.server.lastBody());
    try std.testing.expectEqualStrings("Bearer " ++ token, self.server.lastHeader("authorization").?);
}

/// Runs `func(allocator, args...)`, which returns an outcome, with a failure at every allocation in turn.
/// No run may leave `secret` in the memory it freed.
pub fn expectWiped(comptime func: anytype, args: anytype, secret: []const u8) !void {
    const memory = try gpa.alloc(u8, 1024 * 1024);
    defer gpa.free(memory);
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        @memset(memory, 0);
        var fixed: std.heap.FixedBufferAllocator = .init(memory);
        var failing: std.testing.FailingAllocator = .init(fixed.allocator(), .{ .fail_index = fail_index, .resize_fail_index = 0 });
        if (@call(.auto, func, .{failing.allocator()} ++ args)) |result| {
            var outcome = result;
            outcome.deinit(failing.allocator());
        } else |err| if (err != error.OutOfMemory) return err;
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        try std.testing.expect(std.mem.find(u8, memory, secret) == null);
        if (!failing.has_induced_failure) return std.testing.expect(fail_index > 0);
    }
}
