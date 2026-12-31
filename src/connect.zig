//! Tests of the connections that `HttpClient` opens.
const std = @import("std");
const builtin = @import("builtin");
const HttpClient = @import("HttpClient.zig");

test "a signal while connecting does not fail the connection" {
    if (builtin.os.tag == .windows or !builtin.link_libc) return error.SkipZigTest;
    var http: HttpClient = .init(std.testing.allocator, std.testing.io);
    defer http.deinit();
    const io = http.client.io;
    var server = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{});
    defer server.deinit(io);
    // A late cancellation of an earlier call reaches a thread of `std.Io.Threaded` as this signal.
    const Sender = struct {
        fn run(target: std.c.pthread_t, stop: *std.atomic.Value(bool)) void {
            while (!stop.load(.acquire)) _ = std.c.pthread_kill(target, .IO);
        }
    };
    var stop: std.atomic.Value(bool) = .init(false);
    const sender = try std.Thread.spawn(.{}, Sender.run, .{ std.c.pthread_self(), &stop });
    defer sender.join();
    defer stop.store(true, .release);
    for (0..2000) |_| {
        const stream = try server.socket.address.connect(io, .{ .mode = .stream });
        stream.close(io);
        const accepted = try server.accept(io);
        accepted.close(io);
    }
}
