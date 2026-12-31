//! Connects sockets on Darwin in place of `std.Io.Threaded`, which repeats `connect` after a signal
//! (Zig 0.17.1). There the first call may go on, and the second one then fails with `ISCONN`, which
//! panics in Debug.
const std = @import("std");
const builtin = @import("builtin");
const HttpClient = @import("HttpClient.zig");
const Io = std.Io;
const Threaded = Io.Threaded;
const posix = std.posix;
const system = posix.system;
const net = Io.net;

const threaded_table = Threaded.global_single_threaded.io().vtable.*;
const table = blk: {
    var changed = threaded_table;
    changed.netConnectIp = connect;
    break :blk changed;
};

/// The same `Io`, which connects each socket only once. Any other than that of `std.Io.Threaded` stays
/// as it is.
pub fn wrap(io: Io) Io {
    if (comptime !builtin.os.tag.isDarwin()) return io;
    return if (std.meta.eql(io.vtable.*, threaded_table)) .{ .userdata = io.userdata, .vtable = &table } else io;
}

/// `poll` does not hear of a cancellation, so this is how late one may be noticed.
const max_wait_ms = 50;

fn connect(userdata: ?*anyopaque, address: *const net.IpAddress, options: net.IpAddress.ConnectOptions) net.IpAddress.ConnectError!net.Socket {
    if (options.mode != .stream or options.timeout != .none) return threaded_table.netConnectIp(userdata, address, options);
    const io: Io = .{ .userdata = userdata, .vtable = &threaded_table };
    try io.checkCancel();
    const family = Threaded.posixAddressFamily(address);
    const mode, const protocol = try Threaded.posixSocketModeProtocol(family, options.mode, options.protocol);
    const opened = system.socket(family, mode, protocol);
    switch (posix.errno(opened)) {
        .SUCCESS => {},
        .AFNOSUPPORT => return error.AddressFamilyUnsupported,
        .INVAL => return error.ProtocolUnsupportedBySystem,
        .MFILE => return error.ProcessFdQuotaExceeded,
        .NFILE => return error.SystemFdQuotaExceeded,
        .NOBUFS, .NOMEM => return error.SystemResources,
        .PROTONOSUPPORT => return error.ProtocolUnsupportedByAddressFamily,
        .PROTOTYPE => return error.SocketModeUnsupported,
        else => |err| return posix.unexpectedErrno(err),
    }
    const fd: posix.fd_t = @intCast(opened);
    errdefer Threaded.closeFd(fd);
    _ = try control(fd, posix.F.SETFD, posix.FD_CLOEXEC);
    const flags = try control(fd, posix.F.GETFL, 0);
    _ = try control(fd, posix.F.SETFL, flags | 1 << @bitOffsetOf(posix.O, "NONBLOCK"));

    var storage: Threaded.PosixAddress = undefined;
    var len = Threaded.addressToPosix(address, &storage);
    switch (posix.errno(system.connect(fd, &storage.any, len))) {
        .SUCCESS => {},
        // Interrupted or not, it goes on.
        .INTR, .INPROGRESS => try finish(io, fd),
        else => |err| return failure(err),
    }
    _ = try control(fd, posix.F.SETFL, flags);
    switch (posix.errno(system.getsockname(fd, &storage.any, &len))) {
        .SUCCESS => {},
        else => |err| return posix.unexpectedErrno(err),
    }
    return .{ .handle = fd, .address = Threaded.addressFromPosix(&storage) };
}

/// Waits for the outcome of the one `connect`.
fn finish(io: Io, fd: posix.fd_t) net.IpAddress.ConnectError!void {
    var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
    while (true) {
        const ready = system.poll(&fds, 1, max_wait_ms);
        switch (posix.errno(ready)) {
            .SUCCESS => if (ready > 0) break,
            .INTR => {},
            .NOMEM, .AGAIN => return error.SystemResources,
            else => |err| return posix.unexpectedErrno(err),
        }
        try io.checkCancel();
    }
    var code: c_int = 0;
    var len: posix.socklen_t = @sizeOf(c_int);
    switch (posix.errno(system.getsockopt(fd, posix.SOL.SOCKET, posix.SO.ERROR, @ptrCast(&code), &len))) {
        .SUCCESS => {},
        else => |err| return posix.unexpectedErrno(err),
    }
    if (code != 0) return failure(@fromBackingInt(@intCast(code)));
}

fn failure(err: posix.E) net.IpAddress.ConnectError {
    return switch (err) {
        .ADDRNOTAVAIL => error.AddressUnavailable,
        .AFNOSUPPORT => error.AddressFamilyUnsupported,
        .CONNREFUSED => error.ConnectionRefused,
        .CONNRESET => error.ConnectionResetByPeer,
        .HOSTUNREACH => error.HostUnreachable,
        .NETUNREACH => error.NetworkUnreachable,
        .TIMEDOUT => error.Timeout,
        .ACCES => error.AccessDenied,
        .NETDOWN => error.NetworkDown,
        else => posix.unexpectedErrno(err),
    };
}

fn control(fd: posix.fd_t, command: i32, value: usize) Io.UnexpectedError!usize {
    while (true) {
        const result = system.fcntl(fd, command, value);
        switch (posix.errno(result)) {
            .SUCCESS => return @intCast(result),
            .INTR => {},
            else => |err| return posix.unexpectedErrno(err),
        }
    }
}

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

test "a connection opens, is refused, and ends at a cancellation" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    // Not `wrap`, so that this runs on every POSIX system.
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &table };
    var server = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .kernel_backlog = 1 });
    const address = server.socket.address;
    {
        const stream = try address.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        try std.testing.expectEqual(0, try control(stream.socket.handle, posix.F.GETFL, 0) & 1 << @bitOffsetOf(posix.O, "NONBLOCK"));
        try std.testing.expect(stream.socket.address.getPort() != address.getPort());
        const accepted = try server.accept(io);
        accepted.close(io);
    }
    // Nobody accepts, so once the queue is full the others wait.
    var waiting: [16]Io.Future(net.IpAddress.ConnectError!net.Stream) = undefined;
    for (&waiting) |*one| one.* = try io.concurrent(net.IpAddress.connect, .{ &address, io, .{ .mode = .stream } });
    try io.sleep(.fromMilliseconds(100), .awake);
    const start = Io.Clock.awake.now(io);
    var canceled: usize = 0;
    for (&waiting) |*one| if (one.cancel(io)) |stream| stream.close(io) else |err| {
        canceled += @intFromBool(err == error.Canceled);
    };
    try std.testing.expect(canceled > 0);
    try std.testing.expect(start.durationTo(Io.Clock.awake.now(io)).nanoseconds < 5 * std.time.ns_per_s);
    server.deinit(io);
    try std.testing.expectError(error.ConnectionRefused, address.connect(io, .{ .mode = .stream }));
}
