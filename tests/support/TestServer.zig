const std = @import("std");
const TestServer = @This();
const Handler = *const fn (std.Io, []const u8, *std.Io.Writer, *TestServer) anyerror!bool;

io: std.Io,
listener: std.Io.net.Server,
task: std.Io.Future(void) = undefined,
stopping: std.atomic.Value(bool) = .init(false),
accepted: std.atomic.Value(usize) = .init(0),
requests: std.atomic.Value(usize) = .init(0),
target_hits: std.atomic.Value(usize) = .init(0),
stall_entered: std.Io.Event = .unset,
release_stall: std.Io.Event = .unset,
stall_exited: std.Io.Event = .unset,
last_target_len: std.atomic.Value(usize) = .init(0),
last_target_buf: [256]u8 = undefined,
last_method_len: std.atomic.Value(usize) = .init(0),
last_method_buf: [16]u8 = undefined,
last_headers_len: std.atomic.Value(usize) = .init(0),
last_headers_buf: [4096]u8 = undefined,
last_body_len: std.atomic.Value(usize) = .init(0),
last_body_buf: [128 * 1024]u8 = undefined,
handler: Handler,

fn recordTarget(self: *TestServer, target: []const u8) void {
    const len = @min(target.len, self.last_target_buf.len);
    @memcpy(self.last_target_buf[0..len], target[0..len]);
    self.last_target_len.store(len, .release);
}

fn recordMethod(self: *TestServer, method: []const u8) void {
    const len = @min(method.len, self.last_method_buf.len);
    @memcpy(self.last_method_buf[0..len], method[0..len]);
    self.last_method_len.store(len, .release);
}

fn recordHeaders(self: *TestServer, headers: []const u8) void {
    const len = @min(headers.len, self.last_headers_buf.len);
    @memcpy(self.last_headers_buf[0..len], headers[0..len]);
    self.last_headers_len.store(len, .release);
}

pub fn lastTarget(self: *const TestServer) []const u8 {
    return self.last_target_buf[0..self.last_target_len.load(.acquire)];
}

pub fn lastMethod(self: *const TestServer) []const u8 {
    return self.last_method_buf[0..self.last_method_len.load(.acquire)];
}

pub fn lastBody(self: *const TestServer) []const u8 {
    return self.last_body_buf[0..self.last_body_len.load(.acquire)];
}

pub fn lastHeader(self: *const TestServer, name: []const u8) ?[]const u8 {
    const raw = self.last_headers_buf[0..self.last_headers_len.load(.acquire)];
    return findRawHeader(raw, name);
}

pub fn countHeader(self: *const TestServer, name: []const u8) usize {
    const raw = self.last_headers_buf[0..self.last_headers_len.load(.acquire)];
    var count: usize = 0;
    var lines = std.mem.splitSequence(u8, raw, "\r\n");
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(line[0..colon], name)) count += 1;
    }
    return count;
}

fn findRawHeader(raw: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitSequence(u8, raw, "\r\n");
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(line[0..colon], name)) {
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return null;
}

/// The background task borrows self until deinit. Keep the server at a stable address.
pub fn start(self: *TestServer, io: std.Io, handler: Handler) !void {
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    self.* = .{ .io = io, .listener = try addr.listen(io, .{ .reuse_address = true }), .handler = handler };
    errdefer self.listener.deinit(io);
    self.task = try io.concurrent(serveLoop, .{self});
}

pub fn deinit(self: *TestServer) void {
    self.stopping.store(true, .release);
    self.release_stall.set(self.io);
    self.task.cancel(self.io);
    self.listener.deinit(self.io);
}

pub fn url(self: *const TestServer, buf: []u8, path: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buf, "http://127.0.0.1:{d}{s}", .{ self.listener.socket.address.getPort(), path });
}

pub fn replyJson(w: *std.Io.Writer, status: []const u8, body: []const u8) !bool {
    try w.print("HTTP/1.1 {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ status, body.len, body });
    return true;
}

pub fn stall(self: *TestServer) void {
    self.stall_entered.set(self.io);
    self.release_stall.wait(self.io) catch {};
    self.stall_exited.set(self.io);
}

pub fn releaseStall(self: *TestServer) !void {
    self.release_stall.set(self.io);
    try self.stall_exited.waitTimeout(self.io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    self.stall_entered.reset();
    self.release_stall.reset();
    self.stall_exited.reset();
}

pub fn expectCanceledAfterStall(self: *TestServer, future: anytype, allocator: std.mem.Allocator) !void {
    const entered = self.stall_entered.waitTimeout(self.io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    // Join even on timeout before the caller releases the client and URL.
    if (future.cancel(self.io)) |result| {
        var owned = result;
        owned.deinit(allocator);
        try entered;
        return error.TestUnexpectedResult;
    } else |err| {
        try entered;
        try std.testing.expectEqual(error.Canceled, err);
    }
}

fn readRequest(reader: *std.Io.Reader, state: *TestServer, target_buf: []u8) !?[]const u8 {
    var head: [4096]u8 = undefined;
    var len: usize = 0;
    while (true) {
        if (len >= head.len) return error.RequestTooLarge;
        var byte_buf: [1]u8 = undefined;
        reader.readSliceAll(&byte_buf) catch |err| switch (err) {
            error.EndOfStream => return if (len == 0) null else error.TruncatedRequest,
            else => return err,
        };
        head[len] = byte_buf[0];
        len += 1;
        if (len >= 4 and std.mem.eql(u8, head[len - 4 .. len], "\r\n\r\n")) break;
    }
    const line_end = std.mem.find(u8, head[0..len], "\r\n") orelse return error.InvalidRequest;
    var parts = std.mem.splitScalar(u8, head[0..line_end], ' ');
    const method = parts.next() orelse return error.InvalidRequest;
    if (!std.mem.eql(u8, method, "GET") and !std.mem.eql(u8, method, "POST") and !std.mem.eql(u8, method, "PUT") and !std.mem.eql(u8, method, "DELETE")) return error.UnexpectedMethod;
    const target = parts.next() orelse return error.InvalidRequest;
    if (target.len > target_buf.len) return error.TargetTooLong;
    @memcpy(target_buf[0..target.len], target);

    const headers_raw = head[line_end + 2 .. len - 2];
    const body_len: usize = if (findRawHeader(headers_raw, "content-length")) |cl|
        std.fmt.parseInt(usize, cl, 10) catch return error.InvalidRequest
    else
        0;
    if (body_len > state.last_body_buf.len) return error.RequestTooLarge;
    if (body_len != 0) {
        try reader.readSliceAll(state.last_body_buf[0..body_len]);
    }

    state.recordMethod(method);
    state.recordTarget(target);
    state.recordHeaders(headers_raw);
    state.last_body_len.store(body_len, .release);
    return target_buf[0..target.len];
}

fn serveLoop(state: *TestServer) void {
    const io = state.io;
    while (!state.stopping.load(.acquire)) {
        const stream = state.listener.accept(io) catch return;
        defer stream.close(io);
        _ = state.accepted.fetchAdd(1, .acq_rel);

        var read_buf: [2048]u8 = undefined;
        var write_buf: [2048]u8 = undefined;
        var reader = stream.reader(io, &read_buf);
        var writer = stream.writer(io, &write_buf);

        while (!state.stopping.load(.acquire)) {
            var target_buf: [256]u8 = undefined;
            const target = (readRequest(&reader.interface, state, &target_buf) catch break) orelse break;
            _ = state.requests.fetchAdd(1, .acq_rel);
            const keep_alive = state.handler(io, target, &writer.interface, state) catch break;
            writer.interface.flush() catch break;
            if (!keep_alive) break;
        }
    }
}
