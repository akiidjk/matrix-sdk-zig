const std = @import("std");
const TlsProbe = @This();

io: std.Io,
listener: std.Io.net.Server,
task: std.Io.Future(void) = undefined,
body: []const u8,
saw_tls_client_hello: std.atomic.Value(bool) = .init(false),
saw_plaintext_http: std.atomic.Value(bool) = .init(false),

/// The background task borrows self and `body` until deinit.
/// Keep the probe at a stable address.
pub fn start(self: *TlsProbe, io: std.Io, body: []const u8) !void {
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    self.* = .{
        .io = io,
        .listener = try addr.listen(io, .{ .reuse_address = true }),
        .body = body,
    };
    errdefer self.listener.deinit(io);
    self.task = try io.concurrent(serve, .{self});
}

pub fn deinit(self: *TlsProbe) void {
    self.task.cancel(self.io);
    self.listener.deinit(self.io);
}

pub fn port(self: *const TlsProbe) u16 {
    return self.listener.socket.address.getPort();
}

pub fn sawTlsClientHello(self: *const TlsProbe) bool {
    return self.saw_tls_client_hello.load(.acquire);
}

pub fn sawPlaintextHttp(self: *const TlsProbe) bool {
    return self.saw_plaintext_http.load(.acquire);
}

fn serve(self: *TlsProbe) void {
    const io = self.io;
    const stream = self.listener.accept(io) catch return;
    defer stream.close(io);

    var read_buf: [64]u8 = undefined;
    var reader = stream.reader(io, &read_buf);
    var first: [4]u8 = undefined;
    reader.interface.readSliceAll(&first) catch return;
    if (first[0] == 0x16 and first[1] == 0x03) {
        self.saw_tls_client_hello.store(true, .release);
    } else if (std.mem.eql(u8, &first, "GET ") or std.mem.eql(u8, &first, "POST")) {
        self.saw_plaintext_http.store(true, .release);
    }

    // Reply with plaintext HTTP; an HTTPS client must reject this, never parse it.
    var write_buf: [256]u8 = undefined;
    var writer = stream.writer(io, &write_buf);
    writer.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n", .{self.body.len}) catch return;
    writer.interface.writeAll(self.body) catch return;
    writer.interface.flush() catch {};
}
