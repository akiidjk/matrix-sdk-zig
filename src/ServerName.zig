const std = @import("std");
const ServerName = @This();

pub const jsonStringify = @import("identifiers.zig").stringify;

bytes: []const u8,
host: []const u8,
port: ?u16,

pub const ParseError = error{ InvalidHost, InvalidPort };

/// Borrows input and keeps IPv6 brackets and original casing.
pub fn parse(input: []const u8) ParseError!ServerName {
    if (input.len == 0 or input.len > 261) return error.InvalidHost;
    const end = if (input[0] == '[') ipv6: {
        const close = std.mem.findScalar(u8, input, ']') orelse return error.InvalidHost;
        const literal = input[1..close];
        if (literal.len > 45 or std.mem.findScalar(u8, literal, '%') != null) return error.InvalidHost;
        _ = std.Io.net.Ip6Address.parse(literal, 0) catch return error.InvalidHost;
        break :ipv6 close + 1;
    } else dns: {
        const end = std.mem.findScalar(u8, input, ':') orelse input.len;
        const host = input[0..end];
        if (host.len == 0 or host.len > 255) return error.InvalidHost;
        var numeric = true;
        var labels = std.mem.splitScalar(u8, host, '.');
        while (labels.next()) |label| {
            if (label.len == 0 or label.len > 63 or label[0] == '-' or label[label.len - 1] == '-') return error.InvalidHost;
            for (label) |ch| {
                if (!std.ascii.isAlphanumeric(ch) and ch != '-') return error.InvalidHost;
                numeric = numeric and std.ascii.isDigit(ch);
            }
        }
        if (numeric and std.mem.countScalar(u8, host, '.') == 3) {
            labels.reset();
            while (labels.next()) |octet| {
                if (octet.len > 3) return error.InvalidHost;
                _ = std.fmt.parseInt(u8, octet, 10) catch return error.InvalidHost;
            }
        }
        break :dns end;
    };
    var port: ?u16 = null;
    if (end < input.len) {
        if (input[end] != ':') return error.InvalidHost;
        const digits = input[end + 1 ..];
        if (digits.len == 0 or digits.len > 5) return error.InvalidPort;
        for (digits) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidPort;
        port = std.fmt.parseInt(u16, digits, 10) catch return error.InvalidPort;
    }
    return .{ .bytes = input, .host = input[0..end], .port = port };
}

test "DNS and IP server names with optional ports" {
    for ([_][]const u8{ "matrix.org", "1.2.3.4", "[1234:5678::abcd]", "[::ffff:192.0.2.1]" }) |host| {
        try std.testing.expectEqualStrings(host, (try parse(host)).host);
    }
    const server = try parse("[::1]:8448");
    try std.testing.expectEqualStrings("[::1]", server.host);
    try std.testing.expectEqual(8448, server.port.?);
    for ([_][]const u8{ "", ":80", "a..b", "a/b", "a@b", "[::1", "[abc]", "::1", "[::1]x", "[::1%lo]", "256.1.1.1" }) |host| try std.testing.expectError(error.InvalidHost, parse(host));
    for ([_][]const u8{ "a:", "a:+1", "a:1_2", "a:99999", "a:000001", "[::1]:-1" }) |host| try std.testing.expectError(error.InvalidPort, parse(host));
}
