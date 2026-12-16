const std = @import("std");
const UserId = @This();
const ServerName = @import("ServerName.zig");

pub const jsonStringify = @import("identifiers.zig").stringify;

bytes: []const u8,
localpart: []const u8,
server: ServerName,

pub const ParseError = ServerName.ParseError || error{ InvalidUserId, InvalidLocalpart };

/// Borrows input. Validates the grammar for newly issued identifiers.
pub fn parse(input: []const u8) ParseError!UserId {
    const user = try parseHistorical(input);
    const localpart = user.localpart;
    if (localpart.len == 0) return error.InvalidLocalpart;
    for (localpart) |ch| switch (ch) {
        'a'...'z', '0'...'9', '-', '.', '=', '_', '/', '+' => {},
        else => return error.InvalidLocalpart,
    };
    return user;
}

/// Borrows input. Accepts historical senders as required by Matrix v1.19.
pub fn parseHistorical(input: []const u8) ParseError!UserId {
    if (input.len > 255 or input.len == 0 or input[0] != '@') return error.InvalidUserId;
    const end = std.mem.findScalar(u8, input, ':') orelse return error.InvalidUserId;
    const localpart = input[1..end];
    if (!std.unicode.utf8ValidateSlice(localpart) or std.mem.findScalar(u8, localpart, 0) != null) return error.InvalidLocalpart;
    return .{ .bytes = input, .localpart = localpart, .server = try ServerName.parse(input[end + 1 ..]) };
}

test "historical senders can have empty, uppercase or Unicode localparts" {
    for ([_][]const u8{ "@:example.org", "@Alice:example.org", "@è è:example.org" }) |input| {
        try std.testing.expectError(error.InvalidLocalpart, parse(input));
        try std.testing.expectEqualStrings(input, (try UserId.parseHistorical(input)).bytes);
    }
}

test "user identifiers are bounded by bytes including sigil and domain" {
    const longest = "@" ++ @as([252]u8, @splat('a')) ++ ":x";
    _ = try parse(longest);
    try std.testing.expectError(error.InvalidUserId, parse(longest ++ "x"));
    try std.testing.expectError(error.InvalidUserId, parseHistorical("@" ++ longest[1..253] ++ "é:x"));
    for ([_][]const u8{ "", "x", "@missing", "!a:x" }) |input| try std.testing.expectError(error.InvalidUserId, parse(input));
    for ([_][]const u8{ "@a\x00b:x", "@\xff:x", "@\xed\xa0\x80:x" }) |input| try std.testing.expectError(error.InvalidLocalpart, parseHistorical(input));
}

test "fuzz user ID round trip" {
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) !void {
            var bytes: [300]u8 = undefined;
            const input = bytes[0..smith.slice(&bytes)];
            const user = parseHistorical(input) catch return;
            var buffer: [255]u8 = undefined;
            const output = try std.fmt.bufPrint(&buffer, "@{s}:{s}", .{ user.localpart, user.server.bytes });
            try std.testing.expectEqualStrings(input, output);
            if (parse(input)) |strict| {
                try std.testing.expect(strict.localpart.len != 0);
                try std.testing.expectEqualStrings(user.bytes, strict.bytes);
            } else |err| try std.testing.expectEqual(error.InvalidLocalpart, err);
        }
    }.run, .{ .corpus = &.{ "@alice:example.org", "@:x", "@a:[::1]:443", "@a:\x00" } });
}
