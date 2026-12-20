//! Borrowed Matrix v1.19 `mxc://<server-name>/<media-id>` content URI.
const std = @import("std");
const MxcUri = @This();
const ServerName = @import("ServerName.zig");

pub const scheme = "mxc://";
/// Conservative segment limit matching Matrix identifier bounds.
pub const max_media_id_bytes: usize = 255;

pub const jsonStringify = @import("identifiers.zig").stringify;

bytes: []const u8,
server_name: ServerName,
media_id: []const u8,

pub const ParseError = error{InvalidMxcUri};

/// Borrows `input` and validates exact `mxc://<server-name>/<media-id>` syntax.
///
/// Per Matrix v1.19, `<media-id>` is restricted to `[A-Za-z0-9_-]` (and bounded
/// to 1..=255 bytes), preventing path traversal, percent-encoding, queries,
/// fragments, extra slashes, whitespace, control characters and non-ASCII.
pub fn parse(input: []const u8) ParseError!MxcUri {
    if (!std.mem.startsWith(u8, input, scheme)) return error.InvalidMxcUri;
    const rest = input[scheme.len..];
    const slash = std.mem.findScalar(u8, rest, '/') orelse return error.InvalidMxcUri;
    const server_name = ServerName.parse(rest[0..slash]) catch return error.InvalidMxcUri;
    const media_id = rest[slash + 1 ..];
    if (media_id.len == 0 or media_id.len > max_media_id_bytes) return error.InvalidMxcUri;
    for (media_id) |ch| {
        switch (ch) {
            'A'...'Z', 'a'...'z', '0'...'9', '_', '-' => {},
            else => return error.InvalidMxcUri,
        }
    }
    return .{
        .bytes = input,
        .server_name = server_name,
        .media_id = media_id,
    };
}

pub fn format(self: MxcUri, w: *std.Io.Writer) std.Io.Writer.Error!void {
    try w.writeAll(self.bytes);
}

fn fuzzSeed(comptime s: []const u8) []const u8 {
    const len: u32 = @intCast(s.len);
    const prefix = [4]u8{
        @intCast(len & 0xff),
        @intCast((len >> 8) & 0xff),
        @intCast((len >> 16) & 0xff),
        @intCast((len >> 24) & 0xff),
    };
    return &(prefix ++ s[0..s.len].*);
}

test "valid mxc URIs borrow server name and media ID" {
    const cases = [_]struct {
        input: []const u8,
        server: []const u8,
        port: ?u16,
        media_id: []const u8,
    }{
        .{ .input = "mxc://matrix.org/FHyPlCeYUSFFxlgbQYZmoEoe", .server = "matrix.org", .port = null, .media_id = "FHyPlCeYUSFFxlgbQYZmoEoe" },
        .{ .input = "mxc://example.org:8448/abc_123-XYZ", .server = "example.org:8448", .port = 8448, .media_id = "abc_123-XYZ" },
        .{ .input = "mxc://127.0.0.1:8008/a", .server = "127.0.0.1:8008", .port = 8008, .media_id = "a" },
        .{ .input = "mxc://[::1]:8448/media-id", .server = "[::1]:8448", .port = 8448, .media_id = "media-id" },
        .{ .input = "mxc://[2001:db8::1]/MEDIA_01", .server = "[2001:db8::1]", .port = null, .media_id = "MEDIA_01" },
        .{ .input = "mxc://Matrix.Org/ID", .server = "Matrix.Org", .port = null, .media_id = "ID" },
    };
    for (cases) |c| {
        const parsed = try parse(c.input);
        try std.testing.expectEqualStrings(c.input, parsed.bytes);
        try std.testing.expectEqualStrings(c.server, parsed.server_name.bytes);
        try std.testing.expectEqual(c.port, parsed.server_name.port);
        try std.testing.expectEqualStrings(c.media_id, parsed.media_id);
        try std.testing.expect(parsed.bytes.ptr + scheme.len == parsed.server_name.bytes.ptr);
        try std.testing.expect(parsed.server_name.bytes.ptr + parsed.server_name.bytes.len + 1 == parsed.media_id.ptr);
    }

    const max_id = @as([max_media_id_bytes]u8, @splat('a'));
    const max_uri = "mxc://x/" ++ max_id;
    _ = try parse(max_uri);
    try std.testing.expectError(error.InvalidMxcUri, parse(max_uri ++ "b"));
}

test "invalid mxc URIs are rejected" {
    const invalid = [_][]const u8{
        "",
        "http://matrix.org/abc",
        "https://matrix.org/abc",
        "MXC://matrix.org/abc",
        "Mxc://matrix.org/abc",
        "mxc:/matrix.org/abc",
        "mxc:matrix.org/abc",
        "mxc://matrix.org",
        "mxc://matrix.org/",
        "mxc:///abc",
        "mxc://matrix.org/a/b",
        "mxc://matrix.org/a/",
        "mxc://matrix.org/.",
        "mxc://matrix.org/..",
        "mxc://matrix.org/a.b",
        "mxc://matrix.org/a~b",
        "mxc://matrix.org/abc.png",
        "mxc://matrix.org/abc?foo=bar",
        "mxc://matrix.org/abc#frag",
        "mxc://matrix.org/a%2fb",
        "mxc://matrix.org/a b",
        "mxc://matrix.org/a\tb",
        "mxc://matrix.org/a\nb",
        "mxc://matrix.org/a\x00b",
        "mxc://matrix.org/a\\b",
        "mxc://matrix.org/caf\xc3\xa9",
        "mxc://user@matrix.org/abc",
        "mxc://matrix.org:99999/abc",
        "mxc://[::1/abc",
        "mxc://a..b/abc",
        "mxc://matrix.org/\x7f",
    };
    for (invalid) |input| {
        try std.testing.expectError(error.InvalidMxcUri, parse(input));
    }
}

test "mxc URI formats and serializes as a JSON string" {
    const uri = try parse("mxc://[::1]:8448/media_1-aB");
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("mxc://[::1]:8448/media_1-aB", try std.fmt.bufPrint(&buf, "{f}", .{uri}));
    const encoded = try std.json.Stringify.valueAlloc(std.testing.allocator, uri, .{});
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualStrings("\"mxc://[::1]:8448/media_1-aB\"", encoded);
}

test "fuzz mxc URI round trip" {
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) !void {
            var bytes: [540]u8 = undefined;
            const input = bytes[0..smith.slice(&bytes)];
            const parsed = parse(input) catch return;
            var buffer: [540]u8 = undefined;
            const output = try std.fmt.bufPrint(&buffer, "mxc://{s}/{s}", .{ parsed.server_name.bytes, parsed.media_id });
            try std.testing.expectEqualStrings(input, output);
            try std.testing.expect(parsed.media_id.len >= 1 and parsed.media_id.len <= max_media_id_bytes);
            for (parsed.media_id) |ch| {
                try std.testing.expect(std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '-');
            }
        }
    }.run, .{ .corpus = &.{
        fuzzSeed("mxc://example.org/FHyPlCeYUSFFxlgbQYZmoEoe"),
        fuzzSeed("mxc://[::1]:8448/a_b-cD0"),
        fuzzSeed("mxc://example.org/a.b"),
        fuzzSeed("mxc://example.org/a~b"),
        fuzzSeed("mxc://example.org/a/b"),
        fuzzSeed("MXC://example.org/a"),
    } });
}
