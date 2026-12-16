const std = @import("std");
const ServerName = @import("ServerName.zig");

pub const RoomId = OpaqueId('!');
pub const EventId = OpaqueId('$');

fn valid(bytes: []const u8) bool {
    return std.mem.findScalar(u8, bytes, 0) == null and std.unicode.utf8ValidateSlice(bytes);
}

fn OpaqueId(comptime sigil: u8) type {
    return struct {
        pub const jsonStringify = stringify;

        bytes: []const u8,

        /// Borrows input. Room-version-specific hash verification is outside this parser.
        pub fn parse(input: []const u8) error{InvalidIdentifier}!@This() {
            if (input.len < 2 or input.len > 255 or input[0] != sigil or !valid(input)) return error.InvalidIdentifier;
            if (std.mem.findScalar(u8, input, ':')) |end| {
                _ = ServerName.parse(input[end + 1 ..]) catch return error.InvalidIdentifier;
            }
            return .{ .bytes = input };
        }
    };
}

pub const RoomAlias = struct {
    pub const jsonStringify = stringify;

    bytes: []const u8,
    localpart: []const u8,
    server: ServerName,

    /// All fields borrow input.
    pub fn parse(input: []const u8) (ServerName.ParseError || error{InvalidIdentifier})!RoomAlias {
        if (input.len == 0 or input.len > 255 or input[0] != '#') return error.InvalidIdentifier;
        const end = std.mem.findScalar(u8, input, ':') orelse return error.InvalidIdentifier;
        if (!valid(input[1..end])) return error.InvalidIdentifier;
        return .{ .bytes = input, .localpart = input[1..end], .server = try ServerName.parse(input[end + 1 ..]) };
    }
};

pub const DeviceId = struct {
    pub const jsonStringify = stringify;

    bytes: []const u8,

    /// Borrows the server-issued string without interpreting its contents.
    pub fn parse(input: []const u8) error{InvalidIdentifier}!DeviceId {
        if (input.len == 0 or !valid(input)) return error.InvalidIdentifier;
        return .{ .bytes = input };
    }
};

pub fn stringify(id: anytype, writer: *std.json.Stringify) std.json.Stringify.Error!void {
    try writer.write(id.bytes);
}
