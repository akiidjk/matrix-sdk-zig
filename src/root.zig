const std = @import("std");

pub const version = std.SemanticVersion.parse(@import("package").version) catch @compileError("Invalid SDK package version");

pub const ServerName = @import("ServerName.zig");
pub const UserId = @import("UserId.zig");

const identifiers = @import("identifiers.zig");
pub const RoomId = identifiers.RoomId;
pub const EventId = identifiers.EventId;
pub const RoomAlias = identifiers.RoomAlias;
pub const DeviceId = identifiers.DeviceId;

pub const Event = @import("Event.zig");

pub const MatrixError = @import("MatrixError.zig");
pub const HttpClient = @import("HttpClient.zig");
pub const discovery = @import("discovery.zig");
pub const JsonError = std.json.ParseError(std.json.Scanner) || error{NestingTooDeep};

/// Owns the decoded tree. Call deinit after releasing all views.
/// Limit nesting to 128 containers and keep number tokens lossless.
pub fn parseJson(allocator: std.mem.Allocator, input: []const u8) JsonError!std.json.Parsed(std.json.Value) {
    var scanner = std.json.Scanner.initCompleteInput(allocator, input);
    defer scanner.deinit();
    while (try scanner.next() != .end_of_document) {
        if (scanner.stackHeight() > 128) return error.NestingTooDeep;
    }
    return std.json.parseFromSlice(std.json.Value, allocator, input, .{ .allocate = .alloc_always, .parse_numbers = false });
}

test {
    std.testing.refAllDecls(@This());
}
