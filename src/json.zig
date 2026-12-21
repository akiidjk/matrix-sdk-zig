const std = @import("std");

pub const Error = std.json.ParseError(std.json.Scanner) || error{NestingTooDeep};

pub fn parse(comptime T: type, allocator: std.mem.Allocator, input: []const u8) Error!std.json.Parsed(T) {
    var scanner = std.json.Scanner.initCompleteInput(allocator, input);
    defer scanner.deinit();
    if (T == std.json.Value) {
        while (try scanner.next() != .end_of_document) {
            if (scanner.stackHeight() > 128) return error.NestingTooDeep;
        }
    } else {
        try checkValue(&scanner, allocator, input.len);
        if (try scanner.next() != .end_of_document) return error.SyntaxError;
    }
    return std.json.parseFromSlice(T, allocator, input, .{
        .allocate = .alloc_always,
        .parse_numbers = false,
        .ignore_unknown_fields = true,
    });
}

pub fn isObject(allocator: std.mem.Allocator, bytes: []const u8) error{OutOfMemory}!bool {
    const doc = parse(std.json.Value, allocator, bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer doc.deinit();
    return doc.value == .object;
}

/// A validated JSON value, written without decoding.
pub const RawObject = struct {
    bytes: []const u8,

    pub fn jsonStringify(self: RawObject, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.print("{s}", .{self.bytes});
    }
};

// The typed parser skips unknown fields, including duplicate keys inside them.
// Keep only the keys of open objects during the depth check.
fn checkValue(scanner: *std.json.Scanner, allocator: std.mem.Allocator, limit: usize) Error!void {
    switch (try scanner.peekNextTokenType()) {
        .object_begin => {
            _ = try scanner.next();
            if (scanner.stackHeight() > 128) return error.NestingTooDeep;
            var arena = std.heap.ArenaAllocator.init(allocator);
            defer arena.deinit();
            var keys: std.StringHashMapUnmanaged(void) = .empty;
            while (try scanner.peekNextTokenType() != .object_end) {
                const key = switch (try scanner.nextAllocMax(arena.allocator(), .alloc_if_needed, limit)) {
                    inline .string, .allocated_string => |name| name,
                    else => return error.SyntaxError,
                };
                if ((try keys.getOrPut(arena.allocator(), key)).found_existing) return error.DuplicateField;
                try checkValue(scanner, allocator, limit);
            }
            _ = try scanner.next();
        },
        .array_begin => {
            _ = try scanner.next();
            if (scanner.stackHeight() > 128) return error.NestingTooDeep;
            while (try scanner.peekNextTokenType() != .array_end) try checkValue(scanner, allocator, limit);
            _ = try scanner.next();
        },
        .string, .number, .true, .false, .null => try scanner.skipValue(),
        else => return error.SyntaxError,
    }
}

/// Zig also decodes JSON arrays of byte values into slices. Matrix strings must be strings.
pub const String = struct {
    bytes: []const u8,

    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!String {
        if (try source.peekNextTokenType() != .string) return error.UnexpectedToken;
        return .{ .bytes = try std.json.innerParse([]const u8, allocator, source, options) };
    }

    pub fn jsonParseFromValue(_: std.mem.Allocator, value: std.json.Value, _: std.json.ParseOptions) error{UnexpectedToken}!String {
        if (value != .string) return error.UnexpectedToken;
        return .{ .bytes = value.string };
    }
};

/// A nonnegative integer token. Zig also decodes strings, fractions and exponents into integers.
pub const Unsigned = struct {
    value: u64 = 0,

    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!Unsigned {
        if (try source.peekNextTokenType() != .number) return error.UnexpectedToken;
        const text = switch (try source.nextAllocMax(allocator, .alloc_if_needed, options.max_value_len.?)) {
            inline .number, .allocated_number => |bytes| bytes,
            else => unreachable,
        };
        return .{ .value = std.fmt.parseUnsigned(u64, text, 10) catch return error.UnexpectedToken };
    }
};

/// A number token with a finite value.
pub const Finite = struct {
    value: f64,

    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!Finite {
        if (try source.peekNextTokenType() != .number) return error.UnexpectedToken;
        const number = switch (try source.nextAllocMax(allocator, .alloc_if_needed, options.max_value_len.?)) {
            inline .number, .allocated_number => |bytes| bytes,
            else => unreachable,
        };
        const value = std.fmt.parseFloat(f64, number) catch return error.UnexpectedToken;
        if (!std.math.isFinite(value)) return error.UnexpectedToken;
        return .{ .value = value };
    }
};

/// A string, or null for any other value.
pub const LenientString = struct {
    bytes: ?[]const u8 = null,

    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!LenientString {
        if (try source.peekNextTokenType() != .string) {
            try source.skipValue();
            return .{};
        }
        return .{ .bytes = try std.json.innerParse([]const u8, allocator, source, options) };
    }
};

/// Only use field types that borrow from the original tree without allocating.
pub fn borrow(comptime T: type, value: std.json.Value) std.json.ParseFromValueError!T {
    return std.json.parseFromValueLeaky(T, .failing, value, .{ .ignore_unknown_fields = true });
}
