const std = @import("std");

pub const Error = std.json.ParseError(std.json.Scanner) || error{NestingTooDeep};

/// Counts the memory of one decoded response. Many tiny JSON values take a hundred times their size
/// when decoded, so the size of the body does not bound the memory.
const Budget = struct {
    child: std.mem.Allocator,
    left: usize,
    exceeded: bool = false,

    /// Ordinary responses need a few times their size. The most that any response gets is 144 MiB.
    fn init(child: std.mem.Allocator, input_len: usize) Budget {
        return .{ .child = child, .left = 16 * 1024 * 1024 + @min(input_len *| 16, 128 * 1024 * 1024) };
    }

    fn allocator(self: *Budget) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *Budget = @ptrCast(@alignCast(ctx));
        if (len > self.left) {
            self.exceeded = true;
            return null;
        }
        const ptr = self.child.rawAlloc(len, alignment, ret_addr) orelse return null;
        self.left -= len;
        return ptr;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *Budget = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len +| self.left or !self.child.rawResize(memory, alignment, new_len, ret_addr)) return false;
        self.left = self.left + memory.len - new_len;
        return true;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *Budget = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ret_addr);
        self.left += memory.len;
    }
};

/// Calls `decode(allocator, input)`, whose result owns its memory in `arena`, and fails with `refused`
/// when that takes more memory than any ordinary `input` of this size.
pub fn bounded(comptime decode: anytype, allocator: std.mem.Allocator, input: []const u8, refused: anytype) @TypeOf(decode(allocator, input)) {
    var budget: Budget = .init(allocator, input.len);
    var result = decode(budget.allocator(), input) catch |err|
        return if (err == error.OutOfMemory and budget.exceeded) refused else err;
    // The budget ends here, and it frees through `allocator` like this.
    result.arena.child_allocator = allocator;
    return result;
}

/// Fails with `ValueTooLong` when the decoded value takes far more memory than `input`.
pub fn parse(comptime T: type, allocator: std.mem.Allocator, input: []const u8) Error!std.json.Parsed(T) {
    return bounded(struct {
        fn decode(a: std.mem.Allocator, bytes: []const u8) Error!std.json.Parsed(T) {
            return parseUnbounded(T, a, bytes);
        }
    }.decode, allocator, input, error.ValueTooLong);
}

fn parseUnbounded(comptime T: type, allocator: std.mem.Allocator, input: []const u8) Error!std.json.Parsed(T) {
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

/// Parses a struct like `std.json`, but takes strings and `u64` as strictly as `String` and `Unsigned`.
/// Public structs use it as their `jsonParse` to keep plain field types.
pub fn Strict(comptime T: type) type {
    return struct {
        pub fn parse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!T {
            const info = @typeInfo(T).@"struct";
            if (try source.next() != .object_begin) return error.UnexpectedToken;
            var result: T = undefined;
            var seen: [info.field_names.len]bool = @splat(false);
            while (true) {
                const key = switch (try source.nextAllocMax(allocator, .alloc_if_needed, options.max_value_len.?)) {
                    inline .string, .allocated_string => |name| name,
                    .object_end => break,
                    else => return error.UnexpectedToken,
                };
                inline for (info.field_names, info.field_types, &seen) |name, Field, *was_seen| {
                    if (std.mem.eql(u8, name, key)) {
                        if (was_seen.*) return error.DuplicateField;
                        was_seen.* = true;
                        @field(result, name) = try strictValue(Field, allocator, source, options);
                        break;
                    }
                } else if (options.ignore_unknown_fields) try source.skipValue() else return error.UnknownField;
            }
            inline for (info.field_names, info.field_types, info.field_attrs, seen) |name, Field, attrs, was_seen| {
                if (!was_seen) @field(result, name) = attrs.defaultValue(Field) orelse return error.MissingField;
            }
            return result;
        }
    };
}

fn strictValue(comptime T: type, allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!T {
    switch (T) {
        []const u8 => return (try String.jsonParse(allocator, source, options)).bytes,
        u64 => return (try Unsigned.jsonParse(allocator, source, options)).value,
        []const []const u8 => {
            const items = try std.json.innerParse([]const String, allocator, source, options);
            const strings = try allocator.alloc([]const u8, items.len);
            for (strings, items) |*string, item| string.* = item.bytes;
            return strings;
        },
        std.json.ArrayHashMap(u64) => {
            const wire = try std.json.innerParse(std.json.ArrayHashMap(Unsigned), allocator, source, options);
            var counts: T = .{};
            for (wire.map.keys(), wire.map.values()) |key, count| try counts.map.put(allocator, key, count.value);
            return counts;
        },
        else => {},
    }
    if (@typeInfo(T) == .optional) {
        if (try source.peekNextTokenType() != .null) return try strictValue(@typeInfo(T).optional.child, allocator, source, options);
        _ = try source.next();
        return null;
    }
    return std.json.innerParse(T, allocator, source, options);
}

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
