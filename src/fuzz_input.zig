const std = @import("std");
const gpa = std.testing.allocator;

/// Encodes a corpus entry as `Smith.slice` reads it. Without the length prefix the text itself is taken as a length.
pub fn seed(comptime text: []const u8) []const u8 {
    // Comptime, because a runtime call would return a pointer to its own stack.
    const encoded = comptime std.mem.toBytes(std.mem.nativeToLittle(u32, text.len)) ++ text[0..text.len].*;
    return &encoded;
}

/// Runs `check` on arbitrary bytes and on edited copies of `corpus`, which reach deeper than bytes alone.
pub fn fuzz(comptime check: fn ([]const u8) anyerror!void, comptime corpus: []const []const u8) !void {
    const seeds = comptime seeds: {
        var list: [corpus.len][]const u8 = undefined;
        for (&list, corpus) |*encoded, text| encoded.* = seed(text);
        break :seeds list;
    };
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) !void {
            var buffer: [2048]u8 = undefined;
            // An empty slice selects an edited copy, as often as all other lengths together.
            const len = smith.sliceWeighted(&buffer, &.{ .value(u32, 0, buffer.len), .rangeAtMost(u32, 1, buffer.len, 1) }, &.{.rangeAtMost(u8, 0, 255, 1)});
            var text: std.ArrayList(u8) = .empty;
            defer text.deinit(gpa);
            try text.appendSlice(gpa, if (len != 0) buffer[0..len] else corpus[smith.index(corpus.len)]);
            if (len == 0) for (0..8) |_| {
                if (smith.eos()) break;
                try edit(smith, &text);
            };
            // An exact allocation, so that a read past the end is caught.
            const input = try gpa.dupe(u8, text.items);
            defer gpa.free(input);
            try check(input);
        }
    }.run, .{ .corpus = &seeds });
}

/// Replaces a range with a byte, a token that parsers treat specially, or another range of the same text.
fn edit(smith: *std.testing.Smith, text: *std.ArrayList(u8)) !void {
    const tokens = [_][]const u8{
        "",  "null", "true", "0",  "-1",   "1.5",     "1e999",   "9223372036854775808", "99999999999999999999", "\"\"", "\"a\"", "[]", "{}", "[",
        "{", "]",    "}",    "\"", "%00",  "\\u0000", "\\ud800", "\xff",
        "é",
        " ", "&",    "=",    "$",  "@a:x",
    };
    const start, const len = range(smith, text.items.len);
    var byte: [1]u8 = undefined;
    var copy: [256]u8 = undefined;
    const replacement: []const u8 = switch (smith.value(enum { byte, token, copy })) {
        .byte => blk: {
            byte[0] = smith.value(u8);
            break :blk &byte;
        },
        .token => tokens[smith.index(tokens.len)],
        .copy => blk: {
            const from, const size = range(smith, text.items.len);
            const taken = text.items[from..][0..@min(size, copy.len)];
            @memcpy(copy[0..taken.len], taken);
            break :blk copy[0..taken.len];
        },
    };
    try text.replaceRange(gpa, start, len, replacement);
}

/// A range within `total` bytes, usually short.
fn range(smith: *std.testing.Smith, total: usize) struct { usize, usize } {
    const start = smith.index(total + 1);
    const long = smith.boolWeighted(3, 1);
    return .{ start, smith.index(@min(total - start, @as(usize, if (long) 256 else 8)) + 1) };
}
