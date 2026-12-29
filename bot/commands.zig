//! Finds commands in message text and parses their arguments. Allocates only for usage errors.
const std = @import("std");
const matrix = @import("matrix");
/// The largest power level that every room version accepts.
const max_level = (1 << 53) - 1;
const whitespace = &std.ascii.whitespace;

/// As the type of the last argument, takes the rest of the line as written, quotes included. More text on
/// further lines counts as too many arguments.
pub const Rest = struct { text: []const u8 };

/// Slices borrow the message.
pub const Invocation = struct { name: []const u8, arguments: []const u8 };

/// Returns the command after `prefix`, or after a mention of `user_id` at the start of `body`. `html` is
/// the `formatted_body`. Null for ordinary text.
pub fn find(prefix: []const u8, user_id: []const u8, body: []const u8, html: ?[]const u8) ?Invocation {
    const line = afterMention(user_id, body, html) orelse std.mem.cutPrefix(u8, body, prefix) orelse return null;
    const end = std.mem.findAny(u8, line, whitespace) orelse line.len;
    return if (end == 0) null else .{ .name = line[0..end], .arguments = line[end..] };
}

fn afterMention(user_id: []const u8, body: []const u8, html: ?[]const u8) ?[]const u8 {
    const label = if (std.mem.startsWith(u8, body, user_id)) user_id else linkText(user_id, body, html orelse return null) orelse return null;
    if (label.len == 0) return null;
    var rest = body[label.len..];
    if (rest.len != 0 and (rest[0] == ':' or rest[0] == ',')) rest = rest[1..];
    // Otherwise the text can hold a longer name or user ID.
    if (rest.len == 0 or !std.ascii.isWhitespace(rest[0])) return null;
    return std.mem.trimStart(u8, rest, whitespace);
}

/// Clients put the display name in `body` and the user ID only in the link around it.
fn linkText(user_id: []const u8, body: []const u8, html: []const u8) ?[]const u8 {
    var rest = std.mem.cutPrefix(u8, html, "<p>") orelse html;
    rest = std.mem.cutPrefix(u8, rest, "<a href=") orelse return null;
    if (rest.len == 0 or (rest[0] != '"' and rest[0] != '\'')) return null;
    const url, rest = std.mem.cutScalar(u8, rest[1..], rest[0]) orelse return null;
    const link = std.mem.cutPrefix(u8, url, "https://matrix.to/#/") orelse return null;
    var buf: [3 * 255]u8 = undefined;
    if (link.len > buf.len or !std.mem.eql(u8, std.Uri.percentDecodeBackwards(&buf, link), user_id)) return null;
    rest = std.mem.cutPrefix(u8, rest, ">") orelse return null;
    var label = (std.mem.cut(u8, rest, "</a>") orelse return null)[0];
    // Compare the plain name with the entities emitted by FormattedText without allocating.
    for (body, 0..) |byte, i| {
        if (label.len == 0) return body[0..i];
        const entity: ?[]const u8 = switch (byte) {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&#39;",
            else => null,
        };
        if (entity) |encoded| {
            if (std.mem.cutPrefix(u8, label, encoded)) |tail| {
                label = tail;
                continue;
            }
        }
        if (label[0] != byte or byte == '<') return null;
        label = label[1..];
    }
    return null;
}

/// Says what is wrong with a command table, or null.
pub fn problem(comptime Context: type, comptime table: anytype) ?[]const u8 {
    const info = @typeInfo(@TypeOf(table));
    if (info != .@"struct") return "commands must be a struct such as .{ .ping = .{ .run = ping } }";
    if (info.@"struct".field_names.len == 0) return null;
    if (info.@"struct".is_tuple) return "every command needs a name, as in .{ .ping = .{ .run = ping } }";
    for (info.@"struct".field_names) |name| {
        const command = @field(table, name);
        const what = "command '" ++ name ++ "' ";
        if (name.len == 0 or std.mem.findAny(u8, name, whitespace) != null) return what ++ "needs a name without spaces";
        if (@typeInfo(@TypeOf(command)) != .@"struct") return what ++ "must be a struct such as .{ .run = ping }";
        if (fieldProblem(Context, command)) |text| return what ++ text;
        if (!@hasField(@TypeOf(command), "run")) return what ++ "needs a run function";
        const signature = what ++ "needs a run function like fn (*Context, struct { ... }) !void";
        if (@typeInfo(@TypeOf(command.run)) != .@"fn") return signature;
        const function = @typeInfo(@TypeOf(command.run)).@"fn";
        if (function.param_types.len != 2 or function.param_types[0] != *Context) return signature;
        const Args = function.param_types[1] orelse return signature;
        if (@typeInfo(Args) != .@"struct" or @typeInfo(Args).@"struct".is_tuple) return signature;
        const Return = function.return_type orelse return signature;
        if (@typeInfo(Return) != .error_union or @typeInfo(Return).error_union.payload != void) return signature;
        if (argumentProblem(Args)) |text| return what ++ text;
    }
    return null;
}

fn fieldProblem(comptime Context: type, comptime command: anytype) ?[]const u8 {
    const Field = enum { run, help, min_level, level_room, member_of, users, allow };
    @setEvalBranchQuota(100_000);
    for (@typeInfo(@TypeOf(command)).@"struct".field_names) |key| {
        const value = @field(command, key);
        // Never ignore an unknown one: it can be a requirement such as a permission.
        switch (std.meta.stringToEnum(Field, key) orelse return "has the unsupported field '" ++ key ++ "'") {
            .run => {},
            .help => if (!isText(@TypeOf(value)) or !std.unicode.utf8ValidateSlice(value)) return "needs UTF-8 text in help",
            .min_level => switch (@typeInfo(@TypeOf(value))) {
                .int, .comptime_int => if (value > max_level or value < -max_level) return "has a min_level that no room can have",
                else => return "needs a whole number in min_level",
            },
            .level_room, .member_of => {
                if (!isText(@TypeOf(value))) return "needs a room ID in " ++ key;
                _ = matrix.RoomId.parse(value) catch return "needs a room ID in " ++ key;
            },
            .users => {
                const wrong = "needs a list of user IDs in users, such as &.{\"@user:example.org\"}";
                for (texts(value) orelse return wrong) |user| _ = matrix.UserId.parseHistorical(user) catch return wrong;
            },
            .allow => {
                const wrong = "needs a function like fn (*const Context) !bool in allow";
                if (@typeInfo(@TypeOf(value)) != .@"fn") return wrong;
                const function = @typeInfo(@TypeOf(value)).@"fn";
                // A const context cannot reply, so a check never changes the transaction IDs of the handler.
                if (function.param_types.len != 1 or function.param_types[0] != *const Context) return wrong;
                const Return = function.return_type orelse return wrong;
                if (@typeInfo(Return) != .error_union or @typeInfo(Return).error_union.payload != bool) return wrong;
            },
        }
    }
    if (@hasField(@TypeOf(command), "level_room") and !@hasField(@TypeOf(command), "min_level")) return "has level_room without min_level";
    return null;
}

fn isText(comptime T: type) bool {
    if (@typeInfo(T) != .pointer) return false;
    const pointer = @typeInfo(T).pointer;
    if (pointer.size == .slice) return pointer.child == u8;
    return pointer.size == .one and @typeInfo(pointer.child) == .array and @typeInfo(pointer.child).array.child == u8;
}

/// A list such as `&.{ "a", "b" }`, whose elements have different types. Null for anything else.
pub fn texts(comptime value: anytype) ?[]const []const u8 {
    if (@typeInfo(@TypeOf(value)) != .pointer) return null;
    const pointer = @typeInfo(@TypeOf(value)).pointer;
    const is_list = pointer.size == .slice or pointer.size == .one and switch (@typeInfo(pointer.child)) {
        .array => true,
        // An empty one is not a tuple.
        .@"struct" => |info| info.is_tuple or info.field_names.len == 0,
        else => false,
    };
    if (!is_list) return null;
    if (pointer.size == .one and @typeInfo(pointer.child) == .@"struct" and @typeInfo(pointer.child).@"struct".field_names.len == 0) return &.{};
    var list: [value.len][]const u8 = undefined;
    for (&list, 0..) |*item, i| {
        if (!isText(@TypeOf(value[i]))) return null;
        item.* = value[i];
    }
    const result = list;
    return &result;
}

fn argumentProblem(comptime Args: type) ?[]const u8 {
    const info = @typeInfo(Args).@"struct";
    var optional = false;
    for (info.field_names, info.field_types, info.field_attrs, 0..) |name, T, attrs, index| {
        if (expected(Value(T)) == null) return "has the argument '" ++ name ++ "' of the unsupported type " ++ @typeName(T);
        if (Value(T) == Rest and index + 1 != info.field_names.len) return "has arguments after the rest of the line in '" ++ name ++ "'";
        if (isOptional(T, attrs)) {
            optional = true;
        } else if (optional) return "has the required argument '" ++ name ++ "' after an optional one";
    }
    return null;
}

/// The type of the argument in handler `run`.
pub fn Arguments(comptime run: anytype) type {
    return @typeInfo(@TypeOf(run)).@"fn".param_types[1].?;
}

fn Value(comptime T: type) type {
    return if (@typeInfo(T) == .optional) @typeInfo(T).optional.child else T;
}

fn isOptional(comptime T: type, comptime attrs: std.lang.Type.Struct.FieldAttributes) bool {
    return @typeInfo(T) == .optional or attrs.default_value_ptr != null;
}

/// Describes the values of an argument to the user. Null for unsupported types.
fn expected(comptime T: type) ?[]const u8 {
    return switch (T) {
        []const u8, Rest => "text",
        bool => "true or false",
        matrix.UserId => "a user ID such as @user:example.org",
        matrix.RoomId => "a room ID, which starts with !",
        else => switch (@typeInfo(T)) {
            .int => std.fmt.comptimePrint("a whole number from {d} to {d}", .{ std.math.minInt(T), std.math.maxInt(T) }),
            .@"enum" => |info| list: {
                if (info.field_names.len == 0) return null;
                var names: []const u8 = info.field_names[0];
                for (info.field_names[1..]) |name| names = names ++ ", " ++ name;
                break :list "one of: " ++ names;
            },
            else => null,
        },
    };
}

/// What is wrong with the arguments. Holds the index of an argument, never its text.
pub const Failure = union(enum) { missing: usize, invalid: usize, excess, unclosed_quote, text_after_quote };

pub fn Parsed(comptime Args: type) type {
    return union(enum) { arguments: Args, failed: Failure };
}

/// The result borrows `text`. Whitespace separates arguments. One that starts with a double quote runs to
/// the next double quote. There are no escapes, and all other characters stand for themselves.
pub fn parse(comptime Args: type, text: []const u8) Parsed(Args) {
    const info = @typeInfo(Args).@"struct";
    var arguments: Args = undefined;
    var tokens: Tokens = .{ .rest = text };
    inline for (info.field_names, info.field_types, info.field_attrs, 0..) |name, T, attrs, index| {
        const token = if (Value(T) == Rest) tokens.line() else tokens.next() catch |err| return .{ .failed = switch (err) {
            error.UnclosedQuote => .unclosed_quote,
            error.TextAfterQuote => .text_after_quote,
        } };
        if (token) |raw| {
            @field(arguments, name) = parseValue(Value(T), raw) orelse return .{ .failed = .{ .invalid = index } };
        } else if (comptime attrs.defaultValue(T)) |default| {
            @field(arguments, name) = default;
        } else if (@typeInfo(T) == .optional) {
            @field(arguments, name) = null;
        } else return .{ .failed = .{ .missing = index } };
    }
    if (std.mem.trimStart(u8, tokens.rest, whitespace).len != 0) return .{ .failed = .excess };
    return .{ .arguments = arguments };
}

fn parseValue(comptime T: type, text: []const u8) ?T {
    return switch (T) {
        []const u8 => text,
        Rest => .{ .text = text },
        bool => if (std.mem.eql(u8, text, "true")) true else if (std.mem.eql(u8, text, "false")) false else null,
        matrix.UserId => matrix.UserId.parseHistorical(text) catch null,
        matrix.RoomId => matrix.RoomId.parse(text) catch null,
        else => if (@typeInfo(T) == .int) std.fmt.parseInt(T, text, 10) catch null else std.meta.stringToEnum(T, text),
    };
}

const Tokens = struct {
    rest: []const u8,

    fn next(self: *Tokens) error{ UnclosedQuote, TextAfterQuote }!?[]const u8 {
        const text = std.mem.trimStart(u8, self.rest, whitespace);
        if (text.len == 0) return null;
        if (text[0] == '"') {
            const token, self.rest = std.mem.cutScalar(u8, text[1..], '"') orelse return error.UnclosedQuote;
            if (self.rest.len != 0 and !std.ascii.isWhitespace(self.rest[0])) return error.TextAfterQuote;
            return token;
        }
        const end = std.mem.findAny(u8, text, whitespace) orelse text.len;
        self.rest = text[end..];
        return text[0..end];
    }

    fn line(self: *Tokens) ?[]const u8 {
        const end = std.mem.findAny(u8, self.rest, "\r\n") orelse self.rest.len;
        const text = std.mem.trim(u8, self.rest[0..end], whitespace);
        self.rest = self.rest[end..];
        return if (text.len == 0) null else text;
    }
};

/// The command and its arguments, as in `create <name> [topic]`.
pub fn syntax(comptime Args: type, comptime name: []const u8) []const u8 {
    const info = @typeInfo(Args).@"struct";
    var all: []const u8 = name;
    for (info.field_names, info.field_types, info.field_attrs) |argument, T, attrs| {
        const open, const close = if (isOptional(T, attrs)) .{ " [", "]" } else .{ " <", ">" };
        all = all ++ open ++ argument ++ (if (Value(T) == Rest) "..." else "") ++ close;
    }
    return all;
}

/// Explains `failure` and how to write the command.
pub fn usageAlloc(comptime Args: type, allocator: std.mem.Allocator, prefix: []const u8, comptime name: []const u8, failure: Failure) error{OutOfMemory}![]const u8 {
    const info = @typeInfo(Args).@"struct";
    const names = info.field_names;
    const Text = struct {
        const values = list: {
            var all: [names.len][]const u8 = undefined;
            for (&all, info.field_types) |*value, T| value.* = expected(Value(T)).?;
            break :list all;
        };
    };
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    explain(&out.writer, names, &Text.values, failure) catch return error.OutOfMemory;
    out.writer.print("\nUsage: {s}{s}", .{ prefix, comptime syntax(Args, name) }) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn explain(w: *std.Io.Writer, names: []const [:0]const u8, values: []const []const u8, failure: Failure) std.Io.Writer.Error!void {
    switch (failure) {
        .missing => |index| try w.print("Missing argument \"{s}\", which must be {s}.", .{ names[index], values[index] }),
        .invalid => |index| try w.print("Argument \"{s}\" must be {s}.", .{ names[index], values[index] }),
        .excess => try w.writeAll(if (names.len == 0) "This command takes no arguments." else "Too many arguments. Put double quotes around text with spaces."),
        .unclosed_quote => try w.writeAll("A double quote is not closed."),
        .text_after_quote => try w.writeAll("Leave a space after the closing double quote."),
    }
}

const Color = enum { red, green };

test {
    // Its tests share this module.
    _ = @import("Encryption.zig");
}

test "arguments are parsed into the types of the handler" {
    const Args = struct { name: []const u8, count: i8, on: bool, color: Color, user: matrix.UserId, room: matrix.RoomId, note: ?[]const u8, more: u8 = 3 };
    const args = parse(Args, " \"Team  room\"\t-128 true green\n@Al:x.org !abc \"\"").arguments;
    try std.testing.expectEqualStrings("Team  room", args.name);
    try std.testing.expectEqual(-128, args.count);
    try std.testing.expect(args.on);
    try std.testing.expectEqual(.green, args.color);
    try std.testing.expectEqualStrings("Al", args.user.localpart);
    try std.testing.expectEqualStrings("!abc", args.room.bytes);
    try std.testing.expectEqualStrings("", args.note.?);
    try std.testing.expectEqual(3, args.more);
    try std.testing.expectEqual(null, parse(struct { note: ?[]const u8 }, " ").arguments.note);
}

test "wrong types, missing and extra arguments fail" {
    inline for (.{
        .{ u8, "256" },              .{ u8, "-1" },            .{ i8, "x" },               .{ u8, "1.5" }, .{ u8, "\"\"" }, .{ bool, "yes" }, .{ Color, "blue" }, .{ Color, "Red" },
        .{ matrix.UserId, "alice" }, .{ matrix.UserId, "@a" }, .{ matrix.RoomId, "#a:x" }, .{ ?u8, "x" },
    }) |case| try std.testing.expectEqual(Failure{ .invalid = 0 }, parse(struct { value: case[0] }, case[1]).failed);
    const Two = struct { a: []const u8, b: u8 };
    try std.testing.expectEqual(Failure{ .missing = 0 }, parse(Two, "").failed);
    try std.testing.expectEqual(Failure{ .missing = 1 }, parse(Two, " x ").failed);
    try std.testing.expectEqual(Failure.excess, parse(Two, "x 1 y").failed);
    try std.testing.expectEqual(Failure.excess, parse(struct {}, " x").failed);
}

test "only a leading double quote is special" {
    const One = struct { text: []const u8 };
    for ([_][2][]const u8{
        .{ "\"a b\"", "a b" },                         .{ "\"a\nb\"", "a\nb" }, .{ "\"a\\\"", "a\\" }, .{ "say\"hi\"", "say\"hi\"" }, .{ "a\"", "a\"" }, .{ "'a'", "'a'" },
        .{ "$(x)`;|&\\n<b>%00", "$(x)`;|&\\n<b>%00" },
        .{ "é👍🏽日本", "é👍🏽日本" },
        .{ "\"è 👍\"", "è 👍" },
        .{ "a\u{a0}b", "a\u{a0}b" },
    }) |case| try std.testing.expectEqualStrings(case[1], parse(One, case[0]).arguments.text);
    try std.testing.expectEqual(Failure.unclosed_quote, parse(One, "\"a b").failed);
    try std.testing.expectEqual(Failure.unclosed_quote, parse(One, "\"").failed);
    try std.testing.expectEqual(Failure.text_after_quote, parse(One, "\"a\"b").failed);
    try std.testing.expectEqual(Failure.excess, parse(One, "'a b'").failed);
}

test "the rest of the line is taken as written" {
    const Args = struct { count: u8, rest: Rest };
    try std.testing.expectEqualStrings("\"a\"  b\"", parse(Args, " 1  \"a\"  b\" \r\n ").arguments.rest.text);
    try std.testing.expectEqual(Failure{ .missing = 1 }, parse(Args, "1 \n").failed);
    try std.testing.expectEqual(Failure.excess, parse(Args, "1 a\nb").failed);
    try std.testing.expectEqual(Failure{ .missing = 1 }, parse(Args, "1 \nnext").failed);
    try std.testing.expectEqual(null, parse(struct { rest: ?Rest }, " ").arguments.rest);
}

test "a command follows the prefix or a mention of the bot" {
    const id = "@bot:x.org";
    const link = "<a href=\"https://matrix.to/#/@bot:x.org\">Bot</a> ping";
    for ([_][3]?[]const u8{
        .{ "!ping", null, "ping|" },
        .{ "!ping\n1", null, "ping|\n1" },
        .{ "!\"ping\" 1", null, "\"ping\"| 1" },
        .{ "", null, null },
        .{ "!", null, null },
        .{ "! ping", null, null },
        .{ " !ping", null, null },
        .{ "@bot:x.org ping 1", null, "ping| 1" },
        .{ "@bot:x.org:  ping", null, "ping|" },
        .{ "@bot:x.org, ping", null, "ping|" },
        .{ "@bot:x.org", null, null },
        .{ "@bot:x.org: ", null, null },
        .{ "@bot:x.org:8448 ping", null, null },
        .{ "@bot:x.org.evil ping", null, null },
        .{ "@Bot:x.org ping", null, null },
        .{ "hi @bot:x.org ping", null, null },
        .{ "Bot ping", link, "ping|" },
        .{ "Bot: ping", "<p><a href='https://matrix.to/#/%40bot%3Ax.org'>Bot</a>: ping</p>", "ping|" },
        .{ "Bot ping", null, null },
        .{ "Bots ping", link, null },
        .{ "Bo ping", link, null },
        .{ "Bot ping", "<a href=\"https://matrix.to/#/@bob:x.org\">Bot</a> ping", null },
        .{ "Bot ping", "hi " ++ link, null },
        .{ " ping", "<a href=\"https://matrix.to/#/@bot:x.org\"></a> ping", null },
    }) |case| {
        const found = find("!", id, case[0].?, case[1]) orelse {
            try std.testing.expectEqual(null, case[2]);
            continue;
        };
        const name, const arguments = std.mem.cutScalar(u8, case[2] orelse return error.UnexpectedCommand, '|').?;
        try std.testing.expectEqualStrings(name, found.name);
        try std.testing.expectEqualStrings(arguments, found.arguments);
    }
}

test "usage errors say what to change" {
    const Args = struct { color: Color, user: ?matrix.UserId, note: ?Rest = null };
    for ([_]struct { Failure, []const u8 }{
        .{ .{ .missing = 0 }, "Missing argument \"color\", which must be one of: red, green." },
        .{ .{ .invalid = 1 }, "Argument \"user\" must be a user ID such as @user:example.org." },
        .{ .excess, "Too many arguments. Put double quotes around text with spaces." },
        .{ .unclosed_quote, "A double quote is not closed." },
        .{ .text_after_quote, "Leave a space after the closing double quote." },
    }) |case| {
        const text = try usageAlloc(Args, std.testing.allocator, "!", "set", case[0]);
        defer std.testing.allocator.free(text);
        try std.testing.expectStringStartsWith(text, case[1]);
        try std.testing.expectStringEndsWith(text, "\nUsage: !set <color> [user] [note...]");
    }
    const text = try usageAlloc(struct {}, std.testing.allocator, "!", "ping", .excess);
    defer std.testing.allocator.free(text);
    try std.testing.expectEqualStrings("This command takes no arguments.\nUsage: !ping", text);
}

const TestContext = struct {};

fn Run(comptime Args: type) type {
    return struct {
        fn run(_: *TestContext, _: Args) !void {}
    };
}

fn noError(_: *TestContext, _: struct {}) void {}

fn Allow(comptime Context: type, comptime Return: type) type {
    return struct {
        fn allow(_: Context) Return {
            return true;
        }
    };
}

fn expectProblem(comptime table: anytype, comptime text: []const u8) !void {
    const found = comptime problem(TestContext, table) orelse return error.TableAccepted;
    errdefer std.debug.print("problem: {s}\n", .{found});
    try std.testing.expect(std.mem.find(u8, found, text) != null);
}

test "a command table is checked at compile time" {
    const run = Run(struct { a: u8, b: ?Rest }).run;
    try std.testing.expectEqual(null, comptime problem(TestContext, .{}));
    try std.testing.expectEqual(null, comptime problem(TestContext, .{ .a = .{ .run = run, .help = "x" } }));
    try std.testing.expectEqual(null, comptime problem(TestContext, .{ .a = .{
        .run = run,
        .min_level = 50,
        .level_room = "!space:x.org",
        .member_of = "!v12",
        .users = &.{"@a:x.org"},
        .allow = Allow(*const TestContext, anyerror!bool).allow,
    } }));
    try expectProblem(.{ .a = .{ .run = run, .min_level = "50" } }, "min_level");
    try expectProblem(.{ .a = .{ .run = run, .min_level = 1 << 53 } }, "min_level");
    try expectProblem(.{ .a = .{ .run = run, .min_level = null } }, "min_level");
    try expectProblem(.{ .a = .{ .run = run, .level_room = "!space:x.org" } }, "level_room without min_level");
    try expectProblem(.{ .a = .{ .run = run, .min_level = 50, .level_room = "#space:x.org" } }, "level_room");
    try expectProblem(.{ .a = .{ .run = run, .member_of = "" } }, "member_of");
    try expectProblem(.{ .a = .{ .run = run, .member_of = 7 } }, "member_of");
    try expectProblem(.{ .a = .{ .run = run, .users = "@a:x.org" } }, "users");
    try expectProblem(.{ .a = .{ .run = run, .users = &.{ "@a:x.org", "a" } } }, "users");
    try expectProblem(.{ .a = .{ .run = run, .users = &.{7} } }, "users");
    try expectProblem(.{ .a = .{ .run = run, .allow = true } }, "allow");
    try expectProblem(.{ .a = .{ .run = run, .allow = Allow(*TestContext, anyerror!bool).allow } }, "allow");
    try expectProblem(.{ .a = .{ .run = run, .allow = Allow(*const TestContext, bool).allow } }, "allow");
    try expectProblem(.{ .a = .{ .run = run, .help = 7 } }, "help");
    // A requirement that is not enforced must never compile.
    try expectProblem(.{ .a = .{ .run = run, .permission = "ban" } }, "unsupported field 'permission'");
    try expectProblem(.{ .a = .{ .help = "x" } }, "needs a run function");
    try expectProblem(.{ .a = .{ .run = noError } }, "needs a run function like");
    try expectProblem(.{ .a = .{ .run = 1 } }, "needs a run function like");
    try expectProblem(.{ .@"a b" = .{ .run = run } }, "without spaces");
    try expectProblem(.{.{ .run = run }}, "needs a name");
    try expectProblem(.{ .a = .{ .run = Run(struct { x: f32 }).run } }, "unsupported type f32");
    try expectProblem(.{ .a = .{ .run = Run(struct { a: ?u8, b: u8 }).run } }, "after an optional one");
    try expectProblem(.{ .a = .{ .run = Run(struct { a: Rest, b: u8 }).run } }, "after the rest of the line");
}

test "fuzz bot commands" {
    try @import("fuzz").fuzz(struct {
        fn check(input: []const u8) !void {
            _ = find("!", "@bot:x", input, input);
            const found = find("!", "@bot:x", input, null) orelse return;
            try std.testing.expect(found.name.len != 0 and std.mem.endsWith(u8, input, found.arguments));
            try std.testing.expect(std.mem.findAny(u8, found.name, whitespace) == null);
            _ = parse(struct { a: i64, b: ?bool, c: ?Color, d: ?matrix.UserId, e: ?matrix.RoomId }, found.arguments);
            switch (parse(struct { a: []const u8, b: ?Rest }, found.arguments)) {
                .arguments => |args| {
                    // Nothing is lost: what the arguments do not hold is whitespace or the quotes of `a`.
                    var kept: usize = 0;
                    for (found.arguments) |byte| kept += @intFromBool(!std.ascii.isWhitespace(byte));
                    const quoted = std.mem.trimStart(u8, found.arguments, whitespace)[0] == '"';
                    if (quoted) kept -= 2;
                    for (args.a) |byte| kept -= @intFromBool(!std.ascii.isWhitespace(byte));
                    if (args.b) |rest| for (rest.text) |byte| {
                        kept -= @intFromBool(!std.ascii.isWhitespace(byte));
                    };
                    try std.testing.expectEqual(0, kept);
                },
                .failed => |failure| switch (failure) {
                    .invalid => return error.TextRejected,
                    .missing => |index| try std.testing.expectEqual(0, index),
                    .excess => try std.testing.expect(std.mem.findAny(u8, found.arguments, "\r\n") != null),
                    .unclosed_quote, .text_after_quote => try std.testing.expect(std.mem.findScalar(u8, found.arguments, '"') != null),
                },
            }
        }
    }.check, &.{ "!create \"Team room\" a topic", "@bot:x: set 5 true red @a:x !r:x", "<a href=\"https://matrix.to/#/%40bot%3Ax\">Bot</a> ping", "!say \"a\"b\nc" });
}

test "a prefix overlapping the bot ID still allows a mention" {
    const found = find("@", "@bot:x", "@bot:x ping", null) orelse return error.MissedMention;
    try std.testing.expectEqualStrings("ping", found.name);
}

test "a mention rendered by FormattedText handles HTML entities" {
    var rendered = try matrix.FormattedText.init(std.testing.allocator, &.{
        .{ .mention_user = .{ .user_id = "@bot:x", .name = "A&B <'bot'>" } },
        .{ .text = ": ping" },
    });
    defer rendered.deinit();
    const found = find("!", "@bot:x", rendered.body, rendered.formatted_body) orelse return error.MissedMention;
    try std.testing.expectEqualStrings("ping", found.name);
    try std.testing.expectEqual(null, find("!", "@bot:x", "A&B <'other'>: ping", rendered.formatted_body));
}
