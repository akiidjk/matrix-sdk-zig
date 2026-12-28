//! Message text rendered together as plain text, Matrix HTML and `m.mentions` (Matrix v1.20).
const std = @import("std");
const relations = @import("relations.zig");
const send = @import("send.zig");
const uri = @import("uri.zig");
const UserId = @import("UserId.zig");
const FormattedText = @This();

arena: std.heap.ArenaAllocator,
body: []const u8,
formatted_body: []const u8,
/// Holds only what `mention_user` and `mention_room` parts asked for.
mentions: send.Mentions,

/// All text is literal: HTML in it is escaped, and `@room`, user IDs and links in it notify nobody.
pub const Part = union(enum) {
    text: []const u8,
    bold: []const u8,
    code: []const u8,
    link: Link,
    /// Each item is a sequence of parts, which can hold further lists. A list without items is omitted.
    list: []const []const Part,
    /// As `list`, numbered from 1.
    ordered_list: []const []const Part,
    /// Notifies this user.
    mention_user: User,
    /// Notifies the whole room, if the sender has the power level for it.
    mention_room,
};

pub const Link = struct {
    /// An absolute `https`, `http`, `ftp`, `mailto` or `magnet` URL in ASCII. Percent-encode the rest.
    url: []const u8,
    /// Null or empty shows the URL. The plain text shows the URL in any case.
    label: ?[]const u8 = null,
};

pub const User = struct {
    /// Must pass `UserId.parseHistorical`.
    user_id: []const u8,
    /// The display name. Null or empty shows the user ID.
    name: ?[]const u8 = null,
};

/// Matrix HTML may nest at most 100 tags, and each list takes two.
pub const max_list_depth = 32;

/// `InvalidText` means text that is not UTF-8. `ListTooDeep` means more than `max_list_depth`.
pub const Error = error{ InvalidLink, InvalidText, InvalidUserId, ListTooDeep, OutOfMemory };

/// Copies everything out of `parts`. Caller must call `deinit`.
pub fn init(allocator: std.mem.Allocator, parts: []const Part) Error!FormattedText {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    var renderer: Renderer = .{ .a = arena.allocator() };
    for (parts) |part| try renderer.write(part);
    return .{
        .arena = arena,
        .body = renderer.body.items,
        .formatted_body = renderer.html.items,
        .mentions = .{ .user_ids = renderer.user_ids.items, .room = renderer.room },
    };
}

/// Invalidates everything that `message` and `textMessage` returned.
pub fn deinit(self: *FormattedText) void {
    self.arena.deinit();
    self.* = undefined;
}

/// For the builders in `matrix.relations`. Borrows from `self`. Use `.notice` for automatic replies
/// and `.text` for announcements.
pub fn message(self: FormattedText, msgtype: send.MessageType) relations.Message {
    return .{ .msgtype = msgtype, .body = self.body, .formatted_body = self.formatted_body, .mentions = self.mentions };
}

pub const Destination = struct {
    room_id: []const u8,
    /// As in `send.TextMessage`.
    transaction_id: []const u8,
};

/// For `SyncClient.sendText` and `matrix_crypto.Client.sendEncryptedText`. Borrows from `self` and
/// `destination`.
pub fn textMessage(self: FormattedText, msgtype: send.MessageType, destination: Destination) send.TextMessage {
    return .{
        .room_id = destination.room_id,
        .transaction_id = destination.transaction_id,
        .msgtype = msgtype,
        .body = self.body,
        .formatted_body = self.formatted_body,
        .mentions = self.mentions,
    };
}

const Renderer = struct {
    a: std.mem.Allocator,
    body: std.ArrayList(u8) = .empty,
    html: std.ArrayList(u8) = .empty,
    user_ids: std.ArrayList([]const u8) = .empty,
    room: bool = false,
    list_depth: usize = 0,
    /// The next text starts a new line in `body`, as it does in HTML.
    after_list: bool = false,

    fn write(self: *Renderer, part: Part) Error!void {
        switch (part) {
            .text => |text| try self.element("", text, ""),
            .bold => |text| try self.element("<strong>", text, "</strong>"),
            .code => |text| try self.element("<code>", text, "</code>"),
            .link => |link| {
                if (!isLink(link.url)) return error.InvalidLink;
                try self.html.appendSlice(self.a, "<a href=\"");
                try self.escape(link.url);
                const label = link.label orelse "";
                try self.element("\">", if (label.len == 0) link.url else label, "</a>");
                if (label.len != 0) try self.body.print(self.a, " ({s})", .{link.url});
            },
            .list => |items| try self.list(false, items),
            .ordered_list => |items| try self.list(true, items),
            .mention_user => |user| {
                const id = UserId.parseHistorical(user.user_id) catch return error.InvalidUserId;
                try self.html.print(self.a, "<a href=\"https://matrix.to/#/@{f}:{s}", .{ uri.escaped(id.localpart), id.server.bytes });
                const name = user.name orelse "";
                try self.element("\">", if (name.len == 0) id.bytes else name, "</a>");
                for (self.user_ids.items) |known| {
                    if (std.mem.eql(u8, known, id.bytes)) break;
                } else try self.user_ids.append(self.a, try self.a.dupe(u8, id.bytes));
            },
            .mention_room => {
                try self.element("", "@room", "");
                self.room = true;
            },
        }
    }

    fn list(self: *Renderer, ordered: bool, items: []const []const Part) Error!void {
        if (items.len == 0) return;
        if (self.list_depth == max_list_depth) return error.ListTooDeep;
        self.list_depth += 1;
        defer self.list_depth -= 1;
        const tag = if (ordered) "ol" else "ul";
        try self.html.print(self.a, "<{s}>", .{tag});
        for (items, 1..) |item, number| {
            if (self.body.items.len != 0 and self.body.items[self.body.items.len - 1] != '\n') try self.body.append(self.a, '\n');
            self.after_list = false;
            try self.body.appendNTimes(self.a, ' ', 2 * (self.list_depth - 1));
            if (ordered) try self.body.print(self.a, "{d}. ", .{number}) else try self.body.appendSlice(self.a, "- ");
            try self.html.appendSlice(self.a, "<li>");
            for (item) |part| try self.write(part);
            try self.html.appendSlice(self.a, "</li>");
        }
        try self.html.print(self.a, "</{s}>", .{tag});
        self.after_list = true;
    }

    fn element(self: *Renderer, open: []const u8, text: []const u8, close: []const u8) Error!void {
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidText;
        if (self.after_list and text.len != 0) {
            try self.body.append(self.a, '\n');
            self.after_list = false;
        }
        try self.body.appendSlice(self.a, text);
        try self.html.appendSlice(self.a, open);
        try self.escape(text);
        try self.html.appendSlice(self.a, close);
    }

    fn escape(self: *Renderer, text: []const u8) error{OutOfMemory}!void {
        for (text) |byte| switch (byte) {
            '&' => try self.html.appendSlice(self.a, "&amp;"),
            '<' => try self.html.appendSlice(self.a, "&lt;"),
            '>' => try self.html.appendSlice(self.a, "&gt;"),
            '"' => try self.html.appendSlice(self.a, "&quot;"),
            '\'' => try self.html.appendSlice(self.a, "&#39;"),
            '\n' => try self.html.appendSlice(self.a, "<br>"),
            else => try self.html.append(self.a, byte),
        };
    }
};

/// The specification permits these schemes and no relative URLs.
fn isLink(url: []const u8) bool {
    if (!uri.isAbsolute(url)) return false;
    const parsed = std.Uri.parse(url) catch return false;
    for ([_][]const u8{ "https", "http", "ftp" }) |scheme| {
        if (std.ascii.eqlIgnoreCase(parsed.scheme, scheme)) return if (parsed.host) |host| !host.isEmpty() else false;
    }
    return std.ascii.eqlIgnoreCase(parsed.scheme, "mailto") or std.ascii.eqlIgnoreCase(parsed.scheme, "magnet");
}
