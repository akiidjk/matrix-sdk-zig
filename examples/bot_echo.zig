const std = @import("std");
const bot = @import("matrix_bot");
const Store = @import("matrix_sqlite").Store;

/// Answers each text message with a notice that repeats it, until interrupted. A later run resumes from the database.
/// Joins the rooms that the given users, or the users of the given server, invite it to. Without them it joins none.
pub fn main(init: std.process.Init) !u8 {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 3) {
        std.debug.print("usage: example-bot-echo <homeserver-url> <database> [<user-id>... | <server-name>] < access-token-file\n", .{});
        return 2;
    }
    const inviters = try arena.alloc([]const u8, args.len - 3);
    for (inviters, args[3..]) |*inviter, arg| inviter.* = arg;

    // Read the token from stdin so it stays out of argv and shell history.
    var token_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &token_buf);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const len = try stdin.interface.readSliceShort(&token_buf);
    if (len == token_buf.len) {
        std.debug.print("error: the access token is too long\n", .{});
        return 2;
    }

    bot.runWithStore(init.gpa, init.io, .{
        .base_url = args[1],
        .access_token = std.mem.trimEnd(u8, token_buf[0..len], "\r\n"),
        .handlers = .{ .message = echo },
        .invites = invitePolicy(inviters),
    }, .{}, Store, args[2]) catch |err| {
        std.debug.print("error: {t}\n", .{err});
        return 1;
    };
    return 0;
}

fn echo(ctx: *bot.Context, message: bot.Message) !void {
    if (std.mem.eql(u8, message.msgtype, "m.text")) try ctx.reply(message.body);
}

/// `runWithStore` checks the names.
fn invitePolicy(inviters: []const []const u8) bot.InvitePolicy {
    if (inviters.len == 0) return .nobody;
    if (inviters.len == 1 and !std.mem.startsWith(u8, inviters[0], "@")) return .{ .server = inviters[0] };
    return .{ .users = inviters };
}

test "the arguments select who can invite the bot" {
    const alice = "@alice:example.org";
    const bob = "@bob:example.org";
    try std.testing.expect(!invitePolicy(&.{}).allows(alice));
    try std.testing.expect(invitePolicy(&.{alice}).allows(alice));
    try std.testing.expect(!invitePolicy(&.{alice}).allows(bob));
    try std.testing.expect(invitePolicy(&.{ alice, bob }).allows(bob));
    try std.testing.expect(invitePolicy(&.{"example.org"}).allows(bob));
    try std.testing.expect(!invitePolicy(&.{"example.com"}).allows(bob));
}
