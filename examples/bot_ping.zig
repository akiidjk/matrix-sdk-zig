const std = @import("std");
const bot = @import("matrix_bot");

const commands = .{
    .ping = .{ .run = ping, .help = "Check that the bot is alive" },
    .echo = .{ .run = echo, .help = "Repeat a text up to 3 times" },
};

/// The arguments are the homeserver URL and the user who can invite the bot.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3) return error.ExpectedHomeserverUrlAndUserId;

    // Read the access token from stdin so it stays out of argv and shell history.
    var buffer: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const len = try stdin.interface.readSliceShort(&buffer);

    try bot.run(init.gpa, init.io, .{
        .base_url = args[1],
        .access_token = std.mem.trimEnd(u8, buffer[0..len], "\r\n"),
        .invites = .{ .users = &.{args[2]} },
    }, commands);
}

fn ping(ctx: *bot.Context, _: struct {}) !void {
    try ctx.reply("pong");
}

fn echo(ctx: *bot.Context, args: struct { times: u2, text: bot.Rest }) !void {
    for (0..args.times) |_| try ctx.reply(args.text.text);
}
