//! Guards the accounts of `zig build test-live`. `check` prints the homeserver URL, and refuses accounts
//! that are in any room, because `clean` leaves every room and the probes replace the cross-signing
//! identity. Both modes read the passwords from stdin, one per line.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } };

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) return error.ExpectedMode;
    const mode = std.meta.stringToEnum(enum { check, clean }, args[1]) orelse return error.UnknownMode;
    var buffer: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const input = buffer[0..try stdin.interface.readSliceShort(&buffer)];
    var lines = std.mem.tokenizeScalar(u8, input, '\n');

    var http = matrix.HttpClient.init(init.gpa, init.io);
    defer http.deinit();
    var found = try matrix.discovery.discover(&http, init.gpa, try .parse(accounts.server), .{ .timeout = timeout });
    defer found.deinit(init.gpa);
    if (found != .discovered) return error.DiscoveryFailed;
    const base_url = found.discovered.base_url;

    for ([_][]const u8{ accounts.alice, accounts.bob }, [_][]const u8{ accounts.alice_id, accounts.bob_id }) |name, id| {
        try visit(init.gpa, &http, base_url, name, id, lines.next() orelse return error.MissingPassword, mode == .clean);
    }
    if (mode == .check) {
        var stdout = std.Io.File.stdout().writerStreaming(init.io, &.{});
        try stdout.interface.print("{s}\n", .{base_url});
    }
}

fn visit(gpa: std.mem.Allocator, http: *matrix.HttpClient, base_url: []const u8, name: []const u8, id: []const u8, password: []const u8, leave: bool) !void {
    var login = try matrix.auth.login(http, gpa, base_url, .{
        .credentials = .{ .password = .{ .identifier = .{ .user = name }, .password = password } },
    }, .{ .timeout = timeout });
    defer login.deinit(gpa);
    if (login != .authenticated) return error.LoginFailed;
    var session = try matrix.auth.Session.fromLogin(gpa, base_url, .https_only, login.authenticated);
    defer session.deinit(gpa);
    const result = rooms(gpa, http, &session, id, leave);
    var logout = try session.logout(http, gpa, .{ .timeout = timeout });
    defer logout.deinit(gpa);
    try result;
    if (logout != .logged_out) return error.LogoutFailed;
}

fn rooms(gpa: std.mem.Allocator, http: *matrix.HttpClient, session: *const matrix.auth.Session, id: []const u8, leave: bool) !void {
    if (!std.mem.eql(u8, session.user_id, id)) return error.UnexpectedUserId;
    var syncer: matrix.SyncClient = .init(gpa, http, session);
    defer syncer.deinit();
    var update = try syncer.next(.{ .timeout = timeout });
    defer update.deinit(gpa);
    if (update != .updated) return error.SyncFailed;
    for (syncer.store.rooms.keys(), syncer.store.rooms.values()) |room_id, room| {
        if (room.membership == .leave) continue;
        if (!leave) {
            std.debug.print("{s} is in a room. test-live needs accounts without rooms.\n", .{id});
            return error.AccountInUse;
        }
        var left = try matrix.rooms.leave(http, gpa, session, room_id, null, .{ .timeout = timeout });
        defer left.deinit(gpa);
        if (left != .done) return error.LeaveFailed;
    }
}
