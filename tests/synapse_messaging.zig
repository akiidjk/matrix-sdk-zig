//! Exchanges messages between alice and bob on the disposable Synapse started by `infra/synapse/check.sh`.
const std = @import("std");
const matrix = @import("matrix");

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };

/// Reads the passwords of alice and bob from stdin, one per line.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) return error.ExpectedBaseUrl;
    var buffer: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const input = buffer[0..try stdin.interface.readSliceShort(&buffer)];
    var lines = std.mem.tokenizeScalar(u8, input, '\n');

    var http = matrix.HttpClient.init(init.gpa, init.io);
    defer http.deinit();
    var alice: Account = undefined;
    try alice.init(init.gpa, &http, args[1], "alice", lines.next() orelse return error.MissingPassword);
    defer alice.deinit();
    var bob: Account = undefined;
    try bob.init(init.gpa, &http, args[1], "bob", lines.next() orelse return error.MissingPassword);
    defer bob.deinit();
    try exchange(init.io, &alice, &bob);
    try alice.logout();
    try bob.logout();
}

fn exchange(io: std.Io, alice: *Account, bob: *Account) !void {
    const gpa = alice.gpa;
    const room_id = room: {
        const created = try alice.call(.POST, "createRoom", "{\"invite\":[\"@bob:matrix.test\"]}");
        defer created.deinit();
        break :room try gpa.dupe(u8, created.value.object.get("room_id").?.string);
    };
    defer gpa.free(room_id);

    try bob.syncUntil(room_id, .invite, null);
    try bob.expectRefused(room_id, .not_joined);
    const join_path = try roomPath(gpa, room_id, "join");
    defer gpa.free(join_path);
    (try bob.call(.POST, join_path, "{}")).deinit();
    try bob.syncUntil(room_id, .join, null);
    try alice.syncUntil(room_id, .join, null);

    const transaction_id = matrix.send.newTransactionId(io);
    const first = try alice.send(room_id, &transaction_id, .text, "hello \"bob\" \u{1F44B}");
    defer gpa.free(first);
    // The device keeps its transaction IDs across a token refresh.
    try alice.refresh();
    const repeated = try alice.send(room_id, &transaction_id, .text, "hello \"bob\" \u{1F44B}");
    defer gpa.free(repeated);
    if (!std.mem.eql(u8, first, repeated)) return error.DuplicateMessage;
    try bob.expectMessage(first, "m.text", "hello \"bob\" \u{1F44B}", null);
    try alice.expectMessage(first, "m.text", "hello \"bob\" \u{1F44B}", &transaction_id);

    for ([_]matrix.send.MessageType{ .notice, .emote }, [_][]const u8{ "m.notice", "m.emote" }) |kind, msgtype| {
        const id = matrix.send.newTransactionId(io);
        // Bob sends while his own long poll waits for that message.
        var poll = try io.concurrent(Account.next, .{bob});
        const sent = bob.send(room_id, &id, kind, "waves");
        if (poll.await(io)) |update| {
            var owned = update;
            owned.deinit(gpa);
        } else |err| {
            if (sent) |event_id| gpa.free(event_id) else |_| {}
            return err;
        }
        const event_id = try sent;
        defer gpa.free(event_id);
        if (std.mem.eql(u8, event_id, first)) return error.TransactionIdShared;
        try alice.expectMessage(event_id, msgtype, "waves", null);
    }

    const encryption_path = try roomPath(gpa, room_id, "state/m.room.encryption/");
    defer gpa.free(encryption_path);
    (try alice.call(.PUT, encryption_path, "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}")).deinit();
    // Bob has not synced the event, so only the server knows about it.
    if (bob.syncer.store.room(room_id).?.stateEvent("m.room.encryption", "") != null) return error.StoreNotStale;
    try bob.expectRefused(room_id, .encrypted_room);
    // A filter hides the event from a new store.
    var filtered: matrix.SyncClient = .init(gpa, bob.http, &bob.session);
    defer filtered.deinit();
    var update = try filtered.next(.{ .filter = "{\"room\":{\"state\":{\"not_types\":[\"m.room.encryption\"]},\"timeline\":{\"not_types\":[\"m.room.encryption\"]}}}", .timeout = timeout });
    defer update.deinit(gpa);
    const room = filtered.store.room(room_id) orelse return error.RoomNotSynced;
    if (update != .updated or room.membership != .join or room.stateEvent("m.room.encryption", "") != null) return error.StoreNotFiltered;
    var refused = try filtered.sendText(gpa, .{ .room_id = room_id, .transaction_id = "filtered", .body = "synthetic" }, .{ .timeout = timeout });
    defer refused.deinit(gpa);
    if (refused != .failed or refused.failed != .encrypted_room) return error.UnsafeSend;

    try bob.syncUntil(room_id, .join, "m.room.encryption");
    try bob.expectRefused(room_id, .encrypted_room);
}

fn roomPath(gpa: std.mem.Allocator, room_id: []const u8, action: []const u8) ![]u8 {
    return std.fmt.allocPrint(gpa, "rooms/{f}/{s}", .{ std.fmt.alt(std.Uri.Component{ .raw = room_id }, .formatPath), action });
}

const Account = struct {
    gpa: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: matrix.auth.Session,
    syncer: matrix.SyncClient,

    fn init(self: *Account, gpa: std.mem.Allocator, http: *matrix.HttpClient, base_url: []const u8, user: []const u8, password: []const u8) !void {
        var outcome = try matrix.auth.login(http, gpa, base_url, .{
            .credentials = .{ .password = .{ .identifier = .{ .user = user }, .password = password } },
            .refresh_token = true,
        }, .{ .scheme_policy = .allow_loopback_http, .timeout = timeout });
        defer outcome.deinit(gpa);
        if (outcome != .authenticated) return error.LoginFailed;
        self.* = .{
            .gpa = gpa,
            .http = http,
            .session = try .fromLogin(gpa, base_url, .allow_loopback_http, outcome.authenticated),
            .syncer = .init(gpa, http, &self.session),
        };
    }

    fn deinit(self: *Account) void {
        self.syncer.deinit();
        self.session.deinit(self.gpa);
    }

    fn logout(self: *Account) !void {
        var outcome = try self.session.logout(self.http, self.gpa, .{ .timeout = timeout });
        defer outcome.deinit();
        if (outcome != .logged_out) return error.LogoutFailed;
    }

    fn refresh(self: *Account) !void {
        var outcome = try self.session.refresh(self.http, self.gpa, .{ .timeout = timeout });
        defer outcome.deinit();
        if (outcome != .refreshed) return error.RefreshFailed;
    }

    fn message(self: *Account, room_id: []const u8, transaction_id: []const u8, kind: matrix.send.MessageType, body: []const u8) !matrix.send.Outcome {
        return self.syncer.sendText(self.gpa, .{
            .room_id = room_id,
            .transaction_id = transaction_id,
            .msgtype = kind,
            .body = body,
        }, .{ .timeout = timeout });
    }

    fn send(self: *Account, room_id: []const u8, transaction_id: []const u8, kind: matrix.send.MessageType, body: []const u8) ![]u8 {
        var outcome = try self.message(room_id, transaction_id, kind, body);
        switch (outcome) {
            .sent => |sent| return sent.event_id,
            .failed => |*reason| {
                reason.deinit();
                return error.SendFailed;
            },
        }
    }

    fn expectRefused(self: *Account, room_id: []const u8, expected: std.meta.Tag(matrix.send.Failure)) !void {
        var outcome = try self.message(room_id, "refused", .text, "synthetic");
        defer outcome.deinit(self.gpa);
        if (outcome != .failed or outcome.failed != expected) return error.UnsafeSend;
    }

    fn next(self: *Account) !matrix.SyncClient.Update {
        var outcome = try self.syncer.next(.{ .timeout_ms = 1000, .timeout = timeout });
        switch (outcome) {
            .updated => |update| return update,
            .failed => |*reason| {
                reason.deinit();
                return error.SyncFailed;
            },
        }
    }

    fn syncUntil(self: *Account, room_id: []const u8, membership: matrix.SyncStore.Membership, state_type: ?[]const u8) !void {
        for (0..10) |_| {
            var update = try self.next();
            update.deinit(self.gpa);
            const room = self.syncer.store.room(room_id) orelse continue;
            if (room.membership == membership and (state_type == null or room.stateEvent(state_type.?, "") != null)) return;
        }
        return error.RoomNotSynced;
    }

    /// Syncs until `event_id` arrives. Only the sending device sees `transaction_id`.
    fn expectMessage(self: *Account, event_id: []const u8, msgtype: []const u8, body: []const u8, transaction_id: ?[]const u8) !void {
        for (0..10) |_| {
            var update = try self.next();
            defer update.deinit(self.gpa);
            for (update.changes.rooms) |room| for (room.timeline) |entry| {
                if (!std.mem.eql(u8, entry.event_id, event_id)) continue;
                var event = try entry.event.decode(self.gpa);
                defer event.deinit();
                const content = event.value.content.message;
                if (!std.mem.eql(u8, content.msgtype, msgtype) or !std.mem.eql(u8, content.body, body)) return error.UnexpectedContent;
                const unsigned = event.value.raw.object.get("unsigned").?.object.get("transaction_id");
                if ((unsigned == null) != (transaction_id == null)) return error.UnexpectedTransactionId;
                if (transaction_id) |id| if (!std.mem.eql(u8, unsigned.?.string, id)) return error.UnexpectedTransactionId;
                return;
            };
        }
        return error.MessageNotReceived;
    }

    /// For room endpoints the SDK does not provide yet.
    fn call(self: *Account, method: enum { POST, PUT }, path: []const u8, body: []const u8) !std.json.Parsed(std.json.Value) {
        const url = try std.fmt.allocPrint(self.gpa, "{s}/_matrix/client/v3/{s}", .{ self.session.base_url, path });
        defer self.gpa.free(url);
        const bearer = try std.fmt.allocPrint(self.gpa, "Bearer {s}", .{self.session.access_token});
        defer {
            std.crypto.secureZero(u8, bearer);
            self.gpa.free(bearer);
        }
        const options: matrix.HttpClient.PostOptions = .{
            .content_type = matrix.HttpClient.json_content_type,
            .timeout = timeout,
            .headers = &.{.{ .name = "authorization", .value = bearer }},
            .credential_policy = .allow_loopback_http,
        };
        var response = try switch (method) {
            .POST => self.http.post(self.gpa, url, body, options),
            .PUT => self.http.put(self.gpa, url, body, options),
        };
        defer response.deinit(self.gpa);
        if (response.status != 200) return error.RoomActionFailed;
        return matrix.parseJson(self.gpa, response.body);
    }
};
