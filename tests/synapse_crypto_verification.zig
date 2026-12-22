//! Cross-signing and SAS verification between alice (two devices) and bob on the disposable Synapse started by `infra/synapse/check_crypto.sh`.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");
const crypto = @import("matrix_crypto");

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(15), .clock = .awake } };
const crypto_passphrase = "synthetic-synapse-crypto-passphrase";
const Phase = crypto.verification.State.Phase;

/// Reads the passwords of alice and bob from stdin, one per line.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) return error.ExpectedBaseUrl;
    var buffer: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const input = buffer[0..try stdin.interface.readSliceShort(&buffer)];
    var lines = std.mem.tokenizeScalar(u8, input, '\n');
    const alice_password = lines.next() orelse return error.MissingPassword;
    const bob_password = lines.next() orelse return error.MissingPassword;

    const parent_dir = init.environ_map.get("TMPDIR") orelse "/tmp";
    const random = matrix.send.newTransactionId(init.io);
    const work_dir = try std.fs.path.join(init.gpa, &.{ parent_dir, &random });
    defer init.gpa.free(work_dir);
    const permissions: std.Io.File.Permissions = if (@hasDecl(std.Io.File.Permissions, "fromMode")) .fromMode(0o700) else .default_dir;
    try std.Io.Dir.cwd().createDir(init.io, work_dir, permissions);
    defer std.Io.Dir.cwd().deleteTree(init.io, work_dir) catch {};

    var http = matrix.HttpClient.init(init.gpa, init.io);
    defer http.deinit();
    var alice: Device = undefined;
    try alice.init(init.io, init.gpa, &http, args[1], accounts.alice, alice_password, work_dir);
    defer alice.deinit();
    var bob: Device = undefined;
    try bob.init(init.io, init.gpa, &http, args[1], accounts.bob, bob_password, work_dir);
    defer bob.deinit();

    try bootstrap(&alice, alice_password);
    try firstIdentity(&bob, bob_password);

    const room_id = try joinEncryptedRoom(&alice, &bob);
    defer init.gpa.free(room_id);

    // Two users verify each other over to-device messages.
    {
        const flow = try alice.client.requestVerification(init.io, init.gpa, bob.session.user_id, bob.session.device_id);
        defer init.gpa.free(flow);
        try alice.send();
        try verify(&alice, &bob, flow);
    }
    try alice.waitUserVerified(bob.session.user_id);
    try bob.waitUserVerified(alice.session.user_id);
    try alice.waitDevice(&bob, .trusted);

    // The trust is stored.
    try alice.reopen();
    try alice.waitUserVerified(bob.session.user_id);

    // A new device cannot replace the identity silently. Verified by the old one, it is trusted by
    // both users and receives the private keys.
    var second: Device = undefined;
    try second.init(init.io, init.gpa, &http, args[1], accounts.alice, alice_password, work_dir);
    defer second.deinit();
    if (second.bootstrap(.{})) |outcome| {
        var unexpected = outcome;
        unexpected.deinit(init.gpa);
        return error.IdentityReplaced;
    } else |err| if (err != error.InvalidState) return err;
    // Alice's first device ignores requests from a device whose keys it has not queried.
    try alice.waitDevice(&second, .known);
    {
        const flow = try second.client.requestVerification(init.io, init.gpa, alice.session.user_id, null);
        defer init.gpa.free(flow);
        try second.send();
        try verify(&second, &alice, flow);
    }
    try alice.waitDevice(&second, .trusted);
    try bob.waitDevice(&second, .trusted);
    try second.waitPrivateKeys(&alice);

    // The same two users verify in the encrypted room.
    const txn_id = matrix.send.newTransactionId(init.io);
    var sent = try bob.client.sendRoomVerificationRequest(init.io, init.gpa, &http, &bob.session, .{ .user_id = alice.session.user_id, .room_id = room_id, .transaction_id = &txn_id }, .{ .timeout = timeout });
    defer sent.deinit(init.gpa);
    if (sent != .sent) return error.RoomRequestFailed;
    try verify(&bob, &alice, sent.sent.event_id);

    try second.logout();
    try alice.logout();
    try bob.logout();
}

/// Accounts of a real server keep the identity of an earlier run, which only a reset replaces.
fn firstIdentity(device: *Device, password: []const u8) !void {
    device.expectUploaded(.{}) catch |err| {
        if (accounts.is_synapse or err != error.InvalidState) return err;
        var challenge = try device.bootstrap(.{ .reset = true });
        defer challenge.deinit(device.gpa);
        if (challenge == .uploaded) return;
        if (challenge != .uia_required) return error.BootstrapFailed;
        try device.expectUploaded(.{ .reset = true, .auth = .{ .password = .{
            .user = device.session.user_id,
            .password = password,
            .session = challenge.uia_required.session orelse return error.MissingUiaSession,
        } } });
    };
}

/// Creates an identity, then replaces it, which requires the password.
fn bootstrap(device: *Device, password: []const u8) !void {
    try firstIdentity(device, password);
    try device.expectUploaded(.{});

    var challenge = try device.bootstrap(.{ .reset = true });
    defer challenge.deinit(device.gpa);
    if (challenge != .uia_required) return error.ResetWithoutUia;
    const uia_session = challenge.uia_required.session orelse return error.MissingUiaSession;
    var refused = try device.bootstrap(.{ .reset = true, .auth = .{ .password = .{
        .user = device.session.user_id,
        .password = "not the password",
        .session = uia_session,
    } } });
    defer refused.deinit(device.gpa);
    if (refused == .uploaded) return error.WrongPasswordAccepted;
    try device.expectUploaded(.{ .reset = true, .auth = .{ .password = .{
        .user = device.session.user_id,
        .password = password,
        .session = uia_session,
    } } });

    if (!(try device.client.crossSigningStatus(device.io)).is_complete) return error.IncompleteIdentity;
    const identity = try device.client.userIdentity(device.io, device.gpa, device.session.user_id);
    defer identity.deinit();
    if (!(identity.value orelse return error.MissingIdentity).is_verified) return error.OwnIdentityNotVerified;
}

fn joinEncryptedRoom(alice: *Device, bob: *Device) ![]u8 {
    const created = try alice.post("createRoom", "{\"invite\":[\"" ++ accounts.bob_id ++ "\"]," ++
        \\"initial_state":[{"type":"m.room.encryption","state_key":"","content":{"algorithm":"m.megolm.v1.aes-sha2"}}]}
    );
    defer created.deinit();
    const room_id = try alice.gpa.dupe(u8, created.value.object.get("room_id").?.string);
    errdefer alice.gpa.free(room_id);
    const path = try std.fmt.allocPrint(alice.gpa, "rooms/{f}/join", .{std.fmt.alt(std.Uri.Component{ .raw = room_id }, .formatPath)});
    defer alice.gpa.free(path);
    (try bob.post(path, "{}")).deinit();
    for ([_]*Device{ alice, bob }) |device| {
        try device.machine.?.updateTrackedUsers("[\"" ++ accounts.alice_id ++ "\",\"" ++ accounts.bob_id ++ "\"]");
        try device.sync();
    }
    return room_id;
}

/// Runs a requested flow to its end. Both sides must see the same short authentication strings.
fn verify(a: *Device, b: *Device, flow: []const u8) !void {
    const a_user = a.session.user_id;
    const b_user = b.session.user_id;
    try b.waitPhase(a_user, flow, .received);
    try b.act(a_user, flow, .accept_request);
    try a.waitPhase(b_user, flow, .ready);
    try a.act(b_user, flow, .start_sas);
    try b.waitPhase(a_user, flow, .start_received);
    try b.act(a_user, flow, .accept_sas);
    try a.waitPhase(b_user, flow, .accepted);
    try b.waitPhase(a_user, flow, .keys_exchanged);
    try a.waitPhase(b_user, flow, .keys_exchanged);
    {
        const ours = try a.client.verificationState(a.io, a.gpa, b_user, flow);
        defer ours.deinit();
        const theirs = try b.client.verificationState(b.io, b.gpa, a_user, flow);
        defer theirs.deinit();
        const decimals = ours.value.?.decimals orelse return error.MissingDecimals;
        if (!std.mem.eql(u16, &decimals, &(theirs.value.?.decimals orelse return error.MissingDecimals))) return error.DecimalsDiffer;
        const emojis = ours.value.?.emojis orelse return error.MissingEmojis;
        for (emojis, theirs.value.?.emojis orelse return error.MissingEmojis) |x, y| if (x.index != y.index) return error.EmojisDiffer;
    }
    try a.act(b_user, flow, .confirm);
    try b.act(a_user, flow, .confirm);
    // Each side finishes on a message that the other one sends while syncing. A further sync would drop the finished flow.
    for (0..15) |_| {
        const a_done = try a.phase(b_user, flow) == .done;
        const b_done = try b.phase(a_user, flow) == .done;
        if (a_done and b_done) return;
        if (!a_done) try a.sync();
        if (!b_done) try b.sync();
    }
    return error.VerificationNotDone;
}

const Device = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: matrix.auth.Session,
    syncer: matrix.SyncClient,
    crypto_path: []u8,
    machine: ?*crypto.Machine,
    client: crypto.Client,

    fn init(self: *Device, io: std.Io, gpa: std.mem.Allocator, http: *matrix.HttpClient, base_url: []const u8, user: []const u8, password: []const u8, work_dir: []const u8) !void {
        var outcome = try matrix.auth.login(http, gpa, base_url, .{
            .credentials = .{ .password = .{ .identifier = .{ .user = user }, .password = password } },
            .refresh_token = false,
        }, .{ .scheme_policy = .allow_loopback_http, .timeout = timeout });
        defer outcome.deinit(gpa);
        if (outcome != .authenticated) return error.LoginFailed;
        var session = try matrix.auth.Session.fromLogin(gpa, base_url, .allow_loopback_http, outcome.authenticated);
        errdefer session.deinit(gpa);
        const device_id = session.device_id orelse return error.MissingDeviceId;
        const crypto_path = try std.fs.path.join(gpa, &.{ work_dir, device_id });
        errdefer gpa.free(crypto_path);
        const machine = try crypto.Machine.openSqlite(crypto_path, crypto_passphrase, session.user_id, device_id);
        self.* = .{
            .io = io,
            .gpa = gpa,
            .http = http,
            .session = session,
            .syncer = .init(gpa, http, &self.session),
            .crypto_path = crypto_path,
            .machine = machine,
            .client = .init(gpa, machine),
        };
    }

    fn deinit(self: *Device) void {
        self.client.deinit();
        self.syncer.deinit();
        if (self.machine) |machine| machine.deinit() catch @panic("crypto shutdown failed");
        self.gpa.free(self.crypto_path);
        self.session.deinit(self.gpa);
    }

    fn reopen(self: *Device) !void {
        const machine = self.machine.?;
        self.machine = null;
        try machine.deinit();
        self.machine = try crypto.Machine.openSqlite(self.crypto_path, crypto_passphrase, self.session.user_id, self.session.device_id.?);
        self.client.deinit();
        self.client = .init(self.gpa, self.machine.?);
    }

    fn bootstrap(self: *Device, options: crypto.verification.BootstrapOptions) !crypto.verification.BootstrapOutcome {
        var bounded = options;
        bounded.timeout = timeout;
        return self.client.bootstrapCrossSigning(self.io, self.gpa, self.http, &self.session, bounded);
    }

    fn expectUploaded(self: *Device, options: crypto.verification.BootstrapOptions) !void {
        var outcome = try self.bootstrap(options);
        defer outcome.deinit(self.gpa);
        if (outcome != .uploaded) return error.BootstrapFailed;
    }

    /// Sends only the queued requests.
    fn send(self: *Device) !void {
        var outcome = try self.client.sendQueuedRequests(self.io, self.gpa, self.http, &self.session, .{ .timeout = timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .flushed) return error.RequestsNotSent;
    }

    fn act(self: *Device, user_id: []const u8, flow: []const u8, action: crypto.verification.Action) !void {
        try self.client.verificationAction(self.io, user_id, flow, action);
        try self.send();
    }

    /// One sync: to-device messages, then decrypted room events of others, then pending requests.
    fn sync(self: *Device) !void {
        var outcome = try self.syncer.next(.{ .timeout_ms = 1000, .timeout = timeout });
        switch (outcome) {
            .failed => |*reason| {
                reason.deinit();
                return error.SyncFailed;
            },
            .updated => |*update| {
                defer update.deinit(self.gpa);
                self.gpa.free(try self.client.processSyncChanges(self.io, self.gpa, update.response.batch()));
                for (update.changes.rooms) |room| for (room.timeline) |entry| {
                    const event = try matrix.parseJson(self.gpa, entry.event.bytes);
                    defer event.deinit();
                    const object = event.value.object;
                    if (!std.mem.eql(u8, object.get("type").?.string, "m.room.encrypted")) continue;
                    if (std.mem.eql(u8, object.get("sender").?.string, self.session.user_id)) continue;
                    // A device that joined the flow late has no keys for earlier events.
                    var decrypted = self.client.decryptRoomEvent(self.io, self.gpa, room.room_id, .{ .bytes = entry.event.bytes }) catch |err| switch (err) {
                        error.OutOfMemory => return err,
                        else => continue,
                    };
                    defer decrypted.deinit(self.gpa);
                    const json = try std.json.Stringify.valueAlloc(self.gpa, decrypted.event, .{});
                    defer self.gpa.free(json);
                    try self.client.receiveRoomVerificationEvent(self.io, room.room_id, json);
                };
            },
        }
        var flushed = try self.client.flushOutgoingRequests(self.io, self.gpa, self.http, &self.session, .{ .timeout = timeout });
        defer flushed.deinit(self.gpa);
        if (flushed != .flushed) return error.CryptoFlushFailed;
    }

    fn phase(self: *Device, user_id: []const u8, flow: []const u8) !?Phase {
        const state = try self.client.verificationState(self.io, self.gpa, user_id, flow);
        defer state.deinit();
        const value = state.value orelse return null;
        return if (value.phase == .cancelled) error.VerificationCancelled else value.phase;
    }

    fn waitPhase(self: *Device, user_id: []const u8, flow: []const u8, expected: Phase) !void {
        for (0..15) |_| {
            if (try self.phase(user_id, flow) == expected) return;
            try self.sync();
        }
        return error.PhaseNotReached;
    }

    fn waitUserVerified(self: *Device, user_id: []const u8) !void {
        for (0..15) |_| {
            const identity = try self.client.userIdentity(self.io, self.gpa, user_id);
            defer identity.deinit();
            if (identity.value) |value| if (value.is_verified) return;
            try self.sync();
        }
        return error.UserNotVerified;
    }

    fn waitDevice(self: *Device, other: *const Device, expected: enum { known, trusted }) !void {
        for (0..15) |_| {
            const devices = try self.client.userDevices(self.io, self.gpa, other.session.user_id);
            defer devices.deinit();
            for (devices.value) |device| {
                if (std.mem.eql(u8, device.device_id, other.session.device_id.?) and (expected == .known or device.is_cross_signing_trusted)) return;
            }
            try self.sync();
        }
        return error.DeviceNotReady;
    }

    /// Waits for the private cross-signing keys, which `holder` sends over Olm after verification.
    fn waitPrivateKeys(self: *Device, holder: *Device) !void {
        for (0..15) |_| {
            if ((try self.client.crossSigningStatus(self.io)).is_complete) return;
            try self.sync();
            try holder.sync();
        }
        return error.PrivateKeysNotReceived;
    }

    fn logout(self: *Device) !void {
        var outcome = try self.session.logout(self.http, self.gpa, .{ .timeout = timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .logged_out) return error.LogoutFailed;
    }

    fn post(self: *Device, path: []const u8, body: []const u8) !std.json.Parsed(std.json.Value) {
        const url = try std.fmt.allocPrint(self.gpa, "{s}/_matrix/client/v3/{s}", .{ self.session.base_url, path });
        defer self.gpa.free(url);
        const bearer = try std.fmt.allocPrint(self.gpa, "Bearer {s}", .{self.session.access_token});
        defer {
            std.crypto.secureZero(u8, bearer);
            self.gpa.free(bearer);
        }
        var response = try self.http.post(self.gpa, url, body, .{
            .content_type = matrix.HttpClient.json_content_type,
            .timeout = timeout,
            .headers = &.{.{ .name = "authorization", .value = bearer }},
            .credential_policy = .allow_loopback_http,
        });
        defer response.deinit(self.gpa);
        if (response.status != 200) return error.RoomActionFailed;
        return matrix.parseJson(self.gpa, response.body);
    }
};
