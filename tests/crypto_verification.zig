const std = @import("std");
const matrix = @import("matrix");
const crypto = @import("matrix_crypto");
const TestServer = @import("support/TestServer.zig");
const oom = @import("support/oom.zig");
const Value = std.json.Value;
const Phase = crypto.verification.State.Phase;
const allocator = std.testing.allocator;

const alice = "@alice:example.org";
const bob = "@bob:example.org";
const room_id = "!room:example.org";
const room_path = "/_matrix/client/v3/rooms/%21room%3Aexample.org";
const password = "synthetic-uia-password";

/// A loopback homeserver that stores device keys, cross-signing keys and signatures.
const Hub = struct {
    server: TestServer = undefined,
    arena: std.heap.ArenaAllocator,
    devices: std.ArrayList(DeviceEntry) = .empty,
    identities: std.StringArrayHashMapUnmanaged(std.json.ObjectMap) = .empty,
    to_device: std.ArrayList(struct { device: []const u8, event: Value }) = .empty,
    room_events: std.ArrayList(Value) = .empty,
    room_encrypted: bool = false,
    /// Replaces the answer about `m.room.encryption`.
    encryption_reply: ?struct { status: []const u8, body: []const u8 } = null,
    joined: []const u8 = "{\"" ++ alice ++ "\":{},\"" ++ bob ++ "\":{}}",
    /// Targets of every request, in order.
    targets: std.ArrayList([]const u8) = .empty,
    /// Asks for UIA even for the first identity of an account.
    always_uia: bool = false,
    /// Stores the next identity but loses the answer.
    lose_identity_reply: bool = false,
    reject_signatures: bool = false,
    fail_signatures: bool = false,
    signature_uploads: usize = 0,
    signing_uploads: usize = 0,

    const DeviceEntry = struct { user: []const u8, device: []const u8, keys: Value, one_time_keys: std.json.ObjectMap = .empty };

    fn start(self: *Hub) !void {
        self.* = .{ .arena = .init(allocator) };
        try self.server.start(std.testing.io, handle);
    }

    fn deinit(self: *Hub) void {
        self.server.deinit();
        self.arena.deinit();
    }

    fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, server: *TestServer) !bool {
        const self: *Hub = @fieldParentPtr("server", server);
        const a = self.arena.allocator();
        try self.targets.append(a, try a.dupe(u8, target));
        const token = server.lastHeader("authorization") orelse return error.MissingToken;
        const device = try a.dupe(u8, token["Bearer tok-".len..]);
        const user = if (std.mem.startsWith(u8, device, "ALICE")) alice else bob;
        const body: Value = if (server.lastBody().len == 0) .null else try parse(a, server.lastBody());

        const client = "/_matrix/client/v3/";
        if (!std.mem.startsWith(u8, target, client)) return error.UnexpectedTarget;
        const path = target[client.len..];
        if (std.mem.eql(u8, path, "keys/upload")) return self.upload(w, user, device, body);
        if (std.mem.eql(u8, path, "keys/query")) return self.query(w, body);
        if (std.mem.eql(u8, path, "keys/claim")) return self.claim(w, body);
        if (std.mem.eql(u8, path, "keys/device_signing/upload")) return self.uploadIdentity(w, user, body);
        if (std.mem.eql(u8, path, "keys/signatures/upload")) return self.uploadSignatures(w, body);
        if (std.mem.startsWith(u8, path, "sendToDevice/")) {
            var parts = std.mem.splitScalar(u8, path, '/');
            _ = parts.next();
            const event_type = try a.dupe(u8, parts.next().?);
            var users = body.object.get("messages").?.object.iterator();
            while (users.next()) |recipient| {
                var contents = recipient.value_ptr.object.iterator();
                while (contents.next()) |content| try self.to_device.append(a, .{
                    .device = content.key_ptr.*,
                    .event = try toValue(a, .{ .sender = user, .type = event_type, .content = content.value_ptr.* }),
                });
            }
            return TestServer.replyJson(w, "200 OK", "{}");
        }
        if (std.mem.eql(u8, target, room_path ++ "/state/m.room.encryption/")) {
            if (self.encryption_reply) |answer| return TestServer.replyJson(w, answer.status, answer.body);
            return if (self.room_encrypted)
                TestServer.replyJson(w, "200 OK", "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}")
            else
                TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"none\"}");
        }
        if (std.mem.eql(u8, target, room_path ++ "/joined_members")) {
            return TestServer.replyJson(w, "200 OK", try std.fmt.allocPrint(a, "{{\"joined\":{s}}}", .{self.joined}));
        }
        if (std.mem.startsWith(u8, target, room_path ++ "/send/")) {
            var parts = std.mem.splitScalar(u8, target[room_path.len + "/send/".len ..], '/');
            const event_id = try std.fmt.allocPrint(a, "$event-{d}:example.org", .{self.room_events.items.len});
            try self.room_events.append(a, try toValue(a, .{
                .type = try a.dupe(u8, parts.next().?),
                .sender = user,
                .event_id = event_id,
                .origin_server_ts = std.Io.Clock.real.now(std.testing.io).toMilliseconds(),
                .content = body,
            }));
            return reply(a, w, .{ .event_id = event_id });
        }
        return error.UnexpectedTarget;
    }

    fn upload(self: *Hub, w: *std.Io.Writer, user: []const u8, device: []const u8, body: Value) !bool {
        const a = self.arena.allocator();
        if (body.object.get("device_keys")) |keys| try self.devices.append(a, .{ .user = user, .device = device, .keys = keys });
        const entry = self.find(device).?;
        if (body.object.get("one_time_keys")) |keys| {
            var it = keys.object.iterator();
            while (it.next()) |key| try entry.one_time_keys.put(a, key.key_ptr.*, key.value_ptr.*);
        }
        return reply(a, w, .{ .one_time_key_counts = .{ .signed_curve25519 = entry.one_time_keys.count() } });
    }

    fn query(self: *Hub, w: *std.Io.Writer, body: Value) !bool {
        const a = self.arena.allocator();
        var device_keys: std.json.ObjectMap = .empty;
        var out: std.json.ObjectMap = .empty;
        for (body.object.get("device_keys").?.object.keys()) |user| {
            var devices: std.json.ObjectMap = .empty;
            for (self.devices.items) |entry| {
                if (std.mem.eql(u8, entry.user, user)) try devices.put(a, entry.device, entry.keys);
            }
            try device_keys.put(a, user, .{ .object = devices });
            const identity = self.identities.get(user) orelse continue;
            for ([_][2][]const u8{ .{ "master_key", "master_keys" }, .{ "self_signing_key", "self_signing_keys" }, .{ "user_signing_key", "user_signing_keys" } }) |names| {
                const gop = try out.getOrPut(a, names[1]);
                if (!gop.found_existing) gop.value_ptr.* = .{ .object = .empty };
                try gop.value_ptr.object.put(a, user, identity.get(names[0]).?);
            }
        }
        try out.put(a, "device_keys", .{ .object = device_keys });
        return reply(a, w, Value{ .object = out });
    }

    fn claim(self: *Hub, w: *std.Io.Writer, body: Value) !bool {
        const a = self.arena.allocator();
        var out: std.json.ObjectMap = .empty;
        var users = body.object.get("one_time_keys").?.object.iterator();
        while (users.next()) |user| {
            var devices: std.json.ObjectMap = .empty;
            for (user.value_ptr.object.keys()) |device| {
                const entry = self.find(device) orelse continue;
                const key = entry.one_time_keys.pop() orelse continue;
                var claimed: std.json.ObjectMap = .empty;
                try claimed.put(a, key.key, key.value);
                try devices.put(a, device, .{ .object = claimed });
            }
            try out.put(a, user.key_ptr.*, .{ .object = devices });
        }
        return reply(a, w, .{ .one_time_keys = Value{ .object = out } });
    }

    /// Like MSC3967: asks for the password only when the upload replaces an identity.
    fn uploadIdentity(self: *Hub, w: *std.Io.Writer, user: []const u8, body: Value) !bool {
        const a = self.arena.allocator();
        self.signing_uploads += 1;
        const current = self.identities.get(user);
        if (current) |identity| {
            const same = std.mem.eql(u8, try firstKey(identity.get("master_key").?), try firstKey(body.object.get("master_key").?));
            if (same) return TestServer.replyJson(w, "200 OK", "{}");
        }
        if (current != null or self.always_uia) {
            const challenge = "\"flows\":[{\"stages\":[\"m.login.password\"]}],\"params\":{},\"session\":\"uia-1\"}";
            const auth = body.object.get("auth") orelse return TestServer.replyJson(w, "401 Unauthorized", "{" ++ challenge);
            try std.testing.expectEqualStrings("m.login.password", auth.object.get("type").?.string);
            try std.testing.expectEqualStrings("uia-1", auth.object.get("session").?.string);
            try std.testing.expectEqualStrings(user, auth.object.get("identifier").?.object.get("user").?.string);
            if (!std.mem.eql(u8, password, auth.object.get("password").?.string)) {
                return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Invalid password\"," ++ challenge);
            }
        }
        var identity = body.object;
        _ = identity.orderedRemove("auth");
        try self.identities.put(a, user, identity);
        if (self.lose_identity_reply) {
            self.lose_identity_reply = false;
            return TestServer.replyJson(w, "502 Bad Gateway", "{}");
        }
        return TestServer.replyJson(w, "200 OK", "{}");
    }

    fn uploadSignatures(self: *Hub, w: *std.Io.Writer, body: Value) !bool {
        if (self.fail_signatures) return TestServer.replyJson(w, "500 Internal Server Error", "{\"errcode\":\"M_UNKNOWN\",\"error\":\"synthetic\"}");
        if (self.reject_signatures) return TestServer.replyJson(w, "200 OK", "{\"failures\":{\"" ++ alice ++ "\":{\"ALICE\":{\"errcode\":\"M_INVALID_SIGNATURE\",\"error\":\"synthetic\"}}}}");
        self.signature_uploads += 1;
        var users = body.object.iterator();
        while (users.next()) |user| {
            var objects = user.value_ptr.object.iterator();
            while (objects.next()) |object| {
                const target: *Value = if (self.find(object.key_ptr.*)) |entry|
                    &entry.keys
                else
                    self.identities.getPtr(user.key_ptr.*).?.getPtr("master_key").?;
                try self.merge(target, object.value_ptr.*);
            }
        }
        return TestServer.replyJson(w, "200 OK", "{\"failures\":{}}");
    }

    fn merge(self: *Hub, target: *Value, source: Value) !void {
        const a = self.arena.allocator();
        const gop = try target.object.getOrPut(a, "signatures");
        if (!gop.found_existing) gop.value_ptr.* = .{ .object = .empty };
        var signers = source.object.get("signatures").?.object.iterator();
        while (signers.next()) |signer| {
            const merged = try gop.value_ptr.object.getOrPut(a, signer.key_ptr.*);
            if (!merged.found_existing) merged.value_ptr.* = .{ .object = .empty };
            var signatures = signer.value_ptr.object.iterator();
            while (signatures.next()) |s| try merged.value_ptr.object.put(a, s.key_ptr.*, s.value_ptr.*);
        }
    }

    fn count(self: *const Hub, part: []const u8) usize {
        var total: usize = 0;
        for (self.targets.items) |target| total += @intFromBool(std.mem.find(u8, target, part) != null);
        return total;
    }

    fn find(self: *Hub, device: []const u8) ?*DeviceEntry {
        for (self.devices.items) |*entry| if (std.mem.eql(u8, entry.device, device)) return entry;
        return null;
    }
};

const Party = struct {
    hub: *Hub,
    http: *matrix.HttpClient,
    machine: *crypto.Machine,
    client: crypto.Client,
    session: matrix.auth.Session,
    room_position: usize = 0,

    fn init(hub: *Hub, http: *matrix.HttpClient, user: []const u8, device: []const u8) !Party {
        return initWith(hub, http, user, device, try crypto.Machine.openMemory(user, device));
    }

    /// Owns `machine`.
    fn initWith(hub: *Hub, http: *matrix.HttpClient, user: []const u8, device: []const u8, machine: *crypto.Machine) !Party {
        errdefer machine.deinit() catch @panic("crypto shutdown failed");
        var url: [64]u8 = undefined;
        var token: [32]u8 = undefined;
        const session = try matrix.auth.Session.init(allocator, .{
            .base_url = try hub.server.url(&url, ""),
            .scheme_policy = .allow_loopback_http,
            .user_id = user,
            .access_token = try std.fmt.bufPrint(&token, "tok-{s}", .{device}),
            .device_id = device,
        });
        return .{ .hub = hub, .http = http, .machine = machine, .client = .init(allocator, machine), .session = session };
    }

    fn deinit(self: *Party) void {
        self.client.deinit();
        self.machine.deinit() catch @panic("crypto shutdown failed");
        self.session.deinit(allocator);
    }

    fn bootstrap(self: *Party, options: crypto.verification.BootstrapOptions) !crypto.verification.BootstrapOutcome {
        return self.client.bootstrapCrossSigning(std.testing.io, allocator, self.http, &self.session, options);
    }

    fn expectBootstrapped(self: *Party) !void {
        var outcome = try self.bootstrap(.{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .uploaded);
    }

    /// Sends only the queued requests.
    fn send(self: *Party) !void {
        var outcome = try self.client.sendQueuedRequests(std.testing.io, allocator, self.http, &self.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .flushed);
    }

    fn sync(self: *Party) !void {
        try self.receive();
        try self.flush();
    }

    /// Receives to-device messages and marks both users' devices as changed.
    fn receive(self: *Party) !void {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var events: std.ArrayList(Value) = .empty;
        var index: usize = 0;
        while (index < self.hub.to_device.items.len) {
            if (std.mem.eql(u8, self.hub.to_device.items[index].device, self.session.device_id.?)) {
                try events.append(a, self.hub.to_device.orderedRemove(index).event);
            } else index += 1;
        }
        const batch = try stringify(a, .{
            .next_batch = "s1",
            .to_device = .{ .events = events.items },
            .device_lists = .{ .changed = [_][]const u8{ alice, bob }, .left = [_][]const u8{} },
            .device_one_time_keys_count = .{ .signed_curve25519 = 50 },
        });
        const doc = try matrix.sync.parseBatch(allocator, batch);
        defer doc.deinit();
        allocator.free(try self.client.processSyncChanges(std.testing.io, allocator, &doc.value));
    }

    fn syncRoom(self: *Party) !void {
        try self.receiveRoom();
        try self.flush();
    }

    /// Passes new room events, decrypted if needed, to the verification machine.
    fn receiveRoom(self: *Party) !void {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const a = arena.allocator();
        while (self.room_position < self.hub.room_events.items.len) : (self.room_position += 1) {
            const event = self.hub.room_events.items[self.room_position];
            const json = try stringify(a, event);
            if (std.mem.eql(u8, event.object.get("type").?.string, "m.room.encrypted")) {
                // A sender has no key to decrypt its own event in this setup.
                if (std.mem.eql(u8, event.object.get("sender").?.string, self.session.user_id)) continue;
                var decrypted = try self.client.decryptRoomEvent(std.testing.io, allocator, room_id, .{ .bytes = json });
                defer decrypted.deinit(allocator);
                try self.client.receiveRoomVerificationEvent(std.testing.io, room_id, try stringify(a, decrypted.event));
            } else try self.client.receiveRoomVerificationEvent(std.testing.io, room_id, json);
        }
    }

    fn flush(self: *Party) !void {
        var outcome = try self.client.flushOutgoingRequests(std.testing.io, allocator, self.http, &self.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .flushed);
    }

    fn act(self: *Party, user: []const u8, flow: []const u8, action: crypto.verification.Action) !void {
        try self.client.verificationAction(std.testing.io, user, flow, action);
        try self.send();
    }

    fn expectPhase(self: *Party, user: []const u8, flow: []const u8, phase: Phase) !void {
        const state = try self.client.verificationState(std.testing.io, allocator, user, flow);
        defer state.deinit();
        try std.testing.expectEqual(phase, (state.value orelse return error.UnknownFlow).phase);
    }

    fn masterKey(self: *Party, a: std.mem.Allocator, user: []const u8) ![]const u8 {
        const identity = try self.client.userIdentity(std.testing.io, allocator, user);
        defer identity.deinit();
        return a.dupe(u8, (identity.value orelse return error.UnknownIdentity).master_key.?);
    }

    fn trustOf(self: *Party, devices: *?std.json.Parsed([]const crypto.verification.Device), user: []const u8, id: []const u8) !crypto.verification.Device {
        if (devices.*) |old| old.deinit();
        devices.* = null;
        devices.* = try self.client.userDevices(std.testing.io, allocator, user);
        for (devices.*.?.value) |entry| if (std.mem.eql(u8, entry.device_id, id)) return entry;
        return error.UnknownDevice;
    }
};

fn parse(a: std.mem.Allocator, bytes: []const u8) !Value {
    return std.json.parseFromSliceLeaky(Value, a, bytes, .{ .allocate = .alloc_always });
}

fn stringify(a: std.mem.Allocator, value: anytype) ![]u8 {
    return std.json.Stringify.valueAlloc(a, value, .{});
}

fn toValue(a: std.mem.Allocator, value: anytype) !Value {
    return parse(a, try stringify(a, value));
}

fn reply(a: std.mem.Allocator, w: *std.Io.Writer, value: anytype) !bool {
    return TestServer.replyJson(w, "200 OK", try stringify(a, value));
}

fn firstKey(key: Value) ![]const u8 {
    return key.object.get("keys").?.object.keys()[0];
}

test "cross-signing bootstrap uploads an identity once and resets it only after UIA" {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var first = try Party.init(&hub, &http, alice, "ALICE");
    defer first.deinit();

    const empty = try first.client.crossSigningStatus(std.testing.io);
    try std.testing.expect(!empty.has_master and !empty.has_self_signing and !empty.has_user_signing and !empty.is_complete);
    const unknown = try first.client.userIdentity(std.testing.io, allocator, alice);
    defer unknown.deinit();
    try std.testing.expect(unknown.value == null);

    // A rejected signature must not look like success, and a repeated call repairs it.
    hub.reject_signatures = true;
    {
        var outcome = try first.bootstrap(.{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed.reason == .signatures_rejected);
        try std.testing.expectEqual(crypto.RequestKind.signature_upload, outcome.failed.kind.?);
    }
    hub.reject_signatures = false;
    try first.expectBootstrapped();
    try std.testing.expect((try first.client.crossSigningStatus(std.testing.io)).is_complete);
    try first.sync();
    const original = try first.masterKey(a, alice);
    var devices: ?std.json.Parsed([]const crypto.verification.Device) = null;
    defer if (devices) |list| list.deinit();
    const own = try first.trustOf(&devices, alice, "ALICE");
    try std.testing.expect(own.is_verified and own.is_cross_signing_trusted and own.is_cross_signed_by_owner and !own.is_deleted);

    // Uploading the current identity again needs no UIA and keeps it.
    try first.expectBootstrapped();
    try first.sync();
    try std.testing.expectEqualStrings(original, try first.masterKey(a, alice));

    // Another device must not replace the identity without being asked to.
    var second = try Party.init(&hub, &http, alice, "ALICE2");
    defer second.deinit();
    const signing_uploads = hub.signing_uploads;
    try std.testing.expectError(error.InvalidState, second.bootstrap(.{}));
    try std.testing.expectEqual(signing_uploads, hub.signing_uploads);
    try std.testing.expect(!(try second.client.crossSigningStatus(std.testing.io)).has_master);

    // An abandoned reset keeps the old private keys, even across syncs.
    var challenge = try first.bootstrap(.{ .reset = true });
    defer challenge.deinit(allocator);
    try std.testing.expect(challenge == .uia_required);
    try std.testing.expect(challenge.uia_required.supportsFlow(&.{"m.login.password"}));
    try first.sync();
    try std.testing.expect((try first.client.crossSigningStatus(std.testing.io)).is_complete);
    try std.testing.expectEqualStrings(original, try first.masterKey(a, alice));
    {
        var wrong = try first.bootstrap(.{ .reset = true, .auth = .{ .password = .{
            .user = alice,
            .password = "synthetic-wrong",
            .session = challenge.uia_required.session,
        } } });
        defer wrong.deinit(allocator);
        try std.testing.expect(wrong == .uia_required);
        try std.testing.expectEqualStrings("M_FORBIDDEN", wrong.uia_required.errcode.?);
    }

    // The completed retry uploads the keys that the challenge was about.
    const prepared = try first.machine.prepareCrossSigning(allocator, true);
    defer prepared.deinit();
    const offered = try firstKey(prepared.value.signing_keys_upload.body.object.get("master_key").?);
    var completed = try first.bootstrap(.{ .reset = true, .auth = .{ .password = .{
        .user = alice,
        .password = password,
        .session = challenge.uia_required.session,
    } } });
    defer completed.deinit(allocator);
    try std.testing.expect(completed == .uploaded);
    try first.sync();
    const replaced = try first.masterKey(a, alice);
    try std.testing.expect(!std.mem.eql(u8, original, replaced));
    try std.testing.expectEqualStrings(offered["ed25519:".len..], replaced);
    try std.testing.expect((try first.client.crossSigningStatus(std.testing.io)).is_complete);
    try std.testing.expect((try first.trustOf(&devices, alice, "ALICE")).is_cross_signing_trusted);
}

test "a failed signature upload after a reset is completed without another reset" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var party = try Party.init(&hub, &http, alice, "ALICE");
    defer party.deinit();

    hub.fail_signatures = true;
    {
        var outcome = try party.bootstrap(.{ .reset = true });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed.reason == .http);
        try std.testing.expectEqual(crypto.RequestKind.signature_upload, outcome.failed.kind.?);
    }
    hub.fail_signatures = false;
    try party.expectBootstrapped();
    try std.testing.expectEqual(2, hub.signing_uploads);
    try std.testing.expectEqual(1, hub.signature_uploads);
}

test "an abandoned or failed first bootstrap commits no private keys" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    hub.always_uia = true;
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var party = try Party.init(&hub, &http, alice, "ALICE");
    defer party.deinit();

    var challenge = try party.bootstrap(.{});
    defer challenge.deinit(allocator);
    try std.testing.expect(challenge == .uia_required);
    const offered = try allocator.dupe(u8, hub.server.lastBody());
    defer allocator.free(offered);
    try party.sync();
    const status = try party.client.crossSigningStatus(std.testing.io);
    try std.testing.expect(!status.is_complete and !status.has_master and !status.has_self_signing and !status.has_user_signing);
    {
        const identity = try party.client.userIdentity(std.testing.io, allocator, alice);
        defer identity.deinit();
        try std.testing.expect(identity.value == null);
    }

    // The challenge is bound to the keys it was given for, so the retry must repeat them.
    var again = try party.bootstrap(.{});
    defer again.deinit(allocator);
    try std.testing.expectEqualStrings(offered, hub.server.lastBody());

    var outcome = try party.bootstrap(.{ .auth = .{ .password = .{ .user = alice, .password = password, .session = challenge.uia_required.session } } });
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome == .uploaded);
    try party.sync();
    try std.testing.expect((try party.client.crossSigningStatus(std.testing.io)).is_complete);
    var devices: ?std.json.Parsed([]const crypto.verification.Device) = null;
    defer if (devices) |list| list.deinit();
    try std.testing.expect((try party.trustOf(&devices, alice, "ALICE")).is_cross_signing_trusted);
}

test "an identity upload whose answer was lost is completed, not mistaken for another device's" {
    for ([_]bool{ false, true }) |replace| {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var hub: Hub = undefined;
        try hub.start();
        defer hub.deinit();
        var http = matrix.HttpClient.init(allocator, std.testing.io);
        defer http.deinit();
        var party = try Party.init(&hub, &http, alice, "ALICE");
        defer party.deinit();

        if (replace) try party.expectBootstrapped();
        hub.lose_identity_reply = true;
        var lost = try party.bootstrap(.{
            .reset = replace,
            .auth = if (replace) .{ .password = .{ .user = alice, .password = password, .session = "uia-1" } } else null,
        });
        defer lost.deinit(allocator);
        try std.testing.expect(lost == .failed and lost.failed.kind == .signing_keys_upload);
        const stored = try firstKey(hub.identities.get(alice).?.get("master_key").?);
        try party.sync();
        try party.expectBootstrapped();
        try std.testing.expectEqualStrings(stored["ed25519:".len..], try party.masterKey(a, alice));
        try std.testing.expect((try party.client.crossSigningStatus(std.testing.io)).is_complete);
    }
}

test "bootstrap sees an identity that another device created after the last key query" {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var first = try Party.init(&hub, &http, alice, "ALICE");
    defer first.deinit();
    var second = try Party.init(&hub, &http, alice, "ALICE2");
    defer second.deinit();

    try second.sync();
    try first.expectBootstrapped();
    const signing_uploads = hub.signing_uploads;
    try std.testing.expectError(error.InvalidState, second.bootstrap(.{}));
    try std.testing.expectEqual(signing_uploads, hub.signing_uploads);
    try std.testing.expect(!(try second.client.crossSigningStatus(std.testing.io)).has_master);
    try std.testing.expectEqualStrings(try first.masterKey(a, alice), try second.masterKey(a, alice));
}

test "a flush sends and counts every request once around an encrypted room message" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var old = try Party.init(&hub, &http, alice, "ALICE");
    defer old.deinit();
    var new = try Party.init(&hub, &http, alice, "ALICE2");
    defer new.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    const io = std.testing.io;
    try new.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
    try b.machine.updateTrackedUsers("[\"" ++ alice ++ "\"]");
    try old.expectBootstrapped();
    try b.expectBootstrapped();
    for ([_]*Party{ &new, &old, &new, &b }) |party| try party.sync();

    // Bob's room flow leaves a room message pending on the new device, and the end of its own
    // verification leaves requests for the private keys, which the backend lists last.
    var sent = try b.client.sendRoomVerificationRequest(io, allocator, &http, &b.session, .{ .user_id = alice, .room_id = room_id, .transaction_id = "request-1" }, .{});
    defer sent.deinit(allocator);
    try new.syncRoom();
    try new.act(bob, sent.sent.event_id, .accept_request);
    try new.act(bob, sent.sent.event_id, .start_sas);
    try b.syncRoom();
    try b.act(alice, sent.sent.event_id, .accept_sas);

    const flow = try new.client.requestVerification(io, allocator, alice, null);
    defer allocator.free(flow);
    try new.send();
    try old.sync();
    try exchangeKeys(&new, &old, flow, .to_device);
    try new.act(alice, flow, .confirm);
    try old.act(alice, flow, .confirm);
    try old.sync();
    try new.receive();
    try new.receiveRoom();

    const pending_json = try new.machine.outgoingRequests(allocator);
    defer allocator.free(pending_json);
    const pending = try std.json.parseFromSlice([]const crypto.Client.OutgoingRequest, allocator, pending_json, .{ .ignore_unknown_fields = true });
    defer pending.deinit();
    var message: ?usize = null;
    for (pending.value, 0..) |entry, i| if (std.mem.eql(u8, entry.kind, "room_message")) {
        message = i;
    };
    try std.testing.expect(message.? + 1 < pending.value.len);

    hub.room_encrypted = true;
    const seen = hub.targets.items.len;
    var outcome = try new.client.flushOutgoingRequests(io, allocator, &http, &new.session, .{});
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(pending.value.len, outcome.flushed);
    for (hub.targets.items[seen..], seen..) |target, i| {
        if (std.mem.find(u8, target, "/sendToDevice/") == null and std.mem.find(u8, target, "/send/") == null) continue;
        for (hub.targets.items[i + 1 ..]) |later| try std.testing.expect(!std.mem.eql(u8, target, later));
    }
    try std.testing.expectEqualStrings("m.room.encrypted", hub.room_events.getLast().object.get("type").?.string);
}

test "room verification is never sent unless the room's encryption state is certain" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var a = try Party.init(&hub, &http, alice, "ALICE");
    defer a.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    const io = std.testing.io;
    try a.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
    try b.expectBootstrapped();
    try a.sync();
    const message = "[{\"id\":\"t1\",\"kind\":\"room_message\",\"room_id\":\"" ++ room_id ++ "\",\"event_type\":\"m.key.verification.done\",\"body\":{}}]";

    for ([_]std.meta.Child(@FieldType(Hub, "encryption_reply")){
        .{ .status = "500 Internal Server Error", .body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"synthetic\"}" },
        .{ .status = "403 Forbidden", .body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"synthetic\"}" },
        .{ .status = "404 Not Found", .body = "<html>" },
        .{ .status = "404 Not Found", .body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"synthetic\"}" },
        .{ .status = "200 OK", .body = "not json" },
        .{ .status = "200 OK", .body = "{}" },
        .{ .status = "200 OK", .body = "{\"algorithm\":\"org.example.unknown\"}" },
    }) |answer| {
        hub.encryption_reply = answer;
        var request = try a.client.sendRoomVerificationRequest(io, allocator, &http, &a.session, .{ .user_id = bob, .room_id = room_id, .transaction_id = "request-1" }, .{});
        defer request.deinit(allocator);
        try std.testing.expect(request == .failed and request.failed == .http);
        var client: crypto.Client = .init(allocator, a.machine);
        defer client.deinit();
        try client.queueRequests(io, message);
        var outcome = try client.sendQueuedRequests(io, allocator, &http, &a.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed.reason == .http and outcome.failed.sent_count == 0);
    }
    try std.testing.expectEqual(0, hub.count("/send/"));

    // A membership problem keeps its name.
    hub.encryption_reply = null;
    hub.room_encrypted = true;
    hub.joined = "{\"" ++ bob ++ "\":{}}";
    try a.client.queueRequests(io, message);
    var outcome = try a.client.sendQueuedRequests(io, allocator, &http, &a.session, .{});
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome == .failed and outcome.failed.reason == .invalid_membership);
    try std.testing.expectEqual(0, hub.count("/send/"));
}

test "a room with room keys never gets a plaintext event when the server calls it unencrypted" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var a = try Party.init(&hub, &http, alice, "ALICE");
    defer a.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    const io = std.testing.io;
    try a.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
    try std.testing.expect(try a.machine.isUserOutdated(bob));
    try b.expectBootstrapped();
    try a.sync();
    const keys = try a.machine.shareRoomKey(allocator, room_id, "[\"" ++ alice ++ "\"]");
    allocator.free(keys);
    try std.testing.expect(!try a.machine.isUserOutdated(bob));
    try std.testing.expect(!try a.machine.isUserOutdated("@untracked:example.org"));
    try std.testing.expectError(error.InvalidArgument, a.machine.isUserOutdated("not a user"));
    try std.testing.expect(try a.machine.hasRoomKeys(room_id));
    try std.testing.expect(!try a.machine.hasRoomKeys("!other:example.org"));
    try std.testing.expectError(error.InvalidArgument, a.machine.hasRoomKeys("not a room"));

    // The hub answers 404 `M_NOT_FOUND`, as a hostile homeserver can.
    var request = try a.client.sendRoomVerificationRequest(io, allocator, &http, &a.session, .{ .user_id = bob, .room_id = room_id, .transaction_id = "request-1" }, .{});
    defer request.deinit(allocator);
    try std.testing.expect(request == .failed and request.failed == .http and request.failed.http == .not_encrypted);
    try a.client.queueRequests(io, "[{\"id\":\"t1\",\"kind\":\"room_message\",\"room_id\":\"" ++ room_id ++ "\",\"event_type\":\"m.key.verification.done\",\"body\":{}}]");
    var outcome = try a.client.sendQueuedRequests(io, allocator, &http, &a.session, .{});
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome == .failed and outcome.failed.reason == .http and outcome.failed.reason.http == .not_encrypted);
    try std.testing.expectEqual(0, hub.count("/send/"));
}

test "invalid requests are refused before any network access" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    hub.room_encrypted = true;
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var a = try Party.init(&hub, &http, alice, "ALICE");
    defer a.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    const io = std.testing.io;
    try a.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
    try b.expectBootstrapped();
    try a.sync();
    const requests = hub.server.requests.load(.acquire);

    for ([_][2][]const u8{ .{ room_id, "" }, .{ room_id, ".." }, .{ room_id, "a\x00" }, .{ room_id, "\xff" }, .{ "room", "t" }, .{ "", "t" } }) |bad| {
        var outcome = try a.client.sendRoomVerificationRequest(io, allocator, &http, &a.session, .{ .user_id = bob, .room_id = bad[0], .transaction_id = bad[1] }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_request);
    }
    for ([_][]const u8{
        \\{"id":"","kind":"signature_upload","body":{}}
        ,
        \\{"id":"a\u0000","kind":"keys_query","body":{"device_keys":{}}}
        ,
        \\{"id":"t","kind":"room_message","room_id":"room","event_type":"m.t","body":{}}
        ,
        \\{"id":"t","kind":"room_message","room_id":"!room:example.org","event_type":"..","body":{}}
        ,
        \\{"id":"t","kind":"room_message","room_id":"!room:example.org","event_type":"m.t","body":[]}
        ,
        \\{"id":"t","kind":"room_message","body":{}}
    }) |bad| {
        const list = try std.fmt.allocPrint(allocator, "[{s}]", .{bad});
        defer allocator.free(list);
        try a.client.queueRequests(io, list);
        var outcome = try a.client.sendQueuedRequests(io, allocator, &http, &a.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed.reason == .invalid_request);
    }
    for ([_]bool{ false, true }) |reset| {
        var outcome = try a.bootstrap(.{ .reset = reset, .auth = .{ .password = .{ .user = alice, .password = "" } } });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed.reason == .invalid_request);
    }
    try std.testing.expectEqual(requests, hub.server.requests.load(.acquire));
}

test "device and user trust survive reopening the SQLite store" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fs.path.join(allocator, &.{ ".zig-cache", "tmp", &tmp.sub_path, "crypto" });
    defer allocator.free(path);
    const passphrase = "synthetic-store-passphrase";
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    var b2 = try Party.init(&hub, &http, bob, "BOB2");
    defer b2.deinit();
    try b2.flush();
    try b.expectBootstrapped();
    {
        var a = try Party.initWith(&hub, &http, alice, "ALICE", try .openSqlite(path, passphrase, alice, "ALICE"));
        defer a.deinit();
        try a.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
        try a.expectBootstrapped();
        try a.client.setUserTrust(std.testing.io, bob, .verify);
        try a.send();
        try a.client.setDeviceTrust(std.testing.io, bob, "BOB2", .blacklisted);
        try a.send();
        try a.sync();
    }
    const requests = hub.server.requests.load(.acquire);
    var a = try Party.initWith(&hub, &http, alice, "ALICE", try .openSqlite(path, passphrase, alice, "ALICE"));
    defer a.deinit();
    try std.testing.expect((try a.client.crossSigningStatus(std.testing.io)).is_complete);
    for ([_][]const u8{ alice, bob }) |user| {
        const identity = try a.client.userIdentity(std.testing.io, allocator, user);
        defer identity.deinit();
        try std.testing.expect(identity.value.?.is_verified);
    }
    var devices: ?std.json.Parsed([]const crypto.verification.Device) = null;
    defer if (devices) |list| list.deinit();
    try std.testing.expect((try a.trustOf(&devices, bob, "BOB")).is_cross_signing_trusted);
    const blocked = try a.trustOf(&devices, bob, "BOB2");
    try std.testing.expect(blocked.local_trust == .blacklisted and !blocked.is_verified);
    try std.testing.expectEqual(requests, hub.server.requests.load(.acquire));
}

test "device and user trust changes are explicit, persistent and signed" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var a1 = try Party.init(&hub, &http, alice, "ALICE");
    defer a1.deinit();
    var a2 = try Party.init(&hub, &http, alice, "ALICE2");
    defer a2.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    const io = std.testing.io;

    try a1.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
    try a2.flush();
    try b.expectBootstrapped();
    try a1.flush();

    var devices: ?std.json.Parsed([]const crypto.verification.Device) = null;
    defer if (devices) |list| list.deinit();
    const before = try a1.trustOf(&devices, bob, "BOB");
    try std.testing.expect(before.local_trust == .unset and !before.is_verified and before.is_cross_signed_by_owner);

    for ([_]crypto.verification.LocalTrust{ .verified, .blacklisted, .ignored, .unset }) |trust| {
        const signatures = hub.signature_uploads;
        try a1.client.setDeviceTrust(io, bob, "BOB", trust);
        try a1.send();
        try std.testing.expectEqual(signatures, hub.signature_uploads);
        const device = try a1.trustOf(&devices, bob, "BOB");
        try std.testing.expectEqual(trust, device.local_trust);
        try std.testing.expectEqual(trust == .verified, device.is_verified);
        try std.testing.expect(!device.is_cross_signing_trusted);
    }

    // Without our own user-signing key an identity cannot be verified.
    try std.testing.expectError(error.InvalidState, a1.client.setUserTrust(io, bob, .verify));
    try a1.expectBootstrapped();
    try a1.client.setUserTrust(io, bob, .verify);
    try a1.send();
    try a1.sync();
    {
        const identity = try a1.client.userIdentity(std.testing.io, allocator, bob);
        defer identity.deinit();
        try std.testing.expect(identity.value.?.is_verified and !identity.value.?.is_own and !identity.value.?.needs_approval);
        try std.testing.expect((try a1.trustOf(&devices, bob, "BOB")).is_cross_signing_trusted);
    }

    // Verifying our own second device publishes a signature that the device itself sees.
    try a1.client.setDeviceTrust(io, alice, "ALICE2", .verified);
    try a1.send();
    try a2.sync();
    try std.testing.expect((try a2.trustOf(&devices, alice, "ALICE2")).is_cross_signed_by_owner);

    // A replaced identity is reported until the user withdraws the verification.
    {
        var challenge = try b.bootstrap(.{ .reset = true });
        defer challenge.deinit(allocator);
        var outcome = try b.bootstrap(.{ .reset = true, .auth = .{ .password = .{ .user = bob, .password = password, .session = challenge.uia_required.session } } });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .uploaded);
    }
    try a1.sync();
    {
        const identity = try a1.client.userIdentity(std.testing.io, allocator, bob);
        defer identity.deinit();
        try std.testing.expect(!identity.value.?.is_verified and identity.value.?.was_previously_verified);
        try std.testing.expect(identity.value.?.has_verification_violation and identity.value.?.needs_approval);
    }
    try a1.client.setUserTrust(io, bob, .pin);
    try a1.send();
    try a1.client.setUserTrust(io, bob, .withdraw);
    try a1.send();
    {
        const identity = try a1.client.userIdentity(std.testing.io, allocator, bob);
        defer identity.deinit();
        try std.testing.expect(!identity.value.?.has_verification_violation and !identity.value.?.needs_approval);
    }
}

fn expectMatchingAuthStrings(left: *Party, right: *Party, flow: []const u8) !void {
    const l = try left.client.verificationState(std.testing.io, allocator, right.session.user_id, flow);
    defer l.deinit();
    const r = try right.client.verificationState(std.testing.io, allocator, left.session.user_id, flow);
    defer r.deinit();
    try std.testing.expectEqual(Phase.keys_exchanged, l.value.?.phase);
    try std.testing.expectEqual(Phase.keys_exchanged, r.value.?.phase);
    try std.testing.expectEqual(l.value.?.decimals.?, r.value.?.decimals.?);
    for (l.value.?.decimals.?) |number| try std.testing.expect(number >= 1000 and number <= 9191);
    for (l.value.?.emojis.?, r.value.?.emojis.?) |x, y| {
        try std.testing.expect(x.index < 64 and x.symbol.len != 0);
        try std.testing.expectEqual(x.index, y.index);
        try std.testing.expectEqualStrings(x.description, y.description);
    }
}

const Transport = enum { to_device, room };

/// Runs a flow from `received` on `right` to exchanged keys on both sides.
fn exchangeKeys(left: *Party, right: *Party, flow: []const u8, comptime transport: Transport) !void {
    const sync = switch (transport) {
        .to_device => Party.sync,
        .room => Party.syncRoom,
    };
    const l = left.session.user_id;
    const r = right.session.user_id;
    try left.expectPhase(r, flow, .requested);
    try right.expectPhase(l, flow, .received);
    // Out-of-order actions fail instead of returning nothing to send.
    for ([_]crypto.verification.Action{ .start_sas, .accept_sas, .confirm, .mismatch }) |action| {
        try std.testing.expectError(error.InvalidState, right.client.verificationAction(std.testing.io, l, flow, action));
    }
    try right.act(l, flow, .accept_request);
    try sync(left);
    try left.expectPhase(r, flow, .ready);
    try left.act(r, flow, .start_sas);
    try left.expectPhase(r, flow, .started);
    try std.testing.expectError(error.InvalidState, left.client.verificationAction(std.testing.io, r, flow, .start_sas));
    try sync(right);
    try right.expectPhase(l, flow, .start_received);
    try right.act(l, flow, .accept_sas);
    try right.expectPhase(l, flow, .accepted);
    for (0..2) |_| {
        try sync(left);
        try sync(right);
    }
    try expectMatchingAuthStrings(left, right, flow);
}

test "two users verify each other with SAS over to-device messages" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var a = try Party.init(&hub, &http, alice, "ALICE");
    defer a.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    try a.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
    try b.machine.updateTrackedUsers("[\"" ++ alice ++ "\"]");
    try a.expectBootstrapped();
    try b.expectBootstrapped();
    try a.sync();
    try b.sync();

    const flow = try a.client.requestVerification(std.testing.io, allocator, bob, "BOB");
    defer allocator.free(flow);
    {
        // The server is unreachable once; the client keeps the request.
        var offline = try matrix.auth.Session.init(allocator, .{
            .base_url = "http://127.0.0.1:1",
            .scheme_policy = .allow_loopback_http,
            .user_id = alice,
            .access_token = "tok-ALICE",
            .device_id = "ALICE",
        });
        defer offline.deinit(allocator);
        var outcome = try a.client.sendQueuedRequests(std.testing.io, allocator, &http, &offline, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed.reason == .http and outcome.failed.reason.http == .transport);
    }
    try a.send();
    try b.sync();
    try exchangeKeys(&a, &b, flow, .to_device);

    const signatures = hub.signature_uploads;
    try a.act(bob, flow, .confirm);
    try a.expectPhase(bob, flow, .confirmed);
    try b.act(alice, flow, .confirm);
    try a.sync();
    try b.sync();
    try b.expectPhase(alice, flow, .done);
    try a.sync();
    try a.expectPhase(bob, flow, .done);
    {
        const state = try a.client.verificationState(std.testing.io, allocator, bob, flow);
        defer state.deinit();
        try std.testing.expect(state.value.?.isDone() and !state.value.?.isCancelled() and state.value.?.we_started);
        try std.testing.expect(!state.value.?.is_self_verification and state.value.?.room_id == null);
        try std.testing.expectEqualStrings("BOB", state.value.?.other_device_id.?);
    }
    try std.testing.expectEqual(signatures + 2, hub.signature_uploads);
    try a.sync();
    try b.sync();

    var devices: ?std.json.Parsed([]const crypto.verification.Device) = null;
    defer if (devices) |list| list.deinit();
    for ([_]struct { *Party, []const u8, []const u8 }{ .{ &a, bob, "BOB" }, .{ &b, alice, "ALICE" } }) |side| {
        const identity = try side[0].client.userIdentity(std.testing.io, allocator, side[1]);
        defer identity.deinit();
        try std.testing.expect(identity.value.?.is_verified);
        const device = try side[0].trustOf(&devices, side[1], side[2]);
        try std.testing.expect(device.local_trust == .verified and device.is_cross_signing_trusted);
        // The finished flow is gone.
        const state = try side[0].client.verificationState(std.testing.io, allocator, side[1], flow);
        defer state.deinit();
        try std.testing.expect(state.value == null);
    }
}

test "a mismatch and a cancellation reach the other side and verify nothing" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var a = try Party.init(&hub, &http, alice, "ALICE");
    defer a.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    try a.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
    try b.machine.updateTrackedUsers("[\"" ++ alice ++ "\"]");
    try a.flush();
    try b.flush();
    try a.sync();
    try b.sync();

    for ([_]struct { action: crypto.verification.Action, code: []const u8 }{
        .{ .action = .mismatch, .code = "m.mismatched_sas" },
        .{ .action = .cancel, .code = "m.user" },
    }) |case| {
        const flow = try a.client.requestVerification(std.testing.io, allocator, bob, "BOB");
        defer allocator.free(flow);
        try a.send();
        try b.sync();
        try exchangeKeys(&a, &b, flow, .to_device);
        try b.act(alice, flow, case.action);
        try std.testing.expectError(error.InvalidState, b.client.verificationAction(std.testing.io, alice, flow, .cancel));
        try a.sync();
        for ([_]*Party{ &a, &b }, [_][]const u8{ bob, alice }, [_]bool{ false, true }) |side, other, by_us| {
            const state = try side.client.verificationState(std.testing.io, allocator, other, flow);
            defer state.deinit();
            try std.testing.expect(state.value.?.isCancelled());
            try std.testing.expectEqualStrings(case.code, state.value.?.cancel_info.?.code);
            try std.testing.expectEqual(by_us, state.value.?.cancel_info.?.cancelled_by_us);
        }
        try std.testing.expectError(error.InvalidState, a.client.verificationAction(std.testing.io, bob, flow, .confirm));
        var devices: ?std.json.Parsed([]const crypto.verification.Device) = null;
        defer if (devices) |list| list.deinit();
        try std.testing.expect(!(try a.trustOf(&devices, bob, "BOB")).is_verified);
        try std.testing.expect(!(try b.trustOf(&devices, alice, "ALICE")).is_verified);
        try a.sync();
        try b.sync();
    }
}

test "a new device verifies itself against the identity of an existing device" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var old = try Party.init(&hub, &http, alice, "ALICE");
    defer old.deinit();
    var new = try Party.init(&hub, &http, alice, "ALICE2");
    defer new.deinit();
    try old.expectBootstrapped();
    try std.testing.expectError(error.InvalidState, new.bootstrap(.{}));
    try old.sync();
    try new.sync();

    const flow = try new.client.requestVerification(std.testing.io, allocator, alice, null);
    defer allocator.free(flow);
    try new.send();
    try old.sync();
    try exchangeKeys(&new, &old, flow, .to_device);
    try old.act(alice, flow, .confirm);
    try new.act(alice, flow, .confirm);
    for (0..3) |_| {
        try old.sync();
        try new.sync();
    }
    const identity = try new.client.userIdentity(std.testing.io, allocator, alice);
    defer identity.deinit();
    try std.testing.expect(identity.value.?.is_own and identity.value.?.is_verified);
    var devices: ?std.json.Parsed([]const crypto.verification.Device) = null;
    defer if (devices) |list| list.deinit();
    try std.testing.expect((try old.trustOf(&devices, alice, "ALICE2")).is_cross_signing_trusted);
    try std.testing.expect((try new.trustOf(&devices, alice, "ALICE2")).is_cross_signed_by_owner);
}

const QrMethods = crypto.verification.QrMethods;

/// Two bootstrapped users who know each other's identity.
fn startUsers(a: *Party, b: *Party, left: QrMethods, right: QrMethods) !void {
    try a.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
    try b.machine.updateTrackedUsers("[\"" ++ alice ++ "\"]");
    try a.expectBootstrapped();
    try b.expectBootstrapped();
    try a.sync();
    try b.sync();
    try a.client.setQrMethods(std.testing.io, left);
    try b.client.setQrMethods(std.testing.io, right);
}

/// Requests verification from `right` and brings the flow to `ready` on both sides.
fn readyFlow(left: *Party, right: *Party, device: ?[]const u8) ![]u8 {
    const flow = try left.client.requestVerification(std.testing.io, allocator, right.session.user_id, device);
    errdefer allocator.free(flow);
    try left.send();
    try right.sync();
    try right.act(left.session.user_id, flow, .accept_request);
    try left.sync();
    try left.expectPhase(right.session.user_id, flow, .ready);
    try right.expectPhase(left.session.user_id, flow, .ready);
    return flow;
}

fn expectQrOptions(party: *Party, user: []const u8, flow: []const u8, show: bool, scan: bool) !void {
    const state = try party.client.verificationState(std.testing.io, allocator, user, flow);
    defer state.deinit();
    try std.testing.expectEqual(show, state.value.?.can_show_qr);
    try std.testing.expectEqual(scan, state.value.?.can_scan_qr);
}

/// `scanner` scans the code of `shower`, whose user then confirms it.
fn completeQr(shower: *Party, scanner: *Party, flow: []const u8, comptime transport: Transport) !void {
    const sync = switch (transport) {
        .to_device => Party.sync,
        .room => Party.syncRoom,
    };
    const s = shower.session.user_id;
    const r = scanner.session.user_id;
    try std.testing.expectError(error.InvalidState, shower.client.verificationAction(std.testing.io, r, flow, .confirm_scanning));
    var code = try shower.client.verificationQrCode(std.testing.io, allocator, r, flow);
    defer code.deinit(allocator);
    try std.testing.expectEqualStrings("MATRIX", code.payload[0..6]);
    {
        // The same code again, not a second one that would cancel the flow.
        var again = try shower.client.verificationQrCode(std.testing.io, allocator, r, flow);
        defer again.deinit(allocator);
        try std.testing.expectEqualSlices(u8, code.payload, again.payload);
    }
    try shower.expectPhase(r, flow, .ready);

    try std.testing.expectEqual(.accepted, try scanner.client.scanVerificationQrCode(std.testing.io, s, flow, code.payload));
    try scanner.send();
    try scanner.expectPhase(s, flow, .qr_reciprocated);
    try std.testing.expectError(error.InvalidState, scanner.client.scanVerificationQrCode(std.testing.io, s, flow, code.payload));
    try sync(shower);
    // Nothing is trusted until the user confirms that the other device shows success.
    try shower.expectPhase(r, flow, .qr_scanned);
    try expectQrOptions(shower, r, flow, false, false);
    try std.testing.expectError(error.InvalidState, shower.client.verificationQrCode(std.testing.io, allocator, r, flow));
    for ([_]crypto.verification.Action{ .start_sas, .accept_sas, .confirm, .mismatch }) |action| {
        try std.testing.expectError(error.InvalidState, shower.client.verificationAction(std.testing.io, r, flow, action));
    }
    try shower.act(r, flow, .confirm_scanning);
    try shower.expectPhase(r, flow, .confirmed);
    try std.testing.expectError(error.InvalidState, shower.client.verificationAction(std.testing.io, r, flow, .confirm_scanning));
    try sync(scanner);
    try scanner.expectPhase(s, flow, .done);
    try sync(shower);
    try shower.expectPhase(r, flow, .done);
}

test "two users verify each other with a QR code" {
    for ([_]Transport{ .to_device, .room }) |transport| {
        var hub: Hub = undefined;
        try hub.start();
        defer hub.deinit();
        var http = matrix.HttpClient.init(allocator, std.testing.io);
        defer http.deinit();
        var a = try Party.init(&hub, &http, alice, "ALICE");
        defer a.deinit();
        var b = try Party.init(&hub, &http, bob, "BOB");
        defer b.deinit();
        try startUsers(&a, &b, .{ .show = true }, .{ .scan = true });

        switch (transport) {
            .to_device => {
                const flow = try readyFlow(&a, &b, "BOB");
                defer allocator.free(flow);
                try expectQrOptions(&a, bob, flow, true, false);
                try expectQrOptions(&b, alice, flow, false, true);
                try std.testing.expectError(error.InvalidState, b.client.verificationQrCode(std.testing.io, allocator, alice, flow));
                try completeQr(&a, &b, flow, .to_device);
            },
            .room => {
                const flow = try readyRoomFlow(&a, &b, "request-1");
                defer allocator.free(flow);
                try completeQr(&a, &b, flow, .room);
            },
        }
        try a.sync();
        try b.sync();
        for ([_]*Party{ &a, &b }, [_][]const u8{ bob, alice }) |side, other| {
            const identity = try side.client.userIdentity(std.testing.io, allocator, other);
            defer identity.deinit();
            try std.testing.expect(identity.value.?.is_verified);
        }
    }
}

test "a new device verifies itself with a QR code that either device shows" {
    for ([_]bool{ false, true }) |new_shows| {
        var hub: Hub = undefined;
        try hub.start();
        defer hub.deinit();
        var http = matrix.HttpClient.init(allocator, std.testing.io);
        defer http.deinit();
        var old = try Party.init(&hub, &http, alice, "ALICE");
        defer old.deinit();
        var new = try Party.init(&hub, &http, alice, "ALICE2");
        defer new.deinit();
        try old.expectBootstrapped();
        try std.testing.expectError(error.InvalidState, new.bootstrap(.{}));
        try old.sync();
        try new.sync();
        for ([_]*Party{ &old, &new }) |party| try party.client.setQrMethods(std.testing.io, .{ .show = true, .scan = true });

        const flow = try readyFlow(&new, &old, null);
        defer allocator.free(flow);
        try expectQrOptions(&new, alice, flow, true, true);
        if (new_shows) try completeQr(&new, &old, flow, .to_device) else try completeQr(&old, &new, flow, .to_device);
        for (0..2) |_| {
            try old.sync();
            try new.sync();
        }
        const identity = try new.client.userIdentity(std.testing.io, allocator, alice);
        defer identity.deinit();
        try std.testing.expect(identity.value.?.is_own and identity.value.?.is_verified);
        var devices: ?std.json.Parsed([]const crypto.verification.Device) = null;
        defer if (devices) |list| list.deinit();
        try std.testing.expect((try old.trustOf(&devices, alice, "ALICE2")).is_cross_signing_trusted);
    }
}

test "QR codes are offered only when both sides enabled their half" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var a = try Party.init(&hub, &http, alice, "ALICE");
    defer a.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    try startUsers(&a, &b, .{}, .{ .show = true, .scan = true });

    const Case = struct { methods: QrMethods, advertised: []const u8 };
    for ([_]Case{
        .{ .methods = .{}, .advertised = "[\"m.sas.v1\"]" },
        .{ .methods = .{ .show = true }, .advertised = "[\"m.sas.v1\",\"m.qr_code.show.v1\",\"m.reciprocate.v1\"]" },
        .{ .methods = .{ .scan = true }, .advertised = "[\"m.sas.v1\",\"m.qr_code.scan.v1\",\"m.reciprocate.v1\"]" },
        .{ .methods = .{ .show = true, .scan = true }, .advertised = "[\"m.sas.v1\",\"m.qr_code.show.v1\",\"m.qr_code.scan.v1\",\"m.reciprocate.v1\"]" },
    }) |case| {
        try a.client.setQrMethods(std.testing.io, case.methods);
        const content = try a.machine.roomVerificationContent(allocator, bob);
        defer allocator.free(content);
        try std.testing.expect(std.mem.find(u8, content, case.advertised) != null);

        const flow = try readyFlow(&a, &b, "BOB");
        defer allocator.free(flow);
        try expectQrOptions(&a, bob, flow, case.methods.show, case.methods.scan);
        try expectQrOptions(&b, alice, flow, case.methods.scan, case.methods.show);
        if (!case.methods.show) try std.testing.expectError(error.InvalidState, a.client.verificationQrCode(std.testing.io, allocator, bob, flow));
        try a.act(bob, flow, .cancel);
        try b.sync();
        try b.expectPhase(alice, flow, .cancelled);
        try a.sync();
        try b.sync();
    }
}

test "a shown QR code leaves SAS and cancellation available" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var a = try Party.init(&hub, &http, alice, "ALICE");
    defer a.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    const both: QrMethods = .{ .show = true, .scan = true };
    try startUsers(&a, &b, both, both);

    // Both sides show a code, then either of them changes to SAS.
    for ([_]*Party{ &a, &b }, [_]*Party{ &b, &a }) |starter, other| {
        const flow = try readyFlow(&a, &b, "BOB");
        defer allocator.free(flow);
        const s = starter.session.user_id;
        const o = other.session.user_id;
        var left = try starter.client.verificationQrCode(std.testing.io, allocator, o, flow);
        defer left.deinit(allocator);
        var right = try other.client.verificationQrCode(std.testing.io, allocator, s, flow);
        defer right.deinit(allocator);
        try starter.act(o, flow, .start_sas);
        try starter.expectPhase(o, flow, .started);
        try other.sync();
        try other.expectPhase(s, flow, .start_received);
        try other.act(s, flow, .accept_sas);
        for (0..2) |_| {
            try starter.sync();
            try other.sync();
        }
        try expectMatchingAuthStrings(starter, other, flow);
        try starter.act(o, flow, .mismatch);
        try other.sync();
        try starter.sync();
        try other.sync();
    }

    // Cancelled before and after the scan.
    for ([_]bool{ false, true }) |scanned| {
        const flow = try readyFlow(&a, &b, "BOB");
        defer allocator.free(flow);
        var code = try a.client.verificationQrCode(std.testing.io, allocator, bob, flow);
        defer code.deinit(allocator);
        if (scanned) {
            try std.testing.expectEqual(.accepted, try b.client.scanVerificationQrCode(std.testing.io, alice, flow, code.payload));
            try b.send();
            try a.sync();
            try a.expectPhase(bob, flow, .qr_scanned);
        }
        try a.act(bob, flow, .cancel);
        try std.testing.expectError(error.InvalidState, a.client.verificationAction(std.testing.io, bob, flow, .cancel));
        try b.sync();
        for ([_]*Party{ &a, &b }, [_][]const u8{ bob, alice }) |side, other| {
            const state = try side.client.verificationState(std.testing.io, allocator, other, flow);
            defer state.deinit();
            try std.testing.expect(state.value.?.isCancelled());
            try std.testing.expectEqualStrings("m.user", state.value.?.cancel_info.?.code);
            const identity = try side.client.userIdentity(std.testing.io, allocator, other);
            defer identity.deinit();
            try std.testing.expect(!identity.value.?.is_verified);
        }
        try a.sync();
        try b.sync();
    }
}

test "a QR code that is malformed, of another flow or has a wrong secret verifies nothing" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var a = try Party.init(&hub, &http, alice, "ALICE");
    defer a.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    try startUsers(&a, &b, .{ .show = true }, .{ .scan = true });

    const flow = try readyFlow(&a, &b, "BOB");
    defer allocator.free(flow);
    var code = try a.client.verificationQrCode(std.testing.io, allocator, bob, flow);
    defer code.deinit(allocator);
    for ([_]usize{ 0, 6, 7, keysOf(flow) - flow.len }) |at| {
        const bad = try allocator.dupe(u8, code.payload);
        defer allocator.free(bad);
        // Stays valid UTF-8 in the flow ID, and outside of the known modes.
        bad[at] ^= 0x10;
        try std.testing.expectError(error.InvalidArgument, b.client.scanVerificationQrCode(std.testing.io, alice, flow, bad));
    }
    const oversized = try allocator.alloc(u8, 2954);
    defer allocator.free(oversized);
    @memset(oversized, 0xa5);
    @memcpy(oversized[0..code.payload.len], code.payload);
    for ([_][]const u8{ "", "MATRIX", "\xff\xfe", code.payload[0 .. keysOf(flow) + 40], oversized }) |bad| {
        try std.testing.expectError(error.InvalidArgument, b.client.scanVerificationQrCode(std.testing.io, alice, flow, bad));
    }
    try std.testing.expectError(error.InvalidState, b.client.scanVerificationQrCode(std.testing.io, alice, "unknown", code.payload));
    // A bad scan does not end the flow, so the user can point the camera at the right code.
    try b.expectPhase(alice, flow, .ready);

    // The scanner cannot check the secret. The device that shows the code does.
    const forged = try allocator.dupe(u8, code.payload);
    defer allocator.free(forged);
    forged[forged.len - 1] ^= 1;
    try std.testing.expectEqual(.accepted, try b.client.scanVerificationQrCode(std.testing.io, alice, flow, forged));
    try b.send();
    try a.sync();
    try b.sync();
    const state = try a.client.verificationState(std.testing.io, allocator, bob, flow);
    defer state.deinit();
    try std.testing.expect(state.value.?.isCancelled());
    try std.testing.expectEqualStrings("m.key_mismatch", state.value.?.cancel_info.?.code);
    try expectUnverified(&a, &b);
}

/// Offset of the two keys in a code: after "MATRIX", version, mode, the flow ID and its length.
fn keysOf(flow: []const u8) usize {
    return 10 + flow.len;
}

fn expectUnverified(a: *Party, b: *Party) !void {
    for ([_]*Party{ a, b }, [_][]const u8{ bob, alice }, [_][]const u8{ "BOB", "ALICE" }) |side, user, device| {
        const identity = try side.client.userIdentity(std.testing.io, allocator, user);
        defer identity.deinit();
        try std.testing.expect(!identity.value.?.is_verified);
        var devices: ?std.json.Parsed([]const crypto.verification.Device) = null;
        defer if (devices) |list| list.deinit();
        try std.testing.expect(!(try side.trustOf(&devices, user, device)).is_verified);
    }
}

/// Asks for in-room verification of `b` and brings the flow to `ready` on both sides.
fn readyRoomFlow(a: *Party, b: *Party, transaction_id: []const u8) ![]u8 {
    var sent = try a.client.sendRoomVerificationRequest(std.testing.io, allocator, a.http, &a.session, .{ .user_id = bob, .room_id = room_id, .transaction_id = transaction_id }, .{});
    defer sent.deinit(allocator);
    const flow = try allocator.dupe(u8, sent.sent.event_id);
    errdefer allocator.free(flow);
    try b.syncRoom();
    try b.act(alice, flow, .accept_request);
    try a.syncRoom();
    try a.expectPhase(bob, flow, .ready);
    return flow;
}

test "a QR code of the flow with other keys cancels it on both sides" {
    for ([_]Transport{ .to_device, .room }) |transport| {
        var hub: Hub = undefined;
        try hub.start();
        defer hub.deinit();
        var http = matrix.HttpClient.init(allocator, std.testing.io);
        defer http.deinit();
        var a = try Party.init(&hub, &http, alice, "ALICE");
        defer a.deinit();
        var b = try Party.init(&hub, &http, bob, "BOB");
        defer b.deinit();
        const both: QrMethods = .{ .show = true, .scan = true };
        try startUsers(&a, &b, both, both);

        // The other key first and second, and with a code of our own on display.
        for ([_]usize{ 0, 32, 0 }, 0..) |key, round| {
            var transaction_id: [8]u8 = undefined;
            const flow = switch (transport) {
                .to_device => try readyFlow(&a, &b, "BOB"),
                .room => try readyRoomFlow(&a, &b, try std.fmt.bufPrint(&transaction_id, "txn-{d}", .{round})),
            };
            defer allocator.free(flow);
            var code = try a.client.verificationQrCode(std.testing.io, allocator, bob, flow);
            defer code.deinit(allocator);
            if (round == 2) {
                var own = try b.client.verificationQrCode(std.testing.io, allocator, alice, flow);
                own.deinit(allocator);
            }
            const intercepted = try allocator.dupe(u8, code.payload);
            defer allocator.free(intercepted);
            // A valid point, unlike an arbitrary changed key.
            const other = std.crypto.sign.Ed25519.KeyPair.generate(std.testing.io);
            @memcpy(intercepted[keysOf(flow) + key ..][0..32], &other.public_key.toBytes());

            try std.testing.expectEqual(.key_mismatch, try b.client.scanVerificationQrCode(std.testing.io, alice, flow, intercepted));
            try b.expectPhase(alice, flow, .cancelled);
            try std.testing.expectError(error.InvalidState, b.client.scanVerificationQrCode(std.testing.io, alice, flow, code.payload));
            try b.send();
            switch (transport) {
                .to_device => try a.sync(),
                .room => try a.syncRoom(),
            }
            for ([_]*Party{ &a, &b }, [_][]const u8{ bob, alice }, [_]bool{ false, true }) |side, user, by_us| {
                const state = try side.client.verificationState(std.testing.io, allocator, user, flow);
                defer state.deinit();
                try std.testing.expect(state.value.?.isCancelled());
                try std.testing.expectEqualStrings("m.key_mismatch", state.value.?.cancel_info.?.code);
                try std.testing.expectEqual(by_us, state.value.?.cancel_info.?.cancelled_by_us);
            }
            try std.testing.expectError(error.InvalidState, a.client.verificationAction(std.testing.io, bob, flow, .confirm_scanning));
            try expectUnverified(&a, &b);
            try a.sync();
            try b.sync();
        }
    }
}

// Debug and ReleaseSafe overwrite freed memory, so only ReleaseFast can find a buffer that was not zeroed.
test "the secret of a scanned QR code does not outlive its request" {
    const Fate = enum { sent, sent_to_room, refused, dropped, queued_by_caller };
    for (std.enums.values(Fate)) |fate| {
        var hub: Hub = undefined;
        try hub.start();
        defer hub.deinit();
        var http = matrix.HttpClient.init(allocator, std.testing.io);
        defer http.deinit();
        var a = try Party.init(&hub, &http, alice, "ALICE");
        defer a.deinit();
        var b = try Party.init(&hub, &http, bob, "BOB");
        defer b.deinit();
        try startUsers(&a, &b, .{ .show = true }, .{ .scan = true });
        const flow = if (fate == .sent_to_room) try readyRoomFlow(&a, &b, "txn") else try readyFlow(&a, &b, "BOB");
        defer allocator.free(flow);
        var code = try a.client.verificationQrCode(std.testing.io, allocator, bob, flow);
        defer code.deinit(allocator);
        var buffer: [128]u8 = undefined;
        const secret = std.base64.standard_no_pad.Encoder.encode(&buffer, code.payload[keysOf(flow) + 64 ..]);

        const memory = try allocator.alloc(u8, 1024 * 1024);
        defer allocator.free(memory);
        @memset(memory, 0);
        var fixed: std.heap.FixedBufferAllocator = .init(memory);
        var client: crypto.Client = .init(fixed.allocator(), b.machine);
        if (fate == .queued_by_caller) {
            var scan = try b.machine.scanVerificationQrCode(fixed.allocator(), alice, flow, code.payload);
            defer scan.deinit(fixed.allocator());
            try std.testing.expectEqual(.accepted, scan.result);
            try std.testing.expect(std.mem.find(u8, try std.fmt.allocPrint(fixed.allocator(), "{f}", .{scan}), secret) == null);
            try client.queueRequests(std.testing.io, scan.requests_json);
        } else try std.testing.expectEqual(.accepted, try client.scanVerificationQrCode(std.testing.io, alice, flow, code.payload));
        try std.testing.expect(std.mem.find(u8, client.queue.items[0].json, secret) != null);
        if (fate == .sent or fate == .sent_to_room or fate == .refused) {
            var limited: matrix.auth.Session = b.session;
            // Nothing listens on port 1. The request is ready before the connection fails.
            if (fate == .refused) limited.base_url = @constCast("http://127.0.0.1:1");
            var outcome = try client.sendQueuedRequests(std.testing.io, fixed.allocator(), &http, &limited, .{});
            defer outcome.deinit(fixed.allocator());
            try std.testing.expectEqual(fate != .refused, outcome == .flushed);
            try std.testing.expectEqual(@intFromBool(fate == .refused), client.queue.items.len);
        }
        client.deinit();
        try std.testing.expect(std.mem.find(u8, memory, secret) == null);
    }
}

test "a QR code renders as a square of modules and never prints its secret" {
    const payload = "MATRIX synthetic secret \x00\xff";
    var code = try crypto.verification.QrCode.init(allocator, payload);
    defer code.deinit(allocator);
    try std.testing.expectEqualSlices(u8, payload, code.payload);
    // 31 bytes fit version 2.
    try std.testing.expectEqual(25, code.width);
    try std.testing.expectEqual(code.width * code.width, code.modules.len);
    // The finder patterns of three corners, with their light border.
    const finder = "#######" ++ "#.....#" ++ "#.###.#" ++ "#.###.#" ++ "#.###.#" ++ "#.....#" ++ "#######";
    for ([_][2]usize{ .{ 0, 0 }, .{ 18, 0 }, .{ 0, 18 } }) |corner| {
        for (finder, 0..) |module, i| try std.testing.expectEqual(module == '#', code.isDark(corner[0] + i % 7, corner[1] + i / 7));
    }
    try std.testing.expect(!code.isDark(7, 0) and !code.isDark(0, 7));
    var buffer: [256]u8 = undefined;
    const printed = try std.fmt.bufPrint(&buffer, "{f}", .{code});
    try std.testing.expect(std.mem.find(u8, printed, "synthetic") == null);

    const largest: [2953]u8 = @splat(0xff);
    var big = try crypto.verification.QrCode.init(allocator, &largest);
    defer big.deinit(allocator);
    try std.testing.expectEqual(177, big.width);
    const larger: [2954]u8 = @splat(0xff);
    try std.testing.expectError(error.InvalidArgument, crypto.verification.QrCode.init(allocator, &larger));
    try std.testing.expectError(error.InvalidArgument, crypto.verification.QrCode.init(allocator, ""));
}

test "in-room verification follows the room's encryption" {
    for ([_]bool{ false, true }) |encrypted| {
        var hub: Hub = undefined;
        try hub.start();
        defer hub.deinit();
        hub.room_encrypted = encrypted;
        var http = matrix.HttpClient.init(allocator, std.testing.io);
        defer http.deinit();
        var a = try Party.init(&hub, &http, alice, "ALICE");
        defer a.deinit();
        var b = try Party.init(&hub, &http, bob, "BOB");
        defer b.deinit();
        try a.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
        try b.machine.updateTrackedUsers("[\"" ++ alice ++ "\"]");
        try a.expectBootstrapped();
        try b.expectBootstrapped();
        try a.sync();
        try b.sync();

        var sent = try a.client.sendRoomVerificationRequest(std.testing.io, allocator, &http, &a.session, .{ .user_id = bob, .room_id = room_id, .transaction_id = "request-1" }, .{});
        defer sent.deinit(allocator);
        try std.testing.expect(sent == .sent);
        const flow = sent.sent.event_id;
        // Room keys travel over to-device messages.
        try b.sync();
        try b.syncRoom();
        try std.testing.expectError(error.InvalidState, a.client.verificationAction(std.testing.io, bob, flow, .accept_request));
        try b.act(alice, flow, .accept_request);
        try a.sync();
        try a.syncRoom();
        try a.act(bob, flow, .start_sas);
        try b.syncRoom();
        try b.act(alice, flow, .accept_sas);
        for (0..2) |_| {
            try a.syncRoom();
            try b.syncRoom();
        }
        try expectMatchingAuthStrings(&a, &b, flow);
        try a.act(bob, flow, .confirm);
        try b.act(alice, flow, .confirm);
        for (0..2) |_| {
            try a.syncRoom();
            try b.syncRoom();
        }
        try a.expectPhase(bob, flow, .done);
        try b.expectPhase(alice, flow, .done);
        try a.sync();
        const identity = try a.client.userIdentity(std.testing.io, allocator, bob);
        defer identity.deinit();
        try std.testing.expect(identity.value.?.is_verified);
        for (hub.room_events.items) |event| {
            try std.testing.expectEqual(encrypted, std.mem.eql(u8, "m.room.encrypted", event.object.get("type").?.string));
        }
    }
}

test "verification calls reject invalid and unknown input" {
    const machine = try crypto.Machine.openMemory(alice, "ALICE");
    defer machine.deinit() catch @panic("crypto shutdown failed");
    for ([_]struct { []const u8, anyerror }{
        .{ "", error.InvalidArgument },
        .{ "not-a-user", error.InvalidArgument },
        .{ "@a\x00:example.org", error.InvalidArgument },
        .{ "\xff", error.InvalidUtf8 },
    }) |case| {
        const bad, const expected = case;
        try std.testing.expectError(expected, machine.userIdentity(allocator, bad));
        try std.testing.expectError(expected, machine.userDevices(allocator, bad));
        try std.testing.expectError(expected, machine.setDeviceTrust(allocator, bad, "D", .verified));
        try std.testing.expectError(expected, machine.setUserTrust(allocator, bad, .verify));
        try std.testing.expectError(expected, machine.requestVerification(allocator, bad, "D"));
        try std.testing.expectError(expected, machine.roomVerificationContent(allocator, bad));
        try std.testing.expectError(expected, machine.requestRoomVerification(bad, room_id, "$e:example.org"));
        try std.testing.expectError(expected, machine.verificationState(allocator, bad, "flow"));
        try std.testing.expectError(expected, machine.verificationAction(allocator, bad, "flow", .cancel));
        try std.testing.expectError(expected, machine.verificationQrCode(allocator, bad, "flow"));
        try std.testing.expectError(expected, machine.scanVerificationQrCode(allocator, bad, "flow", "MATRIX"));
    }
    try std.testing.expectError(error.InvalidArgument, machine.verificationState(allocator, bob, ""));
    try std.testing.expectError(error.InvalidArgument, machine.requestVerification(allocator, bob, ""));
    try std.testing.expectError(error.InvalidArgument, machine.requestVerification(allocator, bob, null));
    try std.testing.expectError(error.InvalidArgument, machine.requestVerification(allocator, alice, "ALICE"));
    try std.testing.expectError(error.InvalidArgument, machine.requestRoomVerification(bob, "room", "$e:example.org"));
    try std.testing.expectError(error.InvalidArgument, machine.requestRoomVerification(bob, room_id, "e"));
    try std.testing.expectError(error.InvalidArgument, machine.receiveRoomVerificationEvent("room", "{}"));
    for ([_][]const u8{ "", "[]", "{}", "{\"type\":1}" }) |bad| {
        try std.testing.expectError(error.InvalidJson, machine.receiveRoomVerificationEvent(room_id, bad));
    }

    // The device keys must be on the server before anything signs them.
    for ([_]bool{ false, true }) |reset| {
        try std.testing.expectError(error.InvalidState, machine.prepareCrossSigning(allocator, reset));
    }
    try std.testing.expectError(error.InvalidState, machine.setDeviceTrust(allocator, bob, "UNKNOWN", .blacklisted));
    try std.testing.expectError(error.InvalidState, machine.setUserTrust(allocator, bob, .pin));
    try std.testing.expectError(error.InvalidState, machine.requestVerification(allocator, bob, "UNKNOWN"));
    try std.testing.expectError(error.InvalidState, machine.requestVerification(allocator, alice, null));
    try std.testing.expectError(error.InvalidState, machine.verificationAction(allocator, bob, "flow", .confirm));
    const unknown = try machine.verificationState(allocator, bob, "flow");
    defer unknown.deinit();
    try std.testing.expect(unknown.value == null);
}

fn endpointHandler(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    const prefix = target[0 .. std.mem.findScalarPos(u8, target, 1, '/') orelse return error.UnexpectedTarget];
    if (std.mem.eql(u8, prefix, "/ok")) return TestServer.replyJson(w, "200 OK", "{}");
    if (std.mem.eql(u8, prefix, "/list")) return TestServer.replyJson(w, "200 OK", "[]");
    if (std.mem.eql(u8, prefix, "/errcode")) return TestServer.replyJson(w, "200 OK", "{\"errcode\":\"M_UNKNOWN\"}");
    if (std.mem.eql(u8, prefix, "/uia")) return TestServer.replyJson(w, "401 Unauthorized", "{\"flows\":[{\"stages\":[\"m.login.password\"]}],\"session\":\"s\"}");
    if (std.mem.eql(u8, prefix, "/token")) return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\"}");
    if (std.mem.eql(u8, prefix, "/broken")) return TestServer.replyJson(w, "502 Bad Gateway", "<html>");
    if (std.mem.eql(u8, prefix, "/event")) return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$sent:example.org\"}");
    if (std.mem.eql(u8, prefix, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /ok/elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, prefix, "/stall")) {
        state.stall();
        return false;
    }
    return error.UnexpectedTarget;
}

fn endpointSession(server: *const TestServer, path: []const u8) !matrix.auth.Session {
    var url: [64]u8 = undefined;
    return .init(allocator, .{
        .base_url = try server.url(&url, path),
        .scheme_policy = .allow_loopback_http,
        .user_id = alice,
        .access_token = "synthetic-token",
        .device_id = "ALICE",
    });
}

test "device_signing, signatures and room send endpoints make one exact request" {
    const endpoints = crypto.endpoints;
    var server: TestServer = undefined;
    try server.start(std.testing.io, endpointHandler);
    defer server.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    const auth: matrix.uia.UiaAuth = .{ .password = .{ .user = alice, .password = "p\"w", .session = "s" } };

    var ok = try endpointSession(&server, "/ok");
    defer ok.deinit(allocator);
    {
        var outcome = try endpoints.uploadSigningKeys(&http, allocator, &ok, "{\"master_key\":{\"n\":1}}", auth, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .uploaded);
        try std.testing.expectEqualStrings("POST", server.lastMethod());
        try std.testing.expectEqualStrings("/ok/_matrix/client/v3/keys/device_signing/upload", server.lastTarget());
        try std.testing.expectEqualStrings("Bearer synthetic-token", server.lastHeader("authorization").?);
        try std.testing.expectEqualStrings(
            \\{"master_key":{"n":1},"auth":{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":"p\"w","session":"s"}}
        , server.lastBody());

        var signatures = try endpoints.uploadSignatures(&http, allocator, &ok, "{\"" ++ alice ++ "\":{}}", .{});
        defer signatures.deinit(allocator);
        try std.testing.expect(signatures == .ok);
        try std.testing.expectEqualStrings("/ok/_matrix/client/v3/keys/signatures/upload", server.lastTarget());

        var event = try endpointSession(&server, "/event");
        defer event.deinit(allocator);
        var sent = try endpoints.sendRoomEvent(&http, allocator, &event, room_id, "m.key/a b", "tx/1", "{}", .{});
        defer sent.deinit(allocator);
        try std.testing.expectEqualStrings("$sent:example.org", sent.sent);
        try std.testing.expectEqualStrings("PUT", server.lastMethod());
        try std.testing.expectEqualStrings("/event" ++ room_path ++ "/send/m.key%2Fa%20b/tx%2F1", server.lastTarget());
    }

    // Invalid input never reaches the server.
    const requests = server.requests.load(.acquire);
    for ([_][]const u8{ "", "[]", "{", "{\"auth\":{}}", "\xff" }) |bad| {
        var outcome = try endpoints.uploadSigningKeys(&http, allocator, &ok, bad, null, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_request);
    }
    {
        var outcome = try endpoints.uploadSigningKeys(&http, allocator, &ok, "{}", .{ .password = .{ .user = alice, .password = "" } }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_request);
        for ([_][4][]const u8{
            .{ "room", "m.t", "tx", "{}" },
            .{ room_id, "", "tx", "{}" },
            .{ room_id, "..", "tx", "{}" },
            .{ room_id, "a\x00", "tx", "{}" },
            .{ room_id, "m.t", "", "{}" },
            .{ room_id, "m.t", "tx", "[]" },
        }) |bad| {
            var sent = try endpoints.sendRoomEvent(&http, allocator, &ok, bad[0], bad[1], bad[2], bad[3], .{});
            defer sent.deinit(allocator);
            try std.testing.expect(sent == .failed and sent.failed == .invalid_request);
        }
    }
    try std.testing.expectEqual(requests, server.requests.load(.acquire));

    const Failure = std.meta.Tag(endpoints.Failure);
    for ([_]struct { []const u8, ?Failure }{
        .{ "/uia", null },
        .{ "/token", .matrix_error },
        .{ "/broken", .http_status },
        .{ "/redirect", .http_status },
        .{ "/errcode", .invalid_response },
        .{ "/list", .invalid_response },
        .{ "/stall", .transport },
    }) |case| {
        var session = try endpointSession(&server, case[0]);
        defer session.deinit(allocator);
        const before = server.requests.load(.acquire);
        var outcome = try endpoints.uploadSigningKeys(&http, allocator, &session, "{}", null, .{
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(if (case[1] == .transport) 100 else 5000), .clock = .awake } },
        });
        defer outcome.deinit(allocator);
        if (case[1]) |expected| {
            try std.testing.expectEqual(expected, std.meta.activeTag(outcome.failed));
        } else {
            try std.testing.expectEqualStrings("s", outcome.uia_required.session.?);
        }
        try std.testing.expectEqual(before + 1, server.requests.load(.acquire));
        if (case[1] == .transport) try server.releaseStall();
    }

    try std.testing.expect(!try endpoints.hasSignatureFailures(allocator, "{}"));
    try std.testing.expect(!try endpoints.hasSignatureFailures(allocator, "{\"failures\":{\"@a:b\":{}}}"));
    try std.testing.expect(try endpoints.hasSignatureFailures(allocator, "{\"failures\":{\"@a:b\":{\"D\":{}}}}"));
}

test "bootstrap and request delivery check the session and deadline before any change" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var party = try Party.init(&hub, &http, alice, "ALICE");
    defer party.deinit();
    var other = try Party.init(&hub, &http, alice, "ALICE2");
    defer other.deinit();
    const io = std.testing.io;
    const expired: std.Io.Timeout = .{ .deadline = std.Io.Clock.Timestamp.now(io, .awake) };

    var mismatch = try party.client.bootstrapCrossSigning(io, allocator, &http, &other.session, .{});
    defer mismatch.deinit(allocator);
    try std.testing.expect(mismatch == .failed and mismatch.failed.reason == .session_mismatch);
    var late = try party.bootstrap(.{ .timeout = expired });
    defer late.deinit(allocator);
    try std.testing.expect(late == .failed and late.failed.reason == .http and late.failed.reason.http.transport == .timeout);
    try party.client.queueRequests(io, "[{\"id\":\"t\",\"kind\":\"signature_upload\",\"body\":{}}]");
    var unsent = try party.client.sendQueuedRequests(io, allocator, &http, &party.session, .{ .timeout = expired });
    defer unsent.deinit(allocator);
    try std.testing.expect(unsent == .failed and unsent.failed.sent_count == 0);
    try std.testing.expectError(error.InvalidBackendOutput, party.client.queueRequests(io, "{}"));
    var room = try party.client.sendRoomVerificationRequest(io, allocator, &http, &other.session, .{ .user_id = bob, .room_id = room_id, .transaction_id = "t" }, .{});
    defer room.deinit(allocator);
    try std.testing.expect(room == .failed and room.failed.flush.reason == .session_mismatch);

    try std.testing.expectEqual(0, hub.server.requests.load(.acquire));
    try std.testing.expect(!(try party.client.crossSigningStatus(std.testing.io)).has_master);
}

test "verification and bootstrap survive allocation failures without leaking" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var result: anyerror!void = undefined;
    // Join the caller thread so leak checkers observe Rust's TLS destructors.
    const worker = try std.Thread.spawn(.{}, struct {
        fn run(out: *anyerror!void, h: *Hub, client: *matrix.HttpClient) void {
            out.* = sweep(h, client);
        }

        fn sweep(h: *Hub, client: *matrix.HttpClient) !void {
            var a = try Party.init(h, client, alice, "ALICE");
            defer a.deinit();
            var b = try Party.init(h, client, bob, "BOB");
            defer b.deinit();
            try a.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
            try a.expectBootstrapped();
            try b.expectBootstrapped();
            try a.sync();
            try oom.sweep(inspect, .{&a});
            try b.machine.updateTrackedUsers("[\"" ++ alice ++ "\"]");
            try b.sync();
            for ([_]*Party{ &a, &b }) |party| try party.machine.setQrMethods(.{ .show = true, .scan = true });
            const flow = try readyFlow(&a, &b, "BOB");
            defer allocator.free(flow);
            try oom.sweep(showQr, .{ &a, flow });
            try oom.sweep(upload, .{ &a, client });
            for ([_]bool{ false, true }) |encrypted| {
                h.room_encrypted = encrypted;
                try oom.sweep(deliver, .{ &a, client });
            }
        }

        fn inspect(alloc: std.mem.Allocator, party: *Party) !void {
            (try party.client.userIdentity(std.testing.io, alloc, bob)).deinit();
            (try party.client.userDevices(std.testing.io, alloc, bob)).deinit();
            alloc.free(try party.machine.setDeviceTrust(alloc, bob, "BOB", .verified));
            alloc.free(try party.machine.setUserTrust(alloc, bob, .verify));
            alloc.free(try party.machine.roomVerificationContent(alloc, bob));
            // Its queue allocates with the failing allocator.
            var client: crypto.Client = .init(alloc, party.machine);
            defer client.deinit();
            try client.setDeviceTrust(std.testing.io, bob, "BOB", .verified);
            try client.setUserTrust(std.testing.io, bob, .verify);
            const flow = try client.requestVerification(std.testing.io, alloc, bob, "BOB");
            defer alloc.free(flow);
            (try party.client.verificationState(std.testing.io, alloc, bob, flow)).deinit();
            // The next request would cancel this flow and queue cancellations.
            client.verificationAction(std.testing.io, bob, flow, .cancel) catch |err| if (err != error.InvalidState) return err;
        }

        fn showQr(alloc: std.mem.Allocator, party: *Party, flow: []const u8) !void {
            var code = try party.machine.verificationQrCode(alloc, bob, flow);
            code.deinit(alloc);
        }

        fn upload(alloc: std.mem.Allocator, party: *Party, client: *matrix.HttpClient) !void {
            var outcome = try party.client.bootstrapCrossSigning(std.testing.io, alloc, client, &party.session, .{});
            defer outcome.deinit(alloc);
            try std.testing.expect(outcome == .uploaded);
            var challenge = try party.client.bootstrapCrossSigning(std.testing.io, alloc, client, &party.session, .{ .reset = true });
            defer challenge.deinit(alloc);
            try std.testing.expect(challenge == .uia_required);
        }

        fn deliver(alloc: std.mem.Allocator, party: *Party, client: *matrix.HttpClient) !void {
            const requests = "[{\"id\":\"t1\",\"kind\":\"signature_upload\",\"body\":{}},{\"id\":\"t2\",\"kind\":\"room_message\",\"room_id\":\"" ++ room_id ++ "\",\"event_type\":\"m.key.verification.done\",\"body\":{}}]";
            var queue: crypto.Client = .init(alloc, party.machine);
            defer queue.deinit();
            try queue.queueRequests(std.testing.io, requests);
            var outcome = try queue.sendQueuedRequests(std.testing.io, alloc, client, &party.session, .{});
            defer outcome.deinit(alloc);
            try std.testing.expectEqual(2, outcome.flushed);
        }
    }.run, .{ &result, &hub, &http });
    worker.join();
    try result;
}

test "the queue keeps a request until it is sent and drops it only when it is refused for good" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var a = try Party.init(&hub, &http, alice, "ALICE");
    defer a.deinit();
    var b = try Party.init(&hub, &http, bob, "BOB");
    defer b.deinit();
    const io = std.testing.io;
    try a.machine.updateTrackedUsers("[\"" ++ bob ++ "\"]");
    try b.expectBootstrapped();
    try a.expectBootstrapped();
    const uploads = hub.signature_uploads;

    // Kept by a flush that fails, and sent by the next one before the requests of the machine.
    try a.client.setUserTrust(io, bob, .verify);
    hub.fail_signatures = true;
    for (0..2) |_| {
        var outcome = try a.client.flushOutgoingRequests(io, allocator, &http, &a.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(crypto.RequestKind.signature_upload, outcome.failed.kind.?);
        try std.testing.expectEqual(0, outcome.failed.sent_count);
    }
    hub.fail_signatures = false;
    {
        var outcome = try a.client.flushOutgoingRequests(io, allocator, &http, &a.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.flushed >= 1);
        try std.testing.expectEqual(uploads + 1, hub.signature_uploads);
    }
    {
        var outcome = try a.client.sendQueuedRequests(io, allocator, &http, &a.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(0, outcome.flushed);
    }

    const message = "{\"id\":\"t1\",\"kind\":\"room_message\",\"room_id\":\"" ++ room_id ++ "\",\"event_type\":\"m.key.verification.done\",\"body\":{}}";
    const signature = "{\"id\":\"t2\",\"kind\":\"signature_upload\",\"body\":{}}";
    const Reply = std.meta.Child(@FieldType(Hub, "encryption_reply"));
    for ([_]struct { Reply, bool }{
        .{ .{ .status = "500 Internal Server Error", .body = "" }, true },
        .{ .{ .status = "429 Too Many Requests", .body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"synthetic\"}" }, true },
        .{ .{ .status = "401 Unauthorized", .body = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"synthetic\"}" }, true },
        .{ .{ .status = "401 Unauthorized", .body = "" }, true },
        .{ .{ .status = "200 OK", .body = "not json" }, true },
        .{ .{ .status = "403 Forbidden", .body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"synthetic\"}" }, false },
        .{ .{ .status = "200 OK", .body = "{\"algorithm\":\"org.example.unknown\"}" }, false },
    }) |case| {
        const answer, const kept = case;
        try a.client.queueRequests(io, "[" ++ message ++ "," ++ signature ++ "]");
        hub.encryption_reply = answer;
        {
            var outcome = try a.client.sendQueuedRequests(io, allocator, &http, &a.session, .{});
            defer outcome.deinit(allocator);
            try std.testing.expectEqualStrings("t1", outcome.failed.request_id);
        }
        hub.encryption_reply = null;
        var outcome = try a.client.sendQueuedRequests(io, allocator, &http, &a.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(@as(usize, if (kept) 2 else 1), outcome.flushed);
    }

    // A rejected signature is acknowledged, so it is not sent again.
    try a.client.queueRequests(io, "[" ++ signature ++ "]");
    hub.reject_signatures = true;
    var rejected = try a.client.sendQueuedRequests(io, allocator, &http, &a.session, .{});
    defer rejected.deinit(allocator);
    try std.testing.expect(rejected.failed.reason == .signatures_rejected);
    var empty = try a.client.sendQueuedRequests(io, allocator, &http, &a.session, .{});
    defer empty.deinit(allocator);
    try std.testing.expectEqual(0, empty.flushed);

    // An unusable session says nothing about the request.
    hub.reject_signatures = false;
    try a.client.queueRequests(io, "[" ++ signature ++ "]");
    var insecure = a.session;
    var base_url = "http://example.org".*;
    insecure.base_url = &base_url;
    var refused = try a.client.sendQueuedRequests(io, allocator, &http, &insecure, .{});
    defer refused.deinit(allocator);
    try std.testing.expect(refused.failed.reason.http == .insecure_base_url);
    try a.send();
}

test "sender trust maps every backend state and trusts no unknown one" {
    const SenderTrust = crypto.verification.SenderTrust;
    for ([_]struct { []const u8, SenderTrust }{
        .{ "{\"verification_state\":\"Verified\"}", .verified },
        .{ "{\"verification_state\":{\"Unverified\":\"UnverifiedIdentity\"}}", .unverified_identity },
        .{ "{\"verification_state\":{\"Unverified\":\"UnsignedDevice\"}}", .unsigned_device },
        .{ "{\"verification_state\":{\"Unverified\":\"VerificationViolation\"}}", .identity_changed },
        .{ "{\"verification_state\":{\"Unverified\":\"MismatchedSender\"}}", .mismatched_sender },
        .{ "{\"verification_state\":{\"Unverified\":{\"None\":\"MissingDevice\"}}}", .unknown_device },
        .{ "{\"verification_state\":{\"Unverified\":{\"None\":\"InsecureSource\"}}}", .unauthenticated_key },
        .{ "{\"verification_state\":{\"Unverified\":{\"None\":\"UnsignedDevice\"}}}", .unknown },
        .{ "{\"verification_state\":{\"Unverified\":\"Verified\"}}", .unknown },
        .{ "{\"verification_state\":{\"Unverified\":{\"None\":1}}}", .unknown },
        .{ "{\"verification_state\":{\"Verified\":true}}", .unknown },
        .{ "{\"verification_state\":\"Trusted\"}", .unknown },
        .{ "{\"verification_state\":null}", .unknown },
        .{ "{}", .unknown },
        .{ "[]", .unknown },
    }) |case| {
        const info = try std.json.parseFromSlice(Value, allocator, case[0], .{});
        defer info.deinit();
        try std.testing.expectEqual(case[1], SenderTrust.fromEncryptionInfo(info.value));
    }
}
