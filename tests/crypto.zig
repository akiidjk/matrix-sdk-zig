const std = @import("std");
const crypto = @import("matrix_crypto");
const allocator = std.testing.allocator;
const alice = "@alice:example.org";
const alice_device = "ALICE";
const bob = "@bob:example.org";
const bob_device = "BOB";
const room = "!fixture:example.org";
const passphrase = "synthetic-store-passphrase";

test "memory machines validate caller input and release owned identity keys" {
    try std.testing.expectError(error.InvalidArgument, crypto.Machine.openMemory("bogus", alice_device));
    try std.testing.expectError(error.InvalidArgument, crypto.Machine.openMemory(alice, ""));
    try std.testing.expectError(error.InvalidUtf8, crypto.Machine.openMemory(alice, "\xff"));
    for (0..3) |_| {
        const machine = try crypto.Machine.openMemory(alice, alice_device);
        defer machine.deinit() catch @panic("crypto shutdown failed");
        const keys = try machine.identityKeys(allocator);
        defer keys.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 43), keys.ed25519.len);
        try std.testing.expectEqual(@as(usize, 43), keys.curve25519.len);
        try std.testing.expectError(error.InvalidJson, machine.updateTrackedUsers("["));
        try std.testing.expectError(error.InvalidUtf8, machine.updateTrackedUsers("\xff"));
        try std.testing.expectError(error.InvalidJson, machine.receiveSyncChanges(allocator, .{ .otks_counts_json = "[]" }));
        try std.testing.expectError(error.InvalidJson, machine.markRequestAsSent("fixture", .keys_upload, "{}"));
        try std.testing.expectError(error.InvalidJson, machine.encryptRoomEvent(allocator, room, "m.room.message", "[]"));
        try std.testing.expectError(error.InvalidJson, machine.decryptRoomEvent(allocator, room, "{}"));
        try std.testing.expectError(error.RoomKeyRequired, machine.encryptRoomEvent(allocator, room, "m.room.message", "{}"));
    }
}

test "SQLite restores the same identity and refuses a different passphrase" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try storePath(allocator, tmp);
    defer allocator.free(path);

    const original = blk: {
        const machine = try crypto.Machine.openSqlite(path, passphrase, alice, alice_device);
        defer machine.deinit() catch @panic("crypto shutdown failed");
        const outgoing = try machine.outgoingRequests(allocator);
        defer allocator.free(outgoing);
        const parsed = try std.json.parseFromSlice([]const Request, allocator, outgoing, .{});
        defer parsed.deinit();
        const pending = try findRequest(parsed.value, .keys_upload);
        try std.testing.expect((try field(pending.body, "device_keys")) == .object);
        try std.testing.expect((try field(pending.body, "one_time_keys")).object.count() > 0);
        break :blk try machine.identityKeys(allocator);
    };
    defer original.deinit(allocator);
    if (@import("builtin").os.tag != .windows) {
        const stat = try std.Io.Dir.cwd().statFile(std.testing.io, path, .{});
        try std.testing.expectEqual(@as(u12, 0o700), @as(u12, @truncate(stat.permissions.toMode())) & 0o777);
    }
    try std.testing.expectError(error.InvalidArgument, crypto.Machine.openSqlite(path, "", alice, alice_device));
    try std.testing.expectError(error.StoreError, crypto.Machine.openSqlite(path, "wrong-synthetic-passphrase", alice, alice_device));
    try std.testing.expectError(error.StoreError, crypto.Machine.openSqlite(path, null, alice, alice_device));
    try std.testing.expectError(error.StoreError, crypto.Machine.openSqlite(path, passphrase, bob, bob_device));

    for (0..2) |_| {
        const machine = try crypto.Machine.openSqlite(path, passphrase, alice, alice_device);
        defer machine.deinit() catch @panic("crypto shutdown failed");
        const restored = try machine.identityKeys(allocator);
        defer restored.deinit(allocator);
        try std.testing.expectEqualStrings(original.ed25519, restored.ed25519);
        try std.testing.expectEqualStrings(original.curve25519, restored.curve25519);
    }
}

test "crypto outputs survive every Zig allocation failure without leaking" {
    // Join the caller thread so leak checkers observe Rust's TLS destructors.
    var result: anyerror!void = undefined;
    const worker = try std.Thread.spawn(.{}, struct {
        fn run(out: *anyerror!void) void {
            out.* = sweep();
        }

        fn sweep() !void {
            const machine = try crypto.Machine.openMemory(alice, alice_device);
            defer machine.deinit() catch @panic("crypto shutdown failed");
            try std.testing.checkAllAllocationFailures(allocator, copyOutputs, .{machine});
        }
    }.run, .{&result});
    worker.join();
    try result;
}

fn copyOutputs(alloc: std.mem.Allocator, machine: *crypto.Machine) !void {
    const keys = try machine.identityKeys(alloc);
    defer keys.deinit(alloc);
    const outgoing = try machine.outgoingRequests(alloc);
    defer alloc.free(outgoing);
    const received = try machine.receiveSyncChanges(alloc, .{});
    defer alloc.free(received);
    try std.testing.expectEqualStrings("[]", received);
}

test "two SQLite devices exchange an encrypted room event and resume duplicate delivery" {
    var alice_tmp = std.testing.tmpDir(.{});
    defer alice_tmp.cleanup();
    var bob_tmp = std.testing.tmpDir(.{});
    defer bob_tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const alice_machine = try crypto.Machine.openSqlite(
        try storePath(alloc, alice_tmp),
        passphrase,
        alice,
        alice_device,
    );
    defer alice_machine.deinit() catch @panic("crypto shutdown failed");
    const bob_path = try storePath(alloc, bob_tmp);
    var bob_machine: ?*crypto.Machine = try crypto.Machine.openSqlite(bob_path, passphrase, bob, bob_device);
    defer if (bob_machine) |machine| machine.deinit() catch @panic("crypto shutdown failed");

    const alice_upload = try upload(alloc, alice_machine);
    const bob_upload = try upload(alloc, bob_machine.?);
    const bob_users = "[\"" ++ bob ++ "\"]";
    const alice_users = "[\"" ++ alice ++ "\"]";
    try alice_machine.updateTrackedUsers(bob_users);
    try bob_machine.?.updateTrackedUsers(alice_users);

    const query_response = try stringify(alloc, .{ .device_keys = .{
        .@"@alice:example.org" = .{ .ALICE = try field(alice_upload, "device_keys") },
        .@"@bob:example.org" = .{ .BOB = try field(bob_upload, "device_keys") },
    }, .failures = std.json.Value{ .object = .empty } });
    try answerQuery(alloc, alice_machine, bob, query_response);
    try answerQuery(alloc, bob_machine.?, alice, query_response);

    const missing = try alice_machine.getMissingSessions(alloc, bob_users);
    const claim = try findRequest(try parseRequests(alloc, missing), .keys_claim);
    const claim_devices = try field(try field(claim.body, "one_time_keys"), bob);
    try std.testing.expectEqualStrings("signed_curve25519", (try field(claim_devices, bob_device)).string);
    const bob_keys = (try field(bob_upload, "one_time_keys")).object;
    try std.testing.expect(bob_keys.count() > 0);
    var claimed_keys: std.json.ObjectMap = .empty;
    try claimed_keys.put(alloc, bob_keys.keys()[0], bob_keys.values()[0]);
    const claim_response = try stringify(alloc, .{ .one_time_keys = .{
        .@"@bob:example.org" = .{ .BOB = std.json.Value{ .object = claimed_keys } },
    }, .failures = std.json.Value{ .object = .empty } });
    try alice_machine.markRequestAsSent(claim.id, claim.kind, claim_response);
    try std.testing.expectEqualStrings("[]", try alice_machine.getMissingSessions(alloc, bob_users));

    const shared = try alice_machine.shareRoomKey(alloc, room, bob_users);
    const to_device = try findRequest(try parseRequests(alloc, shared), .to_device);
    try std.testing.expectEqualStrings("m.room.encrypted", to_device.event_type orelse return error.MissingEventType);
    const recipients = try field(try field(to_device.body, "messages"), bob);
    const batch = try stringify(alloc, .{.{
        .sender = alice,
        .type = to_device.event_type.?,
        .content = try field(recipients, bob_device),
    }});
    const sync: crypto.SyncChanges = .{ .to_device_json = batch };
    const received = try parseValue(alloc, try bob_machine.?.receiveSyncChanges(alloc, sync));
    try std.testing.expectEqual(@as(usize, 1), received.array.items.len);
    const received_entry = received.array.items[0];
    try std.testing.expectEqualStrings("decrypted", (try field(received_entry, "status")).string);
    try std.testing.expect((try field(received_entry, "encryption_info")) == .object);
    const received_key = try field(received_entry, "event");
    try std.testing.expectEqualStrings("m.room_key", (try field(received_key, "type")).string);
    try std.testing.expectEqualStrings("", (try field(try field(received_key, "content"), "session_key")).string);
    try alice_machine.markRequestAsSent(to_device.id, to_device.kind, "{}");

    // Plaintext and malformed encrypted to-device events keep their distinct provenance tags.
    const mixed_to_device =
        \\[{"sender":"@alice:example.org","type":"m.dummy","content":{}},{"sender":"@alice:example.org","type":"m.room.encrypted","content":{"algorithm":"m.olm.v1.curve25519-aes-sha2","sender_key":"invalid","ciphertext":{}}}]
    ;
    const mixed = try parseValue(alloc, try bob_machine.?.receiveSyncChanges(alloc, .{ .to_device_json = mixed_to_device }));
    try std.testing.expectEqual(@as(usize, 2), mixed.array.items.len);
    try std.testing.expectEqualStrings("plain_text", (try field(mixed.array.items[0], "status")).string);
    try std.testing.expectEqualStrings("invalid", (try field(mixed.array.items[1], "status")).string);

    const first = try encryptEvent(alloc, alice_machine, "$fixture-one", "first fixture");
    try expectMessage(alloc, bob_machine.?, first, "first fixture");
    // Decryption fails cleanly for a wrong room or a missing Megolm session.
    try std.testing.expectError(error.CryptoError, bob_machine.?.decryptRoomEvent(alloc, "!other:example.org", first));
    var tampered_val = try parseValue(alloc, first);
    try tampered_val.object.getPtr("content").?.object.put(alloc, "session_id", .{ .string = "missing-session" });
    const tampered = try stringify(alloc, tampered_val);
    try std.testing.expectError(error.CryptoError, bob_machine.?.decryptRoomEvent(alloc, room, tampered));

    const prior_bob = bob_machine.?;
    bob_machine = null;
    try prior_bob.deinit();
    bob_machine = try crypto.Machine.openSqlite(bob_path, passphrase, bob, bob_device);
    const replay = try parseValue(alloc, try bob_machine.?.receiveSyncChanges(alloc, sync));
    try std.testing.expectEqual(@as(usize, 1), replay.array.items.len);
    try std.testing.expectEqualStrings("unable_to_decrypt", (try field(replay.array.items[0], "status")).string);
    try std.testing.expectEqualStrings("decryption_failure", (try field(replay.array.items[0], "reason")).string);
    try expectMessage(alloc, bob_machine.?, first, "first fixture");
    const second = try encryptEvent(alloc, alice_machine, "$fixture-two", "second fixture");
    try expectMessage(alloc, bob_machine.?, second, "second fixture");
}

const Request = struct {
    id: []const u8,
    kind: crypto.RequestKind,
    body: std.json.Value,
    event_type: ?[]const u8 = null,
    room_id: ?[]const u8 = null,
    version: ?[]const u8 = null,
};

fn storePath(alloc: std.mem.Allocator, tmp: std.testing.TmpDir) ![]u8 {
    return std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/crypto", .{tmp.sub_path});
}

fn parseRequests(alloc: std.mem.Allocator, bytes: []const u8) ![]const Request {
    return std.json.parseFromSliceLeaky([]const Request, alloc, bytes, .{});
}

fn parseValue(alloc: std.mem.Allocator, bytes: []const u8) !std.json.Value {
    return std.json.parseFromSliceLeaky(std.json.Value, alloc, bytes, .{});
}

fn field(value: std.json.Value, name: []const u8) !std.json.Value {
    if (value != .object) return error.ExpectedObject;
    return value.object.get(name) orelse error.MissingField;
}

fn stringify(alloc: std.mem.Allocator, value: anytype) ![]u8 {
    return std.json.Stringify.valueAlloc(alloc, value, .{});
}

fn findRequest(requests: []const Request, kind: crypto.RequestKind) !Request {
    for (requests) |request| {
        if (request.kind == kind) return request;
    }
    return error.MissingRequest;
}

fn upload(alloc: std.mem.Allocator, machine: *crypto.Machine) !std.json.Value {
    const requests = try parseRequests(alloc, try machine.outgoingRequests(alloc));
    const request = try findRequest(requests, .keys_upload);
    const keys = try field(request.body, "one_time_keys");
    const response = try stringify(alloc, .{ .one_time_key_counts = .{ .signed_curve25519 = keys.object.count() } });
    try machine.markRequestAsSent(request.id, request.kind, response);
    return request.body;
}

fn answerQuery(alloc: std.mem.Allocator, machine: *crypto.Machine, user: []const u8, response: []const u8) !void {
    const requests = try parseRequests(alloc, try machine.outgoingRequests(alloc));
    const request = try findRequest(requests, .keys_query);
    try std.testing.expect((try field(try field(request.body, "device_keys"), user)) == .array);
    try machine.markRequestAsSent(request.id, request.kind, response);
}

fn encryptEvent(alloc: std.mem.Allocator, machine: *crypto.Machine, id: []const u8, body: []const u8) ![]u8 {
    const content = try stringify(alloc, .{ .msgtype = "m.text", .body = body });
    const encrypted = try machine.encryptRoomEvent(alloc, room, "m.room.message", content);
    return stringify(alloc, .{
        .type = "m.room.encrypted",
        .sender = alice,
        .event_id = id,
        .origin_server_ts = 1,
        .content = try parseValue(alloc, encrypted),
    });
}

fn expectMessage(alloc: std.mem.Allocator, machine: *crypto.Machine, encrypted: []const u8, body: []const u8) !void {
    const decrypted = try parseValue(alloc, try machine.decryptRoomEvent(alloc, room, encrypted));
    const event = try field(decrypted, "event");
    try std.testing.expect((try field(decrypted, "encryption_info")) == .object);
    try std.testing.expectEqualStrings("m.room.message", (try field(event, "type")).string);
    try std.testing.expectEqualStrings(body, (try field(try field(event, "content"), "body")).string);
}

test "invalidateGroupSession rotates the outbound Megolm session on next share" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const sender = try crypto.Machine.openMemory(alice, "ALICEINV");
    defer sender.deinit() catch @panic("crypto shutdown failed");

    const users_json = try stringify(alloc, .{alice});
    _ = try sender.shareRoomKey(alloc, room, users_json);
    const first_raw = try sender.encryptRoomEvent(alloc, room, "m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"one\"}");
    const first_session = (try field(try parseValue(alloc, first_raw), "session_id")).string;

    try sender.invalidateGroupSession(room);
    _ = try sender.shareRoomKey(alloc, room, users_json);
    const second_raw = try sender.encryptRoomEvent(alloc, room, "m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"two\"}");
    const second_session = (try field(try parseValue(alloc, second_raw), "session_id")).string;

    try std.testing.expect(!std.mem.eql(u8, first_session, second_session));
}
