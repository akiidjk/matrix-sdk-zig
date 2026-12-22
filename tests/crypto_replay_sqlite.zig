//! Offline SQLite integration tests for M7.5: encrypted local-echo reconciliation and
//! two-store crash-replay across separate SDK SQLite and crypto SQLite databases.
const std = @import("std");
const matrix = @import("matrix");
const Store = @import("matrix_sqlite").Store;
const crypto = @import("matrix_crypto");
const Client = crypto.Client;
const CryptoOutbox = crypto.Outbox;
const replay = crypto.replay;
const hs = @import("support/ReplayHomeserver.zig");
const ReplayHomeserver = hs.ReplayHomeserver;
const alice = hs.alice;
const alice_device = hs.alice_device;
const bob = hs.bob;
const bob_device = hs.bob_device;
const room_id = hs.room_id;
const passphrase = hs.passphrase;

test "m.room.encrypted timeline events reconcile in-memory Outbox and SQLite Store by transaction_id and event_id" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/reconcile.db", .{tmp.sub_path});
    defer allocator.free(db_path);

    const account: Store.Account = .{ .user_id = alice, .device_id = alice_device };
    var db = try Store.open(io, allocator, db_path, account);
    defer db.close();

    var mem_outbox = matrix.Outbox.init(allocator);
    defer mem_outbox.deinit();

    const entries = [_]matrix.send.TextMessage{
        .{ .room_id = room_id, .transaction_id = "enc-pending-txn", .msgtype = .text, .body = "p" },
        .{ .room_id = room_id, .transaction_id = "enc-sent-eid", .msgtype = .notice, .body = "s" },
        .{ .room_id = room_id, .transaction_id = "enc-failed-txn", .msgtype = .emote, .body = "f" },
        .{ .room_id = room_id, .transaction_id = "enc-other-room", .msgtype = .text, .body = "keep" },
    };
    for (entries) |msg| {
        _ = try mem_outbox.enqueue(msg);
        _ = try db.enqueueOutbox(msg);
    }
    try mem_outbox.markSent("enc-sent-eid", "$enc-sent-1:example.org");
    try db.markOutboxSent("enc-sent-eid", "$enc-sent-1:example.org");
    try mem_outbox.markFailed("enc-failed-txn");
    try db.markOutboxFailed("enc-failed-txn");

    const sync_json =
        \\{
        \\  "next_batch": "s-enc-1",
        \\  "rooms": {
        \\    "join": {
        \\      "!room:example.org": {
        \\        "timeline": {
        \\          "events": [
        \\            {"type":"m.room.encrypted","event_id":"$enc-pend-1:example.org","sender":"@alice:example.org","content":{"algorithm":"m.megolm.v1.aes-sha2","ciphertext":"AAA","session_id":"s1"},"unsigned":{"age":12,"transaction_id":"enc-pending-txn"}},
        \\            {"type":"m.room.encrypted","event_id":"$enc-sent-1:example.org","sender":"@alice:example.org","content":{"algorithm":"m.megolm.v1.aes-sha2","ciphertext":"BBB","session_id":"s1"},"unsigned":{"age":15}},
        \\            {"type":"m.room.encrypted","event_id":"$enc-fail-1:example.org","sender":"@alice:example.org","content":{"algorithm":"m.megolm.v1.aes-sha2","ciphertext":"CCC","session_id":"s1"},"unsigned":{"transaction_id":"enc-failed-txn"}}
        \\          ]
        \\        }
        \\      },
        \\      "!other:example.org": {
        \\        "timeline": {
        \\          "events": [
        \\            {"type":"m.room.encrypted","event_id":"$enc-other-1:example.org","sender":"@alice:example.org","content":{"algorithm":"m.megolm.v1.aes-sha2","ciphertext":"DDD","session_id":"s2"},"unsigned":{"transaction_id":"enc-other-room"}}
        \\          ]
        \\        }
        \\      }
        \\    }
        \\  }
        \\}
    ;

    var sync_store = try db.load(allocator);
    defer sync_store.deinit();
    const doc = try matrix.sync.parseBatch(allocator, sync_json);
    defer doc.deinit();
    var changes = try sync_store.apply(null, &doc.value);
    defer changes.deinit();

    const mem_removed = try mem_outbox.reconcileChanges(allocator, changes);
    try std.testing.expectEqual(@as(usize, 3), mem_removed);
    try std.testing.expectEqual(@as(usize, 1), mem_outbox.count());
    try std.testing.expect(mem_outbox.get("enc-other-room") != null);

    try db.save(allocator, changes);
    var sql_outbox = try db.loadOutbox(allocator);
    defer sql_outbox.deinit();
    try std.testing.expectEqual(@as(usize, 1), sql_outbox.count());
    try std.testing.expect(sql_outbox.get("enc-other-room") != null);
}

test "two-store SQLite crash-replay proves commit ordering and survives both crash windows without UTD, duplicates, or stale echoes" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const alice_crypto_path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/alice-crypto", .{tmp.sub_path});
    defer allocator.free(alice_crypto_path);
    const alice_sync_path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/alice-sync.db", .{tmp.sub_path});
    defer allocator.free(alice_sync_path);
    const bob_crypto_path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/bob-crypto", .{tmp.sub_path});
    defer allocator.free(bob_crypto_path);
    const bob_sync_path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/bob-sync.db", .{tmp.sub_path});
    defer allocator.free(bob_sync_path);

    var server: ReplayHomeserver = undefined;
    try server.start(io, allocator);
    defer server.deinit();
    var url_buf: [128]u8 = undefined;
    const base_url = try server.url(&url_buf);

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var alice_session = try hs.makeSession(allocator, base_url, alice, alice_device, "tok-alice");
    defer alice_session.deinit(allocator);
    var bob_session = try hs.makeSession(allocator, base_url, bob, bob_device, "tok-bob");
    defer bob_session.deinit(allocator);

    const alice_account: Store.Account = .{ .user_id = alice, .device_id = alice_device };
    const bob_account: Store.Account = .{ .user_id = bob, .device_id = bob_device };

    // Bob uploads keys into his persistent crypto SQLite store.
    {
        const bob_machine = try crypto.Machine.openSqlite(bob_crypto_path, passphrase, bob, bob_device);
        defer bob_machine.deinit() catch @panic("crypto shutdown failed");
        var bob_client = Client.init(allocator, bob_machine);
        defer bob_client.deinit();
        var flushed = try bob_client.flushOutgoingRequests(io, allocator, &http, &bob_session, .{});
        defer flushed.deinit(allocator);
        try std.testing.expect(flushed == .flushed and flushed.flushed >= 1);
    }

    // --- Crash Window 2: Alice persists outbox entry, encrypted PUT reaches server, then crash BEFORE markOutboxSent ---
    {
        var alice_db = try Store.open(io, allocator, alice_sync_path, alice_account);
        defer alice_db.close();
        _ = try alice_db.enqueueOutbox(.{
            .room_id = room_id,
            .transaction_id = "txn-crash-put",
            .msgtype = .text,
            .body = "survived put crash",
        });

        const alice_machine = try crypto.Machine.openSqlite(alice_crypto_path, passphrase, alice, alice_device);
        defer alice_machine.deinit() catch @panic("crypto shutdown failed");
        var alice_client = Client.init(allocator, alice_machine);
        defer alice_client.deinit();

        server.drop_next_put_response = true;
        var outbox = try alice_db.loadOutbox(allocator);
        defer outbox.deinit();
        var dropped = try CryptoOutbox.sendEntry(&alice_client, io, allocator, &http, &alice_session, outbox.get("txn-crash-put").?, .{});
        defer dropped.deinit(allocator);
        try std.testing.expect(dropped == .failed and dropped.failed == .http and dropped.failed.http == .transport);
    }

    // Reopen BOTH Alice SQLite stores, replay the same txn_id, and reconcile via replay.processAndCommit.
    {
        var alice_db = try Store.open(io, allocator, alice_sync_path, alice_account);
        defer alice_db.close();
        const alice_machine = try crypto.Machine.openSqlite(alice_crypto_path, passphrase, alice, alice_device);
        defer alice_machine.deinit() catch @panic("crypto shutdown failed");
        var alice_client = Client.init(allocator, alice_machine);
        defer alice_client.deinit();

        var outbox = try alice_db.loadOutbox(allocator);
        defer outbox.deinit();
        const pending_entry = outbox.get("txn-crash-put").?;
        try std.testing.expectEqual(matrix.Outbox.Status.pending, pending_entry.status);

        var replayed = try CryptoOutbox.sendEntryWithRetry(&alice_client, io, allocator, &http, &alice_session, pending_entry, .{});
        defer replayed.deinit(allocator);
        try std.testing.expect(replayed == .sent);
        try std.testing.expectEqualStrings("$enc-1:example.org", replayed.sent.event_id);
        try std.testing.expectEqual(@as(usize, 1), server.room_events.items.len);

        const alice_batch_json = try server.buildSyncBatch(allocator, "a1", alice, alice_device, 0, 1, true);
        defer allocator.free(alice_batch_json);
        var alice_sync_store = try alice_db.load(allocator);
        defer alice_sync_store.deinit();
        const doc = try matrix.sync.parseBatch(allocator, alice_batch_json);
        defer doc.deinit();
        var changes = try alice_sync_store.apply(alice_sync_store.next_batch, &doc.value);
        defer changes.deinit();

        var commit_res = try replay.processAndCommit(
            &alice_client,
            io,
            allocator,
            &doc.value,
            changes,
            &alice_db,
            Store.save,
            .{ .http = &http, .session = &alice_session },
        );
        defer commit_res.deinit(allocator);
        try std.testing.expect(commit_res == .committed);
        try std.testing.expect(commit_res.committed.flush == .outcome and commit_res.committed.flush.outcome == .flushed);

        var remaining = try alice_db.loadOutbox(allocator);
        defer remaining.deinit();
        try std.testing.expectEqual(@as(usize, 0), remaining.count());
        var tl = try alice_db.timeline(allocator, room_id, null, 10);
        defer tl.deinit();
        try std.testing.expectEqual(@as(usize, 1), tl.items.len);
        try std.testing.expectEqualStrings("$enc-1:example.org", tl.items[0].event_id);
    }

    // --- Crash Window 1 (H1): Bob processes sync batch into crypto SQLite, crashes BEFORE Store.save ---
    // Keep the exact batch bytes (including Olm to-device room key + encrypted timeline event) for replay!
    const bob_batch_json = try server.buildSyncBatch(allocator, "b1", bob, bob_device, 0, 1, true);
    defer allocator.free(bob_batch_json);
    const enc_event_bytes = server.room_events.items[0];

    {
        var bob_db = try Store.open(io, allocator, bob_sync_path, bob_account);
        defer bob_db.close();
        const bob_machine = try crypto.Machine.openSqlite(bob_crypto_path, passphrase, bob, bob_device);
        defer bob_machine.deinit() catch @panic("crypto shutdown failed");
        var bob_client = Client.init(allocator, bob_machine);
        defer bob_client.deinit();

        var bob_sync_store = try bob_db.load(allocator);
        defer bob_sync_store.deinit();
        const doc = try matrix.sync.parseBatch(allocator, bob_batch_json);
        defer doc.deinit();
        var changes = try bob_sync_store.apply(bob_sync_store.next_batch, &doc.value);
        defer changes.deinit();

        // Prove commit ordering: inside commitFn (before it fails), the room key MUST ALREADY be
        // stored in bob_client's crypto store (reversing commitFn ahead of processSyncChanges fails here!).
        const CrashCtx = struct {
            bob_client: *Client,
            raw_event: []const u8,
            key_already_stored: bool = false,
            fn fail(self: *@This(), alloc: std.mem.Allocator, _: matrix.SyncStore.Changes) error{SimulatedCrash}!void {
                if (self.bob_client.decryptRoomEvent(std.testing.io, alloc, room_id, .{ .bytes = self.raw_event })) |dec| {
                    var owned = dec;
                    owned.deinit(alloc);
                    self.key_already_stored = true;
                } else |_| {
                    self.key_already_stored = false;
                }
                return error.SimulatedCrash;
            }
        };
        var crash_ctx: CrashCtx = .{ .bob_client = &bob_client, .raw_event = enc_event_bytes };
        var fail_res = try replay.processAndCommit(
            &bob_client,
            io,
            allocator,
            &doc.value,
            changes,
            &crash_ctx,
            CrashCtx.fail,
            .{ .http = &http, .session = &bob_session },
        );
        defer fail_res.deinit(allocator);
        try std.testing.expect(fail_res == .commit_failed);
        try std.testing.expectEqual(error.SimulatedCrash, fail_res.commit_failed.err);
        try std.testing.expect(crash_ctx.key_already_stored);
        try std.testing.expect(std.mem.find(u8, fail_res.commit_failed.processed_to_device, "\"status\":\"decrypted\"") != null);
    }

    // Reopen BOTH Bob SQLite stores from disk and verify pre-replay key persistence + duplicate replay behavior!
    {
        var bob_db = try Store.open(io, allocator, bob_sync_path, bob_account);
        defer bob_db.close();
        const bob_machine = try crypto.Machine.openSqlite(bob_crypto_path, passphrase, bob, bob_device);
        defer bob_machine.deinit() catch @panic("crypto shutdown failed");
        var bob_client = Client.init(allocator, bob_machine);
        defer bob_client.deinit();

        var bob_sync_store = try bob_db.load(allocator);
        defer bob_sync_store.deinit();
        try std.testing.expect(bob_sync_store.next_batch == null);

        // H1: BEFORE replaying the batch, the reopened crypto SQLite store MUST ALREADY decrypt
        // the room event (proving the key survived on disk even though Store.save never committed!).
        {
            var pre_dec = try bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = enc_event_bytes });
            defer pre_dec.deinit(allocator);
            try std.testing.expectEqualStrings("survived put crash", pre_dec.event.object.get("content").?.object.get("body").?.string);
        }

        // Now replay the exact same sync batch (including the already-processed Olm to-device room key).
        const doc = try matrix.sync.parseBatch(allocator, bob_batch_json);
        defer doc.deinit();
        var changes = try bob_sync_store.apply(bob_sync_store.next_batch, &doc.value);
        defer changes.deinit();

        var commit_res = try replay.processAndCommit(
            &bob_client,
            io,
            allocator,
            &doc.value,
            changes,
            &bob_db,
            Store.save,
            .{ .http = &http, .session = &bob_session },
        );
        defer commit_res.deinit(allocator);
        try std.testing.expect(commit_res == .committed);
        try std.testing.expect(commit_res.committed.flush == .outcome and commit_res.committed.flush.outcome == .flushed);

        // H1: Proves the replayed Olm to-device event really was a duplicate (`unable_to_decrypt`),
        // yet the persisted Megolm room key still decrypts cleanly!
        try std.testing.expect(std.mem.find(u8, commit_res.committed.processed_to_device, "\"status\":\"unable_to_decrypt\"") != null);

        var reopened_store = try bob_db.load(allocator);
        defer reopened_store.deinit();
        try std.testing.expectEqualStrings("b1", reopened_store.next_batch.?);

        var tl = try bob_db.timeline(allocator, room_id, null, 10);
        defer tl.deinit();
        try std.testing.expectEqual(@as(usize, 1), tl.items.len);
        try std.testing.expectEqualStrings("$enc-1:example.org", tl.items[0].event_id);

        var dec = try bob_client.decryptRoomEvent(io, allocator, room_id, tl.items[0].event);
        defer dec.deinit(allocator);
        try std.testing.expectEqualStrings("survived put crash", dec.event.object.get("content").?.object.get("body").?.string);

        // Follow-up message from reopened Alice decrypts cleanly too (Olm/Megolm session intact).
        const alice_machine = try crypto.Machine.openSqlite(alice_crypto_path, passphrase, alice, alice_device);
        defer alice_machine.deinit() catch @panic("crypto shutdown failed");
        var alice_client = Client.init(allocator, alice_machine);
        defer alice_client.deinit();
        var msg2 = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{
            .room_id = room_id,
            .transaction_id = "txn-after-replay",
            .body = "follow-up intact",
        }, .{});
        defer msg2.deinit(allocator);
        try std.testing.expect(msg2 == .sent);

        const bob_batch_2 = try server.buildSyncBatch(allocator, "b2", bob, bob_device, 1, 2, true);
        defer allocator.free(bob_batch_2);
        const doc2 = try matrix.sync.parseBatch(allocator, bob_batch_2);
        defer doc2.deinit();
        var changes2 = try reopened_store.apply(reopened_store.next_batch, &doc2.value);
        defer changes2.deinit();
        var commit_res2 = try replay.processAndCommit(&bob_client, io, allocator, &doc2.value, changes2, &bob_db, Store.save, null);
        defer commit_res2.deinit(allocator);
        try std.testing.expect(commit_res2 == .committed);
        try std.testing.expect(commit_res2.committed.flush == .skipped);

        var dec2 = try bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = server.room_events.items[1] });
        defer dec2.deinit(allocator);
        try std.testing.expectEqualStrings("follow-up intact", dec2.event.object.get("content").?.object.get("body").?.string);
    }
}
