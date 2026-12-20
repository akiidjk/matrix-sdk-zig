const std = @import("std");
const builtin = @import("builtin");
const matrix = @import("matrix");

const MediaCache = matrix.MediaCache;
const MxcUri = matrix.MxcUri;
const Sha256 = std.crypto.hash.sha2.Sha256;

const header_len: usize = 82;

fn sha256Of(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Sha256.hash(bytes, &out, .{});
    return out;
}

fn cacheSubPath(tmp: *const std.testing.TmpDir, name: []const u8, buf: []u8) ![]const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}/{s}", .{ tmp.sub_path, name });
}

fn entryName(key: MediaCache.Key) ![70]u8 {
    const digest = try key.digest();
    var out: [70]u8 = undefined;
    out[0..64].* = std.fmt.bytesToHex(digest, .lower);
    out[64..].* = ".entry".*;
    return out;
}

/// Uses File.setTimestamps on a read-write handle because Dir.setTimestamps
/// panics on Windows in Zig 0.17.1.
fn setFileMtime(dir: std.Io.Dir, io: std.Io, sub_path: []const u8, ns: i96) !void {
    var file = try dir.openFile(io, sub_path, .{ .mode = .read_write, .allow_directory = false });
    defer file.close(io);
    try file.setTimestamps(io, .{ .modify_timestamp = .{ .new = .fromNanoseconds(ns) } });
}

fn countFilesWithPrefix(dir: std.Io.Dir, io: std.Io, prefix: []const u8) !usize {
    var count: usize = 0;
    var iter = dir.iterate();
    while (try iter.next(io)) |entry| {
        if (std.mem.startsWith(u8, entry.name, prefix)) count += 1;
    }
    return count;
}

fn countFilesWithSuffix(dir: std.Io.Dir, io: std.Io, suffix: []const u8) !usize {
    var count: usize = 0;
    var iter = dir.iterate();
    while (try iter.next(io)) |entry| {
        if (std.mem.endsWith(u8, entry.name, suffix)) count += 1;
    }
    return count;
}

test "open/reopen persists entries, purges orphans and corrupt files, skips stray dirs, and enforces tightened limits" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "cache", &path_buf);

    const k1: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/one") };
    const k2: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/two") };
    const k3: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/three") };
    const data1 = "alpha-payload";
    const data2 = "bravo-payload-longer";
    const data3 = "charlie-payload";

    {
        var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{});
        defer cache.deinit();

        const meta1 = try cache.put(io, k1, "text/plain", data1, sha256Of(data1));
        try std.testing.expectEqual(@as(u64, data1.len), meta1.size);
        _ = try cache.put(io, k2, null, data2, null);
        _ = try cache.put(io, k3, "image/png", data3, null);

        var dir = try tmp.dir.openDir(io, "cache", .{ .iterate = true });
        defer dir.close(io);
        const n1 = try entryName(k1);
        const n2 = try entryName(k2);
        const n3 = try entryName(k3);
        try setFileMtime(dir, io, &n1, 1_000_000_000);
        try setFileMtime(dir, io, &n2, 2_000_000_000);
        try setFileMtime(dir, io, &n3, 3_000_000_000);

        // Orphan temp file (exact .tmp.<32-lower-hex>), non-matching .tmp.* file,
        // unrelated file, and stray directories named like temp/entry files.
        try dir.writeFile(io, .{ .sub_path = ".tmp.0123456789abcdef0123456789abcdef", .data = "partial" });
        try dir.writeFile(io, .{ .sub_path = ".tmp.keep", .data = "not-cache-temp" });
        try dir.writeFile(io, .{ .sub_path = "keep-me.txt", .data = "unrelated" });
        try dir.createDir(io, ".tmp.fedcba9876543210fedcba9876543210", .default_dir);
        try dir.createDir(io, "1111111111111111111111111111111111111111111111111111111111111111.entry", .default_dir);

        // Corrupt .entry files: bad magic, truncated header, bad version, bad flags, invalid ct, size mismatch.
        try dir.writeFile(io, .{ .sub_path = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.entry", .data = "BAD!01234567890123456789012345678901234567890123456789012345678901234567890123456789" });
        try dir.writeFile(io, .{ .sub_path = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.entry", .data = "MXMC" });

        var bad_ver: [header_len]u8 = @splat(0);
        bad_ver[0..4].* = "MXMC".*;
        std.mem.writeInt(u16, bad_ver[4..6], 99, .little);
        try dir.writeFile(io, .{ .sub_path = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc.entry", .data = &bad_ver });

        var bad_flags: [header_len]u8 = @splat(0);
        bad_flags[0..4].* = "MXMC".*;
        std.mem.writeInt(u16, bad_flags[4..6], 1, .little);
        std.mem.writeInt(u16, bad_flags[6..8], 1, .little);
        try dir.writeFile(io, .{ .sub_path = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd.entry", .data = &bad_flags });

        var bad_ct: [header_len + 3]u8 = @splat(0);
        bad_ct[0..4].* = "MXMC".*;
        std.mem.writeInt(u16, bad_ct[4..6], 1, .little);
        std.mem.writeInt(u16, bad_ct[80..82], 3, .little);
        bad_ct[header_len..][0..3].* = "a\nb".*;
        try dir.writeFile(io, .{ .sub_path = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.entry", .data = &bad_ct });

        var bad_size: [header_len]u8 = @splat(0);
        bad_size[0..4].* = "MXMC".*;
        std.mem.writeInt(u16, bad_size[4..6], 1, .little);
        std.mem.writeInt(u64, bad_size[72..80], 10, .little);
        try dir.writeFile(io, .{ .sub_path = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff.entry", .data = &bad_size });
    }

    // Reopen: exact .tmp.<32-hex> and corrupt entries are purged; non-matching .tmp.keep and stray dirs are untouched.
    {
        var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{});
        defer cache.deinit();

        const st = try cache.stats(io);
        try std.testing.expectEqual(@as(usize, 3), st.entry_count);
        try std.testing.expectEqual(@as(u64, data1.len + data2.len + data3.len), st.total_bytes);

        var dir = try tmp.dir.openDir(io, "cache", .{ .iterate = true });
        defer dir.close(io);
        try std.testing.expectError(error.FileNotFound, dir.access(io, ".tmp.0123456789abcdef0123456789abcdef", .{}));
        try dir.access(io, ".tmp.keep", .{});
        try dir.access(io, "keep-me.txt", .{});
        try dir.access(io, ".tmp.fedcba9876543210fedcba9876543210", .{});
        try dir.access(io, "1111111111111111111111111111111111111111111111111111111111111111.entry", .{});
        // 3 valid .entry files + 1 stray .entry directory = 4.
        try std.testing.expectEqual(@as(usize, 4), try countFilesWithSuffix(dir, io, ".entry"));

        var b1 = (try cache.getAlloc(std.testing.allocator, io, k1, 1024)).?;
        defer b1.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings(data1, b1.bytes);
        try std.testing.expectEqualStrings("text/plain", b1.content_type.?);
        try std.testing.expectEqualSlices(u8, &sha256Of(data1), &b1.sha256);

        var b2 = (try cache.getAlloc(std.testing.allocator, io, k2, 1024)).?;
        defer b2.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings(data2, b2.bytes);
        try std.testing.expect(b2.content_type == null);
    }

    // Restore deterministic mtimes and reopen with tightened max_entries = 2.
    {
        var dir = try tmp.dir.openDir(io, "cache", .{ .iterate = true });
        defer dir.close(io);
        const n1 = try entryName(k1);
        const n2 = try entryName(k2);
        const n3 = try entryName(k3);
        try setFileMtime(dir, io, &n1, 1_000_000_000);
        try setFileMtime(dir, io, &n2, 2_000_000_000);
        try setFileMtime(dir, io, &n3, 3_000_000_000);

        var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{
            .max_entries = 2,
            .max_bytes = 1024,
        });
        defer cache.deinit();

        try std.testing.expect(!try cache.contains(io, k1));
        try std.testing.expect(try cache.contains(io, k2));
        try std.testing.expect(try cache.contains(io, k3));
        try std.testing.expectEqual(@as(usize, 2), (try cache.stats(io)).entry_count);
    }

    // Reopen with tightened max_bytes = data3.len evicts k2, keeps k3.
    {
        var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{
            .max_entries = 10,
            .max_bytes = data3.len,
        });
        defer cache.deinit();

        try std.testing.expect(!try cache.contains(io, k2));
        try std.testing.expect(try cache.contains(io, k3));
        try std.testing.expectEqual(@as(u64, data3.len), (try cache.stats(io)).total_bytes);
    }

    // Reopen with max_entries = 0 evicts everything and rejects new writes.
    {
        var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{
            .max_entries = 0,
            .max_bytes = 1024,
        });
        defer cache.deinit();

        try std.testing.expectEqual(@as(usize, 0), (try cache.stats(io)).entry_count);
        var sbuf: [64]u8 = undefined;
        try std.testing.expectError(error.EntryTooLarge, cache.beginWrite(io, k1, null, &sbuf));
    }

    try std.testing.expectError(error.InvalidConfig, MediaCache.open(std.testing.allocator, io, cache_path, .{
        .max_content_type_bytes = @as(usize, std.math.maxInt(u16)) + 1,
    }));
}

test "atomic staging: abort, hash mismatch, encrypted_blob, File.Reader sendFileAll, and multi-byte splat" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "cache", &path_buf);

    var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{});
    defer cache.deinit();

    var dir = try tmp.dir.openDir(io, "cache", .{ .iterate = true });
    defer dir.close(io);

    const key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/atomic") };
    var sbuf: [256]u8 = undefined;

    // Abort cleans up temp file and is idempotent.
    {
        var staging = try cache.beginWrite(io, key, "application/octet-stream", &sbuf);
        try staging.writer().writeAll("incomplete-data");
        try std.testing.expectEqual(@as(usize, 1), try countFilesWithPrefix(dir, io, ".tmp."));
        staging.abort();
        staging.abort();
        try std.testing.expectEqual(@as(usize, 0), try countFilesWithPrefix(dir, io, ".tmp."));
        try std.testing.expect(!try cache.contains(io, key));
        try std.testing.expectError(error.AlreadyFinalized, staging.commit(null));
    }

    // Commit valid initial entry across chunks (buffered until commit flushes).
    const good = "verified-original";
    {
        var staging = try cache.beginWrite(io, key, "text/plain", &sbuf);
        defer staging.abort();
        try staging.writer().writeAll("verified-");
        try staging.writer().writeAll("original");
        const meta = try staging.commit(sha256Of(good));
        try std.testing.expectEqual(@as(u64, good.len), meta.size);
        try std.testing.expectEqualSlices(u8, &sha256Of(good), &meta.sha256);
        try std.testing.expectError(error.AlreadyFinalized, staging.commit(null));
    }

    // Overwrite attempt with wrong expected_sha256 fails, cleans temp file, and preserves original.
    {
        var staging = try cache.beginWrite(io, key, "text/plain", &sbuf);
        defer staging.abort();
        try staging.writer().writeAll("tampered-data");
        try std.testing.expectError(error.HashMismatch, staging.commit(sha256Of("something-else")));
        try std.testing.expectEqual(@as(usize, 0), try countFilesWithPrefix(dir, io, ".tmp."));

        var blob = (try cache.getAlloc(std.testing.allocator, io, key, 1024)).?;
        defer blob.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings(good, blob.bytes);
    }

    // encrypted_blob enforces key.sha256 even when commit receives expected_sha256 = null.
    const ct = "encrypted-ciphertext-bytes";
    const ct_sha = sha256Of(ct);
    const enc_key: MediaCache.Key = .{ .encrypted_blob = .{
        .uri = try MxcUri.parse("mxc://example.org/enc1"),
        .sha256 = ct_sha,
    } };
    try std.testing.expectError(error.HashMismatch, cache.put(io, enc_key, "application/octet-stream", "wrong-bytes", null));
    try std.testing.expect(!try cache.contains(io, enc_key));
    try std.testing.expectEqual(@as(usize, 0), try countFilesWithPrefix(dir, io, ".tmp."));

    _ = try cache.put(io, enc_key, "application/octet-stream", ct, null);
    var enc_blob = (try cache.getAlloc(std.testing.allocator, io, enc_key, 1024)).?;
    defer enc_blob.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings(ct, enc_blob.bytes);

    // Stream from a real File.Reader using sendFileAll into StagingWriter with a non-empty buffer.
    const src_unit = "streamed-from-file-reader-";
    var src_data_buf: [src_unit.len * 50]u8 = undefined;
    for (0..50) |i| @memcpy(src_data_buf[i * src_unit.len ..][0..src_unit.len], src_unit);
    const src_data = &src_data_buf;
    try tmp.dir.writeFile(io, .{ .sub_path = "source.bin", .data = src_data });
    var src_file = try tmp.dir.openFile(io, "source.bin", .{ .mode = .read_only });
    defer src_file.close(io);
    var reader_buf: [128]u8 = undefined;
    var file_reader = src_file.reader(io, &reader_buf);

    const file_key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/from-file") };
    {
        var staging = try cache.beginWrite(io, file_key, "application/octet-stream", &sbuf);
        defer staging.abort();
        const sent = try staging.writer().sendFileAll(&file_reader, .unlimited);
        try std.testing.expectEqual(@as(usize, src_data.len), sent);
        _ = try staging.commit(sha256Of(src_data));
    }
    {
        var blob = (try cache.getAlloc(std.testing.allocator, io, file_key, src_data.len)).?;
        defer blob.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings(src_data, blob.bytes);
    }

    // Successful multi-byte splat write.
    const splat_key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/splat-ok") };
    {
        var staging = try cache.beginWrite(io, splat_key, null, &sbuf);
        defer staging.abort();
        try staging.writer().splatBytesAll("ab", 5);
        _ = try staging.commit(sha256Of("ababababab"));
    }
    {
        var blob = (try cache.getAlloc(std.testing.allocator, io, splat_key, 64)).?;
        defer blob.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("ababababab", blob.bytes);
    }
}

test "streaming write enforces max_entry_bytes and max_bytes without evicting valid entries" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "cache", &path_buf);

    var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{
        .max_bytes = 20,
        .max_entry_bytes = 10,
        .max_entries = 10,
    });
    defer cache.deinit();

    const k1: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/valid") };
    const k2: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/toobig") };
    _ = try cache.put(io, k1, null, "1234567890", null);

    var dir = try tmp.dir.openDir(io, "cache", .{ .iterate = true });
    defer dir.close(io);

    // Exceed max_entry_bytes across chunks (buffered until flush/commit).
    {
        var sbuf: [64]u8 = undefined;
        var staging = try cache.beginWrite(io, k2, null, &sbuf);
        defer staging.abort();
        try staging.writer().writeAll("1234567");
        try staging.writer().writeAll("8901");
        try std.testing.expectError(error.EntryTooLarge, staging.commit(null));
        try std.testing.expectEqual(@as(usize, 0), try countFilesWithPrefix(dir, io, ".tmp."));
    }

    // Exceed max_entry_bytes immediately with unbuffered writer + splat overflow guard.
    {
        var empty_buf: [0]u8 = .{};
        var staging = try cache.beginWrite(io, k2, null, &empty_buf);
        defer staging.abort();
        try std.testing.expectError(error.WriteFailed, staging.writer().splatByteAll('x', 11));
        try std.testing.expectEqual(@as(?MediaCache.WriteError, error.EntryTooLarge), staging.err());
    }

    // Valid existing entry was preserved.
    try std.testing.expect(try cache.contains(io, k1));
    try std.testing.expectEqual(@as(u64, 10), (try cache.stats(io)).total_bytes);

    // When max_bytes < max_entry_bytes, effective cap is max_bytes.
    var path_buf2: [256]u8 = undefined;
    const cache_path2 = try cacheSubPath(&tmp, "cache2", &path_buf2);
    var small = try MediaCache.open(std.testing.allocator, io, cache_path2, .{
        .max_bytes = 5,
        .max_entry_bytes = 100,
        .max_entries = 10,
    });
    defer small.deinit();
    try std.testing.expectError(error.EntryTooLarge, small.put(io, k2, null, "123456", null));
    try std.testing.expectEqual(@as(usize, 0), (try small.stats(io)).entry_count);
}

test "LRU eviction, re-entrant readToWriter, sink WriteFailed, and >16 KiB multi-chunk reads" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "cache", &path_buf);

    const k1: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/a") };
    const k2: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/b") };
    const k3: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/c") };
    const k4: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/d") };

    {
        var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{
            .max_bytes = 10,
            .max_entry_bytes = 10,
            .max_entries = 10,
        });
        defer cache.deinit();

        _ = try cache.put(io, k1, null, "1111", null); // LRU: [k1] (4)
        _ = try cache.put(io, k2, null, "2222", null); // LRU: [k2, k1] (8)

        // Promote k1 via getAlloc -> LRU: [k1, k2]
        var b1 = (try cache.getAlloc(std.testing.allocator, io, k1, 10)).?;
        b1.deinit(std.testing.allocator);

        // Insert k3 (4 bytes): total 12 > 10 -> evicts k2.
        _ = try cache.put(io, k3, null, "3333", null);
        try std.testing.expect(try cache.contains(io, k1));
        try std.testing.expect(!try cache.contains(io, k2));
        try std.testing.expect(try cache.contains(io, k3));

        // Promote k1 via readToWriter whose sink re-enters MediaCache (proves mutex is released).
        const ReentrantSink = struct {
            cache: *MediaCache,
            io: std.Io,
            key: MediaCache.Key,
            buf: [16]u8 = undefined,
            len: usize = 0,
            saw_entry: bool = false,
            interface: std.Io.Writer,

            fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
                const self: *@This() = @alignCast(@fieldParentPtr("interface", w));
                self.saw_entry = self.cache.contains(self.io, self.key) catch return error.WriteFailed;
                var total: usize = 0;
                for (data[0 .. data.len - 1]) |s| {
                    @memcpy(self.buf[self.len..][0..s.len], s);
                    self.len += s.len;
                    total += s.len;
                }
                const last = data[data.len - 1];
                for (0..splat) |_| {
                    @memcpy(self.buf[self.len..][0..last.len], last);
                    self.len += last.len;
                    total += last.len;
                }
                return total;
            }
        };
        var sink: ReentrantSink = .{
            .cache = &cache,
            .io = io,
            .key = k1,
            .interface = .{ .vtable = &.{ .drain = ReentrantSink.drain }, .buffer = &.{} },
        };
        var meta = (try cache.readToWriter(std.testing.allocator, io, k1, &sink.interface, 10)).?;
        defer meta.deinit(std.testing.allocator);
        try std.testing.expect(sink.saw_entry);
        try std.testing.expectEqualStrings("1111", sink.buf[0..sink.len]);

        // Sink WriteFailed preserves the valid cached entry.
        var tiny: [2]u8 = undefined;
        var small_w = std.Io.Writer.fixed(&tiny);
        try std.testing.expectError(error.WriteFailed, cache.readToWriter(std.testing.allocator, io, k1, &small_w, 10));
        try std.testing.expect(try cache.contains(io, k1));

        // Overwrite k1 with 6 bytes (no double-counting!): total 6 + 4 = 10 <= 10.
        _ = try cache.put(io, k1, null, "111111", null);
        try std.testing.expectEqual(@as(u64, 10), (try cache.stats(io)).total_bytes);
        try std.testing.expectEqual(@as(usize, 2), (try cache.stats(io)).entry_count);

        // Insert k4 (4 bytes): total 14 > 10 -> evicts k3.
        _ = try cache.put(io, k4, null, "4444", null);
        try std.testing.expect(try cache.contains(io, k1));
        try std.testing.expect(!try cache.contains(io, k3));
        try std.testing.expect(try cache.contains(io, k4));
        try std.testing.expectEqual(@as(u64, 10), (try cache.stats(io)).total_bytes);

        // Read limit returns EntryTooLarge without evicting k1.
        try std.testing.expectError(error.EntryTooLarge, cache.getAlloc(std.testing.allocator, io, k1, 5));
        try std.testing.expect(try cache.contains(io, k1));
    }

    // Entry-count eviction.
    var path_buf2: [256]u8 = undefined;
    const cache_path2 = try cacheSubPath(&tmp, "cache_count", &path_buf2);
    {
        var cache = try MediaCache.open(std.testing.allocator, io, cache_path2, .{
            .max_bytes = 1024,
            .max_entry_bytes = 1024,
            .max_entries = 2,
        });
        defer cache.deinit();

        _ = try cache.put(io, k1, null, "a", null);
        _ = try cache.put(io, k2, null, "b", null);
        var b1 = (try cache.getAlloc(std.testing.allocator, io, k1, 10)).?;
        b1.deinit(std.testing.allocator);
        _ = try cache.put(io, k3, null, "c", null);
        try std.testing.expect(try cache.contains(io, k1));
        try std.testing.expect(!try cache.contains(io, k2));
        try std.testing.expect(try cache.contains(io, k3));
        try std.testing.expectEqual(@as(usize, 2), (try cache.stats(io)).entry_count);
    }

    // Multi-chunk read loop (> 16 KiB payload) for both getAlloc and readToWriter.
    var path_buf3: [256]u8 = undefined;
    const cache_path3 = try cacheSubPath(&tmp, "cache_large", &path_buf3);
    {
        const big_len = 40 * 1024;
        const big = try std.testing.allocator.alloc(u8, big_len);
        defer std.testing.allocator.free(big);
        for (big, 0..) |*b, i| b.* = @intCast((i * 31 + 7) & 0xff);

        var cache = try MediaCache.open(std.testing.allocator, io, cache_path3, .{});
        defer cache.deinit();

        _ = try cache.put(io, k1, "application/octet-stream", big, sha256Of(big));

        var got = (try cache.getAlloc(std.testing.allocator, io, k1, big_len)).?;
        defer got.deinit(std.testing.allocator);
        try std.testing.expectEqualSlices(u8, big, got.bytes);

        const out_buf = try std.testing.allocator.alloc(u8, big_len);
        defer std.testing.allocator.free(out_buf);
        var out_w = std.Io.Writer.fixed(out_buf);
        var meta = (try cache.readToWriter(std.testing.allocator, io, k1, &out_w, big_len)).?;
        defer meta.deinit(std.testing.allocator);
        try std.testing.expectEqualSlices(u8, big, out_w.buffered());
        try std.testing.expectEqualStrings("application/octet-stream", meta.content_type.?);
    }
}

test "integrity verification detects payload, header, meta_sha256, content-type, truncation, trailing bytes, and entry swaps" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "cache", &path_buf);

    var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{});
    defer cache.deinit();

    var dir = try tmp.dir.openDir(io, "cache", .{ .iterate = true });
    defer dir.close(io);

    const payload = "integrity-protected-payload";
    const ct = "image/webp";

    // 1. Flip 1 byte in payload -> getAlloc returns IntegrityMismatch and purges.
    {
        const key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/corrupt-payload") };
        _ = try cache.put(io, key, ct, payload, null);
        const fname = try entryName(key);
        var raw_buf: [256]u8 = undefined;
        const raw = try dir.readFile(io, &fname, &raw_buf);
        raw[raw.len - 1] ^= 0x01;
        try dir.writeFile(io, .{ .sub_path = &fname, .data = raw });

        try std.testing.expectError(error.IntegrityMismatch, cache.getAlloc(std.testing.allocator, io, key, 1024));
        try std.testing.expect(!try cache.contains(io, key));
        try std.testing.expectEqual(@as(usize, 0), (try cache.stats(io)).entry_count);
        try std.testing.expectError(error.FileNotFound, dir.access(io, &fname, .{}));
    }

    // 2. Flip 1 byte in header sha256 -> readToWriter returns IntegrityMismatch and purges.
    {
        const key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/corrupt-header") };
        _ = try cache.put(io, key, ct, payload, null);
        const fname = try entryName(key);
        var raw_buf: [256]u8 = undefined;
        const raw = try dir.readFile(io, &fname, &raw_buf);
        raw[10] ^= 0x80;
        try dir.writeFile(io, .{ .sub_path = &fname, .data = raw });

        var sink: [256]u8 = undefined;
        var w = std.Io.Writer.fixed(&sink);
        try std.testing.expectError(error.IntegrityMismatch, cache.readToWriter(std.testing.allocator, io, key, &w, 1024));
        try std.testing.expect(!try cache.contains(io, key));
        try std.testing.expectEqual(@as(u64, 0), (try cache.stats(io)).total_bytes);
    }

    // 3. Flip 1 byte in meta_sha256 -> getAlloc returns IntegrityMismatch and purges.
    {
        const key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/corrupt-meta") };
        _ = try cache.put(io, key, ct, payload, null);
        const fname = try entryName(key);
        var raw_buf: [256]u8 = undefined;
        const raw = try dir.readFile(io, &fname, &raw_buf);
        raw[45] ^= 0x04;
        try dir.writeFile(io, .{ .sub_path = &fname, .data = raw });

        try std.testing.expectError(error.IntegrityMismatch, cache.getAlloc(std.testing.allocator, io, key, 1024));
        try std.testing.expect(!try cache.contains(io, key));
    }

    // 4. Modify content-type to a DIFFERENT valid content-type -> caught by meta_sha256!
    {
        const key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/corrupt-ct") };
        _ = try cache.put(io, key, "image/webp", payload, null);
        const fname = try entryName(key);
        var raw_buf: [256]u8 = undefined;
        const raw = try dir.readFile(io, &fname, &raw_buf);
        raw[header_len..][0..10].* = "image/jpeg".*;
        try dir.writeFile(io, .{ .sub_path = &fname, .data = raw });

        try std.testing.expectError(error.IntegrityMismatch, cache.getAlloc(std.testing.allocator, io, key, 1024));
        try std.testing.expect(!try cache.contains(io, key));
    }

    // 5. Rename k1's valid .entry file over k2's .entry filename -> key binding catches swap!
    {
        const k1: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/swap-a") };
        const k2: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/swap-b") };
        _ = try cache.put(io, k1, ct, payload, null);
        _ = try cache.put(io, k2, ct, payload, null);
        const n1 = try entryName(k1);
        const n2 = try entryName(k2);
        try dir.rename(&n1, dir, &n2, io);

        try std.testing.expectError(error.IntegrityMismatch, cache.getAlloc(std.testing.allocator, io, k2, 1024));
        try std.testing.expect(!try cache.contains(io, k2));
        try std.testing.expectError(error.FileNotFound, dir.access(io, &n2, .{}));
        _ = try cache.remove(io, k1);
    }

    // 6. Truncate file -> readToWriter returns IntegrityMismatch and purges.
    {
        const key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/truncated") };
        _ = try cache.put(io, key, ct, payload, null);
        const fname = try entryName(key);
        var raw_buf: [256]u8 = undefined;
        const raw = try dir.readFile(io, &fname, &raw_buf);
        try dir.writeFile(io, .{ .sub_path = &fname, .data = raw[0 .. raw.len - 5] });

        var sink: [256]u8 = undefined;
        var w = std.Io.Writer.fixed(&sink);
        try std.testing.expectError(error.IntegrityMismatch, cache.readToWriter(std.testing.allocator, io, key, &w, 1024));
        try std.testing.expect(!try cache.contains(io, key));
    }

    // 7. Append trailing byte -> getAlloc returns IntegrityMismatch and purges.
    {
        const key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/trailing") };
        _ = try cache.put(io, key, ct, payload, null);
        const fname = try entryName(key);
        var raw_buf: [256]u8 = undefined;
        const raw = try dir.readFile(io, &fname, &raw_buf);
        raw_buf[raw.len] = 0xff;
        try dir.writeFile(io, .{ .sub_path = &fname, .data = raw_buf[0 .. raw.len + 1] });

        try std.testing.expectError(error.IntegrityMismatch, cache.getAlloc(std.testing.allocator, io, key, 1024));
        try std.testing.expect(!try cache.contains(io, key));
    }

    // 8. Externally deleted file returns null and drops stale index entry.
    {
        const key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/deleted") };
        _ = try cache.put(io, key, null, payload, null);
        const fname = try entryName(key);
        try dir.deleteFile(io, &fname);

        try std.testing.expect((try cache.getAlloc(std.testing.allocator, io, key, 1024)) == null);
        try std.testing.expect(!try cache.contains(io, key));
        try std.testing.expectEqual(@as(usize, 0), (try cache.stats(io)).entry_count);
    }
}

test "clear and remove handle unindexed disk files and clear invalidates in-flight StagingWriter" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "cache", &path_buf);

    var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{});
    defer cache.deinit();

    var dir = try tmp.dir.openDir(io, "cache", .{ .iterate = true });
    defer dir.close(io);

    const k_in_flight: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/inflight") };
    const k_unindexed: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/unindexed") };
    const k_unindexed2: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/unindexed2") };

    // remove() unlinks an unindexed .entry file on disk and returns true.
    const unidx_name = try entryName(k_unindexed);
    try dir.writeFile(io, .{ .sub_path = &unidx_name, .data = "stray" });
    try std.testing.expect(try cache.remove(io, k_unindexed));
    try std.testing.expectError(error.FileNotFound, dir.access(io, &unidx_name, .{}));
    try std.testing.expect(!try cache.remove(io, k_unindexed));

    // clear() unlinks unindexed .entry files and rejects in-flight StagingWriter.commit() with CacheCleared.
    const unidx_name2 = try entryName(k_unindexed2);
    try dir.writeFile(io, .{ .sub_path = &unidx_name2, .data = "stray2" });

    var sbuf: [64]u8 = undefined;
    var staging = try cache.beginWrite(io, k_in_flight, "text/plain", &sbuf);
    defer staging.abort();
    try staging.writer().writeAll("do-not-resurrect");

    try cache.clear(io);
    try std.testing.expectError(error.FileNotFound, dir.access(io, &unidx_name2, .{}));

    try std.testing.expectError(error.CacheCleared, staging.commit(null));
    try std.testing.expect(!try cache.contains(io, k_in_flight));
    try std.testing.expectEqual(MediaCache.Stats{ .entry_count = 0, .total_bytes = 0 }, try cache.stats(io));
    try std.testing.expectEqual(@as(usize, 0), try countFilesWithPrefix(dir, io, ".tmp."));
}

test "pending cancellation preserves cancel state while running cleanup unlinks" {
    const base_io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "cache", &path_buf);

    var cache = try MediaCache.open(std.testing.allocator, base_io, cache_path, .{
        .max_bytes = 10,
        .max_entry_bytes = 10,
        .max_entries = 1,
    });
    defer cache.deinit();

    var dir = try tmp.dir.openDir(base_io, "cache", .{ .iterate = true });
    defer dir.close(base_io);

    const k1: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/c1") };
    const k2: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/c2") };

    // 1. abort() under real pending cancellation deletes .tmp.* and preserves cancel.
    const AbortJob = struct {
        cache: *MediaCache,
        io: std.Io,
        key: MediaCache.Key,
        ready: std.Io.Event = .unset,
        proceed: std.Io.Event = .unset,
        cancel_preserved: bool = false,

        fn run(self: *@This()) void {
            var sbuf: [64]u8 = undefined;
            var staging = self.cache.beginWrite(self.io, self.key, null, &sbuf) catch return;
            staging.writer().writeAll("1234") catch {
                staging.abort();
                return;
            };
            self.ready.set(self.io);
            self.proceed.wait(self.io) catch {
                self.io.recancel();
            };
            staging.abort();
            self.cancel_preserved = (self.io.checkCancel() == error.Canceled);
        }
    };
    var abort_job: AbortJob = .{ .cache = &cache, .io = base_io, .key = k1 };
    var abort_future = try base_io.concurrent(AbortJob.run, .{&abort_job});
    try abort_job.ready.wait(base_io);
    abort_future.cancel(base_io);
    try std.testing.expect(abort_job.cancel_preserved);
    try std.testing.expectEqual(@as(usize, 0), try countFilesWithPrefix(dir, base_io, ".tmp."));

    // Wrapper Io that injects a pending cancellation at rename (for commit eviction)
    // or at payload read (for corrupt purge), and verifies every deleteFile cleanup
    // runs with cancel protection blocked without clearing the pending cancellation.
    const HookState = struct {
        base: std.Io,
        cancel_pending: bool = false,
        protected: std.Io.CancelProtection = .unblocked,
        trigger_on_rename: bool = false,
        trigger_on_read_count: ?usize = null,
        read_count: usize = 0,
        saw_protected_delete: bool = false,

        fn swapCancelProtection(userdata: ?*anyopaque, new: std.Io.CancelProtection) std.Io.CancelProtection {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            const old = self.protected;
            self.protected = new;
            return old;
        }

        fn checkCancel(userdata: ?*anyopaque) std.Io.Cancelable!void {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            if (self.cancel_pending and self.protected == .unblocked) return error.Canceled;
        }

        fn dirDeleteFile(userdata: ?*anyopaque, d: std.Io.Dir, sub_path: []const u8) std.Io.Dir.DeleteFileError!void {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            if (self.cancel_pending) {
                if (self.protected == .unblocked) return error.Canceled;
                self.saw_protected_delete = true;
            }
            return self.base.vtable.dirDeleteFile(self.base.userdata, d, sub_path);
        }

        fn dirRename(userdata: ?*anyopaque, old_dir: std.Io.Dir, old_path: []const u8, new_dir: std.Io.Dir, new_path: []const u8) std.Io.Dir.RenameError!void {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            try self.base.vtable.dirRename(self.base.userdata, old_dir, old_path, new_dir, new_path);
            if (self.trigger_on_rename) {
                self.trigger_on_rename = false;
                self.cancel_pending = true;
            }
        }

        fn fileReadPositional(userdata: ?*anyopaque, file: std.Io.File, data: []const []u8, offset: u64) std.Io.File.ReadPositionalError!usize {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            if (self.cancel_pending and self.protected == .unblocked) return error.Canceled;
            const n = try self.base.vtable.fileReadPositional(self.base.userdata, file, data, offset);
            self.read_count += 1;
            if (self.trigger_on_read_count) |target| {
                if (self.read_count == target) {
                    self.trigger_on_read_count = null;
                    self.cancel_pending = true;
                }
            }
            return n;
        }

        fn dirOpenFile(userdata: ?*anyopaque, d: std.Io.Dir, sub_path: []const u8, opts: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            return self.base.vtable.dirOpenFile(self.base.userdata, d, sub_path, opts);
        }

        fn fileStat(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.StatError!std.Io.File.Stat {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            return self.base.vtable.fileStat(self.base.userdata, file);
        }

        fn fileClose(userdata: ?*anyopaque, files: []const std.Io.File) void {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            return self.base.vtable.fileClose(self.base.userdata, files);
        }

        fn fileWritePositional(userdata: ?*anyopaque, file: std.Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) std.Io.File.WritePositionalError!usize {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            return self.base.vtable.fileWritePositional(self.base.userdata, file, header, data, splat, offset);
        }

        fn fileSync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            return self.base.vtable.fileSync(self.base.userdata, file);
        }

        fn fileSetPermissions(userdata: ?*anyopaque, file: std.Io.File, perms: std.Io.File.Permissions) std.Io.File.SetPermissionsError!void {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            return self.base.vtable.fileSetPermissions(self.base.userdata, file, perms);
        }

        fn dirCreateFile(userdata: ?*anyopaque, d: std.Io.Dir, sub_path: []const u8, opts: std.Io.Dir.CreateFileOptions) std.Io.File.OpenError!std.Io.File {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            return self.base.vtable.dirCreateFile(self.base.userdata, d, sub_path, opts);
        }

        fn randomSecure(userdata: ?*anyopaque, buffer: []u8) std.Io.RandomSecureError!void {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            return self.base.vtable.randomSecure(self.base.userdata, buffer);
        }

        fn futexWait(userdata: ?*anyopaque, ptr: *const u32, expected: u32, timeout: std.Io.Timeout) std.Io.Cancelable!void {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            return self.base.vtable.futexWait(self.base.userdata, ptr, expected, timeout);
        }

        fn futexWake(userdata: ?*anyopaque, ptr: *const u32, max_waiters: u32) void {
            const self: *@This() = @ptrCast(@alignCast(userdata));
            return self.base.vtable.futexWake(self.base.userdata, ptr, max_waiters);
        }
    };

    var vtable = base_io.vtable.*;
    vtable.swapCancelProtection = HookState.swapCancelProtection;
    vtable.checkCancel = HookState.checkCancel;
    vtable.dirDeleteFile = HookState.dirDeleteFile;
    vtable.dirRename = HookState.dirRename;
    vtable.fileReadPositional = HookState.fileReadPositional;
    vtable.dirOpenFile = HookState.dirOpenFile;
    vtable.fileStat = HookState.fileStat;
    vtable.fileClose = HookState.fileClose;
    vtable.fileWritePositional = HookState.fileWritePositional;
    vtable.fileSync = HookState.fileSync;
    vtable.fileSetPermissions = HookState.fileSetPermissions;
    vtable.dirCreateFile = HookState.dirCreateFile;
    vtable.randomSecure = HookState.randomSecure;
    vtable.futexWait = HookState.futexWait;
    vtable.futexWake = HookState.futexWake;

    // 2. commit() overflow eviction runs deleteFile with cancel blocked and preserves cancel.
    _ = try cache.put(base_io, k1, null, "1234", null);
    const n1 = try entryName(k1);
    {
        var hook_state: HookState = .{ .base = base_io, .trigger_on_rename = true };
        const hook_io: std.Io = .{ .userdata = &hook_state, .vtable = &vtable };
        _ = try cache.put(hook_io, k2, null, "5678", null);
        try std.testing.expect(hook_state.saw_protected_delete);
        try std.testing.expect(hook_state.cancel_pending);
        try std.testing.expectError(error.Canceled, hook_io.checkCancel());
        try std.testing.expect(!try cache.contains(base_io, k1));
        try std.testing.expectError(error.FileNotFound, dir.access(base_io, &n1, .{}));
    }

    // 3. Corrupt entry purge in getAlloc runs deleteFile with cancel blocked and preserves cancel.
    const n2 = try entryName(k2);
    var raw_buf: [256]u8 = undefined;
    const raw = try dir.readFile(base_io, &n2, &raw_buf);
    raw[raw.len - 1] ^= 0x01;
    try dir.writeFile(base_io, .{ .sub_path = &n2, .data = raw });
    {
        // read #1 is header, read #2 is payload -> trigger pending cancel right as payload finishes.
        var hook_state: HookState = .{ .base = base_io, .trigger_on_read_count = 2 };
        const hook_io: std.Io = .{ .userdata = &hook_state, .vtable = &vtable };
        try std.testing.expectError(error.IntegrityMismatch, cache.getAlloc(std.testing.allocator, hook_io, k2, 1024));
        try std.testing.expect(hook_state.saw_protected_delete);
        try std.testing.expect(hook_state.cancel_pending);
        try std.testing.expectError(error.Canceled, hook_io.checkCancel());
        try std.testing.expect(!try cache.contains(base_io, k2));
        try std.testing.expectError(error.FileNotFound, dir.access(base_io, &n2, .{}));
    }
}

test "concurrent commits to the same key keep index and disk consistent" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "cache", &path_buf);

    var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{});
    defer cache.deinit();

    const key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/race") };

    const Worker = struct {
        cache: *MediaCache,
        io: std.Io,
        key: MediaCache.Key,
        byte: u8,
        failed: bool = false,

        fn run(self: *@This()) void {
            var payload: [128]u8 = @splat(self.byte);
            for (0..10) |_| {
                _ = self.cache.put(self.io, self.key, "application/octet-stream", &payload, sha256Of(&payload)) catch {
                    self.failed = true;
                    return;
                };
            }
        }
    };

    var w1: Worker = .{ .cache = &cache, .io = io, .key = key, .byte = 'A' };
    var w2: Worker = .{ .cache = &cache, .io = io, .key = key, .byte = 'B' };
    var f1 = try io.concurrent(Worker.run, .{&w1});
    var f2 = try io.concurrent(Worker.run, .{&w2});
    f1.await(io);
    f2.await(io);

    try std.testing.expect(!w1.failed);
    try std.testing.expect(!w2.failed);
    try std.testing.expectEqual(MediaCache.Stats{ .entry_count = 1, .total_bytes = 128 }, try cache.stats(io));

    var blob = (try cache.getAlloc(std.testing.allocator, io, key, 256)).?;
    defer blob.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 128), blob.bytes.len);
    const first = blob.bytes[0];
    try std.testing.expect(first == 'A' or first == 'B');
    try std.testing.expect(std.mem.allEqual(u8, blob.bytes, first));
}

test "key isolation, traversal safety, and invalid input rejection" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "cache", &path_buf);

    const uri = try MxcUri.parse("mxc://example.org/media_ID-1");
    const keys = [_]MediaCache.Key{
        .{ .original = uri },
        .{ .thumbnail = .{ .uri = uri, .width = 64, .height = 64, .method = .crop, .animated = false } },
        .{ .thumbnail = .{ .uri = uri, .width = 64, .height = 64, .method = .scale, .animated = false } },
        .{ .thumbnail = .{ .uri = uri, .width = 64, .height = 64, .method = .crop, .animated = true } },
        .{ .thumbnail = .{ .uri = uri, .width = 128, .height = 64, .method = .crop, .animated = false } },
        .{ .encrypted_blob = .{ .uri = uri, .sha256 = sha256Of("blob-a") } },
        .{ .encrypted_blob = .{ .uri = uri, .sha256 = sha256Of("blob-b") } },
    };

    var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{});
    defer cache.deinit();

    for (keys, 0..) |key, i| {
        const fname = try entryName(key);
        try std.testing.expect(std.mem.find(u8, &fname, "example.org") == null);
        try std.testing.expect(std.mem.find(u8, &fname, "media_ID-1") == null);
        const body = switch (key) {
            .encrypted_blob => if (i == 5) "blob-a" else "blob-b",
            else => try std.fmt.allocPrint(std.testing.allocator, "variant-{d}", .{i}),
        };
        defer if (key != .encrypted_blob) std.testing.allocator.free(body);
        _ = try cache.put(io, key, null, body, null);
    }

    try std.testing.expectEqual(@as(usize, keys.len), (try cache.stats(io)).entry_count);

    // Invalid final path components rejected before touching disk.
    try std.testing.expectError(error.InvalidPath, MediaCache.open(std.testing.allocator, io, ".", .{}));
    try std.testing.expectError(error.InvalidPath, MediaCache.open(std.testing.allocator, io, "..", .{}));
    try std.testing.expectError(error.InvalidPath, MediaCache.open(std.testing.allocator, io, "foo/bar/.", .{}));
    try std.testing.expectError(error.InvalidPath, MediaCache.open(std.testing.allocator, io, "foo/bar/..", .{}));
    try std.testing.expectError(error.BadPathName, MediaCache.open(std.testing.allocator, io, "", .{}));

    // Hand-built invalid MxcUri and zero thumbnail dimensions rejected before I/O.
    const bad_uri_syntax: MxcUri = .{
        .bytes = "mxc://example.org/../escape",
        .server_name = uri.server_name,
        .media_id = "../escape",
    };
    const bad_uri_mismatch: MxcUri = .{
        .bytes = uri.bytes,
        .server_name = uri.server_name,
        .media_id = "different",
    };
    const invalid_keys = [_]MediaCache.Key{
        .{ .original = bad_uri_syntax },
        .{ .original = bad_uri_mismatch },
        .{ .thumbnail = .{ .uri = uri, .width = 0, .height = 64, .method = .crop } },
        .{ .thumbnail = .{ .uri = uri, .width = 64, .height = 0, .method = .scale } },
        .{ .encrypted_blob = .{ .uri = bad_uri_syntax, .sha256 = @splat(0) } },
    };
    var sbuf: [64]u8 = undefined;
    for (invalid_keys) |bad| {
        try std.testing.expectError(error.InvalidKey, cache.beginWrite(io, bad, null, &sbuf));
        try std.testing.expectError(error.InvalidKey, cache.put(io, bad, null, "x", null));
        try std.testing.expectError(error.InvalidKey, cache.getAlloc(std.testing.allocator, io, bad, 10));
        try std.testing.expectError(error.InvalidKey, cache.remove(io, bad));
        try std.testing.expect(!try cache.contains(io, bad));
    }

    // Invalid content types rejected before disk I/O.
    const bad_cts = [_][]const u8{ "", "image/png\r\nX-Injected: 1", "image/png\n", "a\x00b", "a\x7fb", "\xff\xfe" };
    for (bad_cts) |bad_ct| {
        try std.testing.expectError(error.InvalidContentType, cache.beginWrite(io, keys[0], bad_ct, &sbuf));
    }
    const long_ct = @as([257]u8, @splat('a'));
    try std.testing.expectError(error.InvalidContentType, cache.beginWrite(io, keys[0], &long_ct, &sbuf));
}

test "unix permissions are 0700/0600 and symlinks at cache dir or entry path are refused" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Existing overly-permissive directory is tightened to 0700.
    try tmp.dir.createDir(io, "cache", .fromMode(0o755));
    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "cache", &path_buf);

    const key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/perm") };
    const fname = try entryName(key);

    var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{});
    defer cache.deinit();

    _ = try cache.put(io, key, "text/plain", "secret-ish", null);

    var dir = try tmp.dir.openDir(io, "cache", .{ .iterate = true });
    defer dir.close(io);
    const dir_stat = try dir.stat(io);
    try std.testing.expectEqual(@as(u32, 0o700), @as(u32, @intCast(dir_stat.permissions.toMode() & 0o777)));
    const file_stat = try dir.statFile(io, &fname, .{ .follow_symlinks = false });
    try std.testing.expectEqual(@as(u32, 0o600), @as(u32, @intCast(file_stat.permissions.toMode() & 0o777)));

    // Symlink at cache directory path is refused (including trailing slash and "/.").
    try tmp.dir.createDir(io, "real_dir", .fromMode(0o700));
    try tmp.dir.symLink(io, "real_dir", "link_dir", .{ .is_directory = true });
    var link_path_buf: [256]u8 = undefined;
    const link_path = try cacheSubPath(&tmp, "link_dir", &link_path_buf);
    try std.testing.expectError(error.SymLinkLoop, MediaCache.open(std.testing.allocator, io, link_path, .{}));

    var link_slash_buf: [256]u8 = undefined;
    const link_slash = try cacheSubPath(&tmp, "link_dir/", &link_slash_buf);
    try std.testing.expectError(error.SymLinkLoop, MediaCache.open(std.testing.allocator, io, link_slash, .{}));

    var link_dot_buf: [256]u8 = undefined;
    const link_dot = try cacheSubPath(&tmp, "link_dir/.", &link_dot_buf);
    try std.testing.expectError(error.InvalidPath, MediaCache.open(std.testing.allocator, io, link_dot, .{}));

    // Symlink replacing an entry file while open is refused on getAlloc and readToWriter.
    try tmp.dir.writeFile(io, .{ .sub_path = "outside.txt", .data = "outside-secret" });
    try dir.deleteFile(io, &fname);
    try dir.symLink(io, "../outside.txt", &fname, .{});

    try std.testing.expectError(error.SymLinkLoop, cache.getAlloc(std.testing.allocator, io, key, 1024));
    var sink: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&sink);
    try std.testing.expectError(error.SymLinkLoop, cache.readToWriter(std.testing.allocator, io, key, &w, 1024));
    try std.testing.expectEqual(@as(usize, 0), w.buffered().len);

    // Reopening a cache containing a symlinked .entry file also refuses it.
    try std.testing.expectError(error.SymLinkLoop, MediaCache.open(std.testing.allocator, io, cache_path, .{}));
}

test "remove, clear, stats, and 0-byte payload at max_bytes=0" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "cache", &path_buf);

    const k1: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/r1") };
    const k2: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/r2") };

    {
        var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{});
        defer cache.deinit();

        _ = try cache.put(io, k1, null, "one", null);
        _ = try cache.put(io, k2, null, "two!", null);
        try std.testing.expectEqual(MediaCache.Stats{ .entry_count = 2, .total_bytes = 7 }, try cache.stats(io));

        try std.testing.expect(try cache.remove(io, k1));
        try std.testing.expect(!try cache.remove(io, k1));
        try std.testing.expectEqual(MediaCache.Stats{ .entry_count = 1, .total_bytes = 4 }, try cache.stats(io));

        try cache.clear(io);
        try std.testing.expectEqual(MediaCache.Stats{ .entry_count = 0, .total_bytes = 0 }, try cache.stats(io));
    }

    var zero_path_buf: [256]u8 = undefined;
    const zero_path = try cacheSubPath(&tmp, "zero", &zero_path_buf);
    {
        var cache = try MediaCache.open(std.testing.allocator, io, zero_path, .{
            .max_bytes = 0,
            .max_entries = 1,
        });
        defer cache.deinit();

        const meta = try cache.put(io, k1, "application/octet-stream", "", sha256Of(""));
        try std.testing.expectEqual(@as(u64, 0), meta.size);
        try std.testing.expectEqual(MediaCache.Stats{ .entry_count = 1, .total_bytes = 0 }, try cache.stats(io));

        var blob = (try cache.getAlloc(std.testing.allocator, io, k1, 0)).?;
        defer blob.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(usize, 0), blob.bytes.len);
        try std.testing.expectEqualStrings("application/octet-stream", blob.content_type.?);

        try std.testing.expectError(error.EntryTooLarge, cache.put(io, k2, null, "x", null));
    }
}

test "allocation failures clean up across open, put (new node), getAlloc, and readToWriter" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "oom", &path_buf);

    const k1: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/oom1") };
    const k2: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/oom2") };

    // Seed k1 so open() allocates for discovery and index nodes.
    {
        var seed = try MediaCache.open(std.testing.allocator, io, cache_path, .{});
        defer seed.deinit();
        _ = try seed.put(io, k1, "text/plain", "seeded-body", null);
    }

    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator, path: []const u8, test_io: std.Io, key1: MediaCache.Key, key2: MediaCache.Key) !void {
            var cache = try MediaCache.open(allocator, test_io, path, .{});
            defer cache.deinit();

            // Ensure k2 is absent at the start of every iteration so put() always
            // exercises new-node allocation in commit().
            _ = try cache.remove(test_io, key2);

            var b1 = (try cache.getAlloc(allocator, test_io, key1, 1024)).?;
            defer b1.deinit(allocator);

            var sink: [64]u8 = undefined;
            var w = std.Io.Writer.fixed(&sink);
            var m1 = (try cache.readToWriter(allocator, test_io, key1, &w, 1024)).?;
            defer m1.deinit(allocator);

            _ = try cache.put(test_io, key2, "image/png", "new-body", null);
            _ = try cache.remove(test_io, key2);
        }
    }.run, .{ cache_path, io, k1, k2 });
}

test "stale reader generation mismatch does not purge a concurrently overwritten entry" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [256]u8 = undefined;
    const cache_path = try cacheSubPath(&tmp, "gen", &path_buf);

    var cache = try MediaCache.open(std.testing.allocator, io, cache_path, .{});
    defer cache.deinit();

    const key: MediaCache.Key = .{ .original = try MxcUri.parse("mxc://example.org/genkey") };
    _ = try cache.put(io, key, "text/plain", "old-corrupt-body", null);

    // Corrupt the on-disk payload so the in-flight reader will hit IntegrityMismatch
    // after streaming the payload into our re-entrant sink.
    const fname = try entryName(key);
    var dir = try tmp.dir.openDir(io, "gen", .{});
    defer dir.close(io);
    var raw_buf: [256]u8 = undefined;
    const raw = try dir.readFile(io, &fname, &raw_buf);
    raw[raw.len - 1] ^= 0x01;
    try dir.writeFile(io, .{ .sub_path = &fname, .data = raw });

    const OverwritingSink = struct {
        cache: *MediaCache,
        io: std.Io,
        key: MediaCache.Key,
        overwrote: bool = false,
        interface: std.Io.Writer,

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("interface", w));
            if (!self.overwrote) {
                self.overwrote = true;
                _ = self.cache.put(self.io, self.key, "text/plain", "fresh-valid-body", null) catch return error.WriteFailed;
            }
            var total: usize = 0;
            for (data[0 .. data.len - 1]) |chunk| total += chunk.len;
            total += data[data.len - 1].len * splat;
            return total;
        }
    };

    var sink: OverwritingSink = .{
        .cache = &cache,
        .io = io,
        .key = key,
        .interface = .{ .vtable = &.{ .drain = OverwritingSink.drain }, .buffer = &.{}, .end = 0 },
    };
    try std.testing.expectError(
        error.IntegrityMismatch,
        cache.readToWriter(std.testing.allocator, io, key, &sink.interface, 1024),
    );
    try std.testing.expect(sink.overwrote);

    // The fresh generation written concurrently must NOT have been purged by the stale reader.
    var fresh = (try cache.getAlloc(std.testing.allocator, io, key, 1024)).?;
    defer fresh.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("fresh-valid-body", fresh.bytes);
}
