const std = @import("std");
const matrix = @import("matrix");
const em = matrix.encrypted_media;
const me = matrix.media_events;
const Aes256 = std.crypto.core.aes.Aes256;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Reader that yields at most `max_chunk` bytes per call to exercise odd chunk boundaries.
const ChunkedReader = struct {
    data: []const u8,
    pos: usize = 0,
    max_chunk: usize,
    interface: std.Io.Reader,

    fn init(data: []const u8, max_chunk: usize, buffer: []u8) ChunkedReader {
        return .{
            .data = data,
            .max_chunk = max_chunk,
            .interface = .{
                .vtable = &.{ .stream = stream },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *ChunkedReader = @alignCast(@fieldParentPtr("interface", r));
        if (self.pos >= self.data.len) return error.EndOfStream;
        const remaining = self.data.len - self.pos;
        const take = limit.min(.limited(@min(remaining, self.max_chunk))).toInt().?;
        if (take == 0) return 0;
        const n = try w.write(self.data[self.pos..][0..take]);
        self.pos += n;
        return n;
    }
};

/// Writer with a caller-supplied small buffer that forwards into an ArrayList.
const ChunkedWriter = struct {
    allocator: std.mem.Allocator,
    out: std.ArrayList(u8) = .empty,
    max_chunk: usize,
    interface: std.Io.Writer,

    fn init(allocator: std.mem.Allocator, max_chunk: usize, buffer: []u8) ChunkedWriter {
        return .{
            .allocator = allocator,
            .max_chunk = max_chunk,
            .interface = .{
                .vtable = &.{ .drain = drain },
                .buffer = buffer,
                .end = 0,
            },
        };
    }

    fn deinit(self: *ChunkedWriter) void {
        self.out.deinit(self.allocator);
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *ChunkedWriter = @alignCast(@fieldParentPtr("interface", w));
        if (w.end > 0) {
            self.out.appendSlice(self.allocator, w.buffer[0..w.end]) catch return error.WriteFailed;
            w.end = 0;
        }
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |slice| {
            const take = @min(slice.len, self.max_chunk);
            self.out.appendSlice(self.allocator, slice[0..take]) catch return error.WriteFailed;
            consumed += take;
            if (take < slice.len) return consumed;
        }
        const pattern = data[data.len - 1];
        if (pattern.len > 0 and splat > 0) {
            var remaining_splat = splat;
            while (remaining_splat > 0) : (remaining_splat -= 1) {
                const take = @min(pattern.len, self.max_chunk);
                self.out.appendSlice(self.allocator, pattern[0..take]) catch return error.WriteFailed;
                consumed += take;
                if (take < pattern.len) return consumed;
            }
        }
        return consumed;
    }
};

fn makeSampleEncryptedJson(comptime k_json: []const u8, comptime iv_json: []const u8, comptime sha_json: []const u8) []const u8 {
    return "{\"v\":\"v2\",\"url\":\"mxc://matrix.org/FHyPlCeYUSFFxlgbQYZmoEoe\"," ++
        "\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\"," ++
        "\"k\":\"" ++ k_json ++ "\",\"ext\":true}," ++
        "\"iv\":\"" ++ iv_json ++ "\"," ++
        "\"hashes\":{\"sha256\":\"" ++ sha_json ++ "\"}}";
}

test "MxcUri public contract validates grammar and round-trips JSON" {
    const valid = [_][]const u8{
        "mxc://matrix.org/FHyPlCeYUSFFxlgbQYZmoEoe",
        "mxc://127.0.0.1:8008/file_1-2_3-4",
        "mxc://[::1]:8448/ID",
    };
    for (valid) |input| {
        const uri = try matrix.MxcUri.parse(input);
        try std.testing.expectEqualStrings(input, uri.bytes);
        const encoded = try std.json.Stringify.valueAlloc(std.testing.allocator, uri, .{});
        defer std.testing.allocator.free(encoded);
        const expected = try std.fmt.allocPrint(std.testing.allocator, "\"{s}\"", .{input});
        defer std.testing.allocator.free(expected);
        try std.testing.expectEqualStrings(expected, encoded);
    }

    const invalid = [_][]const u8{
        "MXC://matrix.org/id",
        "https://matrix.org/id",
        "mxc://matrix.org",
        "mxc://matrix.org/",
        "mxc://matrix.org/.",
        "mxc://matrix.org/..",
        "mxc://matrix.org/a.b",
        "mxc://matrix.org/a~b",
        "mxc://matrix.org/a/b",
        "mxc://matrix.org/a?q=1",
        "mxc://matrix.org/a#f",
        "mxc://matrix.org/a%2fb",
        "mxc://matrix.org/a b",
        "mxc://matrix.org/a\x00b",
        "mxc://matrix.org/é",
    };
    for (invalid) |input| {
        try std.testing.expectError(error.InvalidMxcUri, matrix.MxcUri.parse(input));
    }

    const too_long = "mxc://matrix.org/" ++ @as([256]u8, @splat('z'));
    try std.testing.expectError(error.InvalidMxcUri, matrix.MxcUri.parse(too_long));
}

test "EncryptedFile v2 parses, accepts padded/unpadded base64, ignores extra hashes, and encodes unpadded" {
    const key: [32]u8 = .{
        0x69, 0x61, 0x7a, 0xfb, 0x7d, 0x8a, 0x19, 0x86,
        0x82, 0xdc, 0x0f, 0xc5, 0x11, 0x40, 0xa4, 0xd4,
        0x1b, 0x74, 0x24, 0x0d, 0xfb, 0xcc, 0xfd, 0x30,
        0xad, 0x2b, 0x60, 0x99, 0xd0, 0x9a, 0x5b, 0xed,
    };
    const iv: [16]u8 = .{
        0xc3, 0xeb, 0x04, 0xd7, 0x97, 0xf3, 0x49, 0xcd,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    const sha: [32]u8 = .{
        0x7d, 0xd4, 0x8b, 0xbb, 0xf6, 0x24, 0x47, 0x1d,
        0xd6, 0xca, 0x1d, 0xca, 0x41, 0xa6, 0xcf, 0xde,
        0xb7, 0x7a, 0xf9, 0x21, 0x62, 0x2a, 0x0e, 0x65,
        0xb0, 0x96, 0x50, 0x1e, 0xd9, 0x12, 0x01, 0x80,
    };

    var k_unpad_buf: [em.key_b64_unpadded_len]u8 = undefined;
    var iv_unpad_buf: [em.iv_b64_unpadded_len]u8 = undefined;
    var sha_unpad_buf: [em.sha256_b64_unpadded_len]u8 = undefined;
    const k_unpad = std.base64.url_safe_no_pad.Encoder.encode(&k_unpad_buf, &key);
    const iv_unpad = std.base64.standard_no_pad.Encoder.encode(&iv_unpad_buf, &iv);
    const sha_unpad = std.base64.standard_no_pad.Encoder.encode(&sha_unpad_buf, &sha);

    var k_pad_buf: [44]u8 = undefined;
    var iv_pad_buf: [24]u8 = undefined;
    var sha_pad_buf: [44]u8 = undefined;
    const k_pad = std.base64.url_safe.Encoder.encode(&k_pad_buf, &key);
    const iv_pad = std.base64.standard.Encoder.encode(&iv_pad_buf, &iv);
    const sha_pad = std.base64.standard.Encoder.encode(&sha_pad_buf, &sha);

    const unpadded_json = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"v\":\"v2\",\"url\":\"mxc://example.org/FHyPlCeYUSFFxlgbQYZmoEoe\",\"key\":{{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"{s}\",\"ext\":true}},\"iv\":\"{s}\",\"hashes\":{{\"sha256\":\"{s}\"}}}}",
        .{ k_unpad, iv_unpad, sha_unpad },
    );
    defer std.testing.allocator.free(unpadded_json);

    const padded_json = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"v\":\"v2\",\"url\":\"mxc://example.org/FHyPlCeYUSFFxlgbQYZmoEoe\",\"key\":{{\"kty\":\"oct\",\"key_ops\":[\"decrypt\",\"encrypt\",\"wrapKey\"],\"alg\":\"A256CTR\",\"k\":\"{s}\",\"ext\":true}},\"iv\":\"{s}\",\"hashes\":{{\"sha256\":\"{s}\",\"sha512\":\"ignored-future-hash\"}}}}",
        .{ k_pad, iv_pad, sha_pad },
    );
    defer std.testing.allocator.free(padded_json);

    var parsed_unpad = try em.EncryptedFile.parseFromSlice(std.testing.allocator, unpadded_json);
    defer parsed_unpad.deinit(std.testing.allocator);
    var parsed_pad = try em.EncryptedFile.parseFromSlice(std.testing.allocator, padded_json);
    defer parsed_pad.deinit(std.testing.allocator);

    try std.testing.expectEqualStrings(parsed_unpad.url, parsed_pad.url);
    try std.testing.expectEqualSlices(u8, &key, &parsed_unpad.key);
    try std.testing.expectEqualSlices(u8, &key, &parsed_pad.key);
    try std.testing.expectEqualSlices(u8, &iv, &parsed_pad.iv);
    try std.testing.expectEqualSlices(u8, &sha, &parsed_pad.sha256);

    const reencoded = try parsed_pad.toJsonAlloc(std.testing.allocator);
    defer {
        std.crypto.secureZero(u8, reencoded);
        std.testing.allocator.free(reencoded);
    }
    try std.testing.expectEqualStrings(unpadded_json, reencoded);

    // mxcUri returns ParseError instead of panicking on corrupted URLs.
    try std.testing.expectEqualStrings(parsed_pad.url, (try parsed_pad.mxcUri()).bytes);
    try std.testing.expectEqual(@as(?u64, null), parsed_pad.toMaterial().ciphertext_bytes);
    var corrupted = try parsed_pad.clone(std.testing.allocator);
    defer corrupted.deinit(std.testing.allocator);
    corrupted.url[0] = 'x';
    try std.testing.expectError(error.InvalidMxcUri, corrupted.mxcUri());
    try std.testing.expectError(error.InvalidEncryptedFile, corrupted.toJsonAlloc(std.testing.allocator));
}

test "EncryptedFile rejects invalid versions, JWK fields, base64 and URLs" {
    const k_ok = "aWF6-32KGYaC3A_FEUCk1Bt0JA37zP0wrStgmdCaW-0";
    const iv_std = "w+sE15fzSc0AAAAAAAAAAA";
    const sha_std = "fdSLu/YkRx3Wyh3KQabP3rd6+SFiKg5lsJZQHtkSAYA";

    const invalid_inputs = [_][]const u8{
        "null",
        "[]",
        "{}",
        // wrong version
        "{\"v\":\"v1\",\"url\":\"mxc://matrix.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"" ++ k_ok ++ "\",\"ext\":true},\"iv\":\"" ++ iv_std ++ "\",\"hashes\":{\"sha256\":\"" ++ sha_std ++ "\"}}",
        // invalid mxc URL
        "{\"v\":\"v2\",\"url\":\"https://matrix.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"" ++ k_ok ++ "\",\"ext\":true},\"iv\":\"" ++ iv_std ++ "\",\"hashes\":{\"sha256\":\"" ++ sha_std ++ "\"}}",
        // wrong kty
        "{\"v\":\"v2\",\"url\":\"mxc://matrix.org/a\",\"key\":{\"kty\":\"RSA\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"" ++ k_ok ++ "\",\"ext\":true},\"iv\":\"" ++ iv_std ++ "\",\"hashes\":{\"sha256\":\"" ++ sha_std ++ "\"}}",
        // wrong alg
        "{\"v\":\"v2\",\"url\":\"mxc://matrix.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A128CTR\",\"k\":\"" ++ k_ok ++ "\",\"ext\":true},\"iv\":\"" ++ iv_std ++ "\",\"hashes\":{\"sha256\":\"" ++ sha_std ++ "\"}}",
        // ext false
        "{\"v\":\"v2\",\"url\":\"mxc://matrix.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"" ++ k_ok ++ "\",\"ext\":false},\"iv\":\"" ++ iv_std ++ "\",\"hashes\":{\"sha256\":\"" ++ sha_std ++ "\"}}",
        // ext non-bool
        "{\"v\":\"v2\",\"url\":\"mxc://matrix.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"" ++ k_ok ++ "\",\"ext\":\"true\"},\"iv\":\"" ++ iv_std ++ "\",\"hashes\":{\"sha256\":\"" ++ sha_std ++ "\"}}",
        // missing decrypt
        "{\"v\":\"v2\",\"url\":\"mxc://matrix.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\"],\"alg\":\"A256CTR\",\"k\":\"" ++ k_ok ++ "\",\"ext\":true},\"iv\":\"" ++ iv_std ++ "\",\"hashes\":{\"sha256\":\"" ++ sha_std ++ "\"}}",
        // missing encrypt
        "{\"v\":\"v2\",\"url\":\"mxc://matrix.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"" ++ k_ok ++ "\",\"ext\":true},\"iv\":\"" ++ iv_std ++ "\",\"hashes\":{\"sha256\":\"" ++ sha_std ++ "\"}}",
        // non-string key_ops entry
        "{\"v\":\"v2\",\"url\":\"mxc://matrix.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\",123],\"alg\":\"A256CTR\",\"k\":\"" ++ k_ok ++ "\",\"ext\":true},\"iv\":\"" ++ iv_std ++ "\",\"hashes\":{\"sha256\":\"" ++ sha_std ++ "\"}}",
        // standard alphabet char '+' inside url-safe k
        makeSampleEncryptedJson("aWF6+32KGYaC3A/FEUCk1Bt0JA37zP0wrStgmdCaW+0", iv_std, sha_std),
        // short key
        makeSampleEncryptedJson("AAAA", iv_std, sha_std),
        // short iv
        makeSampleEncryptedJson(k_ok, "AAAA", sha_std),
        // short sha256
        makeSampleEncryptedJson(k_ok, iv_std, "AAAA"),
        // whitespace in base64
        makeSampleEncryptedJson(k_ok, "w+sE15fzSc0AAAAAAAAA AA", sha_std),
        // non-canonical trailing bits in iv
        makeSampleEncryptedJson(k_ok, "AAAAAAAAAAAAAAAAAAAAAB", sha_std),
        // missing sha256
        "{\"v\":\"v2\",\"url\":\"mxc://matrix.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"" ++ k_ok ++ "\",\"ext\":true},\"iv\":\"" ++ iv_std ++ "\",\"hashes\":{}}",
    };

    for (invalid_inputs) |input| {
        try std.testing.expectError(error.InvalidEncryptedFile, em.EncryptedFile.parseFromSlice(std.testing.allocator, input));
    }
}

test "NIST SP 800-38A F.5.5 AES-256-CTR KAT vector and 64-bit counter wrap" {
    const key = [32]u8{
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
        0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
        0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
    };
    const iv = [16]u8{
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
    };
    const plaintext = [_]u8{
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
        0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
        0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
    };
    const expected_ct = [_]u8{
        0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28,
        0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84, 0xe9, 0x90, 0xca, 0xca, 0xf5, 0xc5,
        0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9, 0x4c, 0xe8, 0x70, 0x17, 0xba, 0x2d, 0x84, 0x98, 0x8d,
        0xdf, 0xc9, 0xc5, 0x8d, 0xb6, 0x7a, 0xad, 0xa6, 0x13, 0xc2, 0xdd, 0x08, 0x45, 0x79, 0x41, 0xa6,
    };

    var cipher = em.Aes256Ctr.init(key, iv);
    defer cipher.deinit();
    var ct: [plaintext.len]u8 = undefined;
    cipher.applyKeystream(&ct, &plaintext);
    try std.testing.expectEqualSlices(u8, &expected_ct, &ct);

    var sha: [32]u8 = undefined;
    Sha256.hash(&expected_ct, &sha, .{});
    var mat: em.Material = .{ .key = key, .iv = iv, .sha256 = sha, .ciphertext_bytes = expected_ct.len };
    defer mat.deinit();

    const decrypted = try em.decryptAlloc(std.testing.allocator, mat, &expected_ct);
    defer std.testing.allocator.free(decrypted);
    try std.testing.expectEqualSlices(u8, &plaintext, decrypted);

    // 64-bit counter wrap: 0xffffffffffffffff -> 0x0000000000000000 -> 0x0000000000000001
    // without carrying into iv[0..8].
    const wrap_iv = [16]u8{
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    };
    var wrap_cipher = em.Aes256Ctr.init(key, wrap_iv);
    defer wrap_cipher.deinit();
    const zeros: [48]u8 = @splat(0);
    var stream_out: [48]u8 = undefined;
    // Feed in odd chunks (7 bytes each) to cross block and wrap boundaries.
    var pos: usize = 0;
    while (pos < zeros.len) {
        const end = @min(pos + 7, zeros.len);
        wrap_cipher.applyKeystream(stream_out[pos..end], zeros[pos..end]);
        pos = end;
    }

    const enc = Aes256.initEnc(key);
    var expected_blocks: [48]u8 = undefined;
    const counters = [_]u64{ std.math.maxInt(u64), 0, 1 };
    for (counters, 0..) |cnt, idx| {
        var ctr_block: [16]u8 = undefined;
        ctr_block[0..8].* = wrap_iv[0..8].*;
        std.mem.writeInt(u64, ctr_block[8..16], cnt, .big);
        enc.encrypt(expected_blocks[idx * 16 ..][0..16], &ctr_block);
    }
    try std.testing.expectEqualSlices(u8, &expected_blocks, &stream_out);
}

/// Encrypts one block at a time, as the reference for the batched cipher.
fn referenceCtr(key: [32]u8, iv: [16]u8, dst: []u8, src: []const u8) void {
    const enc = Aes256.initEnc(key);
    var ctr_block = iv;
    var counter = std.mem.readInt(u64, iv[8..16], .big);
    var i: usize = 0;
    while (i < src.len) : (i += 16) {
        std.mem.writeInt(u64, ctr_block[8..16], counter, .big);
        counter +%= 1;
        var block: [16]u8 = undefined;
        enc.encrypt(&block, &ctr_block);
        const len = @min(16, src.len - i);
        for (dst[i..][0..len], src[i..][0..len], block[0..len]) |*d, s, k| d.* = s ^ k;
    }
}

test "Aes256Ctr matches a one-block reference for any length, split, alignment and counter" {
    var prng: std.Random.DefaultPrng = .init(0x10e4);
    const random = prng.random();
    var src_buf: [1200]u8 = undefined;
    var expected_buf: [1200]u8 = undefined;
    var out_buf: [1200]u8 = undefined;
    for (0..400) |round| {
        var key: [32]u8 = undefined;
        var iv: [16]u8 = undefined;
        random.bytes(&key);
        random.bytes(&iv);
        random.bytes(&src_buf);
        // Three of four rounds wrap the counter within the first 40 blocks, one of them with a prefix that a
        // carry would also wrap.
        if (round % 4 != 0) std.mem.writeInt(u64, iv[8..16], 0 -% random.uintLessThan(u64, 40), .big);
        if (round % 4 == 1) @memset(iv[0..8], 0xff);

        const len = random.uintAtMost(usize, 1100);
        const src = src_buf[random.uintLessThan(usize, 64)..][0..len];
        const expected = expected_buf[0..len];
        referenceCtr(key, iv, expected, src);

        const in_place = round % 3 == 0;
        const out = if (in_place) src else out_buf[random.uintLessThan(usize, 64)..][0..len];
        const max_chunk = ([_]usize{ 1, 17, 100, 300, 1100 })[round % 5];
        var cipher = em.Aes256Ctr.init(key, iv);
        defer cipher.deinit();
        var pos: usize = 0;
        while (pos < len) {
            // Zero-length calls must not consume keystream.
            const n = @min(random.uintAtMost(usize, max_chunk), len - pos);
            cipher.applyKeystream(out[pos..][0..n], src[pos..][0..n]);
            pos += n;
        }
        try std.testing.expectEqualSlices(u8, expected, out);
    }
}

test "streaming encrypt/decrypt and EncryptingReader across sizes and odd chunk boundaries" {
    const sizes = [_]usize{ 0, 1, 15, 16, 17, 4096, 100 * 1024 };
    const chunk_sizes = [_]usize{ 7, 13, 31 };

    for (sizes) |size| {
        const plaintext = try std.testing.allocator.alloc(u8, size);
        defer std.testing.allocator.free(plaintext);
        for (plaintext, 0..) |*b, i| b.* = @truncate((i * 73 + 19) & 0xff);

        const chunk = chunk_sizes[size % chunk_sizes.len];

        // 1. encryptStream -> decryptStream with odd reader/writer chunking.
        {
            var r_buf: [13]u8 = undefined;
            var w_buf: [7]u8 = undefined;
            var src = ChunkedReader.init(plaintext, chunk, &r_buf);
            var ct_writer = ChunkedWriter.init(std.testing.allocator, chunk, &w_buf);
            defer ct_writer.deinit();

            var mat = try em.encryptStream(std.testing.io, &src.interface, &ct_writer.interface);
            defer mat.deinit();
            try ct_writer.interface.flush();

            try std.testing.expectEqual(@as(?u64, size), mat.ciphertext_bytes);
            try std.testing.expectEqual(size, ct_writer.out.items.len);

            var ver_reader = std.Io.Reader.fixed(ct_writer.out.items);
            try std.testing.expectEqual(@as(u64, size), try em.verifyCiphertextSha256(&ver_reader, mat.sha256));

            var dec_r_buf: [11]u8 = undefined;
            var dec_w_buf: [17]u8 = undefined;
            var dec_src = ChunkedReader.init(ct_writer.out.items, chunk, &dec_r_buf);
            var pt_writer = ChunkedWriter.init(std.testing.allocator, chunk, &dec_w_buf);
            defer pt_writer.deinit();

            const dec_len = try em.decryptStream(mat, &dec_src.interface, &pt_writer.interface);
            try pt_writer.interface.flush();
            try std.testing.expectEqual(@as(u64, size), dec_len);
            try std.testing.expectEqualSlices(u8, plaintext, pt_writer.out.items);
        }

        // 2. Pull-based EncryptingReader -> decryptAlloc.
        {
            var src_buf: [9]u8 = undefined;
            var enc_buf: [13]u8 = undefined;
            var src = ChunkedReader.init(plaintext, chunk, &src_buf);
            var enc = try em.EncryptingReader.init(std.testing.io, &src.interface, &enc_buf);
            defer enc.deinit();

            var ct_buf: [31]u8 = undefined;
            var ct_writer = ChunkedWriter.init(std.testing.allocator, chunk, &ct_buf);
            defer ct_writer.deinit();
            const streamed = try enc.interface.streamRemaining(&ct_writer.interface);
            try ct_writer.interface.flush();

            var mat = try enc.finish(size);
            defer mat.deinit();
            try std.testing.expectEqual(@as(u64, size), streamed);
            try std.testing.expectEqual(@as(?u64, size), mat.ciphertext_bytes);
            try std.testing.expectEqual(size, ct_writer.out.items.len);

            const pt = try em.decryptAlloc(std.testing.allocator, mat, ct_writer.out.items);
            defer std.testing.allocator.free(pt);
            try std.testing.expectEqualSlices(u8, plaintext, pt);
        }
    }
}

test "EncryptingReader finish validates exact byte count, buffer drain, and stream errors" {
    const FailingReader = struct {
        interface: std.Io.Reader,
        fn stream(_: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
            return error.ReadFailed;
        }
    };
    const FailingWriter = struct {
        interface: std.Io.Writer,
        fn drain(_: *std.Io.Writer, _: []const []const u8, _: usize) std.Io.Writer.Error!usize {
            return error.WriteFailed;
        }
    };

    // 1. Exact fixed-length read without pulling past EOF succeeds (HttpClient.postStream pattern).
    {
        var src = std.Io.Reader.fixed("hello world");
        var enc = try em.EncryptingReader.init(std.testing.io, &src, &.{});
        defer enc.deinit();
        var ct: [11]u8 = undefined;
        var out = std.Io.Writer.fixed(&ct);
        try enc.interface.streamExact(&out, ct.len);
        var mat = try enc.finish(ct.len);
        defer mat.deinit();
        try std.testing.expectEqual(@as(?u64, 11), mat.ciphertext_bytes);
        const pt = try em.decryptAlloc(std.testing.allocator, mat, &ct);
        defer std.testing.allocator.free(pt);
        try std.testing.expectEqualStrings("hello world", pt);
    }

    // 2. Early finish before expected_bytes fails.
    {
        var src = std.Io.Reader.fixed("hello world");
        var enc = try em.EncryptingReader.init(std.testing.io, &src, &.{});
        defer enc.deinit();
        var ct: [5]u8 = undefined;
        var out = std.Io.Writer.fixed(&ct);
        try enc.interface.streamExact(&out, 5);
        try std.testing.expectError(error.LengthMismatch, enc.finish(11));
    }

    // 3. Over-long source with non-empty reader buffer leaves unconsumed bytes -> LengthMismatch.
    {
        var src = std.Io.Reader.fixed("0123456789abcdef0123456789");
        var enc_buf: [16]u8 = undefined;
        var enc = try em.EncryptingReader.init(std.testing.io, &src, &enc_buf);
        defer enc.deinit();
        var partial: [10]u8 = undefined;
        try enc.interface.readSliceAll(&partial);
        try std.testing.expectError(error.LengthMismatch, enc.finish(10));
        try std.testing.expectError(error.LengthMismatch, enc.finish(16));
    }

    // 4. Failing source marks reader failed -> finish returns LengthMismatch.
    {
        var bad_src: FailingReader = .{
            .interface = .{
                .vtable = &.{ .stream = FailingReader.stream },
                .buffer = &.{},
                .seek = 0,
                .end = 0,
            },
        };
        var enc = try em.EncryptingReader.init(std.testing.io, &bad_src.interface, &.{});
        defer enc.deinit();
        var sink: std.Io.Writer.Discarding = .init(&.{});
        try std.testing.expectError(error.ReadFailed, enc.interface.streamRemaining(&sink.writer));
        try std.testing.expectError(error.LengthMismatch, enc.finish(0));
    }

    // 5. Failing writer marks reader failed -> finish returns LengthMismatch.
    {
        var src = std.Io.Reader.fixed("hello");
        var enc = try em.EncryptingReader.init(std.testing.io, &src, &.{});
        defer enc.deinit();
        var bad_dst: FailingWriter = .{
            .interface = .{
                .vtable = &.{ .drain = FailingWriter.drain },
                .buffer = &.{},
                .end = 0,
            },
        };
        try std.testing.expectError(error.WriteFailed, enc.interface.streamRemaining(&bad_dst.interface));
        try std.testing.expectError(error.LengthMismatch, enc.finish(0));
    }

    // 6. Calling finish(0) after deinit fails instead of returning a zeroed key.
    {
        var src = std.Io.Reader.fixed("");
        var enc = try em.EncryptingReader.init(std.testing.io, &src, &.{});
        enc.deinit();
        try std.testing.expectError(error.LengthMismatch, enc.finish(0));
    }
}

test "tampered ciphertext returns HashMismatch across all decryption and verification paths" {
    var enc = try em.encryptAlloc(std.testing.allocator, std.testing.io, "synthetic secret attachment payload");
    defer enc.deinit(std.testing.allocator);

    // 1-bit flip
    const flipped = try std.testing.allocator.dupe(u8, enc.ciphertext);
    defer std.testing.allocator.free(flipped);
    flipped[flipped.len / 2] ^= 0x01;

    // truncation
    const truncated = enc.ciphertext[0 .. enc.ciphertext.len - 1];

    // appended byte
    const extended = try std.testing.allocator.alloc(u8, enc.ciphertext.len + 1);
    defer std.testing.allocator.free(extended);
    @memcpy(extended[0..enc.ciphertext.len], enc.ciphertext);
    extended[enc.ciphertext.len] = 0x42;

    for ([_][]const u8{ flipped, truncated, extended }) |tampered| {
        try std.testing.expectError(error.HashMismatch, em.decryptAlloc(std.testing.allocator, enc.material, tampered));
        try std.testing.expectError(error.HashMismatch, em.decryptAlloc(std.testing.failing_allocator, enc.material, tampered));

        var r1 = std.Io.Reader.fixed(tampered);
        var sink: std.Io.Writer.Discarding = .init(&.{});
        try std.testing.expectError(error.HashMismatch, em.decryptStream(enc.material, &r1, &sink.writer));

        var r2 = std.Io.Reader.fixed(tampered);
        try std.testing.expectError(error.HashMismatch, em.verifyCiphertextSha256(&r2, enc.material.sha256));
    }
}

test "secret formatting redacts keys and message bodies" {
    var key: [32]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = @truncate(i + 0x10);
    var k_b64_buf: [em.key_b64_unpadded_len]u8 = undefined;
    const k_b64 = std.base64.url_safe_no_pad.Encoder.encode(&k_b64_buf, &key);

    var mat: em.Material = .{
        .key = key,
        .iv = @splat(0x22),
        .sha256 = @splat(0x33),
        .ciphertext_bytes = 128,
    };
    defer mat.deinit();

    const mat_fmt = try std.fmt.allocPrint(std.testing.allocator, "{f}", .{mat});
    defer std.testing.allocator.free(mat_fmt);
    try std.testing.expect(std.mem.find(u8, mat_fmt, "[REDACTED]") != null);
    try std.testing.expect(std.mem.find(u8, mat_fmt, k_b64) == null);

    var file = try mat.toEncryptedFile(std.testing.allocator, try matrix.MxcUri.parse("mxc://example.org/media1"));
    defer file.deinit(std.testing.allocator);

    const file_fmt = try std.fmt.allocPrint(std.testing.allocator, "{f}", .{file});
    defer std.testing.allocator.free(file_fmt);
    try std.testing.expect(std.mem.find(u8, file_fmt, "[REDACTED]") != null);
    try std.testing.expect(std.mem.find(u8, file_fmt, k_b64) == null);

    const content: me.MediaContent = .{
        .msgtype = .file,
        .body = "top-secret-document-name.pdf",
        .source = .{ .encrypted = file },
        .info = .{
            .mimetype = "application/pdf",
            .thumbnail_source = .{ .encrypted = file },
        },
    };
    const content_fmt = try std.fmt.allocPrint(std.testing.allocator, "{f}", .{content});
    defer std.testing.allocator.free(content_fmt);
    try std.testing.expect(std.mem.find(u8, content_fmt, "[REDACTED]") != null);
    try std.testing.expect(std.mem.find(u8, content_fmt, k_b64) == null);
    try std.testing.expect(std.mem.find(u8, content_fmt, "top-secret-document-name.pdf") == null);

    // Additional redacting formatters: Source, ThumbnailSource, MediaInfo, Aes256Ctr, EncryptingReader, EncryptAllocResult.
    const src_fmt = try std.fmt.allocPrint(std.testing.allocator, "{f}", .{content.source});
    defer std.testing.allocator.free(src_fmt);
    try std.testing.expect(std.mem.find(u8, src_fmt, "[REDACTED]") != null);
    try std.testing.expect(std.mem.find(u8, src_fmt, k_b64) == null);

    const thumb_fmt = try std.fmt.allocPrint(std.testing.allocator, "{f}", .{content.info.?.thumbnail_source.?});
    defer std.testing.allocator.free(thumb_fmt);
    try std.testing.expect(std.mem.find(u8, thumb_fmt, "[REDACTED]") != null);
    try std.testing.expect(std.mem.find(u8, thumb_fmt, k_b64) == null);

    const info_fmt = try std.fmt.allocPrint(std.testing.allocator, "{f}", .{content.info.?});
    defer std.testing.allocator.free(info_fmt);
    try std.testing.expect(std.mem.find(u8, info_fmt, "application/pdf") == null);
    try std.testing.expect(std.mem.find(u8, info_fmt, k_b64) == null);

    var cipher = em.Aes256Ctr.init(key, mat.iv);
    defer cipher.deinit();
    const cipher_fmt = try std.fmt.allocPrint(std.testing.allocator, "{f}", .{cipher});
    defer std.testing.allocator.free(cipher_fmt);
    try std.testing.expect(std.mem.find(u8, cipher_fmt, "[REDACTED]") != null);
    try std.testing.expect(std.mem.find(u8, cipher_fmt, k_b64) == null);

    var r = std.Io.Reader.fixed("abc");
    var enc_r = try em.EncryptingReader.init(std.testing.io, &r, &.{});
    defer enc_r.deinit();
    var enc_k_buf: [em.key_b64_unpadded_len]u8 = undefined;
    const enc_k_b64 = std.base64.url_safe_no_pad.Encoder.encode(&enc_k_buf, &enc_r.key);
    const enc_r_fmt = try std.fmt.allocPrint(std.testing.allocator, "{f}", .{enc_r});
    defer std.testing.allocator.free(enc_r_fmt);
    try std.testing.expect(std.mem.find(u8, enc_r_fmt, "[REDACTED]") != null);
    try std.testing.expect(std.mem.find(u8, enc_r_fmt, enc_k_b64) == null);

    var enc_res = try em.encryptAlloc(std.testing.allocator, std.testing.io, "abc");
    defer enc_res.deinit(std.testing.allocator);
    var res_k_buf: [em.key_b64_unpadded_len]u8 = undefined;
    const res_k_b64 = std.base64.url_safe_no_pad.Encoder.encode(&res_k_buf, &enc_res.material.key);
    const res_fmt = try std.fmt.allocPrint(std.testing.allocator, "{f}", .{enc_res});
    defer std.testing.allocator.free(res_fmt);
    try std.testing.expect(std.mem.find(u8, res_fmt, "[REDACTED]") != null);
    try std.testing.expect(std.mem.find(u8, res_fmt, res_k_b64) == null);
}

test "MediaContent round-trips plain and encrypted media messages with thumbnails" {
    const plain_cases = [_][]const u8{
        "{\"msgtype\":\"m.image\",\"body\":\"photo.png\",\"url\":\"mxc://example.org/img1\",\"info\":{\"mimetype\":\"image/png\",\"size\":1024,\"w\":640,\"h\":480,\"is_animated\":false,\"thumbnail_url\":\"mxc://example.org/thumb1\",\"thumbnail_info\":{\"mimetype\":\"image/jpeg\",\"size\":128,\"w\":160,\"h\":120}}}",
        "{\"msgtype\":\"m.file\",\"body\":\"doc.pdf\",\"filename\":\"report.pdf\",\"url\":\"mxc://example.org/doc1\",\"info\":{\"mimetype\":\"application/pdf\",\"size\":4096,\"thumbnail_url\":\"mxc://example.org/doc_thumb\",\"thumbnail_info\":{\"mimetype\":\"image/png\",\"size\":200,\"w\":120,\"h\":160}}}",
        "{\"msgtype\":\"m.audio\",\"body\":\"clip.ogg\",\"url\":\"mxc://example.org/aud1\",\"info\":{\"mimetype\":\"audio/ogg\",\"size\":2048,\"duration\":5000}}",
        "{\"msgtype\":\"m.video\",\"body\":\"vid.mp4\",\"url\":\"mxc://example.org/vid1\",\"info\":{\"mimetype\":\"video/mp4\",\"size\":8192,\"w\":1280,\"h\":720,\"duration\":12000,\"thumbnail_url\":\"mxc://example.org/vid_thumb\"}}",
    };
    for (plain_cases) |input| {
        var parsed = try me.parseFromSlice(std.testing.allocator, input);
        defer parsed.deinit(std.testing.allocator);
        const encoded = try me.toJsonAlloc(std.testing.allocator, parsed);
        defer std.testing.allocator.free(encoded);
        try std.testing.expectEqualStrings(input, encoded);
    }

    const enc_file_json = "{\"v\":\"v2\",\"url\":\"mxc://example.org/enc1\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"aWF6-32KGYaC3A_FEUCk1Bt0JA37zP0wrStgmdCaW-0\",\"ext\":true},\"iv\":\"w+sE15fzSc0AAAAAAAAAAA\",\"hashes\":{\"sha256\":\"fdSLu/YkRx3Wyh3KQabP3rd6+SFiKg5lsJZQHtkSAYA\"}}";
    const enc_thumb_json = "{\"v\":\"v2\",\"url\":\"mxc://example.org/encthumb\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"aWF6-32KGYaC3A_FEUCk1Bt0JA37zP0wrStgmdCaW-0\",\"ext\":true},\"iv\":\"w+sE15fzSc0AAAAAAAAAAA\",\"hashes\":{\"sha256\":\"fdSLu/YkRx3Wyh3KQabP3rd6+SFiKg5lsJZQHtkSAYA\"}}";
    const enc_msg = "{\"msgtype\":\"m.image\",\"body\":\"secret.png\",\"file\":" ++ enc_file_json ++ ",\"info\":{\"mimetype\":\"image/png\",\"size\":1024,\"thumbnail_file\":" ++ enc_thumb_json ++ ",\"thumbnail_info\":{\"mimetype\":\"image/jpeg\",\"size\":200,\"w\":100,\"h\":100}}}";

    var parsed_enc = try me.parseFromSlice(std.testing.allocator, enc_msg);
    defer parsed_enc.deinit(std.testing.allocator);
    try std.testing.expect(parsed_enc.source == .encrypted);
    try std.testing.expect(parsed_enc.info.?.thumbnail_source.? == .encrypted);

    const encoded_enc = try me.toJsonAlloc(std.testing.allocator, parsed_enc);
    defer {
        std.crypto.secureZero(u8, encoded_enc);
        std.testing.allocator.free(encoded_enc);
    }
    try std.testing.expectEqualStrings(enc_msg, encoded_enc);

    // Canonical JSON integer upper bound (2^53 - 1) is accepted.
    var max_int_doc = try me.parseFromSlice(
        std.testing.allocator,
        "{\"msgtype\":\"m.file\",\"body\":\"big.bin\",\"url\":\"mxc://example.org/big\",\"info\":{\"size\":9007199254740991}}",
    );
    defer max_int_doc.deinit(std.testing.allocator);
    try std.testing.expectEqual(me.max_safe_int, max_int_doc.info.?.size.?);

    // parseFromValue also accepts std.json.Value `.integer` tokens from default std.json parsing.
    const int_doc = try std.json.parseFromSlice(
        std.json.Value,
        std.testing.allocator,
        "{\"msgtype\":\"m.file\",\"body\":\"doc.bin\",\"url\":\"mxc://example.org/doc2\",\"info\":{\"size\":42}}",
        .{},
    );
    defer int_doc.deinit();
    var parsed_int = try me.parseFromValue(std.testing.allocator, int_doc.value);
    defer parsed_int.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u64, 42), parsed_int.info.?.size.?);
}

test "MediaContent rejects conflicting sources, plaintext thumbnails on encrypted media, and invalid info numbers" {
    const enc_file_json = "{\"v\":\"v2\",\"url\":\"mxc://example.org/enc1\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"aWF6-32KGYaC3A_FEUCk1Bt0JA37zP0wrStgmdCaW-0\",\"ext\":true},\"iv\":\"w+sE15fzSc0AAAAAAAAAAA\",\"hashes\":{\"sha256\":\"fdSLu/YkRx3Wyh3KQabP3rd6+SFiKg5lsJZQHtkSAYA\"}}";

    const invalid = [_][]const u8{
        // both url and file
        "{\"msgtype\":\"m.file\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"file\":" ++ enc_file_json ++ "}",
        // neither url nor file
        "{\"msgtype\":\"m.file\",\"body\":\"a\"}",
        // wrong msgtype
        "{\"msgtype\":\"m.text\",\"body\":\"a\",\"url\":\"mxc://example.org/a\"}",
        // both thumbnail_url and thumbnail_file
        "{\"msgtype\":\"m.image\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"thumbnail_url\":\"mxc://example.org/t\",\"thumbnail_file\":" ++ enc_file_json ++ "}}",
        // encrypted parent with plain thumbnail_url
        "{\"msgtype\":\"m.image\",\"body\":\"a\",\"file\":" ++ enc_file_json ++ ",\"info\":{\"thumbnail_url\":\"mxc://example.org/t\"}}",
        // negative size
        "{\"msgtype\":\"m.file\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"size\":-1}}",
        // float size
        "{\"msgtype\":\"m.file\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"size\":1.5}}",
        // exponent size
        "{\"msgtype\":\"m.file\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"size\":1e3}}",
        // string size
        "{\"msgtype\":\"m.file\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"size\":\"42\"}}",
        // null filename
        "{\"msgtype\":\"m.file\",\"body\":\"a\",\"filename\":null,\"url\":\"mxc://example.org/a\"}",
        // null info
        "{\"msgtype\":\"m.file\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":null}",
        // integer exceeding Matrix canonical JSON range (2^53 - 1)
        "{\"msgtype\":\"m.file\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"size\":9007199254740992}}",
    };
    for (invalid) |input| {
        try std.testing.expectError(error.InvalidMediaEvent, me.parseFromSlice(std.testing.allocator, input));
    }

    // Inapplicable info fields on incoming remote events are treated as unknown
    // extensions: ignored during parsing (even with non-matching types) and
    // omitted on re-encode.
    const ignored_ext_cases = [_][]const u8{
        "{\"msgtype\":\"m.file\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"w\":10,\"h\":1.5}}",
        "{\"msgtype\":\"m.file\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"duration\":1000}}",
        "{\"msgtype\":\"m.file\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"is_animated\":true}}",
        "{\"msgtype\":\"m.audio\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"w\":null,\"h\":10}}",
        "{\"msgtype\":\"m.audio\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"thumbnail_url\":\"mxc://example.org/t\",\"thumbnail_info\":{\"size\":10}}}",
        "{\"msgtype\":\"m.image\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"duration\":1000}}",
        "{\"msgtype\":\"m.video\",\"body\":\"a\",\"url\":\"mxc://example.org/a\",\"info\":{\"is_animated\":true}}",
    };
    for (ignored_ext_cases) |input| {
        var parsed = try me.parseFromSlice(std.testing.allocator, input);
        defer parsed.deinit(std.testing.allocator);
        const info = parsed.info.?;
        if (parsed.msgtype == .file) {
            try std.testing.expect(info.w == null and info.h == null and info.duration == null and info.is_animated == null);
        } else if (parsed.msgtype == .audio) {
            try std.testing.expect(info.w == null and info.h == null and info.thumbnail_source == null and info.thumbnail_info == null);
        } else if (parsed.msgtype == .image) {
            try std.testing.expect(info.duration == null);
        } else if (parsed.msgtype == .video) {
            try std.testing.expect(info.is_animated == null);
        }
        const reencoded = try me.toJsonAlloc(std.testing.allocator, parsed);
        defer std.testing.allocator.free(reencoded);
        try std.testing.expect(std.mem.find(u8, reencoded, "\"info\":{}") != null);
    }

    // Hand-built MediaContent with msgtype-incompatible info fields is still
    // rejected by validate(), toJsonAlloc(), and jsonStringify().
    var sink: std.Io.Writer.Discarding = .init(&.{});
    const ok_uri = try matrix.MxcUri.parse("mxc://example.org/ok");
    const bad_emit_cases = [_]me.MediaContent{
        .{ .msgtype = .file, .body = "a", .source = .{ .plain = ok_uri }, .info = .{ .w = 10 } },
        .{ .msgtype = .file, .body = "a", .source = .{ .plain = ok_uri }, .info = .{ .duration = 1000 } },
        .{ .msgtype = .file, .body = "a", .source = .{ .plain = ok_uri }, .info = .{ .is_animated = true } },
        .{ .msgtype = .audio, .body = "a", .source = .{ .plain = ok_uri }, .info = .{ .w = 10 } },
        .{ .msgtype = .audio, .body = "a", .source = .{ .plain = ok_uri }, .info = .{ .h = 10 } },
        .{ .msgtype = .audio, .body = "a", .source = .{ .plain = ok_uri }, .info = .{ .thumbnail_source = .{ .plain = ok_uri } } },
        .{ .msgtype = .audio, .body = "a", .source = .{ .plain = ok_uri }, .info = .{ .thumbnail_info = .{ .size = 10 } } },
        .{ .msgtype = .image, .body = "a", .source = .{ .plain = ok_uri }, .info = .{ .duration = 1000 } },
        .{ .msgtype = .video, .body = "a", .source = .{ .plain = ok_uri }, .info = .{ .is_animated = true } },
    };
    for (bad_emit_cases) |bad| {
        try std.testing.expectError(error.InvalidMediaEvent, bad.validate());
        try std.testing.expectError(error.InvalidMediaEvent, me.toJsonAlloc(std.testing.allocator, bad));
        try std.testing.expectError(error.WriteFailed, std.json.Stringify.value(bad, .{}, &sink.writer));
    }

    // toJsonAlloc and direct std.json.Stringify both enforce validate().
    var enc_file = try em.EncryptedFile.parseFromSlice(std.testing.allocator, enc_file_json);
    defer enc_file.deinit(std.testing.allocator);
    const unsafe: me.MediaContent = .{
        .msgtype = .image,
        .body = "secret.png",
        .source = .{ .encrypted = enc_file },
        .info = .{
            .thumbnail_source = .{ .plain = try matrix.MxcUri.parse("mxc://example.org/plain_thumb") },
        },
    };
    try std.testing.expectError(error.InvalidMediaEvent, me.toJsonAlloc(std.testing.allocator, unsafe));
    try std.testing.expectError(error.WriteFailed, std.json.Stringify.value(unsafe, .{}, &sink.writer));

    const bad_utf8: me.MediaContent = .{
        .msgtype = .file,
        .body = "\xff\xfe",
        .source = .{ .plain = try matrix.MxcUri.parse("mxc://example.org/ok") },
    };
    try std.testing.expectError(error.InvalidMediaEvent, bad_utf8.validate());
    try std.testing.expectError(error.InvalidMediaEvent, me.toJsonAlloc(std.testing.allocator, bad_utf8));
    try std.testing.expectError(error.WriteFailed, std.json.Stringify.value(bad_utf8, .{}, &sink.writer));

    const bad_range: me.MediaContent = .{
        .msgtype = .audio,
        .body = "clip.ogg",
        .source = .{ .plain = try matrix.MxcUri.parse("mxc://example.org/ok") },
        .info = .{ .duration = me.max_safe_int + 1 },
    };
    try std.testing.expectError(error.InvalidMediaEvent, me.toJsonAlloc(std.testing.allocator, bad_range));
    try std.testing.expectError(error.WriteFailed, std.json.Stringify.value(bad_range, .{}, &sink.writer));
}

test "encrypted media and media events clean up after every allocation failure" {
    const enc_file_json = "{\"v\":\"v2\",\"url\":\"mxc://example.org/enc1\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"aWF6-32KGYaC3A_FEUCk1Bt0JA37zP0wrStgmdCaW-0\",\"ext\":true},\"iv\":\"w+sE15fzSc0AAAAAAAAAAA\",\"hashes\":{\"sha256\":\"fdSLu/YkRx3Wyh3KQabP3rd6+SFiKg5lsJZQHtkSAYA\"}}";
    const enc_msg = "{\"msgtype\":\"m.image\",\"body\":\"secret.png\",\"filename\":\"s.png\",\"file\":" ++ enc_file_json ++ ",\"info\":{\"mimetype\":\"image/png\",\"size\":1024,\"thumbnail_file\":" ++ enc_file_json ++ ",\"thumbnail_info\":{\"mimetype\":\"image/jpeg\",\"size\":200,\"w\":100,\"h\":100}}}";

    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator, msg: []const u8) !void {
            var parsed = try me.parseFromSlice(allocator, msg);
            defer parsed.deinit(allocator);
            const encoded = try me.toJsonAlloc(allocator, parsed);
            defer {
                std.crypto.secureZero(u8, encoded);
                allocator.free(encoded);
            }

            var enc = try em.encryptAlloc(allocator, std.testing.io, "hello world");
            defer enc.deinit(allocator);
            const dec = try em.decryptAlloc(allocator, enc.material, enc.ciphertext);
            defer allocator.free(dec);
        }
    }.run, .{enc_msg});
}
