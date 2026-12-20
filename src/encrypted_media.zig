//! Matrix v1.19 Encrypted Attachments v2 (`EncryptedFile`) JSON codec and
//! streaming AES-256-CTR + SHA-256 encryption and decryption.
//!
//! Counter semantics follow the Matrix spec and WebCrypto `AesCtrParams` with
//! `length: 64`: `iv[0..8]` is a fixed random prefix and `iv[8..16]` is a
//! 64-bit big-endian block counter that wraps modulo 2^64 without carrying
//! into `iv[0..8]`.
const std = @import("std");
const MxcUri = @import("MxcUri.zig");
const json = @import("json.zig");
const secret = @import("secret.zig");

const Aes256 = std.crypto.core.aes.Aes256;
const Aes256EncCtx = std.crypto.core.aes.AesEncryptCtx(Aes256);
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const version = "v2";
pub const key_length: usize = 32;
pub const iv_length: usize = 16;
pub const nonce_prefix_length: usize = 8;
pub const sha256_length: usize = Sha256.digest_length;
pub const block_length: usize = 16;
pub const stream_buffer_size: usize = 16 * 1024;

pub const key_b64_unpadded_len = std.base64.url_safe_no_pad.Encoder.calcSize(key_length);
pub const iv_b64_unpadded_len = std.base64.standard_no_pad.Encoder.calcSize(iv_length);
pub const sha256_b64_unpadded_len = std.base64.standard_no_pad.Encoder.calcSize(sha256_length);

pub const ParseError = error{InvalidEncryptedFile} || std.mem.Allocator.Error;
pub const ParseSliceError = ParseError || json.Error;
pub const EncodeError = error{InvalidEncryptedFile} || std.mem.Allocator.Error;
pub const VerifyError = error{ ReadFailed, HashMismatch };
pub const DecryptStreamError = error{ ReadFailed, WriteFailed, HashMismatch };
pub const DecryptAllocError = error{HashMismatch} || std.mem.Allocator.Error;
pub const EncryptStreamError = error{ ReadFailed, WriteFailed } || std.Io.RandomSecureError;
pub const EncryptAllocError = std.mem.Allocator.Error || std.Io.RandomSecureError;

/// Stateful streaming AES-256-CTR cipher with Matrix's 64-bit counter semantics.
///
/// Supports arbitrary chunk sizes and in-place transformation (`dst.ptr == src.ptr`).
/// Call `deinit` to wipe round keys, nonce prefix and buffered keystream bytes.
pub const Aes256Ctr = struct {
    ctx: Aes256EncCtx,
    nonce_prefix: [nonce_prefix_length]u8,
    counter: u64,
    keystream: [block_length]u8,
    keystream_pos: usize,

    pub fn init(key: [key_length]u8, iv: [iv_length]u8) Aes256Ctr {
        return .{
            .ctx = Aes256.initEnc(key),
            .nonce_prefix = iv[0..nonce_prefix_length].*,
            .counter = std.mem.readInt(u64, iv[nonce_prefix_length..iv_length], .big),
            .keystream = @splat(0),
            .keystream_pos = block_length,
        };
    }

    pub fn deinit(self: *Aes256Ctr) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&self.ctx));
        std.crypto.secureZero(u8, &self.keystream);
        std.crypto.secureZero(u8, &self.nonce_prefix);
        self.counter = 0;
        self.keystream_pos = block_length;
    }

    /// Redacts cipher state and round keys. `{any}` bypasses this.
    pub fn format(_: Aes256Ctr, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll("Aes256Ctr([REDACTED])");
    }

    pub fn applyKeystream(self: *Aes256Ctr, dst: []u8, src: []const u8) void {
        std.debug.assert(dst.len == src.len);
        var i: usize = 0;

        if (self.keystream_pos < block_length) {
            const avail = block_length - self.keystream_pos;
            const take = @min(avail, src.len);
            for (dst[0..take], src[0..take], self.keystream[self.keystream_pos..][0..take]) |*d, s, k| {
                d.* = s ^ k;
            }
            self.keystream_pos += take;
            i += take;
        }

        if (i + block_length <= src.len) {
            var ctr_block: [block_length]u8 = undefined;
            var block: [block_length]u8 = undefined;
            ctr_block[0..nonce_prefix_length].* = self.nonce_prefix;
            while (i + block_length <= src.len) : (i += block_length) {
                std.mem.writeInt(u64, ctr_block[nonce_prefix_length..iv_length], self.counter, .big);
                self.counter +%= 1;
                self.ctx.encrypt(&block, &ctr_block);
                for (dst[i..][0..block_length], src[i..][0..block_length], block) |*d, s, k| {
                    d.* = s ^ k;
                }
            }
            std.crypto.secureZero(u8, &block);
            std.crypto.secureZero(u8, &ctr_block);
        }

        if (i < src.len) {
            var ctr_block: [block_length]u8 = undefined;
            ctr_block[0..nonce_prefix_length].* = self.nonce_prefix;
            std.mem.writeInt(u64, ctr_block[nonce_prefix_length..iv_length], self.counter, .big);
            self.counter +%= 1;
            self.ctx.encrypt(&self.keystream, &ctr_block);
            std.crypto.secureZero(u8, &ctr_block);

            const rem = src.len - i;
            for (dst[i..][0..rem], src[i..][0..rem], self.keystream[0..rem]) |*d, s, k| {
                d.* = s ^ k;
            }
            self.keystream_pos = rem;
        }
    }
};

/// Cryptographic material for an encrypted attachment.
///
/// Contains secret key bytes; call `deinit` when done. Formatting redacts `key`.
pub const Material = struct {
    key: [key_length]u8,
    iv: [iv_length]u8,
    sha256: [sha256_length]u8,
    ciphertext_bytes: ?u64 = null,

    pub fn deinit(self: *Material) void {
        std.crypto.secureZero(u8, &self.key);
        std.crypto.secureZero(u8, &self.iv);
        std.crypto.secureZero(u8, &self.sha256);
        self.ciphertext_bytes = null;
    }

    /// Creates an owned `EncryptedFile` metadata object pointing at `mxc_url`.
    pub fn toEncryptedFile(self: Material, allocator: std.mem.Allocator, mxc_url: MxcUri) std.mem.Allocator.Error!EncryptedFile {
        return .{
            .url = try allocator.dupe(u8, mxc_url.bytes),
            .key = self.key,
            .iv = self.iv,
            .sha256 = self.sha256,
        };
    }

    /// Redacts the secret key. `{any}` bypasses this and prints key bytes.
    pub fn format(self: Material, w: *std.Io.Writer) std.Io.Writer.Error!void {
        if (self.ciphertext_bytes) |n| {
            try w.print("Material(key=[REDACTED], ciphertext_bytes={d})", .{n});
        } else {
            try w.writeAll("Material(key=[REDACTED], ciphertext_bytes=unknown)");
        }
    }
};

/// Owned Matrix v1.19 `EncryptedFile` (version `"v2"`).
///
/// Contains secret key bytes; call `deinit` when done. Formatting redacts `key`.
pub const EncryptedFile = struct {
    url: []u8,
    key: [key_length]u8,
    iv: [iv_length]u8,
    sha256: [sha256_length]u8,

    pub fn deinit(self: *EncryptedFile, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, &self.key);
        std.crypto.secureZero(u8, &self.iv);
        std.crypto.secureZero(u8, &self.sha256);
        allocator.free(self.url);
    }

    pub fn clone(self: EncryptedFile, allocator: std.mem.Allocator) std.mem.Allocator.Error!EncryptedFile {
        return .{
            .url = try allocator.dupe(u8, self.url),
            .key = self.key,
            .iv = self.iv,
            .sha256 = self.sha256,
        };
    }

    /// Borrows `self.url` as a validated `MxcUri`.
    pub fn mxcUri(self: EncryptedFile) MxcUri.ParseError!MxcUri {
        return MxcUri.parse(self.url);
    }

    /// Copies the cryptographic parameters into a `Material` value.
    pub fn toMaterial(self: EncryptedFile) Material {
        return .{
            .key = self.key,
            .iv = self.iv,
            .sha256 = self.sha256,
            .ciphertext_bytes = null,
        };
    }

    /// Redacts the secret key. `{any}` bypasses this and prints key bytes.
    pub fn format(self: EncryptedFile, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("EncryptedFile(v={s}, url={s}, key=[REDACTED])", .{ version, self.url });
    }

    pub fn jsonStringify(self: EncryptedFile, writer: *std.json.Stringify) std.json.Stringify.Error!void {
        const uri = self.mxcUri() catch return error.WriteFailed;

        var k_buf: [key_b64_unpadded_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &k_buf);
        const k_b64 = std.base64.url_safe_no_pad.Encoder.encode(&k_buf, &self.key);

        var iv_buf: [iv_b64_unpadded_len]u8 = undefined;
        const iv_b64 = std.base64.standard_no_pad.Encoder.encode(&iv_buf, &self.iv);

        var sha_buf: [sha256_b64_unpadded_len]u8 = undefined;
        const sha_b64 = std.base64.standard_no_pad.Encoder.encode(&sha_buf, &self.sha256);

        try writer.beginObject();
        try writer.objectField("v");
        try writer.write(version);
        try writer.objectField("url");
        try writer.write(uri.bytes);
        try writer.objectField("key");
        try writer.beginObject();
        try writer.objectField("kty");
        try writer.write("oct");
        try writer.objectField("key_ops");
        try writer.beginArray();
        try writer.write("encrypt");
        try writer.write("decrypt");
        try writer.endArray();
        try writer.objectField("alg");
        try writer.write("A256CTR");
        try writer.objectField("k");
        try writer.write(k_b64);
        try writer.objectField("ext");
        try writer.write(true);
        try writer.endObject();
        try writer.objectField("iv");
        try writer.write(iv_b64);
        try writer.objectField("hashes");
        try writer.beginObject();
        try writer.objectField("sha256");
        try writer.write(sha_b64);
        try writer.endObject();
        try writer.endObject();
    }

    pub fn parseFromValue(allocator: std.mem.Allocator, value: std.json.Value) ParseError!EncryptedFile {
        if (value != .object) return error.InvalidEncryptedFile;
        const obj = value.object;

        const v_str = expectString(obj, "v") orelse return error.InvalidEncryptedFile;
        if (!std.mem.eql(u8, v_str, version)) return error.InvalidEncryptedFile;

        const url_str = expectString(obj, "url") orelse return error.InvalidEncryptedFile;
        _ = MxcUri.parse(url_str) catch return error.InvalidEncryptedFile;

        const key_val = obj.get("key") orelse return error.InvalidEncryptedFile;
        if (key_val != .object) return error.InvalidEncryptedFile;
        const key_obj = key_val.object;

        const kty = expectString(key_obj, "kty") orelse return error.InvalidEncryptedFile;
        if (!std.mem.eql(u8, kty, "oct")) return error.InvalidEncryptedFile;

        const alg = expectString(key_obj, "alg") orelse return error.InvalidEncryptedFile;
        if (!std.mem.eql(u8, alg, "A256CTR")) return error.InvalidEncryptedFile;

        const ext_val = key_obj.get("ext") orelse return error.InvalidEncryptedFile;
        if (ext_val != .bool or !ext_val.bool) return error.InvalidEncryptedFile;

        const ops_val = key_obj.get("key_ops") orelse return error.InvalidEncryptedFile;
        if (ops_val != .array) return error.InvalidEncryptedFile;
        var has_encrypt = false;
        var has_decrypt = false;
        for (ops_val.array.items) |item| {
            if (item != .string) return error.InvalidEncryptedFile;
            if (std.mem.eql(u8, item.string, "encrypt")) {
                has_encrypt = true;
            } else if (std.mem.eql(u8, item.string, "decrypt")) {
                has_decrypt = true;
            }
        }
        if (!has_encrypt or !has_decrypt) return error.InvalidEncryptedFile;

        const k_str = expectString(key_obj, "k") orelse return error.InvalidEncryptedFile;
        var key = decodeFixedBase64(
            key_length,
            std.base64.url_safe_no_pad,
            std.base64.url_safe,
            k_str,
        ) catch return error.InvalidEncryptedFile;
        defer std.crypto.secureZero(u8, &key);

        const iv_str = expectString(obj, "iv") orelse return error.InvalidEncryptedFile;
        const iv = decodeFixedBase64(
            iv_length,
            std.base64.standard_no_pad,
            std.base64.standard,
            iv_str,
        ) catch return error.InvalidEncryptedFile;

        const hashes_val = obj.get("hashes") orelse return error.InvalidEncryptedFile;
        if (hashes_val != .object) return error.InvalidEncryptedFile;
        const sha_str = expectString(hashes_val.object, "sha256") orelse return error.InvalidEncryptedFile;
        const sha256 = decodeFixedBase64(
            sha256_length,
            std.base64.standard_no_pad,
            std.base64.standard,
            sha_str,
        ) catch return error.InvalidEncryptedFile;

        const url_copy = try allocator.dupe(u8, url_str);
        return .{
            .url = url_copy,
            .key = key,
            .iv = iv,
            .sha256 = sha256,
        };
    }

    /// Parses JSON using a zeroing allocator so temporary copies of `k` are wiped on cleanup.
    pub fn parseFromSlice(allocator: std.mem.Allocator, input: []const u8) ParseSliceError!EncryptedFile {
        var zeroing: secret.ZeroingAllocator = .{ .child = allocator };
        const doc = try json.parse(std.json.Value, zeroing.allocator(), input);
        defer doc.deinit();
        return parseFromValue(allocator, doc.value);
    }

    /// Serializes `self` using a zeroing allocator so intermediate growth buffers
    /// containing base64 `k` are wiped before freeing.
    ///
    /// The returned slice contains the plaintext base64 key `k`; callers MUST
    /// wipe it (e.g. with `std.crypto.secureZero`) before freeing it.
    pub fn toJsonAlloc(self: EncryptedFile, allocator: std.mem.Allocator) EncodeError![]u8 {
        _ = self.mxcUri() catch return error.InvalidEncryptedFile;
        var zeroing: secret.ZeroingAllocator = .{ .child = allocator };
        return std.json.Stringify.valueAlloc(zeroing.allocator(), self, .{});
    }
};

/// Pull-based encrypting reader wrapping a plaintext `*std.Io.Reader`.
///
/// Ciphertext length equals plaintext length, allowing direct streaming into an
/// HTTP request body without buffering the entire file. Call `finish` at EOF to
/// retrieve the `Material` (including the ciphertext SHA-256 digest), then
/// call `deinit` to wipe internal key material.
pub const EncryptingReader = struct {
    source: *std.Io.Reader,
    cipher: Aes256Ctr,
    hasher: Sha256,
    key: [key_length]u8,
    iv: [iv_length]u8,
    bytes_encrypted: u64,
    failed: bool = false,
    interface: std.Io.Reader,

    pub fn init(io: std.Io, source: *std.Io.Reader, buffer: []u8) std.Io.RandomSecureError!EncryptingReader {
        var key: [key_length]u8 = undefined;
        var iv: [iv_length]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &key);
        try io.randomSecure(&key);
        try io.randomSecure(iv[0..nonce_prefix_length]);
        return initWithKeyAndIv(source, buffer, key, iv);
    }

    fn initWithKeyAndIv(source: *std.Io.Reader, buffer: []u8, key: [key_length]u8, iv: [iv_length]u8) EncryptingReader {
        return .{
            .source = source,
            .cipher = Aes256Ctr.init(key, iv),
            .hasher = Sha256.init(.{}),
            .key = key,
            .iv = iv,
            .bytes_encrypted = 0,
            .failed = false,
            .interface = .{
                .vtable = &.{
                    .stream = stream,
                },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    pub fn deinit(self: *EncryptingReader) void {
        std.crypto.secureZero(u8, &self.key);
        std.crypto.secureZero(u8, &self.iv);
        std.crypto.secureZero(u8, std.mem.asBytes(&self.hasher));
        self.cipher.deinit();
        self.bytes_encrypted = 0;
        self.failed = true;
    }

    /// Redacts key and cipher state. `{any}` bypasses this.
    pub fn format(self: EncryptingReader, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("EncryptingReader(key=[REDACTED], bytes_encrypted={d})", .{self.bytes_encrypted});
    }

    /// Returns the encryption `Material` for the completed stream.
    ///
    /// Fails with `error.LengthMismatch` if a prior read/write failed, if
    /// `deinit()` has already run, if encrypted bytes remain buffered and
    /// unconsumed in `interface.buffer`, or if `bytes_encrypted != expected_bytes`.
    /// Does not probe past `expected_bytes` for EOF so fixed-length callers
    /// (such as `HttpClient.postStream`) can stop cleanly; success proves that
    /// exactly `expected_bytes` were consumed and hashed, not that the underlying
    /// source reached EOF.
    pub fn finish(self: *EncryptingReader, expected_bytes: u64) error{LengthMismatch}!Material {
        if (self.failed or self.interface.seek != self.interface.end or self.bytes_encrypted != expected_bytes) {
            return error.LengthMismatch;
        }
        var hasher_copy = self.hasher;
        var digest: [sha256_length]u8 = undefined;
        hasher_copy.final(&digest);
        return .{
            .key = self.key,
            .iv = self.iv,
            .sha256 = digest,
            .ciphertext_bytes = self.bytes_encrypted,
        };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *EncryptingReader = @alignCast(@fieldParentPtr("interface", r));
        if (self.failed) return error.ReadFailed;
        const max_len = limit.min(.limited(stream_buffer_size)).toInt() orelse stream_buffer_size;
        if (max_len == 0) return 0;

        var scratch: [stream_buffer_size]u8 = undefined;
        const n = self.source.readSliceShort(scratch[0..max_len]) catch |err| {
            std.crypto.secureZero(u8, scratch[0..max_len]);
            self.failed = true;
            return err;
        };
        if (n == 0) return error.EndOfStream;

        self.cipher.applyKeystream(scratch[0..n], scratch[0..n]);
        w.writeAll(scratch[0..n]) catch |err| {
            self.failed = true;
            return err;
        };
        self.hasher.update(scratch[0..n]);
        self.bytes_encrypted += n;
        return n;
    }
};

/// Encrypts `reader` to `writer` with a fresh CSPRNG 256-bit key and 64-bit IV prefix.
///
/// Streams in a bounded stack buffer and returns the `Material` containing the
/// generated key, IV, ciphertext SHA-256 digest and ciphertext byte count.
/// Callers MUST flush `writer` before publishing or consuming the output.
pub fn encryptStream(io: std.Io, reader: *std.Io.Reader, writer: *std.Io.Writer) EncryptStreamError!Material {
    var key: [key_length]u8 = undefined;
    var iv: [iv_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key);
    try io.randomSecure(&key);
    try io.randomSecure(iv[0..nonce_prefix_length]);
    return encryptStreamWithKeyAndIv(reader, writer, key, iv);
}

fn encryptStreamWithKeyAndIv(
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    key: [key_length]u8,
    iv: [iv_length]u8,
) EncryptStreamError!Material {
    var cipher = Aes256Ctr.init(key, iv);
    defer cipher.deinit();
    var hasher = Sha256.init(.{});
    var buf: [stream_buffer_size]u8 = undefined;
    var total: u64 = 0;

    while (true) {
        const n = reader.readSliceShort(&buf) catch |err| {
            std.crypto.secureZero(u8, &buf);
            return err;
        };
        if (n == 0) break;
        cipher.applyKeystream(buf[0..n], buf[0..n]);
        hasher.update(buf[0..n]);
        try writer.writeAll(buf[0..n]);
        total += n;
    }

    var digest: [sha256_length]u8 = undefined;
    hasher.final(&digest);
    return .{
        .key = key,
        .iv = iv,
        .sha256 = digest,
        .ciphertext_bytes = total,
    };
}

/// Streams ciphertext from `reader`, decrypts into `writer` and verifies the
/// ciphertext SHA-256 digest at EOF in constant time.
///
/// Because AES-256-CTR is unauthenticated until EOF verification completes,
/// callers MUST write to a discardable staging sink, flush `writer` before
/// consuming the output, and delete or discard it if `error.HashMismatch` (or
/// any other error) is returned.
pub fn decryptStream(
    material: Material,
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
) DecryptStreamError!u64 {
    var cipher = Aes256Ctr.init(material.key, material.iv);
    defer cipher.deinit();
    var hasher = Sha256.init(.{});
    var buf: [stream_buffer_size]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    var total: u64 = 0;

    while (true) {
        const n = try reader.readSliceShort(&buf);
        if (n == 0) break;
        hasher.update(buf[0..n]);
        cipher.applyKeystream(buf[0..n], buf[0..n]);
        try writer.writeAll(buf[0..n]);
        total += n;
    }

    var digest: [sha256_length]u8 = undefined;
    hasher.final(&digest);
    if (!std.crypto.timing_safe.eql([sha256_length]u8, digest, material.sha256)) {
        return error.HashMismatch;
    }
    return total;
}

/// Streams ciphertext from `reader` and verifies its SHA-256 digest in constant time.
pub fn verifyCiphertextSha256(reader: *std.Io.Reader, expected: [sha256_length]u8) VerifyError!u64 {
    var hasher = Sha256.init(.{});
    var buf: [stream_buffer_size]u8 = undefined;
    var total: u64 = 0;

    while (true) {
        const n = try reader.readSliceShort(&buf);
        if (n == 0) break;
        hasher.update(buf[0..n]);
        total += n;
    }

    var digest: [sha256_length]u8 = undefined;
    hasher.final(&digest);
    if (!std.crypto.timing_safe.eql([sha256_length]u8, digest, expected)) {
        return error.HashMismatch;
    }
    return total;
}

pub const EncryptAllocResult = struct {
    ciphertext: []u8,
    material: Material,

    pub fn deinit(self: *EncryptAllocResult, allocator: std.mem.Allocator) void {
        allocator.free(self.ciphertext);
        self.material.deinit();
    }

    /// Redacts the secret key inside `material`. `{any}` bypasses this.
    pub fn format(self: EncryptAllocResult, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("EncryptAllocResult(ciphertext_len={d}, key=[REDACTED])", .{self.ciphertext.len});
    }
};

/// Encrypts `plaintext` into a newly allocated ciphertext slice with a fresh CSPRNG key and IV prefix.
pub fn encryptAlloc(allocator: std.mem.Allocator, io: std.Io, plaintext: []const u8) EncryptAllocError!EncryptAllocResult {
    var key: [key_length]u8 = undefined;
    var iv: [iv_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key);
    try io.randomSecure(&key);
    try io.randomSecure(iv[0..nonce_prefix_length]);

    const ciphertext = try allocator.alloc(u8, plaintext.len);
    var cipher = Aes256Ctr.init(key, iv);
    defer cipher.deinit();
    cipher.applyKeystream(ciphertext, plaintext);

    var digest: [sha256_length]u8 = undefined;
    Sha256.hash(ciphertext, &digest, .{});

    return .{
        .ciphertext = ciphertext,
        .material = .{
            .key = key,
            .iv = iv,
            .sha256 = digest,
            .ciphertext_bytes = ciphertext.len,
        },
    };
}

/// Verifies `ciphertext`'s SHA-256 digest before allocating or returning plaintext.
pub fn decryptAlloc(allocator: std.mem.Allocator, material: Material, ciphertext: []const u8) DecryptAllocError![]u8 {
    var digest: [sha256_length]u8 = undefined;
    Sha256.hash(ciphertext, &digest, .{});
    if (!std.crypto.timing_safe.eql([sha256_length]u8, digest, material.sha256)) {
        return error.HashMismatch;
    }

    const plaintext = try allocator.alloc(u8, ciphertext.len);
    var cipher = Aes256Ctr.init(material.key, material.iv);
    defer cipher.deinit();
    cipher.applyKeystream(plaintext, ciphertext);
    return plaintext;
}

fn expectString(obj: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const val = obj.get(name) orelse return null;
    if (val != .string) return null;
    return val.string;
}

fn decodeFixedBase64(
    comptime N: usize,
    comptime no_pad: std.base64.Codecs,
    comptime padded: std.base64.Codecs,
    input: []const u8,
) error{InvalidBase64}![N]u8 {
    const unpadded_len = no_pad.Encoder.calcSize(N);
    const padded_len = padded.Encoder.calcSize(N);
    var out: [N]u8 = undefined;
    errdefer std.crypto.secureZero(u8, &out);
    if (input.len == unpadded_len) {
        no_pad.Decoder.decode(&out, input) catch return error.InvalidBase64;
        return out;
    }
    if (input.len == padded_len) {
        const decoded_len = padded.Decoder.calcSizeForSlice(input) catch return error.InvalidBase64;
        if (decoded_len != N) return error.InvalidBase64;
        padded.Decoder.decode(&out, input) catch return error.InvalidBase64;
        return out;
    }
    return error.InvalidBase64;
}

test "deterministic encryptStreamWithKeyAndIv matches NIST SP 800-38A F.5.5" {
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

    var src = std.Io.Reader.fixed(&plaintext);
    var out: [plaintext.len]u8 = undefined;
    var dst = std.Io.Writer.fixed(&out);
    var mat = try encryptStreamWithKeyAndIv(&src, &dst, key, iv);
    defer mat.deinit();
    try std.testing.expectEqualSlices(u8, &expected_ct, &out);
    try std.testing.expectEqual(@as(?u64, plaintext.len), mat.ciphertext_bytes);

    var expected_sha: [sha256_length]u8 = undefined;
    Sha256.hash(&expected_ct, &expected_sha, .{});
    try std.testing.expectEqualSlices(u8, &expected_sha, &mat.sha256);
}

test "decodeFixedBase64 rejects non-canonical trailing bits and wrong padding" {
    // 16 bytes -> 22 unpadded chars, 24 padded chars.
    const valid_unpadded = "AAAAAAAAAAAAAAAAAAAAAA";
    const valid_padded = "AAAAAAAAAAAAAAAAAAAAAA==";
    const non_canonical_unpadded = "AAAAAAAAAAAAAAAAAAAAAB"; // trailing 4 bits non-zero
    const non_canonical_padded = "AAAAAAAAAAAAAAAAAAAAAB==";
    const unpadded_length_with_pad = "AAAAAAAAAAAAAAAAAAAAA=";
    const padded_length_no_pad = "AAAAAAAAAAAAAAAAAAAAAAAA";
    const mid_pad = "AA==AAAAAAAAAAAAAAAAAA==";

    const a = try decodeFixedBase64(16, std.base64.standard_no_pad, std.base64.standard, valid_unpadded);
    const b = try decodeFixedBase64(16, std.base64.standard_no_pad, std.base64.standard, valid_padded);
    try std.testing.expectEqualSlices(u8, &a, &b);
    try std.testing.expectError(error.InvalidBase64, decodeFixedBase64(16, std.base64.standard_no_pad, std.base64.standard, non_canonical_unpadded));
    try std.testing.expectError(error.InvalidBase64, decodeFixedBase64(16, std.base64.standard_no_pad, std.base64.standard, non_canonical_padded));
    try std.testing.expectError(error.InvalidBase64, decodeFixedBase64(16, std.base64.standard_no_pad, std.base64.standard, unpadded_length_with_pad));
    try std.testing.expectError(error.InvalidBase64, decodeFixedBase64(16, std.base64.standard_no_pad, std.base64.standard, padded_length_no_pad));
    try std.testing.expectError(error.InvalidBase64, decodeFixedBase64(16, std.base64.standard_no_pad, std.base64.standard, mid_pad));

    // 32 bytes -> 43 unpadded chars, 44 padded chars.
    const k_padded_no_pad = @as([44]u8, @splat('A'));
    try std.testing.expectError(error.InvalidBase64, decodeFixedBase64(32, std.base64.url_safe_no_pad, std.base64.url_safe, &k_padded_no_pad));
    const k_non_canonical = @as([42]u8, @splat('A')) ++ "B";
    try std.testing.expectError(error.InvalidBase64, decodeFixedBase64(32, std.base64.url_safe_no_pad, std.base64.url_safe, k_non_canonical));
}

test "zeroing deinit clears key bytes on Material and EncryptedFile" {
    var mat: Material = .{
        .key = @splat(0x5a),
        .iv = @splat(0x33),
        .sha256 = @splat(0x77),
        .ciphertext_bytes = 42,
    };
    mat.deinit();
    try std.testing.expect(std.mem.allEqual(u8, &mat.key, 0));
    try std.testing.expect(std.mem.allEqual(u8, &mat.iv, 0));
    try std.testing.expect(std.mem.allEqual(u8, &mat.sha256, 0));
    try std.testing.expectEqual(@as(?u64, null), mat.ciphertext_bytes);

    var file = try mat.toEncryptedFile(std.testing.allocator, try MxcUri.parse("mxc://example.org/wipe"));
    file.key = @splat(0xab);
    file.deinit(std.testing.allocator);
    try std.testing.expect(std.mem.allEqual(u8, &file.key, 0));
    try std.testing.expect(std.mem.allEqual(u8, &file.iv, 0));
    try std.testing.expect(std.mem.allEqual(u8, &file.sha256, 0));

    var enc: EncryptingReader = undefined;
    var src = std.Io.Reader.fixed("hello");
    enc = EncryptingReader.initWithKeyAndIv(&src, &.{}, @splat(0x42), @splat(0x11));
    enc.deinit();
    try std.testing.expect(std.mem.allEqual(u8, &enc.key, 0));
    try std.testing.expect(std.mem.allEqual(u8, &enc.iv, 0));
    try std.testing.expect(std.mem.allEqual(u8, &enc.cipher.keystream, 0));
    try std.testing.expect(std.mem.allEqual(u8, &enc.cipher.nonce_prefix, 0));
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&enc.cipher.ctx), 0));
}
