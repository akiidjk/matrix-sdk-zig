//! Bounded local disk cache for Matrix media blobs with atomic staging,
//! SHA-256 integrity verification, and LRU eviction.
//!
//! Security contract: cached entries are stored **unencrypted** on disk,
//! protected on POSIX by `0700` directory permissions, `0600` file permissions,
//! exclusive staging creates, and symlink refusal (`O_NOFOLLOW`) on the cache
//! directory's final path component and on `<hex>.entry` files. Symlinks in
//! ancestor parent components of the cache path are still followed by the OS.
//! Callers MUST NOT store decrypted E2EE attachments in a plaintext cache
//! without an explicit application-level encryption-at-rest decision; for E2EE
//! rooms, the safe default is caching verified **ciphertext** under
//! `Key.encrypted_blob` (or placing the cache on an encrypted store/filesystem).
//!
//! Operational contract:
//! - Each cache directory MUST have only one open `MediaCache` instance at a
//!   time (no cross-instance or cross-process locking is performed).
//! - A `*MediaCache` MUST remain at a stable memory address while any
//!   `StagingWriter` created from it exists.
//! - In-flight staging bytes are NOT counted against `Config.max_bytes`: `N`
//!   concurrent `StagingWriter` instances can temporarily consume up to
//!   `N * Config.effectiveMaxEntryBytes()` of disk space.
//! - All operations are synchronous and perform blocking disk I/O; keep calls
//!   off UI threads. No background threads or callbacks are created.
//! - Each `MediaCache` instance serializes index mutations with a
//!   `std.Io.Mutex` that honors `std.Io.Cancelable`. The mutex is released
//!   before streaming payload bytes in `readToWriter` and `getAlloc`, and is
//!   not held while streaming into a `StagingWriter`.
const std = @import("std");
const builtin = @import("builtin");
const MxcUri = @import("MxcUri.zig");
const MediaCache = @This();

const Sha256 = std.crypto.hash.sha2.Sha256;
const digest_len: usize = Sha256.digest_length;
const hex_digest_len: usize = digest_len * 2;
const entry_suffix = ".entry";
const entry_name_len: usize = hex_digest_len + entry_suffix.len;
const tmp_prefix = ".tmp.";
const tmp_rand_bytes: usize = 16;
const tmp_name_len: usize = tmp_prefix.len + tmp_rand_bytes * 2;

const entry_magic = "MXMC";
const entry_version: u16 = 1;
const entry_flags: u16 = 0;
/// Fixed header layout (little-endian):
/// `[0..4]` magic `"MXMC"`, `[4..6]` version `u16`, `[6..8]` flags `u16`,
/// `[8..40]` payload SHA-256, `[40..72]` metadata/key-binding SHA-256,
/// `[72..80]` payload length `u64`, `[80..82]` content-type length `u16`.
const fixed_header_len: usize = 4 + 2 + 2 + digest_len + digest_len + 8 + 2;
const stream_buffer_size: usize = 16 * 1024;

// Windows files inherit their directory ACL and Zig 0.17.1 does not yet implement
// Dir.setPermissions on Windows.
const has_posix_modes = builtin.os.tag != .windows and @hasDecl(std.Io.File.Permissions, "fromMode");
const private_dir: std.Io.File.Permissions = if (has_posix_modes) .fromMode(0o700) else .default_dir;
const private_file: std.Io.File.Permissions = if (has_posix_modes) .fromMode(0o600) else .default_file;

pub const ThumbnailMethod = enum {
    crop,
    scale,
};

pub const ThumbnailKey = struct {
    uri: MxcUri,
    width: u32,
    height: u32,
    method: ThumbnailMethod,
    animated: bool = false,
};

pub const EncryptedBlobKey = struct {
    uri: MxcUri,
    sha256: [digest_len]u8,
};

/// Domain-separated cache key. All variants validate `MxcUri` syntax and
/// internal slice consistency before touching disk.
pub const Key = union(enum) {
    original: MxcUri,
    thumbnail: ThumbnailKey,
    encrypted_blob: EncryptedBlobKey,

    /// Derives the canonical, traversal-safe SHA-256 digest for this key.
    pub fn digest(self: Key) KeyError![digest_len]u8 {
        try validateKey(self);
        var hasher = Sha256.init(.{});
        switch (self) {
            .original => |uri| {
                hasher.update("mxmc:key:v1:original\x00");
                updateLenPrefixed(&hasher, uri.bytes);
            },
            .thumbnail => |t| {
                hasher.update("mxmc:key:v1:thumbnail\x00");
                updateLenPrefixed(&hasher, t.uri.bytes);
                var int_buf: [4]u8 = undefined;
                std.mem.writeInt(u32, &int_buf, t.width, .big);
                hasher.update(&int_buf);
                std.mem.writeInt(u32, &int_buf, t.height, .big);
                hasher.update(&int_buf);
                const meta = [2]u8{
                    switch (t.method) {
                        .crop => 0,
                        .scale => 1,
                    },
                    @intFromBool(t.animated),
                };
                hasher.update(&meta);
            },
            .encrypted_blob => |e| {
                hasher.update("mxmc:key:v1:encrypted_blob\x00");
                updateLenPrefixed(&hasher, e.uri.bytes);
                hasher.update(&e.sha256);
            },
        }
        var out: [digest_len]u8 = undefined;
        hasher.final(&out);
        return out;
    }

    fn expectedCiphertextSha256(self: Key) ?[digest_len]u8 {
        return switch (self) {
            .encrypted_blob => |e| e.sha256,
            else => null,
        };
    }
};

/// Bounds for cache capacity and metadata.
///
/// `max_bytes` and `max_entry_bytes` account for **payload** bytes (excluding
/// the fixed binary header and optional content-type bytes). Setting
/// `max_bytes == 0` permits only 0-byte payloads when `max_entries > 0`.
/// Setting `max_entries == 0` rejects all writes with `error.EntryTooLarge` and
/// evicts all existing entries on `open()`.
pub const Config = struct {
    max_bytes: u64 = 64 * 1024 * 1024,
    max_entries: usize = 4096,
    max_entry_bytes: u64 = 16 * 1024 * 1024,
    max_content_type_bytes: usize = 256,

    pub fn effectiveMaxEntryBytes(self: Config) u64 {
        return @min(self.max_entry_bytes, self.max_bytes);
    }
};

pub const Stats = struct {
    entry_count: usize,
    total_bytes: u64,
};

pub const EntryMeta = struct {
    size: u64,
    sha256: [digest_len]u8,
};

/// Metadata returned by `readToWriter`. When non-null, `content_type` is
/// allocated with the allocator passed to `readToWriter`; call `deinit` to
/// free it.
pub const ReadMeta = struct {
    size: u64,
    sha256: [digest_len]u8,
    content_type: ?[]u8 = null,

    pub fn deinit(self: *ReadMeta, allocator: std.mem.Allocator) void {
        if (self.content_type) |ct| allocator.free(ct);
        self.* = undefined;
    }
};

/// Owned verified cache entry returned by `getAlloc`. Call `deinit` with the
/// same allocator passed to `getAlloc`.
pub const CachedBlob = struct {
    bytes: []u8,
    sha256: [digest_len]u8,
    content_type: ?[]u8 = null,

    pub fn deinit(self: *CachedBlob, allocator: std.mem.Allocator) void {
        allocator.free(self.bytes);
        if (self.content_type) |ct| allocator.free(ct);
        self.* = undefined;
    }
};

pub const KeyError = error{InvalidKey};
pub const ContentTypeError = error{InvalidContentType};

pub const OpenError = error{
    InvalidConfig,
    InvalidPath,
} || std.Io.Dir.CreateDirError ||
    std.Io.Dir.OpenError ||
    std.Io.File.OpenError ||
    std.Io.Dir.StatError ||
    std.Io.Dir.SetPermissionsError ||
    std.Io.Dir.Iterator.Error ||
    std.Io.Dir.DeleteFileError ||
    std.mem.Allocator.Error;

pub const BeginWriteError = KeyError ||
    ContentTypeError ||
    error{EntryTooLarge} ||
    std.Io.File.OpenError ||
    std.Io.File.SetPermissionsError ||
    std.Io.File.WritePositionalError ||
    std.Io.RandomSecureError;

pub const WriteError = error{
    EntryTooLarge,
    AlreadyFinalized,
    WriteFailed,
} || std.Io.File.WritePositionalError;

pub const CommitError = WriteError ||
    error{
        HashMismatch,
        CacheCleared,
        InputOutput,
    } ||
    std.Io.File.ReadPositionalError ||
    std.Io.File.SyncError ||
    std.Io.Dir.RenameError ||
    std.mem.Allocator.Error;

pub const PutError = BeginWriteError || CommitError;

pub const ReadError = KeyError ||
    error{
        EntryTooLarge,
        IntegrityMismatch,
        WriteFailed,
    } ||
    std.Io.File.OpenError ||
    std.Io.File.StatError ||
    std.Io.File.ReadPositionalError ||
    std.Io.Dir.DeleteFileError ||
    std.mem.Allocator.Error;

pub const GetAllocError = KeyError ||
    error{
        EntryTooLarge,
        IntegrityMismatch,
    } ||
    std.Io.File.OpenError ||
    std.Io.File.StatError ||
    std.Io.File.ReadPositionalError ||
    std.Io.Dir.DeleteFileError ||
    std.mem.Allocator.Error;

pub const RemoveError = KeyError || std.Io.Dir.DeleteFileError;
pub const ClearError = std.Io.Dir.Iterator.Error || std.Io.Dir.DeleteFileError;

const Node = struct {
    key_digest: [digest_len]u8,
    size: u64,
    generation: u64,
    prev: ?*Node = null,
    next: ?*Node = null,
};

const DiscoveredEntry = struct {
    digest: [digest_len]u8,
    size: u64,
    mtime_ns: i96,
};

const Header = struct {
    sha256: [digest_len]u8,
    meta_sha256: [digest_len]u8,
    payload_len: u64,
    content_type_len: u16,
};

allocator: std.mem.Allocator,
io: std.Io,
dir: std.Io.Dir,
config: Config,
mutex: std.Io.Mutex = .init,
entries: std.AutoHashMapUnmanaged([digest_len]u8, *Node) = .empty,
head: ?*Node = null,
tail: ?*Node = null,
total_bytes: u64 = 0,
next_generation: u64 = 1,
clear_generation: u64 = 0,

/// Opens or creates the cache directory at `path`.
///
/// Trailing path separators are stripped and a final `.` or `..` component is
/// rejected with `error.InvalidPath` before touching disk. On POSIX, missing
/// directories are created with `0700`, symlinks at the final component of
/// `path` and at `<hex>.entry` paths are refused with `error.SymLinkLoop`, and
/// `0700` permissions are enforced on the opened directory handle. Symlinks in
/// ancestor parent components are still followed by the OS.
///
/// Orphan `.tmp.<32-hex>` files, corrupt or mismatched `.entry` files, and
/// entries exceeding the configured limits are purged before returning.
/// Unreadable or non-file entries (except symlinked `.entry` files) are skipped
/// without being deleted.
pub fn open(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    config: Config,
) OpenError!MediaCache {
    const clean_path = try normalizeCachePath(path);
    if (config.max_content_type_bytes > std.math.maxInt(u16)) return error.InvalidConfig;

    std.Io.Dir.cwd().createDir(io, clean_path, private_dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => |e| return e,
    };

    var dir = std.Io.Dir.cwd().openDir(io, clean_path, .{
        .iterate = true,
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        // Linux returns ENOTDIR for O_DIRECTORY | O_NOFOLLOW on a symlink.
        error.NotDir => {
            if (std.Io.Dir.cwd().statFile(io, clean_path, .{ .follow_symlinks = false })) |st| {
                if (st.kind == .sym_link) return error.SymLinkLoop;
            } else |stat_err| switch (stat_err) {
                error.Canceled => return error.Canceled,
                else => {},
            }
            return error.NotDir;
        },
        else => |e| return e,
    };
    errdefer closeDirUninterruptible(dir, io);

    const dir_stat = try dir.stat(io);
    if (dir_stat.kind != .directory) return error.NotDir;
    if (has_posix_modes) {
        if ((dir_stat.permissions.toMode() & 0o777) != 0o700) {
            try dir.setPermissions(io, private_dir);
        }
    }

    var self: MediaCache = .{
        .allocator = allocator,
        .io = io,
        .dir = dir,
        .config = config,
    };
    errdefer self.freeIndex();

    var discovered: std.ArrayList(DiscoveredEntry) = .empty;
    defer discovered.deinit(allocator);

    var iter = self.dir.iterateAssumeFirstIteration();
    while (try iter.next(io)) |entry| {
        if (isTempFileName(entry.name)) {
            if (entry.kind == .directory) continue;
            self.dir.deleteFile(io, entry.name) catch |err| switch (err) {
                error.FileNotFound, error.IsDir, error.AccessDenied, error.PermissionDenied => {},
                else => |e| return e,
            };
            continue;
        }
        const key_digest = parseEntryFileName(entry.name) orelse continue;
        if (entry.kind == .sym_link) return error.SymLinkLoop;
        if (entry.kind != .file and entry.kind != .unknown) continue;

        switch (try self.inspectEntryOnOpen(io, entry.name, key_digest)) {
            .valid => |valid| try discovered.append(allocator, valid),
            .corrupt => {
                self.dir.deleteFile(io, entry.name) catch |err| switch (err) {
                    error.FileNotFound, error.IsDir, error.AccessDenied, error.PermissionDenied => {},
                    else => |e| return e,
                };
            },
            .skip => {},
        }
    }

    std.mem.sort(DiscoveredEntry, discovered.items, {}, struct {
        fn lessThan(_: void, a: DiscoveredEntry, b: DiscoveredEntry) bool {
            if (a.mtime_ns != b.mtime_ns) return a.mtime_ns < b.mtime_ns;
            return std.mem.lessThan(u8, &a.digest, &b.digest);
        }
    }.lessThan);

    try self.entries.ensureTotalCapacity(allocator, @intCast(discovered.items.len));
    // Oldest entries are pushed first so the newest ends up at `head` (MRU).
    for (discovered.items) |item| {
        const node = try allocator.create(Node);
        node.* = .{
            .key_digest = item.digest,
            .size = item.size,
            .generation = self.allocateGeneration(),
        };
        self.entries.putAssumeCapacityNoClobber(item.digest, node);
        self.pushFront(node);
        self.total_bytes +|= item.size;
    }

    self.evictOverflow(io, null);
    return self;
}

/// Releases all in-memory index allocations and closes the cache directory.
/// Callers must ensure no `StagingWriter` or concurrent call is still active.
pub fn deinit(self: *MediaCache) void {
    self.freeIndex();
    closeDirUninterruptible(self.dir, self.io);
    self.* = undefined;
}

/// Starts an atomic staged write for `key` using caller-supplied `buffer`.
///
/// `buffer` and `io` must remain valid until `commit()` or `abort()` completes;
/// `buffer` must be non-empty when using `File.Reader`, `sendFileAll`, or
/// `writableSliceGreedy`. The returned `StagingWriter` holds no internal
/// self-references (other than pointing into `buffer` and `self`) and may be
/// returned or moved by value. Call `defer staging.abort();` immediately after
/// `beginWrite` so failures and cancellations remove the temp file.
pub fn beginWrite(
    self: *MediaCache,
    io: std.Io,
    key: Key,
    content_type: ?[]const u8,
    buffer: []u8,
) BeginWriteError!StagingWriter {
    const key_digest = try key.digest();
    try validateContentType(content_type, self.config.max_content_type_bytes);
    if (self.config.max_entries == 0) return error.EntryTooLarge;

    try self.mutex.lock(io);
    const clear_generation = self.clear_generation;
    self.mutex.unlock(io);

    var tmp_name: [tmp_name_len]u8 = undefined;
    const file = try createUniqueTempFile(self.dir, io, &tmp_name);
    errdefer {
        closeFileUninterruptible(file, io);
        deleteFileUninterruptible(self.dir, io, &tmp_name);
    }

    if (has_posix_modes) {
        try file.setPermissions(io, private_file);
    }

    // Write zeroed placeholder header so magic stays invalid until commit().
    var placeholder: [fixed_header_len]u8 = @splat(0);
    try file.writePositionalAll(io, &placeholder, 0);

    var ct_len: u16 = 0;
    if (content_type) |ct| {
        try file.writePositionalAll(io, ct, fixed_header_len);
        ct_len = @intCast(ct.len);
    }

    return .{
        .cache = self,
        .io = io,
        .file = file,
        .tmp_name = tmp_name,
        .key_digest = key_digest,
        .key_expected_sha256 = key.expectedCiphertextSha256(),
        .clear_generation = clear_generation,
        .content_type_len = ct_len,
        .max_bytes = self.config.effectiveMaxEntryBytes(),
        .file_offset = fixed_header_len + ct_len,
        .hasher = Sha256.init(.{}),
        .bytes_written = 0,
        .state = .open,
        .write_err = null,
        .interface = .{
            .vtable = &StagingWriter.vtable,
            .buffer = buffer,
        },
    };
}

/// Convenience wrapper performing an atomic `beginWrite` + write + `commit`.
pub fn put(
    self: *MediaCache,
    io: std.Io,
    key: Key,
    content_type: ?[]const u8,
    bytes: []const u8,
    expected_sha256: ?[digest_len]u8,
) PutError!EntryMeta {
    var buffer: [0]u8 = .{};
    var staging = try self.beginWrite(io, key, content_type, &buffer);
    defer staging.abort();
    staging.writer().writeAll(bytes) catch {
        return staging.err() orelse error.WriteFailed;
    };
    return staging.commit(expected_sha256);
}

/// Streams a verified cached entry for `key` to `writer`.
///
/// The cache mutex is released before reading and streaming payload bytes, so
/// `writer` may safely block or re-enter `MediaCache`. Returns `null` on cache
/// miss (including if the backing file was deleted externally). On integrity
/// failure (corrupt header, metadata/key mismatch, size mismatch, invalid
/// content-type, or SHA-256 mismatch), deletes the entry if it still matches
/// the opened generation and returns `error.IntegrityMismatch`. When
/// `error.EntryTooLarge` or `error.WriteFailed` is returned, the valid cached
/// entry is preserved.
///
/// Note: because streaming writes incrementally to `writer`, callers MUST
/// treat written output as untrusted until `readToWriter` returns success
/// (or use `getAlloc` when buffering is acceptable). Returned
/// `ReadMeta.content_type` (if non-null) is allocated with `allocator`.
pub fn readToWriter(
    self: *MediaCache,
    allocator: std.mem.Allocator,
    io: std.Io,
    key: Key,
    writer: *std.Io.Writer,
    max_bytes: u64,
) ReadError!?ReadMeta {
    const key_digest = try key.digest();
    const key_expected_sha = key.expectedCiphertextSha256();
    const filename = entryFileName(key_digest);

    const open_res = try self.openIndexedEntry(io, key_digest, &filename) orelse return null;
    const file = open_res.file;
    defer closeFileUninterruptible(file, io);

    const opened = self.readAndValidateHeaderAlloc(
        allocator,
        io,
        file,
        key_digest,
        key_expected_sha,
        open_res.size,
    ) catch |err| switch (err) {
        error.IntegrityMismatch => {
            self.purgeIfGeneration(io, key_digest, open_res.generation, &filename);
            return error.IntegrityMismatch;
        },
        else => |e| return e,
    };
    errdefer if (opened.content_type) |ct| allocator.free(ct);

    if (opened.header.payload_len > max_bytes) return error.EntryTooLarge;

    var hasher = Sha256.init(.{});
    var buf: [stream_buffer_size]u8 = undefined;
    var offset: u64 = fixed_header_len + opened.header.content_type_len;
    var remaining: u64 = opened.header.payload_len;

    while (remaining > 0) {
        const want: usize = @intCast(@min(remaining, buf.len));
        const n = try file.readPositionalAll(io, buf[0..want], offset);
        if (n < want) {
            self.purgeIfGeneration(io, key_digest, open_res.generation, &filename);
            return error.IntegrityMismatch;
        }
        hasher.update(buf[0..n]);
        try writer.writeAll(buf[0..n]);
        offset += n;
        remaining -= n;
    }

    var actual_sha: [digest_len]u8 = undefined;
    hasher.final(&actual_sha);
    if (!std.crypto.timing_safe.eql([digest_len]u8, actual_sha, opened.header.sha256)) {
        self.purgeIfGeneration(io, key_digest, open_res.generation, &filename);
        return error.IntegrityMismatch;
    }
    if (key_expected_sha) |expected| {
        if (!std.crypto.timing_safe.eql([digest_len]u8, actual_sha, expected)) {
            self.purgeIfGeneration(io, key_digest, open_res.generation, &filename);
            return error.IntegrityMismatch;
        }
    }

    try self.promoteIfGeneration(io, file, key_digest, open_res.generation);
    return .{
        .size = opened.header.payload_len,
        .sha256 = actual_sha,
        .content_type = opened.content_type,
    };
}

/// Reads and verifies the cached entry for `key` into memory allocated by `allocator`.
///
/// The cache mutex is released before reading payload bytes. Never returns
/// unverified bytes: on integrity failure, frees buffers, purges the entry if
/// it still matches the opened generation, and returns `error.IntegrityMismatch`.
pub fn getAlloc(
    self: *MediaCache,
    allocator: std.mem.Allocator,
    io: std.Io,
    key: Key,
    max_bytes: u64,
) GetAllocError!?CachedBlob {
    const key_digest = try key.digest();
    const key_expected_sha = key.expectedCiphertextSha256();
    const filename = entryFileName(key_digest);

    const open_res = try self.openIndexedEntry(io, key_digest, &filename) orelse return null;
    const file = open_res.file;
    defer closeFileUninterruptible(file, io);

    const opened = self.readAndValidateHeaderAlloc(
        allocator,
        io,
        file,
        key_digest,
        key_expected_sha,
        open_res.size,
    ) catch |err| switch (err) {
        error.IntegrityMismatch => {
            self.purgeIfGeneration(io, key_digest, open_res.generation, &filename);
            return error.IntegrityMismatch;
        },
        else => |e| return e,
    };
    errdefer if (opened.content_type) |ct| allocator.free(ct);

    if (opened.header.payload_len > max_bytes) return error.EntryTooLarge;
    const payload_len = std.math.cast(usize, opened.header.payload_len) orelse return error.EntryTooLarge;

    const bytes = try allocator.alloc(u8, payload_len);
    errdefer allocator.free(bytes);

    var hasher = Sha256.init(.{});
    var offset: u64 = fixed_header_len + opened.header.content_type_len;
    var read_total: usize = 0;

    while (read_total < payload_len) {
        const want = @min(payload_len - read_total, stream_buffer_size);
        const n = try file.readPositionalAll(io, bytes[read_total .. read_total + want], offset);
        if (n < want) {
            self.purgeIfGeneration(io, key_digest, open_res.generation, &filename);
            return error.IntegrityMismatch;
        }
        hasher.update(bytes[read_total .. read_total + n]);
        offset += n;
        read_total += n;
    }

    var actual_sha: [digest_len]u8 = undefined;
    hasher.final(&actual_sha);
    if (!std.crypto.timing_safe.eql([digest_len]u8, actual_sha, opened.header.sha256)) {
        self.purgeIfGeneration(io, key_digest, open_res.generation, &filename);
        return error.IntegrityMismatch;
    }
    if (key_expected_sha) |expected| {
        if (!std.crypto.timing_safe.eql([digest_len]u8, actual_sha, expected)) {
            self.purgeIfGeneration(io, key_digest, open_res.generation, &filename);
            return error.IntegrityMismatch;
        }
    }

    try self.promoteIfGeneration(io, file, key_digest, open_res.generation);
    return .{
        .bytes = bytes,
        .sha256 = actual_sha,
        .content_type = opened.content_type,
    };
}

/// Returns whether `key` is currently indexed. Invalid keys return `false`
/// without locking or disk I/O.
pub fn contains(self: *MediaCache, io: std.Io, key: Key) std.Io.Cancelable!bool {
    const key_digest = key.digest() catch return false;
    try self.mutex.lock(io);
    defer self.mutex.unlock(io);
    return self.entries.contains(key_digest);
}

/// Removes `key` from both the index and disk (even if absent from the index).
/// Does not invalidate an already-open `StagingWriter` for `key`; a later
/// `commit()` on that writer will publish the newly staged entry.
/// Returns `true` if an entry was removed from the index or from disk.
pub fn remove(self: *MediaCache, io: std.Io, key: Key) RemoveError!bool {
    const key_digest = try key.digest();
    const filename = entryFileName(key_digest);

    try self.mutex.lock(io);
    defer self.mutex.unlock(io);

    var removed_disk = false;
    if (self.dir.deleteFile(io, &filename)) {
        removed_disk = true;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => |e| return e,
    }

    if (self.entries.get(key_digest)) |node| {
        self.removeNode(node);
        return true;
    }
    return removed_disk;
}

/// Removes all indexed entries and every `<64-hex>.entry` file on disk, and
/// invalidates any in-flight `StagingWriter` opened before this call so its
/// subsequent `commit()` fails with `error.CacheCleared`.
pub fn clear(self: *MediaCache, io: std.Io) ClearError!void {
    try self.mutex.lock(io);
    defer self.mutex.unlock(io);

    self.clear_generation +%= 1;

    var cursor = self.head;
    while (cursor) |node| {
        const next = node.next;
        self.removeNode(node);
        cursor = next;
    }

    var first_err: ?ClearError = null;
    var iter = self.dir.iterate();
    while (try iter.next(io)) |entry| {
        if (parseEntryFileName(entry.name) == null) continue;
        if (entry.kind == .directory) continue;
        self.dir.deleteFile(io, entry.name) catch |err| switch (err) {
            error.FileNotFound, error.IsDir => {},
            error.Canceled => return error.Canceled,
            else => |e| if (first_err == null) {
                first_err = e;
            },
        };
    }
    if (first_err) |err| return err;
}

pub fn stats(self: *MediaCache, io: std.Io) std.Io.Cancelable!Stats {
    try self.mutex.lock(io);
    defer self.mutex.unlock(io);
    return .{
        .entry_count = self.entries.count(),
        .total_bytes = self.total_bytes,
    };
}

/// Atomic staging handle for streaming a media blob into the cache.
///
/// Uses the `buffer` and `io` supplied to `beginWrite`. Always pair
/// `beginWrite` with `defer staging.abort();`.
pub const StagingWriter = struct {
    const State = enum { open, failed, committed, aborted };

    const vtable: std.Io.Writer.VTable = .{
        .drain = drain,
    };

    cache: *MediaCache,
    io: std.Io,
    file: std.Io.File,
    tmp_name: [tmp_name_len]u8,
    key_digest: [digest_len]u8,
    key_expected_sha256: ?[digest_len]u8,
    clear_generation: u64,
    content_type_len: u16,
    max_bytes: u64,
    file_offset: u64,
    hasher: Sha256,
    bytes_written: u64,
    state: State,
    write_err: ?WriteError,
    interface: std.Io.Writer,

    /// Returns the `*std.Io.Writer` sink for streaming payload bytes.
    /// The returned pointer is valid only while `self` stays at its current address.
    pub fn writer(self: *StagingWriter) *std.Io.Writer {
        return &self.interface;
    }

    /// Returns the underlying write error after `writer()` returns `error.WriteFailed`.
    pub fn err(self: *const StagingWriter) ?WriteError {
        return self.write_err;
    }

    /// Flushes buffered bytes, verifies hashes, finalizes the header (including
    /// `meta_sha256` key binding), syncs, checks `clear_generation`, atomically
    /// renames the staging file into place, updates the LRU index, and evicts
    /// overflow.
    ///
    /// For `Key.encrypted_blob`, the payload SHA-256 is always verified against
    /// `key.encrypted_blob.sha256` even when `expected_sha256` is `null`. If
    /// `MediaCache.clear()` ran since `beginWrite()`, fails with
    /// `error.CacheCleared` without publishing the entry. On any failure,
    /// closes and deletes the staging file (with cancellation blocked during
    /// cleanup so pending cancellation is preserved).
    pub fn commit(
        self: *StagingWriter,
        expected_sha256: ?[digest_len]u8,
    ) CommitError!EntryMeta {
        const io = self.io;
        switch (self.state) {
            .committed, .aborted => return error.AlreadyFinalized,
            .failed => {
                const failure = self.write_err orelse error.WriteFailed;
                self.abort();
                return failure;
            },
            .open => {},
        }

        // From this point forward, any error path cleans up the temp file.
        var temp_active = true;
        var file_open = true;
        errdefer {
            if (file_open) closeFileUninterruptible(self.file, io);
            if (temp_active) deleteFileUninterruptible(self.cache.dir, io, &self.tmp_name);
            self.state = .aborted;
        }

        self.interface.flush() catch {
            return self.write_err orelse error.WriteFailed;
        };

        var actual_sha: [digest_len]u8 = undefined;
        var hasher_copy = self.hasher;
        hasher_copy.final(&actual_sha);

        if (expected_sha256) |expected| {
            if (!std.crypto.timing_safe.eql([digest_len]u8, actual_sha, expected)) {
                return error.HashMismatch;
            }
        }
        if (self.key_expected_sha256) |expected| {
            if (!std.crypto.timing_safe.eql([digest_len]u8, actual_sha, expected)) {
                return error.HashMismatch;
            }
        }

        const meta_sha256 = try computeMetaSha256FromFile(
            io,
            self.file,
            self.key_digest,
            actual_sha,
            self.bytes_written,
            self.content_type_len,
        );
        const header_buf = encodeHeader(.{
            .sha256 = actual_sha,
            .meta_sha256 = meta_sha256,
            .payload_len = self.bytes_written,
            .content_type_len = self.content_type_len,
        });
        try self.file.writePositionalAll(io, &header_buf, 0);
        try self.file.sync(io);
        self.file.close(io);
        file_open = false;

        const target_name = entryFileName(self.key_digest);

        try self.cache.mutex.lock(io);
        defer self.cache.mutex.unlock(io);

        if (self.cache.clear_generation != self.clear_generation) {
            return error.CacheCleared;
        }

        // Allocate the index slot before renaming so OOM cannot leave disk ahead of memory.
        var new_node: ?*Node = null;
        errdefer if (new_node) |n| self.cache.allocator.destroy(n);
        const existing = self.cache.entries.get(self.key_digest);
        if (existing == null) {
            try self.cache.entries.ensureUnusedCapacity(self.cache.allocator, 1);
            const node = try self.cache.allocator.create(Node);
            node.* = .{
                .key_digest = self.key_digest,
                .size = self.bytes_written,
                .generation = 0,
            };
            new_node = node;
        }

        try self.cache.dir.rename(&self.tmp_name, self.cache.dir, &target_name, io);
        temp_active = false;
        self.state = .committed;

        if (existing) |node| {
            self.cache.total_bytes -= node.size;
            node.size = self.bytes_written;
            node.generation = self.cache.allocateGeneration();
            self.cache.total_bytes += node.size;
            self.cache.moveToFront(node);
        } else {
            const node = new_node.?;
            new_node = null;
            node.generation = self.cache.allocateGeneration();
            self.cache.entries.putAssumeCapacityNoClobber(self.key_digest, node);
            self.cache.pushFront(node);
            self.cache.total_bytes += node.size;
        }

        self.cache.evictOverflow(io, self.key_digest);
        return .{
            .size = self.bytes_written,
            .sha256 = actual_sha,
        };
    }

    /// Idempotent cleanup: closes and deletes the staging file if not yet
    /// finalized. Blocks cancellation during cleanup so pending cancellation
    /// is preserved without leaking the temp file.
    pub fn abort(self: *StagingWriter) void {
        switch (self.state) {
            .committed, .aborted => return,
            .open, .failed => {
                closeFileUninterruptible(self.file, self.io);
                deleteFileUninterruptible(self.cache.dir, self.io, &self.tmp_name);
                self.state = .aborted;
            },
        }
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *StagingWriter = @alignCast(@fieldParentPtr("interface", w));
        if (self.state != .open) {
            if (self.write_err == null) self.write_err = error.AlreadyFinalized;
            return error.WriteFailed;
        }

        const buffered = w.buffered();
        if (buffered.len > 0) {
            try self.writeChunk(buffered);
            _ = w.consumeAll();
        }

        std.debug.assert(data.len > 0);
        var consumed: usize = 0;

        for (data[0 .. data.len - 1]) |slice| {
            try self.writeChunk(slice);
            consumed += slice.len;
        }

        const last = data[data.len - 1];
        if (last.len > 0 and splat > 0) {
            const total_last = std.math.mul(u64, last.len, splat) catch {
                self.fail(error.EntryTooLarge);
                return error.WriteFailed;
            };
            if (total_last > self.max_bytes - self.bytes_written) {
                self.fail(error.EntryTooLarge);
                return error.WriteFailed;
            }
            for (0..splat) |_| {
                try self.writeChunk(last);
                consumed += last.len;
            }
        }

        return consumed;
    }

    fn writeChunk(self: *StagingWriter, bytes: []const u8) std.Io.Writer.Error!void {
        if (bytes.len == 0) return;
        if (bytes.len > self.max_bytes - self.bytes_written) {
            self.fail(error.EntryTooLarge);
            return error.WriteFailed;
        }
        self.file.writePositionalAll(self.io, bytes, self.file_offset) catch |e| {
            self.fail(e);
            return error.WriteFailed;
        };
        self.hasher.update(bytes);
        self.bytes_written += bytes.len;
        self.file_offset += bytes.len;
    }

    fn fail(self: *StagingWriter, e: WriteError) void {
        self.write_err = e;
        self.state = .failed;
    }
};

const OpenedIndexedEntry = struct {
    file: std.Io.File,
    generation: u64,
    size: u64,
};

fn openIndexedEntry(
    self: *MediaCache,
    io: std.Io,
    key_digest: [digest_len]u8,
    filename: *const [entry_name_len]u8,
) (std.Io.File.OpenError)!?OpenedIndexedEntry {
    try self.mutex.lock(io);
    defer self.mutex.unlock(io);

    const node = self.entries.get(key_digest) orelse return null;
    const file = self.dir.openFile(io, filename, .{
        .mode = .read_only,
        .follow_symlinks = false,
        .allow_directory = false,
    }) catch |err| switch (err) {
        error.FileNotFound => {
            self.removeNode(node);
            return null;
        },
        else => |e| return e,
    };

    return .{
        .file = file,
        .generation = node.generation,
        .size = node.size,
    };
}

const OpenedHeader = struct {
    header: Header,
    content_type: ?[]u8,
};

fn readAndValidateHeaderAlloc(
    self: *MediaCache,
    allocator: std.mem.Allocator,
    io: std.Io,
    file: std.Io.File,
    key_digest: [digest_len]u8,
    key_expected_sha: ?[digest_len]u8,
    expected_payload_len: u64,
) (error{IntegrityMismatch} || std.Io.File.StatError || std.Io.File.ReadPositionalError || std.mem.Allocator.Error)!OpenedHeader {
    const st = try file.stat(io);
    if (st.kind != .file) return error.IntegrityMismatch;
    if (st.size < fixed_header_len) return error.IntegrityMismatch;

    var header_buf: [fixed_header_len]u8 = undefined;
    const header_read = try file.readPositionalAll(io, &header_buf, 0);
    if (header_read != fixed_header_len) return error.IntegrityMismatch;

    const header = decodeHeader(&header_buf, self.config.max_content_type_bytes) orelse return error.IntegrityMismatch;
    if (header.payload_len != expected_payload_len) return error.IntegrityMismatch;
    const expected_size = totalEntrySize(header.content_type_len, header.payload_len) orelse return error.IntegrityMismatch;
    if (st.size != expected_size) return error.IntegrityMismatch;

    if (key_expected_sha) |expected| {
        if (!std.crypto.timing_safe.eql([digest_len]u8, header.sha256, expected)) {
            return error.IntegrityMismatch;
        }
    }

    var content_type: ?[]u8 = null;
    var ct_slice: []const u8 = "";
    if (header.content_type_len > 0) {
        const ct_buf = try allocator.alloc(u8, header.content_type_len);
        errdefer allocator.free(ct_buf);
        const ct_read = try file.readPositionalAll(io, ct_buf, fixed_header_len);
        if (ct_read != header.content_type_len) return error.IntegrityMismatch;
        validateContentType(ct_buf, self.config.max_content_type_bytes) catch return error.IntegrityMismatch;
        content_type = ct_buf;
        ct_slice = ct_buf;
    }
    errdefer if (content_type) |ct| allocator.free(ct);

    const expected_meta_sha = computeMetaSha256(key_digest, header.sha256, header.payload_len, ct_slice);
    if (!std.crypto.timing_safe.eql([digest_len]u8, header.meta_sha256, expected_meta_sha)) {
        return error.IntegrityMismatch;
    }

    return .{
        .header = header,
        .content_type = content_type,
    };
}

const OpenInspectResult = union(enum) {
    valid: DiscoveredEntry,
    corrupt,
    skip,
};

fn inspectEntryOnOpen(
    self: *MediaCache,
    io: std.Io,
    filename: []const u8,
    key_digest: [digest_len]u8,
) OpenError!OpenInspectResult {
    var file = self.dir.openFile(io, filename, .{
        .mode = .read_only,
        .follow_symlinks = false,
        .allow_directory = false,
    }) catch |err| switch (err) {
        error.SymLinkLoop => return error.SymLinkLoop,
        error.Canceled => return error.Canceled,
        error.ProcessFdQuotaExceeded => return error.ProcessFdQuotaExceeded,
        error.SystemFdQuotaExceeded => return error.SystemFdQuotaExceeded,
        else => return .skip,
    };
    defer closeFileUninterruptible(file, io);

    const st = file.stat(io) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return .skip,
    };
    if (st.kind != .file) return .skip;
    if (st.size < fixed_header_len) return .corrupt;

    var header_buf: [fixed_header_len]u8 = undefined;
    const header_read = file.readPositionalAll(io, &header_buf, 0) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return .skip,
    };
    if (header_read != fixed_header_len) return .corrupt;

    const header = decodeHeader(&header_buf, self.config.max_content_type_bytes) orelse return .corrupt;
    const expected_size = totalEntrySize(header.content_type_len, header.payload_len) orelse return .corrupt;
    if (st.size != expected_size) return .corrupt;
    if (header.payload_len > self.config.effectiveMaxEntryBytes()) return .corrupt;

    var ct_slice: []const u8 = "";
    var ct_alloc: ?[]u8 = null;
    defer if (ct_alloc) |ct| self.allocator.free(ct);
    if (header.content_type_len > 0) {
        const ct_buf = try self.allocator.alloc(u8, header.content_type_len);
        ct_alloc = ct_buf;
        const ct_read = file.readPositionalAll(io, ct_buf, fixed_header_len) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return .skip,
        };
        if (ct_read != header.content_type_len) return .corrupt;
        validateContentType(ct_buf, self.config.max_content_type_bytes) catch return .corrupt;
        ct_slice = ct_buf;
    }

    const expected_meta_sha = computeMetaSha256(key_digest, header.sha256, header.payload_len, ct_slice);
    if (!std.crypto.timing_safe.eql([digest_len]u8, header.meta_sha256, expected_meta_sha)) {
        return .corrupt;
    }

    return .{
        .valid = .{
            .digest = key_digest,
            .size = header.payload_len,
            .mtime_ns = st.mtime.nanoseconds,
        },
    };
}

fn purgeIfGeneration(
    self: *MediaCache,
    io: std.Io,
    key_digest: [digest_len]u8,
    expected_gen: u64,
    filename: *const [entry_name_len]u8,
) void {
    const prev = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(prev);

    self.mutex.lock(io) catch return;
    defer self.mutex.unlock(io);

    const node = self.entries.get(key_digest) orelse return;
    if (node.generation != expected_gen) return;
    self.dir.deleteFile(io, filename) catch {};
    self.removeNode(node);
}

fn promoteIfGeneration(
    self: *MediaCache,
    io: std.Io,
    file: std.Io.File,
    key_digest: [digest_len]u8,
    expected_gen: u64,
) std.Io.Cancelable!void {
    try self.mutex.lock(io);
    defer self.mutex.unlock(io);

    const node = self.entries.get(key_digest) orelse return;
    if (node.generation != expected_gen) return;
    self.moveToFront(node);
    // Best-effort mtime refresh so LRU recency survives reopen where supported.
    setTimestampsNowUninterruptible(file, io);
}

fn evictOverflow(self: *MediaCache, io: std.Io, protected_digest: ?[digest_len]u8) void {
    while (self.total_bytes > self.config.max_bytes or self.entries.count() > self.config.max_entries) {
        var victim = self.tail orelse break;
        if (protected_digest) |protected| {
            if (std.mem.eql(u8, &victim.key_digest, &protected)) {
                victim = victim.prev orelse break;
            }
        }
        const filename = entryFileName(victim.key_digest);
        deleteFileUninterruptible(self.dir, io, &filename);
        self.removeNode(victim);
    }
}

fn allocateGeneration(self: *MediaCache) u64 {
    const gen = self.next_generation;
    self.next_generation +%= 1;
    if (self.next_generation == 0) self.next_generation = 1;
    return gen;
}

fn pushFront(self: *MediaCache, node: *Node) void {
    node.prev = null;
    node.next = self.head;
    if (self.head) |h| {
        h.prev = node;
    } else {
        self.tail = node;
    }
    self.head = node;
}

fn detach(self: *MediaCache, node: *Node) void {
    if (node.prev) |p| {
        p.next = node.next;
    } else {
        self.head = node.next;
    }
    if (node.next) |n| {
        n.prev = node.prev;
    } else {
        self.tail = node.prev;
    }
    node.prev = null;
    node.next = null;
}

fn moveToFront(self: *MediaCache, node: *Node) void {
    if (self.head == node) return;
    self.detach(node);
    self.pushFront(node);
}

fn removeNode(self: *MediaCache, node: *Node) void {
    self.detach(node);
    _ = self.entries.remove(node.key_digest);
    self.total_bytes -= node.size;
    self.allocator.destroy(node);
}

fn freeIndex(self: *MediaCache) void {
    var cursor = self.head;
    while (cursor) |node| {
        const next = node.next;
        self.allocator.destroy(node);
        cursor = next;
    }
    self.entries.deinit(self.allocator);
    self.head = null;
    self.tail = null;
    self.total_bytes = 0;
}

fn encodeHeader(header: Header) [fixed_header_len]u8 {
    var buf: [fixed_header_len]u8 = undefined;
    buf[0..4].* = entry_magic.*;
    std.mem.writeInt(u16, buf[4..6], entry_version, .little);
    std.mem.writeInt(u16, buf[6..8], entry_flags, .little);
    buf[8..40].* = header.sha256;
    buf[40..72].* = header.meta_sha256;
    std.mem.writeInt(u64, buf[72..80], header.payload_len, .little);
    std.mem.writeInt(u16, buf[80..82], header.content_type_len, .little);
    return buf;
}

fn decodeHeader(buf: *const [fixed_header_len]u8, max_content_type_bytes: usize) ?Header {
    if (!std.mem.eql(u8, buf[0..4], entry_magic)) return null;
    if (std.mem.readInt(u16, buf[4..6], .little) != entry_version) return null;
    if (std.mem.readInt(u16, buf[6..8], .little) != entry_flags) return null;
    const ct_len = std.mem.readInt(u16, buf[80..82], .little);
    if (ct_len > max_content_type_bytes) return null;
    return .{
        .sha256 = buf[8..40].*,
        .meta_sha256 = buf[40..72].*,
        .payload_len = std.mem.readInt(u64, buf[72..80], .little),
        .content_type_len = ct_len,
    };
}

fn initMetaHasher(
    key_digest: [digest_len]u8,
    payload_sha256: [digest_len]u8,
    payload_len: u64,
    content_type_len: u16,
) Sha256 {
    var hasher = Sha256.init(.{});
    hasher.update("MXMC-v1-meta\x00");
    hasher.update(&key_digest);
    hasher.update(&payload_sha256);
    var len_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &len_buf, payload_len, .little);
    hasher.update(&len_buf);
    var ct_len_buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &ct_len_buf, content_type_len, .little);
    hasher.update(&ct_len_buf);
    return hasher;
}

fn computeMetaSha256(
    key_digest: [digest_len]u8,
    payload_sha256: [digest_len]u8,
    payload_len: u64,
    content_type: []const u8,
) [digest_len]u8 {
    var hasher = initMetaHasher(key_digest, payload_sha256, payload_len, @intCast(content_type.len));
    hasher.update(content_type);
    var out: [digest_len]u8 = undefined;
    hasher.final(&out);
    return out;
}

fn computeMetaSha256FromFile(
    io: std.Io,
    file: std.Io.File,
    key_digest: [digest_len]u8,
    payload_sha256: [digest_len]u8,
    payload_len: u64,
    content_type_len: u16,
) (error{InputOutput} || std.Io.File.ReadPositionalError)![digest_len]u8 {
    var hasher = initMetaHasher(key_digest, payload_sha256, payload_len, content_type_len);
    if (content_type_len > 0) {
        var buf: [stream_buffer_size]u8 = undefined;
        var offset: u64 = fixed_header_len;
        var remaining: usize = content_type_len;
        while (remaining > 0) {
            const want = @min(remaining, buf.len);
            const n = try file.readPositionalAll(io, buf[0..want], offset);
            if (n < want) return error.InputOutput;
            hasher.update(buf[0..n]);
            offset += n;
            remaining -= n;
        }
    }
    var out: [digest_len]u8 = undefined;
    hasher.final(&out);
    return out;
}

fn totalEntrySize(content_type_len: u16, payload_len: u64) ?u64 {
    const header_and_ct: u64 = fixed_header_len + @as(u64, content_type_len);
    return std.math.add(u64, header_and_ct, payload_len) catch null;
}

fn isPathSep(ch: u8) bool {
    return ch == '/' or (builtin.os.tag == .windows and ch == '\\');
}

fn normalizeCachePath(raw_path: []const u8) error{ BadPathName, InvalidPath }![]const u8 {
    if (raw_path.len == 0 or std.mem.findScalar(u8, raw_path, 0) != null) return error.BadPathName;
    var end = raw_path.len;
    while (end > 1 and isPathSep(raw_path[end - 1])) {
        if (builtin.os.tag == .windows and end == 3 and raw_path[1] == ':') break;
        end -= 1;
    }
    const trimmed = raw_path[0..end];
    var base_start = trimmed.len;
    while (base_start > 0 and !isPathSep(trimmed[base_start - 1])) {
        base_start -= 1;
    }
    const last_component = trimmed[base_start..];
    if (std.mem.eql(u8, last_component, ".") or std.mem.eql(u8, last_component, "..")) {
        return error.InvalidPath;
    }
    return trimmed;
}

fn validateKey(key: Key) KeyError!void {
    switch (key) {
        .original => |uri| try validateMxcUri(uri),
        .thumbnail => |t| {
            try validateMxcUri(t.uri);
            if (t.width == 0 or t.height == 0) return error.InvalidKey;
        },
        .encrypted_blob => |e| try validateMxcUri(e.uri),
    }
}

fn validateMxcUri(uri: MxcUri) KeyError!void {
    const parsed = MxcUri.parse(uri.bytes) catch return error.InvalidKey;
    if (!std.mem.eql(u8, parsed.server_name.bytes, uri.server_name.bytes)) return error.InvalidKey;
    if (parsed.server_name.port != uri.server_name.port) return error.InvalidKey;
    if (!std.mem.eql(u8, parsed.media_id, uri.media_id)) return error.InvalidKey;
}

fn validateContentType(content_type: ?[]const u8, max_len: usize) ContentTypeError!void {
    const ct = content_type orelse return;
    if (ct.len == 0 or ct.len > max_len or ct.len > std.math.maxInt(u16)) return error.InvalidContentType;
    if (!std.unicode.utf8ValidateSlice(ct)) return error.InvalidContentType;
    for (ct) |ch| {
        if (ch < 0x20 or ch == 0x7f) return error.InvalidContentType;
    }
}

fn updateLenPrefixed(hasher: *Sha256, bytes: []const u8) void {
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @intCast(bytes.len), .big);
    hasher.update(&len_buf);
    hasher.update(bytes);
}

fn entryFileName(key_digest: [digest_len]u8) [entry_name_len]u8 {
    var name: [entry_name_len]u8 = undefined;
    name[0..hex_digest_len].* = std.fmt.bytesToHex(key_digest, .lower);
    name[hex_digest_len..].* = entry_suffix.*;
    return name;
}

fn isLowerHexSlice(bytes: []const u8) bool {
    for (bytes) |ch| {
        const is_lower_hex = (ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f');
        if (!is_lower_hex) return false;
    }
    return true;
}

fn isTempFileName(name: []const u8) bool {
    if (name.len != tmp_name_len) return false;
    if (!std.mem.startsWith(u8, name, tmp_prefix)) return false;
    return isLowerHexSlice(name[tmp_prefix.len..]);
}

fn parseEntryFileName(name: []const u8) ?[digest_len]u8 {
    if (name.len != entry_name_len) return null;
    if (!std.mem.endsWith(u8, name, entry_suffix)) return null;
    const hex_part = name[0..hex_digest_len];
    if (!isLowerHexSlice(hex_part)) return null;
    var out: [digest_len]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex_part) catch return null;
    return out;
}

fn deleteFileUninterruptible(dir: std.Io.Dir, io: std.Io, sub_path: []const u8) void {
    const prev = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(prev);
    dir.deleteFile(io, sub_path) catch {};
}

fn closeFileUninterruptible(file: std.Io.File, io: std.Io) void {
    const prev = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(prev);
    file.close(io);
}

fn closeDirUninterruptible(dir: std.Io.Dir, io: std.Io) void {
    const prev = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(prev);
    dir.close(io);
}

fn setTimestampsNowUninterruptible(file: std.Io.File, io: std.Io) void {
    // On Windows, updating timestamps on a read-only handle fails with ACCESS_DENIED.
    if (builtin.os.tag == .windows) return;
    const prev = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(prev);
    file.setTimestampsNow(io) catch {};
}

fn createUniqueTempFile(dir: std.Io.Dir, io: std.Io, out_name: *[tmp_name_len]u8) (std.Io.File.OpenError || std.Io.RandomSecureError)!std.Io.File {
    out_name[0..tmp_prefix.len].* = tmp_prefix.*;
    var rand_bytes: [tmp_rand_bytes]u8 = undefined;
    while (true) {
        try io.randomSecure(&rand_bytes);
        out_name[tmp_prefix.len..].* = std.fmt.bytesToHex(rand_bytes, .lower);
        if (dir.createFile(io, out_name, .{
            .read = true,
            .exclusive = true,
            .truncate = true,
            .permissions = private_file,
        })) |file| {
            return file;
        } else |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => |e| return e,
        }
    }
}
