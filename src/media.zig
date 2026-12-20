//! Matrix v1.19 content repository: authenticated downloads (`/_matrix/client/v1/media`) and uploads
//! (`/_matrix/media`), as plain transfers or as encrypted attachments.
//!
//! Every function sends one authenticated request, validates its input before connecting and never
//! follows redirects, which would expose the access token. Homeservers may answer a download or thumbnail with
//! 307 or 308 to a CDN, reported as `Failure.http_status`. The temporary `Authorization` header buffer is
//! zeroed before it is freed. The caller owns the returned outcome and must call `deinit`.
//!
//! Transfers use a bounded buffer. With a timeout, a concurrent task uses the caller's reader or writer while
//! the call blocks, as described in `HttpClient.getStream` and `HttpClient.postStream`.
const std = @import("std");
const encrypted_media = @import("encrypted_media.zig");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const max_safe_int = @import("media_events.zig").max_safe_int;
const MxcUri = @import("MxcUri.zig");
const secret = @import("secret.zig");
const Session = @import("auth.zig").Session;
const transport_error = @import("transport_error.zig");
const uri = @import("uri.zig");

const EncryptedFile = encrypted_media.EncryptedFile;

pub const default_max_response_bytes: usize = 64 * 1024;
pub const default_max_download_bytes: u64 = 50 * 1024 * 1024;
/// For `downloadEncryptedAlloc`, which holds the ciphertext and the plaintext in memory.
pub const default_max_download_alloc_bytes: u64 = 16 * 1024 * 1024;
/// Total deadline of a transfer. `HttpClient.default_timeout` would fail large files on slow connections.
pub const default_transfer_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(5 * 60), .clock = .awake } };

const octet_stream = "application/octet-stream";

/// The server may have created or stored the media after `transport`, `response_too_large`,
/// `invalid_response` and 5xx statuses. No other failure did.
pub const Failure = union(enum) {
    /// An argument failed local validation. Nothing was sent.
    invalid_request,
    /// The upload is larger than `max_upload_size`. Nothing was sent.
    file_too_large,
    invalid_base_url,
    insecure_base_url,
    invalid_access_token,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: transport_error.MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: transport_error.HttpStatus,
    /// The body exceeded the limit for its kind: media, JSON response or error response.
    response_too_large,
    /// HTTP 200 response that is not the expected JSON, or holds an invalid `mxc://` URI or number.
    invalid_response,
    /// The caller's reader failed, so the server received an incomplete request.
    read_failed,
    /// The caller's reader ended before `content_length` bytes, so the server received an incomplete request.
    unexpected_end_of_stream,
    /// The caller's writer failed.
    write_failed,
    /// The ciphertext does not match `EncryptedFile.sha256`. Discard what the staging writer received.
    hash_mismatch,
    transport: transport_error.TransportFailure,

    pub fn deinit(self: *Failure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            .http_status => |*status| status.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

/// `Canceled` and `OutOfMemory` leave the result of an upload unknown, as `Failure` describes for
/// `transport`. `ConcurrencyUnavailable` means that nothing was sent.
pub const Error = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };
/// `EntropyUnavailable` means that no key could be generated and nothing was sent.
pub const EncryptError = Error || std.Io.RandomSecureError;

pub const Outcome = union(enum) {
    done,
    failed: Failure,

    pub fn deinit(self: *Outcome, _: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit();
        self.* = undefined;
    }
};

pub const ConfigOptions = struct {
    max_body_bytes: usize = default_max_response_bytes,
    /// Total deadline including retries.
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    retry: HttpClient.RetryPolicy = .none,
};

pub const Config = struct {
    /// Largest upload in bytes. Null when the server does not state it. Proxies can impose a lower limit.
    max_upload_size: ?u64,
};

pub const ConfigOutcome = union(enum) {
    config: Config,
    failed: Failure,

    pub fn deinit(self: *ConfigOutcome, _: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit();
        self.* = undefined;
    }
};

/// `GET /_matrix/client/v1/media/config`.
pub fn getConfig(client: *HttpClient, allocator: std.mem.Allocator, session: Session, options: ConfigOptions) Error!ConfigOutcome {
    const request = switch (try prepare(allocator, session, "/_matrix/client/v1/media/config")) {
        .ok => |request| request,
        .failed => |reason| return .{ .failed = reason },
    };
    defer request.deinit(allocator);
    var response = client.get(allocator, request.url, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .retry = options.retry,
        .headers = &.{request.authorization()},
        .credential_policy = request.credential_policy,
    }) catch |err| return .{ .failed = try transferFailure(err) };
    defer response.deinit(allocator);
    if (response.status != 200) return .{ .failed = try transport_error.statusFailure(Failure, allocator, response) };

    const doc = try parse(struct { @"m.upload.size": ?json.Unsigned = null }, allocator, response.body) orelse
        return .{ .failed = .invalid_response };
    defer doc.deinit();
    const size = doc.value.@"m.upload.size" orelse return .{ .config = .{ .max_upload_size = null } };
    if (size.value > max_safe_int) return .{ .failed = .invalid_response };
    return .{ .config = .{ .max_upload_size = size.value } };
}

pub const CreateOptions = struct {
    max_body_bytes: usize = default_max_response_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const Created = struct {
    /// Validated with `MxcUri.parse`. Pass it to `uploadCreated` or `uploadCreatedEncrypted`.
    content_uri: []u8,
    /// Unix time in milliseconds after which the server can drop a URI without content.
    unused_expires_at: ?u64,
};

pub const CreateOutcome = union(enum) {
    created: Created,
    failed: Failure,

    pub fn deinit(self: *CreateOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .created => |created| allocator.free(created.content_uri),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// `POST /_matrix/media/v1/create`. Reserves an `mxc://` URI whose content follows later. Never retries.
pub fn create(client: *HttpClient, allocator: std.mem.Allocator, session: Session, options: CreateOptions) Error!CreateOutcome {
    const request = switch (try prepare(allocator, session, "/_matrix/media/v1/create")) {
        .ok => |request| request,
        .failed => |reason| return .{ .failed = reason },
    };
    defer request.deinit(allocator);
    var response = client.post(allocator, request.url, "{}", .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .headers = &.{request.authorization()},
        .credential_policy = request.credential_policy,
    }) catch |err| return .{ .failed = try transferFailure(err) };
    defer response.deinit(allocator);
    if (response.status != 200) return .{ .failed = try transport_error.statusFailure(Failure, allocator, response) };

    const doc = try parse(struct { content_uri: json.String, unused_expires_at: ?json.Unsigned = null }, allocator, response.body) orelse
        return .{ .failed = .invalid_response };
    defer doc.deinit();
    const expires_at: ?u64 = if (doc.value.unused_expires_at) |time| time.value else null;
    if (expires_at) |time| if (time > max_safe_int) return .{ .failed = .invalid_response };
    const content_uri = MxcUri.parse(doc.value.content_uri.bytes) catch return .{ .failed = .invalid_response };
    return .{ .created = .{
        .content_uri = try allocator.dupe(u8, content_uri.bytes),
        .unused_expires_at = expires_at,
    } };
}

/// Slices are borrowed for the duration of the call.
pub const UploadOptions = struct {
    content_type: []const u8 = octet_stream,
    /// Nonempty UTF-8 without NUL. The server repeats it in the `Content-Disposition` of downloads.
    filename: ?[]const u8 = null,
    /// `Config.max_upload_size`, to refuse a larger upload before connecting.
    max_upload_size: ?u64 = null,
    max_response_bytes: usize = default_max_response_bytes,
    /// Total deadline including the transfer.
    timeout: std.Io.Timeout = default_transfer_timeout,
    progress: ?HttpClient.ProgressCallback = null,
};

pub const UploadOutcome = union(enum) {
    /// The `mxc://` URI of the media, validated with `MxcUri.parse`.
    uploaded: []u8,
    failed: Failure,

    pub fn deinit(self: *UploadOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .uploaded => |content_uri| allocator.free(content_uri),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// `POST /_matrix/media/v3/upload`. Streams exactly `content_length` bytes from `reader`, unencrypted.
/// Never retries: `reader` cannot be replayed.
pub fn upload(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: Session,
    reader: *std.Io.Reader,
    content_length: u64,
    options: UploadOptions,
) Error!UploadOutcome {
    var result = try sendContent(client, allocator, session, null, reader, content_length, options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = try parse(struct { content_uri: json.String }, allocator, response.body) orelse return .{ .failed = .invalid_response };
    defer doc.deinit();
    const content_uri = MxcUri.parse(doc.value.content_uri.bytes) catch return .{ .failed = .invalid_response };
    return .{ .uploaded = try allocator.dupe(u8, content_uri.bytes) };
}

/// `PUT /_matrix/media/v3/upload/{serverName}/{mediaId}`. Like `upload`, for a URI returned by `create`.
/// The server accepts content once: repeating a completed upload fails with `M_CANNOT_OVERWRITE_MEDIA`.
pub fn uploadCreated(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: Session,
    mxc_uri: []const u8,
    reader: *std.Io.Reader,
    content_length: u64,
    options: UploadOptions,
) Error!Outcome {
    const target = MxcUri.parse(mxc_uri) catch return .{ .failed = .invalid_request };
    var result = try sendContent(client, allocator, session, target, reader, content_length, options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = try parse(struct {}, allocator, response.body) orelse return .{ .failed = .invalid_response };
    doc.deinit();
    return .done;
}

/// The server sees the size and timing of the file, but neither its name nor its type: put those in the
/// encrypted `media_events.MediaContent`.
pub const EncryptedUploadOptions = struct {
    /// As in `UploadOptions`. Ciphertext and plaintext have the same length.
    max_upload_size: ?u64 = null,
    max_response_bytes: usize = default_max_response_bytes,
    /// Total deadline including the transfer.
    timeout: std.Io.Timeout = default_transfer_timeout,
    progress: ?HttpClient.ProgressCallback = null,

    fn plain(self: EncryptedUploadOptions) UploadOptions {
        return .{
            .content_type = octet_stream,
            .filename = null,
            .max_upload_size = self.max_upload_size,
            .max_response_bytes = self.max_response_bytes,
            .timeout = self.timeout,
            .progress = self.progress,
        };
    }
};

pub const EncryptedUploadOutcome = union(enum) {
    /// Holds the secret key. Send it only in an encrypted event.
    uploaded: EncryptedFile,
    failed: Failure,

    /// Wipes the key.
    pub fn deinit(self: *EncryptedUploadOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .uploaded => |*file| file.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// `upload`, encrypting `reader` on the fly with a fresh key. A repeated upload gets another key.
pub fn uploadEncrypted(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: Session,
    reader: *std.Io.Reader,
    content_length: u64,
    options: EncryptedUploadOptions,
) EncryptError!EncryptedUploadOutcome {
    if (options.max_upload_size) |limit| if (content_length > limit) return .{ .failed = .file_too_large };
    // A buffer would let the encrypting reader consume the source past `content_length`.
    var encrypting: encrypted_media.EncryptingReader = try .init(client.client.io, reader, &.{});
    defer encrypting.deinit();
    return switch (try upload(client, allocator, session, &encrypting.interface, content_length, options.plain())) {
        .uploaded => |content_uri| .{ .uploaded = describe(&encrypting, content_length, content_uri) },
        .failed => |reason| .{ .failed = reason },
    };
}

/// `uploadCreated`, encrypting `reader` on the fly with a fresh key.
pub fn uploadCreatedEncrypted(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: Session,
    mxc_uri: []const u8,
    reader: *std.Io.Reader,
    content_length: u64,
    options: EncryptedUploadOptions,
) EncryptError!EncryptedUploadOutcome {
    _ = MxcUri.parse(mxc_uri) catch return .{ .failed = .invalid_request };
    if (options.max_upload_size) |limit| if (content_length > limit) return .{ .failed = .file_too_large };
    // Allocated first, because losing the key after the upload would leave the URI unusable.
    const url = try allocator.dupe(u8, mxc_uri);
    var uploaded = false;
    defer if (!uploaded) allocator.free(url);
    var encrypting: encrypted_media.EncryptingReader = try .init(client.client.io, reader, &.{});
    defer encrypting.deinit();
    switch (try uploadCreated(client, allocator, session, url, &encrypting.interface, content_length, options.plain())) {
        .done => {},
        .failed => |reason| return .{ .failed = reason },
    }
    uploaded = true;
    return .{ .uploaded = describe(&encrypting, content_length, url) };
}

/// Takes ownership of `url`.
fn describe(encrypting: *encrypted_media.EncryptingReader, content_length: u64, url: []u8) EncryptedFile {
    // A completed upload read exactly `content_length` bytes through an unbuffered reader.
    var material = encrypting.finish(content_length) catch unreachable;
    defer material.deinit();
    return .{ .url = url, .key = material.key, .iv = material.iv, .sha256 = material.sha256 };
}

/// Slices are borrowed for the duration of the call.
pub const DownloadOptions = struct {
    /// Asks the server to use this name in `Content-Disposition`. Nonempty UTF-8 without NUL, and not `.` or `..`.
    file_name: ?[]const u8 = null,
    /// How long the server waits for content that is not uploaded yet, at most `2^53 - 1`. The server
    /// defaults to 20 seconds. Keep it below `timeout`.
    timeout_ms: ?u64 = null,
    /// Limits the decoded media bytes.
    max_body_bytes: u64 = default_max_download_bytes,
    max_error_body_bytes: usize = HttpClient.default_max_error_body_bytes,
    /// Total deadline including the transfer and retries.
    timeout: std.Io.Timeout = default_transfer_timeout,
    /// Applies only until the first byte reaches the writer.
    retry: HttpClient.RetryPolicy = .none,
    progress: ?HttpClient.ProgressCallback = null,
};

/// Header values are untrusted.
pub const DownloadMeta = struct {
    content_type: ?[]u8,
    content_disposition: ?[]u8,
    /// `Content-Length` as sent, so it counts compressed bytes when the body was compressed.
    content_length: ?u64,
    bytes_written: u64,

    pub fn deinit(self: *DownloadMeta, allocator: std.mem.Allocator) void {
        if (self.content_type) |value| allocator.free(value);
        if (self.content_disposition) |value| allocator.free(value);
        self.* = undefined;
    }
};

pub const DownloadOutcome = union(enum) {
    downloaded: DownloadMeta,
    failed: Failure,

    pub fn deinit(self: *DownloadOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .downloaded => |*meta| meta.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// `GET /_matrix/client/v1/media/download/{serverName}/{mediaId}`, or with `/{fileName}`.
///
/// Passes the media to `writer` as it arrives and does not flush it: flush it after success. Responses
/// with a status outside 2xx write nothing. After any other failure `writer` may hold part of the media,
/// which the caller should discard.
pub fn download(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: Session,
    mxc_uri: []const u8,
    writer: *std.Io.Writer,
    options: DownloadOptions,
) Error!DownloadOutcome {
    const source = MxcUri.parse(mxc_uri) catch return .{ .failed = .invalid_request };
    if (options.file_name) |name| {
        if (!isFileName(name)) return .{ .failed = .invalid_request };
        // Proxies remove dot segments, even percent-encoded ones, which would change the endpoint.
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return .{ .failed = .invalid_request };
    }
    if (options.timeout_ms) |ms| if (ms > max_safe_int) return .{ .failed = .invalid_request };

    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writeDownloadPath(&path.writer, source, options) catch return error.OutOfMemory;
    return receive(client, allocator, session, path.written(), writer, options);
}

fn writeDownloadPath(w: *std.Io.Writer, source: MxcUri, options: DownloadOptions) std.Io.Writer.Error!void {
    try w.writeAll("/_matrix/client/v1/media/download/");
    try writeSegments(w, source);
    if (options.file_name) |name| try w.print("/{f}", .{uri.escaped(name)});
    if (options.timeout_ms) |ms| try w.print("?timeout_ms={d}", .{ms});
}

pub const ThumbnailMethod = enum {
    /// Fills the requested size, cutting off the edges.
    crop,
    /// Keeps the whole image and its aspect ratio.
    scale,
};

pub const ThumbnailOptions = struct {
    /// Desired size, both nonzero. The server may return a larger image.
    width: u32,
    height: u32,
    method: ?ThumbnailMethod = null,
    /// Whether to prefer an animated thumbnail. Null leaves it to the server, which should not animate it.
    animated: ?bool = null,
    /// See `DownloadOptions` for the remaining fields.
    timeout_ms: ?u64 = null,
    max_body_bytes: u64 = default_max_download_bytes,
    max_error_body_bytes: usize = HttpClient.default_max_error_body_bytes,
    timeout: std.Io.Timeout = default_transfer_timeout,
    retry: HttpClient.RetryPolicy = .none,
    progress: ?HttpClient.ProgressCallback = null,
};

/// `GET /_matrix/client/v1/media/thumbnail/{serverName}/{mediaId}`, with the contract of `download`.
/// Servers cannot make thumbnails of encrypted media.
pub fn thumbnail(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: Session,
    mxc_uri: []const u8,
    writer: *std.Io.Writer,
    options: ThumbnailOptions,
) Error!DownloadOutcome {
    const source = MxcUri.parse(mxc_uri) catch return .{ .failed = .invalid_request };
    if (options.width == 0 or options.height == 0) return .{ .failed = .invalid_request };
    if (options.timeout_ms) |ms| if (ms > max_safe_int) return .{ .failed = .invalid_request };

    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writeThumbnailPath(&path.writer, source, options) catch return error.OutOfMemory;
    return receive(client, allocator, session, path.written(), writer, options);
}

fn writeThumbnailPath(w: *std.Io.Writer, source: MxcUri, options: ThumbnailOptions) std.Io.Writer.Error!void {
    try w.writeAll("/_matrix/client/v1/media/thumbnail/");
    try writeSegments(w, source);
    try w.print("?width={d}&height={d}", .{ options.width, options.height });
    if (options.method) |method| try w.print("&method={t}", .{method});
    if (options.timeout_ms) |ms| try w.print("&timeout_ms={d}", .{ms});
    if (options.animated) |animated| try w.print("&animated={}", .{animated});
}

/// See `DownloadOptions`.
pub const EncryptedDownloadOptions = struct {
    timeout_ms: ?u64 = null,
    /// Null means `default_max_download_bytes`, or `default_max_download_alloc_bytes` for `downloadEncryptedAlloc`.
    max_body_bytes: ?u64 = null,
    max_error_body_bytes: usize = HttpClient.default_max_error_body_bytes,
    timeout: std.Io.Timeout = default_transfer_timeout,
    retry: HttpClient.RetryPolicy = .none,
    progress: ?HttpClient.ProgressCallback = null,

    fn plain(self: EncryptedDownloadOptions, default_max_body_bytes: u64) DownloadOptions {
        return .{
            .timeout_ms = self.timeout_ms,
            .max_body_bytes = self.max_body_bytes orelse default_max_body_bytes,
            .max_error_body_bytes = self.max_error_body_bytes,
            .timeout = self.timeout,
            .retry = self.retry,
            .progress = self.progress,
        };
    }
};

/// Downloads and decrypts an attachment.
///
/// `staging_writer` receives plaintext BEFORE it is authenticated: the digest can be checked only after
/// the last byte. Pass a sink that can be thrown away, such as a temporary file, and use its content only
/// after `.downloaded`. Discard it after every other outcome or error, above all `.failed.hash_mismatch`,
/// where a server may have chosen the content. Does not flush `staging_writer`.
pub fn downloadEncrypted(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: Session,
    file: EncryptedFile,
    staging_writer: *std.Io.Writer,
    options: EncryptedDownloadOptions,
) Error!DownloadOutcome {
    var decrypting: DecryptingWriter = .{ .staging = staging_writer, .cipher = .init(file.key, file.iv) };
    defer decrypting.deinit();
    var outcome = try download(client, allocator, session, file.url, &decrypting.interface, options.plain(default_max_download_bytes));
    if (outcome == .downloaded and !decrypting.verify(file.sha256)) {
        outcome.deinit(allocator);
        return .{ .failed = .hash_mismatch };
    }
    return outcome;
}

pub const DecryptedOutcome = union(enum) {
    /// Plaintext whose ciphertext matched `EncryptedFile.sha256`.
    decrypted: []u8,
    failed: Failure,

    /// Wipes the plaintext.
    pub fn deinit(self: *DecryptedOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .decrypted => |plaintext| secret.freeSecret(allocator, plaintext),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// `downloadEncrypted` into memory, for small attachments such as thumbnails. Checks the digest before
/// decrypting, so it never exposes unauthenticated plaintext.
pub fn downloadEncryptedAlloc(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: Session,
    file: EncryptedFile,
    options: EncryptedDownloadOptions,
) Error!DecryptedOutcome {
    var ciphertext: std.Io.Writer.Allocating = .init(allocator);
    defer ciphertext.deinit();
    var outcome = try download(client, allocator, session, file.url, &ciphertext.writer, options.plain(default_max_download_alloc_bytes));
    switch (outcome) {
        .downloaded => |*meta| meta.deinit(allocator),
        // An allocating writer fails only when memory runs out.
        .failed => |reason| return if (reason == .write_failed) error.OutOfMemory else .{ .failed = reason },
    }
    var material = file.toMaterial();
    defer material.deinit();
    return .{ .decrypted = encrypted_media.decryptAlloc(allocator, material, ciphertext.written()) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.HashMismatch => return .{ .failed = .hash_mismatch },
    } };
}

/// Hashes the ciphertext written to `interface` and passes the plaintext to `staging`. Must not move while in use.
const DecryptingWriter = struct {
    const Sha256 = std.crypto.hash.sha2.Sha256;

    staging: *std.Io.Writer,
    cipher: encrypted_media.Aes256Ctr,
    hasher: Sha256 = .init(.{}),
    plaintext: [encrypted_media.stream_buffer_size]u8 = undefined,
    interface: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },

    fn deinit(self: *DecryptingWriter) void {
        self.cipher.deinit();
        std.crypto.secureZero(u8, &self.plaintext);
    }

    /// Call once, after the last write.
    fn verify(self: *DecryptingWriter, expected: [Sha256.digest_length]u8) bool {
        var digest: [Sha256.digest_length]u8 = undefined;
        self.hasher.final(&digest);
        return std.crypto.timing_safe.eql([Sha256.digest_length]u8, digest, expected);
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *DecryptingWriter = @alignCast(@fieldParentPtr("interface", w));
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |bytes| consumed += try self.decrypt(bytes);
        for (0..splat) |_| consumed += try self.decrypt(data[data.len - 1]);
        return consumed;
    }

    fn decrypt(self: *DecryptingWriter, ciphertext: []const u8) std.Io.Writer.Error!usize {
        self.hasher.update(ciphertext);
        var rest = ciphertext;
        while (rest.len != 0) {
            const chunk = rest[0..@min(rest.len, self.plaintext.len)];
            const plaintext = self.plaintext[0..chunk.len];
            self.cipher.applyKeystream(plaintext, chunk);
            try self.staging.writeAll(plaintext);
            rest = rest[chunk.len..];
        }
        return ciphertext.len;
    }
};

fn isFileName(name: []const u8) bool {
    return name.len != 0 and std.mem.findScalar(u8, name, 0) == null and std.unicode.utf8ValidateSlice(name);
}

fn writeSegments(w: *std.Io.Writer, source: MxcUri) std.Io.Writer.Error!void {
    try w.print("{f}/{f}", .{ uri.escaped(source.server_name.bytes), uri.escaped(source.media_id) });
}

/// Null when `bytes` is not a `T`.
fn parse(comptime T: type, allocator: std.mem.Allocator, bytes: []const u8) error{OutOfMemory}!?std.json.Parsed(T) {
    return json.parse(T, allocator, bytes) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

const Request = struct {
    url: []u8,
    auth_header: []u8,
    credential_policy: HttpClient.CredentialPolicy,

    fn authorization(self: Request) HttpClient.Header {
        return .{ .name = "authorization", .value = self.auth_header };
    }

    fn deinit(self: Request, allocator: std.mem.Allocator) void {
        secret.freeSecret(allocator, self.auth_header);
        allocator.free(self.url);
    }
};

const Prepared = union(enum) {
    ok: Request,
    failed: Failure,
};

/// `path` is already percent-encoded.
fn prepare(allocator: std.mem.Allocator, session: Session, path: []const u8) error{OutOfMemory}!Prepared {
    const url = endpoint.url(allocator, session.base_url, session.scheme_policy, path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    errdefer allocator.free(url);
    if (!secret.isValidToken(session.access_token)) {
        allocator.free(url);
        return .{ .failed = .invalid_access_token };
    }
    return .{ .ok = .{
        .url = url,
        .auth_header = try endpoint.formatBearerHeader(allocator, session.access_token),
        .credential_policy = endpoint.credentialPolicy(session.scheme_policy),
    } };
}

fn transferFailure(err: (HttpClient.StreamError || HttpClient.StreamSendError)) Error!Failure {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
        error.ResponseTooLarge => .response_too_large,
        error.ReadFailed => .read_failed,
        error.UnexpectedEndOfStream => .unexpected_end_of_stream,
        error.WriteFailed => .write_failed,
        // `UploadOptions.content_type` is the only header value that is not validated here.
        error.InvalidHeader => .invalid_request,
        else => |e| .{ .transport = transport_error.map(e) },
    };
}

const SendResult = union(enum) {
    /// Status 200.
    ok: HttpClient.Response,
    failed: Failure,
};

/// Puts the content of `target`, or posts new content when it is null.
fn sendContent(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: Session,
    target: ?MxcUri,
    reader: *std.Io.Reader,
    content_length: u64,
    options: UploadOptions,
) Error!SendResult {
    if (options.filename) |name| if (!isFileName(name)) return .{ .failed = .invalid_request };
    if (options.max_upload_size) |max| if (content_length > max) return .{ .failed = .file_too_large };

    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writeUploadPath(&path.writer, target, options.filename) catch return error.OutOfMemory;
    const request = switch (try prepare(allocator, session, path.written())) {
        .ok => |request| request,
        .failed => |reason| return .{ .failed = reason },
    };
    defer request.deinit(allocator);

    const send = if (target == null) &HttpClient.postStream else &HttpClient.putStream;
    var response = send(client, allocator, request.url, reader, content_length, .{
        .content_type = options.content_type,
        .max_body_bytes = options.max_response_bytes,
        .timeout = options.timeout,
        .headers = &.{request.authorization()},
        .credential_policy = request.credential_policy,
        .progress = options.progress,
    }) catch |err| return .{ .failed = try transferFailure(err) };
    if (response.status == 200) return .{ .ok = response };
    defer response.deinit(allocator);
    return .{ .failed = try transport_error.statusFailure(Failure, allocator, response) };
}

fn writeUploadPath(w: *std.Io.Writer, target: ?MxcUri, filename: ?[]const u8) std.Io.Writer.Error!void {
    try w.writeAll("/_matrix/media/v3/upload");
    if (target) |source| {
        try w.writeByte('/');
        try writeSegments(w, source);
    }
    if (filename) |name| try w.print("?filename={f}", .{uri.escaped(name)});
}

/// `options` is a `DownloadOptions` or `ThumbnailOptions` already written to `path`.
fn receive(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: Session,
    path: []const u8,
    writer: *std.Io.Writer,
    options: anytype,
) Error!DownloadOutcome {
    const request = switch (try prepare(allocator, session, path)) {
        .ok => |request| request,
        .failed => |reason| return .{ .failed = reason },
    };
    defer request.deinit(allocator);
    var response = client.getStream(allocator, request.url, writer, .{
        .max_body_bytes = options.max_body_bytes,
        .max_error_body_bytes = options.max_error_body_bytes,
        .timeout = options.timeout,
        .retry = options.retry,
        .headers = &.{request.authorization()},
        .credential_policy = request.credential_policy,
        .progress = options.progress,
    }) catch |err| return .{ .failed = try transferFailure(err) };
    defer response.deinit(allocator);
    if (response.status != 200) return .{ .failed = try transport_error.statusFailure(Failure, allocator, .{
        .status = response.status,
        .body = response.error_body,
        .retry_after = response.retry_after,
    }) };

    const meta: DownloadMeta = .{
        .content_type = response.content_type,
        .content_disposition = response.content_disposition,
        .content_length = response.content_length,
        .bytes_written = response.bytes_written,
    };
    // Now owned by the outcome.
    response.content_type = null;
    response.content_disposition = null;
    return .{ .downloaded = meta };
}
