const std = @import("std");
const HttpClient = @This();
const connect = @import("connect.zig");
const retry = @import("retry.zig");
pub const RetryPolicy = @import("RetryPolicy.zig");

const max_redirect_location_bytes: usize = 8192;
// Bound each sleep slice so cancellation stays responsive even when an Io sleep
// misses an interrupt (for example macOS Threaded.sleepNanosleep signal races).
const max_sleep_slice_ns: i96 = 50 * std.time.ns_per_ms;
const stream_chunk_bytes: usize = 16 * 1024;

pub const default_max_body_bytes: usize = 1024 * 1024;
pub const default_max_error_body_bytes: usize = 64 * 1024;
pub const default_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } };
pub const json_content_type: []const u8 = "application/json";
pub const Header = std.http.Header;

client: std.http.Client,
/// Serializes the first root certificate load. Never held during network I/O.
tls_init_mutex: std.Io.Mutex = .init,

/// Guards only `Authorization` and `Cookie` headers against plaintext `http://` transmission.
/// Use HTTPS for sensitive data in request bodies and other custom headers.
/// This policy does not inspect their contents.
pub const CredentialPolicy = enum {
    /// Require `https://` when sending credential headers (`Authorization`, `Cookie`).
    /// Rejects plaintext `http://` even on loopback hosts.
    https_only,
    /// Allow credential headers on `https://`, and on `http://` only for explicit loopback hosts
    /// (`localhost` or `127.0.0.0/8`). Non-loopback `http://` is still rejected.
    allow_loopback_http,
};

pub const RedirectPolicy = union(enum) {
    /// Do not follow redirects; return the 3xx response to the caller.
    none,
    /// Follow HTTP 301, 302, 303, 307 and 308 redirects up to the given hop count.
    /// Rejects https-to-http downgrades, non-HTTP(S) schemes, embedded credentials,
    /// and missing, malformed or oversized Location headers.
    follow: u8,
};

pub const GetOptions = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = default_timeout,
    redirects: RedirectPolicy = .none,
    retry: RetryPolicy = .none,
    /// Borrowed custom headers validated before network I/O; incompatible with redirect following.
    headers: []const Header = &.{},
    credential_policy: CredentialPolicy = .https_only,
};

/// Options for `post`, `put` and `delete`.
pub const PostOptions = struct {
    /// Optional `Content-Type` header value (for example `json_content_type`).
    /// Conflicts with a `Content-Type` entry in `headers`.
    content_type: ?[]const u8 = null,
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = default_timeout,
    /// Borrowed custom headers validated before network I/O.
    headers: []const Header = &.{},
    credential_policy: CredentialPolicy = .https_only,
};

pub const Response = struct {
    status: u16,
    body: []u8,
    content_type: ?[]u8 = null,
    location: ?[]u8 = null,
    retry_after: ?[]u8 = null,
    etag: ?[]u8 = null,

    /// Releases all buffers owned by this response using the allocator passed to the request.
    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
        if (self.content_type) |value| allocator.free(value);
        if (self.location) |value| allocator.free(value);
        if (self.retry_after) |value| allocator.free(value);
        if (self.etag) |value| allocator.free(value);
        self.* = undefined;
    }
};

pub const Progress = struct {
    bytes_transferred: u64,
    /// Null when the size is unknown, as for chunked or compressed downloads.
    total_bytes: ?u64,
};

/// Reports transferred bytes after each non-empty chunk, with strictly increasing counts.
/// Runs synchronously on the task that called the request function and delays the transfer until it returns.
/// No client lock is held, so the callback may use the same `HttpClient`.
pub const ProgressCallback = struct {
    context: ?*anyopaque = null,
    on_progress: *const fn (context: ?*anyopaque, progress: Progress) void,
};

pub const StreamGetOptions = struct {
    /// Limits the decoded 2xx bytes passed to the writer.
    max_body_bytes: u64 = default_max_body_bytes,
    /// Limits `StreamResponse.error_body`.
    max_error_body_bytes: usize = default_max_error_body_bytes,
    timeout: std.Io.Timeout = default_timeout,
    redirects: RedirectPolicy = .none,
    /// Applies only until the first byte reaches the writer.
    retry: RetryPolicy = .none,
    /// Borrowed custom headers validated before network I/O; incompatible with redirect following.
    headers: []const Header = &.{},
    credential_policy: CredentialPolicy = .https_only,
    progress: ?ProgressCallback = null,
};

/// Options for `postStream` and `putStream`.
pub const StreamSendOptions = struct {
    /// Optional `Content-Type` header value. Conflicts with a `Content-Type` entry in `headers`.
    content_type: ?[]const u8 = null,
    /// Limits the buffered response body, not the upload.
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = default_timeout,
    /// Borrowed custom headers validated before network I/O.
    headers: []const Header = &.{},
    credential_policy: CredentialPolicy = .https_only,
    progress: ?ProgressCallback = null,
};

pub const StreamResponse = struct {
    status: u16,
    content_type: ?[]u8 = null,
    content_disposition: ?[]u8 = null,
    /// `Content-Length` as sent, so it counts compressed bytes when the body was compressed.
    content_length: ?u64 = null,
    location: ?[]u8 = null,
    retry_after: ?[]u8 = null,
    etag: ?[]u8 = null,
    /// Decoded bytes passed to the writer.
    bytes_written: u64 = 0,
    /// Body of a non-2xx response. None of it reaches the writer.
    error_body: []u8 = &.{},

    /// Releases all buffers owned by this response using the allocator passed to the request.
    pub fn deinit(self: *StreamResponse, allocator: std.mem.Allocator) void {
        allocator.free(self.error_body);
        if (self.content_type) |value| allocator.free(value);
        if (self.content_disposition) |value| allocator.free(value);
        if (self.location) |value| allocator.free(value);
        if (self.retry_after) |value| allocator.free(value);
        if (self.etag) |value| allocator.free(value);
        self.* = undefined;
    }
};

pub const Error = error{
    InvalidUrl,
    UnsupportedScheme,
    InvalidHeader,
    UnsupportedOptions,
    InsecureCredentials,
    ConnectionFailed,
    TlsFailed,
    InvalidResponse,
    TruncatedResponse,
    ResponseTooLarge,
    UnsupportedContentEncoding,
    TooManyRedirects,
    InvalidRedirect,
    InsecureRedirect,
    Timeout,
    Canceled,
    ConcurrencyUnavailable,
    OutOfMemory,
};

/// `WriteFailed` comes only from the caller's writer.
pub const StreamError = Error || error{WriteFailed};
/// `ReadFailed` comes only from the caller's reader. `UnexpectedEndOfStream` means that it ended
/// before `content_length` bytes.
pub const StreamSendError = Error || error{ ReadFailed, UnexpectedEndOfStream };
const TransferError = StreamError || StreamSendError;

/// `allocator` must be thread-safe; it backs the underlying connection pool and TLS state.
/// Keep the returned `HttpClient` at a stable address while in use until `deinit`.
pub fn init(allocator: std.mem.Allocator, io: std.Io) HttpClient {
    return .{ .client = .{ .allocator = allocator, .io = connect.wrap(io) } };
}

/// Closes pooled connections and releases client resources.
/// All in-flight requests must complete before calling `deinit`.
pub fn deinit(self: *HttpClient) void {
    self.client.deinit();
    self.* = undefined;
}

/// Performs an HTTP GET against an explicit http:// or https:// URL.
/// Returns a caller-owned `Response` for final HTTP statuses, including non-2xx responses.
/// Enforces a total deadline across attempts, redirects, body reading and retry waits when `options.timeout != .none`.
/// Rejects custom headers combined with redirect following, invalid/conflicting headers and disallowed plaintext credentials before connecting.
/// Timed requests require a concurrent `std.Io` implementation.
pub fn get(
    self: *HttpClient,
    allocator: std.mem.Allocator,
    url: []const u8,
    options: GetOptions,
) Error!Response {
    const uri = try parseAndValidateUri(url);
    const validated = try validateRequest(uri, options.headers, null, options.credential_policy, options.redirects);
    return self.executeBuffered(allocator, .{
        .method = .GET,
        .uri = uri,
        .headers = options.headers,
        .has_user_agent = validated.has_user_agent,
        .max_body_bytes = options.max_body_bytes,
        .redirects = options.redirects,
        .retry = options.retry,
    }, options.timeout);
}

/// Performs an HTTP POST of borrowed `body` bytes against an explicit http:// or https:// URL.
/// Never retries automatically and never follows redirects; 3xx and non-2xx responses are returned to the caller.
/// Rejects invalid/conflicting headers, framing/routing overrides and disallowed plaintext credentials before connecting.
/// `url`, `body`, `options.content_type` and `options.headers` are borrowed only for the duration of the call.
/// Timed requests require a concurrent `std.Io` implementation.
///
/// The server may have processed the request after any error except `InvalidUrl`, `UnsupportedScheme`,
/// `InvalidHeader`, `InsecureCredentials` and `ConcurrencyUnavailable`, which are returned before connecting.
pub fn post(
    self: *HttpClient,
    allocator: std.mem.Allocator,
    url: []const u8,
    body: []const u8,
    options: PostOptions,
) Error!Response {
    return self.sendBody(.POST, allocator, url, body, options);
}

/// Performs an HTTP PUT with the contract of `post`, including no automatic retry.
pub fn put(
    self: *HttpClient,
    allocator: std.mem.Allocator,
    url: []const u8,
    body: []const u8,
    options: PostOptions,
) Error!Response {
    return self.sendBody(.PUT, allocator, url, body, options);
}

/// Performs an HTTP DELETE without a body, with the contract of `post`, including no automatic retry.
pub fn delete(
    self: *HttpClient,
    allocator: std.mem.Allocator,
    url: []const u8,
    options: PostOptions,
) Error!Response {
    return self.sendBody(.DELETE, allocator, url, null, options);
}

fn sendBody(
    self: *HttpClient,
    method: std.http.Method,
    allocator: std.mem.Allocator,
    url: []const u8,
    body: ?[]const u8,
    options: PostOptions,
) Error!Response {
    const uri = try parseAndValidateUri(url);
    const validated = try validateRequest(uri, options.headers, options.content_type, options.credential_policy, .none);
    return self.executeBuffered(allocator, .{
        .method = method,
        .uri = uri,
        .body = body,
        .content_type = options.content_type,
        .headers = options.headers,
        .has_user_agent = validated.has_user_agent,
        .max_body_bytes = options.max_body_bytes,
        .redirects = .none,
        .retry = .none,
    }, options.timeout);
}

/// Performs an HTTP GET with the validation, redirect and deadline rules of `get`, passing a 2xx body
/// to `writer` in bounded chunks. Other statuses leave `writer` untouched and fill `error_body`.
/// Retries stop once `writer` has received a byte.
///
/// Does not flush `writer`; the caller must flush it after success. After an error it may hold part of the
/// body, never more than `options.max_body_bytes`, and the caller should discard it.
///
/// With a timeout, a concurrent task uses `writer` while this call blocks. That task has finished by the time
/// the call returns. Expiry or cancellation interrupts a writer blocked in `std.Io` operations, but cannot
/// interrupt other blocking code. Without a timeout, cancellation during a write surfaces as `WriteFailed`.
pub fn getStream(
    self: *HttpClient,
    allocator: std.mem.Allocator,
    url: []const u8,
    writer: *std.Io.Writer,
    options: StreamGetOptions,
) StreamError!StreamResponse {
    const uri = try parseAndValidateUri(url);
    const validated = try validateRequest(uri, options.headers, null, options.credential_policy, options.redirects);
    var sink: Sink = .{ .writer = writer, .max_bytes = options.max_body_bytes };
    return self.executeWithTimeout(allocator, .{
        .method = .GET,
        .uri = uri,
        .headers = options.headers,
        .has_user_agent = validated.has_user_agent,
        .max_body_bytes = options.max_error_body_bytes,
        .redirects = options.redirects,
        .retry = options.retry,
        .sink = &sink,
        .progress = if (options.progress) |callback| .{ .callback = callback } else null,
    }, options.timeout) catch |err| switch (err) {
        error.ReadFailed, error.UnexpectedEndOfStream => unreachable, // No source.
        else => |e| return e,
    };
}

/// Performs an HTTP POST of exactly `content_length` bytes from `reader`, sent in bounded chunks.
/// Has the contract of `post`, including no automatic retry and no redirects, and buffers the response.
/// Reads nothing before connecting and nothing past `content_length`. If `reader` fails or ends early, closes the
/// connection so that the server cannot accept a short body.
///
/// With a timeout, a concurrent task uses `reader` while this call blocks. That task has finished by the time
/// the call returns. Expiry or cancellation interrupts a reader blocked in `std.Io` operations, but cannot
/// interrupt other blocking code. Without a timeout, cancellation during a read surfaces as `ReadFailed`.
pub fn postStream(
    self: *HttpClient,
    allocator: std.mem.Allocator,
    url: []const u8,
    reader: *std.Io.Reader,
    content_length: u64,
    options: StreamSendOptions,
) StreamSendError!Response {
    return self.sendStream(.POST, allocator, url, reader, content_length, options);
}

/// Performs an HTTP PUT with the contract of `postStream`.
pub fn putStream(
    self: *HttpClient,
    allocator: std.mem.Allocator,
    url: []const u8,
    reader: *std.Io.Reader,
    content_length: u64,
    options: StreamSendOptions,
) StreamSendError!Response {
    return self.sendStream(.PUT, allocator, url, reader, content_length, options);
}

fn sendStream(
    self: *HttpClient,
    method: std.http.Method,
    allocator: std.mem.Allocator,
    url: []const u8,
    reader: *std.Io.Reader,
    content_length: u64,
    options: StreamSendOptions,
) StreamSendError!Response {
    const uri = try parseAndValidateUri(url);
    const validated = try validateRequest(uri, options.headers, options.content_type, options.credential_policy, .none);
    const response = self.executeWithTimeout(allocator, .{
        .method = method,
        .uri = uri,
        .source = .{ .reader = reader, .content_length = content_length },
        .content_type = options.content_type,
        .headers = options.headers,
        .has_user_agent = validated.has_user_agent,
        .max_body_bytes = options.max_body_bytes,
        .progress = if (options.progress) |callback| .{ .callback = callback } else null,
    }, options.timeout) catch |err| switch (err) {
        error.WriteFailed => unreachable, // No sink.
        else => |e| return e,
    };
    return bufferedResponse(response);
}

const ValidatedHeaders = struct {
    has_user_agent: bool = false,
};

const RequestSpec = struct {
    method: std.http.Method,
    uri: std.Uri,
    body: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
    headers: []const Header = &.{},
    has_user_agent: bool = false,
    max_body_bytes: usize = default_max_body_bytes,
    redirects: RedirectPolicy = .none,
    retry: RetryPolicy = .none,
    /// Receives 2xx bodies; `max_body_bytes` then limits only other bodies.
    sink: ?*Sink = null,
    source: ?Source = null,
    progress: ?ProgressReporter = null,
};

const Sink = struct {
    writer: *std.Io.Writer,
    max_bytes: u64,
    written: u64 = 0,
};

const Source = struct {
    reader: *std.Io.Reader,
    content_length: u64,
};

const RequestEvent = union(enum) {
    request: TransferError!StreamResponse,
    timer: std.Io.Cancelable!void,
    progress: Progress,
};

const ProgressReporter = struct {
    callback: ProgressCallback,
    /// Set when a concurrent task performs the request: the calling task then runs the callback
    /// and acknowledges it before the transfer continues.
    relay: ?struct {
        events: *std.Io.Queue(RequestEvent),
        acks: *std.Io.Queue(bool),
    } = null,

    fn report(self: ProgressReporter, io: std.Io, progress: Progress) std.Io.Cancelable!void {
        const relay = self.relay orelse return self.callback.on_progress(self.callback.context, progress);
        relay.events.putOne(io, .{ .progress = progress }) catch return error.Canceled;
        _ = relay.acks.getOne(io) catch return error.Canceled;
    }
};

fn executeBuffered(
    self: *HttpClient,
    allocator: std.mem.Allocator,
    spec: RequestSpec,
    timeout: std.Io.Timeout,
) Error!Response {
    const response = self.executeWithTimeout(allocator, spec, timeout) catch |err| switch (err) {
        error.WriteFailed, error.ReadFailed, error.UnexpectedEndOfStream => unreachable, // No sink or source.
        else => |e| return e,
    };
    return bufferedResponse(response);
}

/// Moves the buffers of a response received without a sink.
fn bufferedResponse(response: StreamResponse) Response {
    std.debug.assert(response.content_disposition == null);
    return .{
        .status = response.status,
        .body = response.error_body,
        .content_type = response.content_type,
        .location = response.location,
        .retry_after = response.retry_after,
        .etag = response.etag,
    };
}

fn executeWithTimeout(
    self: *HttpClient,
    allocator: std.mem.Allocator,
    spec: RequestSpec,
    timeout: std.Io.Timeout,
) TransferError!StreamResponse {
    const io = self.client.io;
    const deadline = timeout.toTimestamp(io) orelse {
        return self.execute(allocator, spec, null, null);
    };
    io.checkCancel() catch return error.Canceled;
    if (deadline.durationFromNow(io).raw.nanoseconds <= 0) return error.Timeout;

    // Shared stop flag ensures sibling tasks abort within one sleep slice even if
    // std.Io.Group.cancel fails to deliver cancellation to a worker (observed on aarch64-macos).
    var canceled: std.atomic.Value(bool) = .init(false);
    // Room for both results and the single unacknowledged progress report, so no task blocks on a full queue.
    var queue_buf: [3]RequestEvent = undefined;
    var select = std.Io.Select(RequestEvent).init(io, &queue_buf);
    var ack_buf: [1]bool = undefined;
    var acks = std.Io.Queue(bool).init(&ack_buf);
    defer {
        canceled.store(true, .release);
        acks.close(io);
        while (select.cancel()) |remaining| switch (remaining) {
            .request => |res| if (res) |resp| {
                var owned = resp;
                owned.deinit(allocator);
            } else |_| {},
            .timer, .progress => {},
        };
    }
    var concurrent_spec = spec;
    if (concurrent_spec.progress) |*reporter| reporter.relay = .{ .events = &select.queue, .acks = &acks };

    // The request goes last, so `ConcurrencyUnavailable` proves that nothing was sent.
    try select.concurrent(.timer, waitDeadline, .{ deadline, io, &canceled });
    try select.concurrent(.request, execute, .{ self, allocator, concurrent_spec, deadline, &canceled });

    while (true) switch (try select.await()) {
        .request => |result| return result,
        .timer => return error.Timeout,
        .progress => |progress| {
            const callback = spec.progress.?.callback;
            callback.on_progress(callback.context, progress);
            try io.checkCancel();
            acks.putOneUncancelable(io, true) catch unreachable; // Closed only on return.
        },
    };
}

fn checkCanceled(io: std.Io, canceled: ?*const std.atomic.Value(bool)) std.Io.Cancelable!void {
    if (canceled) |flag| {
        if (flag.load(.acquire)) return error.Canceled;
    }
    try io.checkCancel();
}

fn waitDeadline(
    deadline: std.Io.Clock.Timestamp,
    io: std.Io,
    canceled: ?*const std.atomic.Value(bool),
) std.Io.Cancelable!void {
    try checkCanceled(io, canceled);
    while (true) {
        const remaining_ns = deadline.durationFromNow(io).raw.nanoseconds;
        if (remaining_ns <= 0) return;
        try io.sleep(.fromNanoseconds(@min(remaining_ns, max_sleep_slice_ns)), deadline.clock);
        try checkCanceled(io, canceled);
    }
}

fn nextRandomU64(io: std.Io) u64 {
    var value: u64 = undefined;
    io.random(std.mem.asBytes(&value));
    return value;
}

/// Shared cancellable backoff wait. Returns Timeout if the full delay cannot fit.
pub fn sleepBeforeRetry(
    io: std.Io,
    deadline: ?std.Io.Clock.Timestamp,
    delay_ms: u64,
    canceled: ?*const std.atomic.Value(bool),
) (std.Io.Cancelable || std.Io.Timeout.Error)!void {
    try checkCanceled(io, canceled);
    const delay_ns: i96 = @as(i96, delay_ms) * std.time.ns_per_ms;
    if (deadline) |dl| {
        const remaining_ns = dl.durationFromNow(io).raw.nanoseconds;
        if (remaining_ns <= 0 or delay_ns >= remaining_ns) return error.Timeout;
    }
    if (delay_ms == 0) return;

    const target: std.Io.Clock.Timestamp = .{
        .clock = .awake,
        .raw = .{ .nanoseconds = std.Io.Clock.awake.now(io).nanoseconds +| delay_ns },
    };
    while (true) {
        const remaining_delay_ns = target.durationFromNow(io).raw.nanoseconds;
        if (remaining_delay_ns <= 0) break;

        const slice_ns = @min(remaining_delay_ns, max_sleep_slice_ns);
        if (deadline) |dl| {
            const remaining_dl_ns = dl.durationFromNow(io).raw.nanoseconds;
            if (remaining_dl_ns <= 0 or remaining_delay_ns >= remaining_dl_ns) return error.Timeout;
        }

        try io.sleep(.fromNanoseconds(slice_ns), .awake);
        try checkCanceled(io, canceled);
    }
    if (deadline) |dl| {
        if (dl.durationFromNow(io).raw.nanoseconds <= 0) return error.Timeout;
    }
}

fn execute(
    self: *HttpClient,
    allocator: std.mem.Allocator,
    spec: RequestSpec,
    deadline: ?std.Io.Clock.Timestamp,
    canceled: ?*const std.atomic.Value(bool),
) TransferError!StreamResponse {
    const io = self.client.io;
    const policy = spec.retry;
    const operation: retry.Operation = .{ .method = spec.method, .repeatable_body = spec.method.safe() };
    if (policy.max_retries == 0 or !operation.isRetryable()) {
        try checkCanceled(io, canceled);
        return self.executeAttempt(allocator, spec, canceled);
    }
    var retries_used: u8 = 0;

    while (true) {
        try checkCanceled(io, canceled);
        var response = self.executeAttempt(allocator, spec, canceled) catch |err| {
            // Another attempt would repeat bytes the caller's writer already received.
            if (spec.sink) |sink| if (sink.written != 0) return err;
            try checkCanceled(io, canceled);
            const retryable = switch (err) {
                error.WriteFailed, error.ReadFailed, error.UnexpectedEndOfStream => false,
                else => |e| retry.shouldRetryError(policy, operation, e),
            };
            if (retries_used >= policy.max_retries or !retryable) return err;
            const delay_ms = policy.backoffDelayMs(retries_used, nextRandomU64(io));
            try sleepBeforeRetry(io, deadline, delay_ms, canceled);
            retries_used += 1;
            continue;
        };
        if (retries_used >= policy.max_retries or !retry.isRetryableStatus(response.status)) return response;

        const now_epoch_ms = std.Io.Clock.real.now(io).toMilliseconds();
        const decision = retry.decideResponse(
            policy,
            allocator,
            operation,
            retries_used,
            .{ .status = response.status, .body = response.error_body, .retry_after = response.retry_after },
            now_epoch_ms,
            nextRandomU64(io),
        ) catch |err| {
            response.deinit(allocator);
            return err;
        };
        if (decision == .return_response) return response;
        response.deinit(allocator);
        try sleepBeforeRetry(io, deadline, decision.retry, canceled);
        retries_used += 1;
    }
}

/// `std.http.Client` loads root certificates on its first HTTPS request, but concurrent first requests
/// each load them and then overwrite `now`, which TLS handshakes read without a lock. Once `now` is set,
/// `std.http.Client` never writes it again. A failed or canceled load leaves it null for the next request.
fn ensureTlsInitialized(self: *HttpClient) Error!void {
    if (std.http.Client.disable_tls) return;
    const client = &self.client;
    const io = client.io;
    try self.tls_init_mutex.lock(io);
    defer self.tls_init_mutex.unlock(io);
    if (client.now != null) return;

    const now = std.Io.Clock.real.now(io);
    // Windows certificate enumeration does not check cancellation.
    try io.checkCancel();
    // No handshake uses the bundle before `now` is set.
    if (@import("builtin").os.tag == .windows) {
        try self.loadWindowsRoots(now);
    } else client.ca_bundle.rescan(client.allocator, io, now) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => error.TlsFailed,
    };
    client.now = now;
}

// Zig 0.17 rescanWindows leaks the current context on allocation failure,
// triggering CertCloseStore's outstanding-context assertion in safety builds.
fn loadWindowsRoots(self: *HttpClient, now: std.Io.Timestamp) Error!void {
    const crypt = std.os.windows.crypt32;
    const store = crypt.CertOpenSystemStoreW(.NULL, std.unicode.utf8ToUtf16LeStringLiteral("ROOT")) orelse return error.TlsFailed;
    defer std.debug.assert(crypt.CertCloseStore(store, .{ .CHECK = std.debug.runtime_safety }).toBool());

    const bundle = &self.client.ca_bundle;
    bundle.bytes.clearRetainingCapacity();
    bundle.map.clearRetainingCapacity();
    var current = crypt.CertEnumCertificatesInStore(store, null);
    while (current) |cert| : (current = crypt.CertEnumCertificatesInStore(store, cert)) {
        // Advancing the enumeration releases cert on the success path.
        errdefer std.debug.assert(crypt.CertFreeCertificateContext(cert).toBool());
        try self.client.io.checkCancel();
        const start = std.math.cast(u32, bundle.bytes.items.len) orelse return error.TlsFailed;
        try bundle.bytes.appendSlice(self.client.allocator, cert.pbCertEncoded[0..cert.cbCertEncoded]);
        bundle.parseCert(self.client.allocator, start, now.toSeconds()) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.TlsFailed,
        };
    }
}

fn executeAttempt(
    self: *HttpClient,
    allocator: std.mem.Allocator,
    spec: RequestSpec,
    canceled: ?*const std.atomic.Value(bool),
) TransferError!StreamResponse {
    var current_uri = spec.uri;
    var redirect_storage: [max_redirect_location_bytes]u8 = undefined;
    var aux_buf: []u8 = &redirect_storage;
    var redirects_remaining: ?u8 = switch (spec.redirects) {
        .none => null,
        .follow => |max_hops| max_hops,
    };

    while (true) {
        // A redirect can also make the first HTTPS request.
        if (std.mem.eql(u8, current_uri.scheme, "https")) try self.ensureTlsInitialized();
        var req = self.client.request(spec.method, current_uri, .{
            .redirect_behavior = .unhandled,
            .keep_alive = true,
            .headers = .{
                // Transport never attaches implicit credentials from URL components.
                .authorization = .omit,
                .user_agent = if (spec.has_user_agent) .omit else .default,
                .content_type = if (spec.content_type) |ct| .{ .override = ct } else .default,
            },
            .extra_headers = spec.headers,
        }) catch |err| return mapRequestError(err);
        defer req.deinit();
        errdefer if (req.connection) |conn| {
            conn.closing = true;
        };

        if (spec.body) |payload| {
            req.transfer_encoding = .{ .content_length = payload.len };
            var body_writer = req.sendBodyUnflushed(&.{}) catch return mapWriteError(req.connection);
            if (payload.len != 0) {
                body_writer.writer.writeAll(payload) catch return mapWriteError(req.connection);
            }
            body_writer.end() catch return mapWriteError(req.connection);
            // Flush both the TLS record layer and underlying socket writer.
            req.connection.?.flush() catch return mapWriteError(req.connection);
        } else if (spec.source) |source| {
            try sendSource(&req, source, spec.progress, self.client.io, canceled);
        } else {
            req.sendBodiless() catch return mapWriteError(req.connection);
        }

        var response = req.receiveHead(&.{}) catch |err| return mapReceiveHeadError(err, req.connection);
        // Interim responses such as 103 precede the final response on this connection.
        while (response.head.status.class() == .informational) {
            if (response.head.status == .switching_protocols) return error.InvalidResponse;
            response = req.receiveHead(&.{}) catch |err| return mapReceiveHeadError(err, req.connection);
        }
        const head = &response.head;

        // RFC 9112 §6.3: close connections that send conflicting framing headers.
        // RFC 9110 §15.5.9: avoid pooling connections that returned 408 Request Timeout.
        if ((head.transfer_encoding != .none and head.content_length != null) or head.status == .request_timeout) {
            if (req.connection) |conn| conn.closing = true;
        }

        const status_code: u16 = @backingInt(head.status);

        if (redirects_remaining) |*remaining| {
            if (isRedirectStatus(head.status)) {
                if (remaining.* == 0) return error.TooManyRedirects;
                const location = head.location orelse return error.InvalidRedirect;
                const next_uri = try resolveRedirect(current_uri, location, &aux_buf);
                // Reuse the connection only when the redirect body is explicitly empty;
                // never drain an untrusted redirect payload.
                if (head.transfer_encoding == .none and head.content_length == 0) {
                    _ = response.reader(&.{});
                } else if (req.connection) |conn| {
                    conn.closing = true;
                }
                current_uri = next_uri;
                remaining.* -= 1;
                continue;
            }
        }

        // Duplicate metadata before initializing the body reader, which invalidates `head` slices.
        const content_type = if (head.content_type) |value| try allocator.dupe(u8, value) else null;
        errdefer if (content_type) |value| allocator.free(value);

        const content_disposition = if (spec.sink == null) null else if (head.content_disposition) |value|
            try allocator.dupe(u8, value)
        else
            null;
        errdefer if (content_disposition) |value| allocator.free(value);

        const location = if (head.location) |value| try allocator.dupe(u8, value) else null;
        errdefer if (location) |value| allocator.free(value);

        const retry_after = if (findHeader(head.*, "retry-after")) |value| try allocator.dupe(u8, value) else null;
        errdefer if (retry_after) |value| allocator.free(value);

        const etag = if (findHeader(head.*, "etag")) |value| try allocator.dupe(u8, value) else null;
        errdefer if (etag) |value| allocator.free(value);

        var result: StreamResponse = .{
            .status = status_code,
            .content_type = content_type,
            .content_disposition = content_disposition,
            .content_length = if (head.transfer_encoding == .none) head.content_length else null,
            .location = location,
            .retry_after = retry_after,
            .etag = etag,
        };
        if (head.status == .no_content or head.status == .not_modified) {
            req.reader.state = .ready;
            return result;
        }
        const sink = if (head.status.class() == .success) spec.sink else null;

        const content_encoding = head.content_encoding;
        const transfer_encoding = head.transfer_encoding;
        const content_length = head.content_length;

        if (content_encoding == .identity and transfer_encoding == .none) {
            if (content_length) |len| {
                if (len > if (sink) |s| s.max_bytes else spec.max_body_bytes) return error.ResponseTooLarge;
            }
        }

        const decompress_buf: []u8 = switch (content_encoding) {
            .identity => &.{},
            .deflate, .gzip => try allocator.alloc(u8, std.compress.flate.max_window_len),
            .zstd => try allocator.alloc(u8, std.compress.zstd.default_window_len),
            .compress => return error.UnsupportedContentEncoding,
        };
        defer if (decompress_buf.len != 0) allocator.free(decompress_buf);

        var transfer_buf: [256]u8 = undefined;
        var decompress: std.http.Decompress = .{ .none = undefined };
        const body_reader = response.readerDecompressing(&transfer_buf, &decompress, decompress_buf);

        if (sink) |s| {
            const total_bytes = if (content_encoding == .identity) result.content_length else null;
            try streamToSink(&response, body_reader, &decompress, content_encoding, s, total_bytes, spec.progress, canceled);
            result.bytes_written = s.written;
            return result;
        }

        const effective_limit = @min(spec.max_body_bytes, std.math.maxInt(usize) - 2);
        const body = body_reader.allocRemaining(allocator, .limited(effective_limit)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.StreamTooLong => return error.ResponseTooLarge,
            error.ReadFailed => return mapBodyReadError(&response, content_encoding, &decompress, req.connection),
        };
        errdefer allocator.free(body);

        if (content_encoding == .identity and (content_length != null or transfer_encoding == .chunked) and req.reader.state != .ready) {
            return error.TruncatedResponse;
        }

        result.error_body = body;
        return result;
    }
}

/// Sends the request head and exactly `source.content_length` bytes. On error the caller closes the connection.
fn sendSource(
    req: *std.http.Client.Request,
    source: Source,
    progress: ?ProgressReporter,
    io: std.Io,
    canceled: ?*const std.atomic.Value(bool),
) TransferError!void {
    req.transfer_encoding = .{ .content_length = source.content_length };
    var body_writer = req.sendBodyUnflushed(&.{}) catch return mapWriteError(req.connection);
    var chunk_buf: [stream_chunk_bytes]u8 = undefined;
    var sent: u64 = 0;
    while (sent < source.content_length) {
        try checkCanceled(io, canceled);
        const chunk = chunk_buf[0..@min(chunk_buf.len, source.content_length - sent)];
        if (try source.reader.readSliceShort(chunk) < chunk.len) return error.UnexpectedEndOfStream;
        body_writer.writer.writeAll(chunk) catch return mapWriteError(req.connection);
        sent += chunk.len;
        if (progress) |reporter| {
            // Report only bytes that left the TLS and socket buffers.
            req.connection.?.flush() catch return mapWriteError(req.connection);
            try reporter.report(io, .{
                .bytes_transferred = sent,
                .total_bytes = source.content_length,
            });
        }
    }
    body_writer.end() catch return mapWriteError(req.connection);
    req.connection.?.flush() catch return mapWriteError(req.connection);
}

/// Passes the decoded body to the caller's writer as it arrives. On error the caller closes the connection.
fn streamToSink(
    response: *const std.http.Client.Response,
    body_reader: *std.Io.Reader,
    decompress: *const std.http.Decompress,
    content_encoding: std.http.ContentEncoding,
    sink: *Sink,
    total_bytes: ?u64,
    progress: ?ProgressReporter,
    canceled: ?*const std.atomic.Value(bool),
) TransferError!void {
    const req = response.request;
    const io = req.client.io;
    var chunk_buf: [stream_chunk_bytes]u8 = undefined;
    while (true) {
        try checkCanceled(io, canceled);
        // Without this bound, readVec would hold decoded bytes back until it has read more input.
        const pending = body_reader.bufferedLen();
        const limit = if (pending == 0) chunk_buf.len else @min(pending, chunk_buf.len);
        var data = [_][]u8{chunk_buf[0..limit]};
        const len = body_reader.readVec(&data) catch |err| switch (err) {
            error.EndOfStream => break,
            error.ReadFailed => return mapBodyReadError(response, content_encoding, decompress, req.connection),
        };
        if (len == 0) continue;
        if (len > sink.max_bytes - sink.written) return error.ResponseTooLarge;
        try sink.writer.writeAll(chunk_buf[0..len]);
        sink.written += len;
        if (progress) |reporter| try reporter.report(io, .{
            .bytes_transferred = sink.written,
            .total_bytes = total_bytes,
        });
    }

    // A close-delimited body has no framing to check.
    if (req.response_transfer_encoding == .none and req.response_content_length == null) return;
    if (content_encoding != .identity) {
        // The decoder stops at the end of the first compressed member. Reading on consumes the final chunk
        // and detects a body that was cut or continues with data the writer never received.
        const trailing = req.reader.interface.discardShort(1) catch
            return mapBodyReadError(response, .identity, decompress, req.connection);
        if (trailing != 0) return error.InvalidResponse;
    }
    if (req.reader.state != .ready) return error.TruncatedResponse;
}

fn validateRequest(
    uri: std.Uri,
    headers: []const Header,
    explicit_content_type: ?[]const u8,
    credential_policy: CredentialPolicy,
    redirects: RedirectPolicy,
) Error!ValidatedHeaders {
    if (explicit_content_type) |ct| {
        if (!isValidContentType(ct)) return error.InvalidHeader;
    }

    var has_credentials = false;
    var has_user_agent = false;
    for (headers, 0..) |header, i| {
        if (!isValidHeaderName(header.name)) return error.InvalidHeader;
        if (isForbiddenHeaderName(header.name)) return error.InvalidHeader;
        if (!isValidHeaderValue(header.value)) return error.InvalidHeader;

        if (std.ascii.eqlIgnoreCase(header.name, "content-type")) {
            if (explicit_content_type != null) return error.InvalidHeader;
            if (!isValidContentType(header.value)) return error.InvalidHeader;
        } else if (isCredentialHeaderName(header.name)) {
            if (header.value.len == 0) return error.InvalidHeader;
            has_credentials = true;
        } else if (std.ascii.eqlIgnoreCase(header.name, "user-agent")) {
            if (header.value.len == 0) return error.InvalidHeader;
            has_user_agent = true;
        }

        for (headers[0..i]) |prev| {
            if (std.ascii.eqlIgnoreCase(prev.name, header.name)) return error.InvalidHeader;
        }
    }

    if (has_credentials and std.mem.eql(u8, uri.scheme, "http")) {
        const allowed = credential_policy == .allow_loopback_http and isLoopbackUri(uri);
        if (!allowed) return error.InsecureCredentials;
    }

    if (redirects != .none and headers.len != 0) {
        return error.UnsupportedOptions;
    }

    return .{ .has_user_agent = has_user_agent };
}

fn isTokenChar(byte: u8) bool {
    return switch (byte) {
        '0'...'9',
        'A'...'Z',
        'a'...'z',
        '!',
        '#',
        '$',
        '%',
        '&',
        '\'',
        '*',
        '+',
        '-',
        '.',
        '^',
        '_',
        '`',
        '|',
        '~',
        => true,
        else => false,
    };
}

fn isValidHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |byte| {
        if (!isTokenChar(byte)) return false;
    }
    return true;
}

fn isValidHeaderValue(value: []const u8) bool {
    if (value.len == 0) return true;
    if (value[0] == ' ' or value[0] == '\t') return false;
    if (value[value.len - 1] == ' ' or value[value.len - 1] == '\t') return false;
    for (value) |byte| {
        if (byte == '\t') continue;
        if (byte < 0x20 or byte >= 0x7f) return false;
    }
    return true;
}

fn isValidContentType(value: []const u8) bool {
    if (value.len == 0 or !isValidHeaderValue(value)) return false;
    const semi = std.mem.findScalar(u8, value, ';') orelse value.len;
    const media_type = std.mem.trimEnd(u8, value[0..semi], " \t");
    const slash = std.mem.findScalar(u8, media_type, '/') orelse return false;
    return isValidHeaderName(media_type[0..slash]) and isValidHeaderName(media_type[slash + 1 ..]);
}

fn isForbiddenHeaderName(name: []const u8) bool {
    const forbidden = [_][]const u8{
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "expect",
        "proxy-connection",
        "proxy-authorization",
        "accept-encoding",
    };
    for (forbidden) |blocked| {
        if (std.ascii.eqlIgnoreCase(name, blocked)) return true;
    }
    return false;
}

fn isCredentialHeaderName(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "authorization") or
        std.ascii.eqlIgnoreCase(name, "cookie");
}

fn isLoopbackUri(uri: std.Uri) bool {
    const host_component = uri.host orelse return false;
    const raw_host = switch (host_component) {
        .raw, .percent_encoded => |slice| slice,
    };
    if (raw_host.len == 0 or std.mem.findScalar(u8, raw_host, '%') != null) return false;
    if (std.ascii.eqlIgnoreCase(raw_host, "localhost")) return true;
    if (std.Io.net.Ip4Address.parse(raw_host, 0)) |ip4| {
        return ip4.bytes[0] == 127;
    } else |_| {}
    return false;
}

fn parseAndValidateUri(url: []const u8) Error!std.Uri {
    for (url) |byte| {
        if (byte <= 0x20 or byte >= 0x7f) return error.InvalidUrl;
    }
    const parsed = std.Uri.parse(url) catch return error.InvalidUrl;
    const scheme = normalizeHttpScheme(parsed.scheme) orelse return error.UnsupportedScheme;
    if (parsed.user != null or parsed.password != null) return error.InvalidUrl;
    var host_buf: [std.Io.net.HostName.max_len]u8 = undefined;
    _ = std.Io.net.HostName.fromUri(parsed, &host_buf) catch return error.InvalidUrl;
    var normalized = parsed;
    normalized.scheme = scheme;
    return normalized;
}

fn resolveRedirect(current: std.Uri, location: []const u8, aux_buf: *[]u8) Error!std.Uri {
    if (location.len == 0 or location.len > aux_buf.*.len) return error.InvalidRedirect;
    for (location) |byte| {
        if (byte == 0 or byte == '\r' or byte == '\n') return error.InvalidRedirect;
    }
    @memcpy(aux_buf.*[0..location.len], location);
    const next = current.resolveInPlace(location.len, aux_buf) catch return error.InvalidRedirect;
    const next_scheme = normalizeHttpScheme(next.scheme) orelse return error.InvalidRedirect;
    if (std.mem.eql(u8, current.scheme, "https") and std.mem.eql(u8, next_scheme, "http")) {
        return error.InsecureRedirect;
    }
    if (next.user != null or next.password != null) return error.InvalidRedirect;
    var host_buf: [std.Io.net.HostName.max_len]u8 = undefined;
    _ = std.Io.net.HostName.fromUri(next, &host_buf) catch return error.InvalidRedirect;
    var normalized = next;
    normalized.scheme = next_scheme;
    return normalized;
}

fn normalizeHttpScheme(scheme: []const u8) ?[]const u8 {
    if (std.ascii.eqlIgnoreCase(scheme, "http")) return "http";
    if (std.ascii.eqlIgnoreCase(scheme, "https")) return "https";
    return null;
}

fn isRedirectStatus(status: std.http.Status) bool {
    return switch (status) {
        .moved_permanently,
        .found,
        .see_other,
        .temporary_redirect,
        .permanent_redirect,
        => true,
        else => false,
    };
}

fn findHeader(head: std.http.Client.Response.Head, name: []const u8) ?[]const u8 {
    var it = head.iterateHeaders();
    while (it.next()) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, name)) return header.value;
    }
    return null;
}

fn mapRequestError(err: std.http.Client.RequestError) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.UnsupportedUriScheme => error.UnsupportedScheme,
        error.UriMissingHost, error.InvalidHostName => error.InvalidUrl,
        error.TlsInitializationFailed, error.CertificateBundleLoadFailure => error.TlsFailed,
        else => error.ConnectionFailed,
    };
}

fn mapWriteError(connection: ?*const std.http.Client.Connection) Error {
    if (connection) |conn| {
        if (conn.stream_writer.err) |err| {
            if (err == error.Canceled) return error.Canceled;
        }
    }
    return error.ConnectionFailed;
}

fn mapReceiveHeadError(
    err: std.http.Client.Request.ReceiveHeadError,
    connection: ?*const std.http.Client.Connection,
) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.ReadFailed => mapReadError(connection),
        error.WriteFailed => mapWriteError(connection),
        error.HttpContentEncodingUnsupported => error.UnsupportedContentEncoding,
        error.HttpRequestTruncated, error.HttpConnectionClosing, error.HttpChunkTruncated => error.TruncatedResponse,
        error.HttpHeadersInvalid, error.HttpHeadersOversize, error.HttpChunkInvalid => error.InvalidResponse,
        error.UnsupportedUriScheme => error.UnsupportedScheme,
        error.TlsInitializationFailed, error.CertificateBundleLoadFailure => error.TlsFailed,
        error.TooManyHttpRedirects => error.TooManyRedirects,
        error.HttpRedirectLocationMissing,
        error.HttpRedirectLocationOversize,
        error.HttpRedirectLocationInvalid,
        error.RedirectRequiresResend,
        => error.InvalidRedirect,
        else => error.ConnectionFailed,
    };
}

fn mapBodyReadError(
    response: *const std.http.Client.Response,
    content_encoding: std.http.ContentEncoding,
    decompress: *const std.http.Decompress,
    connection: ?*const std.http.Client.Connection,
) Error {
    if (connection) |conn| {
        if (conn.stream_reader.err) |err| {
            if (err == error.Canceled) return error.Canceled;
        }
    }
    if (response.bodyErr()) |body_err| {
        return switch (body_err) {
            error.HttpChunkTruncated => error.TruncatedResponse,
            error.HttpChunkInvalid, error.HttpHeadersOversize => error.InvalidResponse,
        };
    }
    if (content_encoding != .identity) {
        switch (decompress.*) {
            .flate => |flate| if (flate.err) |err| return if (err == error.EndOfStream) error.TruncatedResponse else error.InvalidResponse,
            .zstd => |zstd| if (zstd.err) |err| return if (err == error.EndOfStream) error.TruncatedResponse else error.InvalidResponse,
            .none => {},
        }
    }
    return mapReadError(connection);
}

fn mapReadError(connection: ?*const std.http.Client.Connection) Error {
    if (connection) |conn| {
        if (conn.stream_reader.err) |err| {
            return if (err == error.Canceled) error.Canceled else error.ConnectionFailed;
        }
        if (conn.protocol == .tls) return error.TlsFailed;
    }
    return error.InvalidResponse;
}

test "parseAndValidateUri normalizes HTTP(S) schemes and rejects credentials and other schemes" {
    const uri = try parseAndValidateUri("HTTPS://Example.org:8448/_matrix/client/versions");
    try std.testing.expectEqualStrings("https", uri.scheme);
    try std.testing.expectEqual(@as(?u16, 8448), uri.port);

    try std.testing.expectError(error.InvalidUrl, parseAndValidateUri(""));
    try std.testing.expectError(error.InvalidUrl, parseAndValidateUri("http:///no-host"));
    try std.testing.expectError(error.InvalidUrl, parseAndValidateUri("https://alice:secret@example.org/"));
    try std.testing.expectError(error.UnsupportedScheme, parseAndValidateUri("ws://example.org/"));
    try std.testing.expectError(error.UnsupportedScheme, parseAndValidateUri("ftp://example.org/"));
}

test "resolveRedirect blocks https-to-http downgrades, bad schemes and credentials" {
    const https_base = try parseAndValidateUri("https://example.org/a/b");
    var storage: [256]u8 = undefined;

    {
        var aux: []u8 = &storage;
        const resolved = try resolveRedirect(https_base, "../c?x=1", &aux);
        try std.testing.expectEqualStrings("https", resolved.scheme);
        try std.testing.expectEqualStrings("/c", resolved.path.percent_encoded);
        try std.testing.expectEqualStrings("x=1", resolved.query.?.percent_encoded);
    }
    {
        var aux: []u8 = &storage;
        try std.testing.expectError(error.InsecureRedirect, resolveRedirect(https_base, "http://example.org/downgrade", &aux));
    }
    {
        var aux: []u8 = &storage;
        try std.testing.expectError(error.InvalidRedirect, resolveRedirect(https_base, "wss://example.org/socket", &aux));
    }
    {
        var aux: []u8 = &storage;
        try std.testing.expectError(error.InvalidRedirect, resolveRedirect(https_base, "https://u:p@example.org/leak", &aux));
    }
    {
        var aux: []u8 = &storage;
        try std.testing.expectError(error.InvalidRedirect, resolveRedirect(https_base, "", &aux));
    }
    {
        var aux: []u8 = storage[0..4];
        try std.testing.expectError(error.InvalidRedirect, resolveRedirect(https_base, "/too-long-for-buffer", &aux));
    }
}

test "retry cannot start after a delayed wakeup" {
    const Clock = struct {
        elapsed: i96 = 0,
        fn now(ptr: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
            const clock: *@This() = @ptrCast(@alignCast(ptr.?));
            return .{ .nanoseconds = clock.elapsed };
        }
        fn sleep(ptr: ?*anyopaque, _: std.Io.Timeout) std.Io.Cancelable!void {
            const clock: *@This() = @ptrCast(@alignCast(ptr.?));
            clock.elapsed += 200 * std.time.ns_per_ms;
        }
        fn cancelSleep(_: ?*anyopaque, _: std.Io.Timeout) std.Io.Cancelable!void {
            return error.Canceled;
        }
        fn checkCancel(_: ?*anyopaque) std.Io.Cancelable!void {}
    };
    var clock = Clock{};
    var table = std.testing.io.vtable.*;
    table.now = Clock.now;
    table.sleep = Clock.sleep;
    table.checkCancel = Clock.checkCancel;
    const io: std.Io = .{ .userdata = &clock, .vtable = &table };
    const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake } };
    try std.testing.expectError(error.Timeout, sleepBeforeRetry(io, timeout.toTimestamp(io), 50, null));
    table.sleep = Clock.cancelSleep;
    try std.testing.expectError(error.Canceled, sleepBeforeRetry(io, timeout.toTimestamp(io), 50, null));
    try std.testing.expectError(error.Canceled, sleepBeforeRetry(io, null, 50, null));
}

test "bounded waits honor cancellation, delay and deadline when sleep is uninterruptible" {
    const FakeIo = struct {
        elapsed_ns: i96 = 0,
        cancel_at_ns: ?i96 = null,
        flag_at_ns: ?i96 = null,
        cancel_flag: ?*std.atomic.Value(bool) = null,
        sleep_calls: usize = 0,
        max_slice_ns: i96 = 0,
        overshoot_ns: i96 = 0,

        fn now(ptr: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            return .{ .nanoseconds = self.elapsed_ns };
        }

        fn sleep(ptr: ?*anyopaque, timeout: std.Io.Timeout) std.Io.Cancelable!void {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            const step_ns: i96 = switch (timeout) {
                .none => 60 * std.time.ns_per_s,
                .duration => |d| d.raw.nanoseconds,
                .deadline => |dl| dl.raw.nanoseconds - self.elapsed_ns,
            };
            self.sleep_calls += 1;
            if (step_ns > self.max_slice_ns) self.max_slice_ns = step_ns;
            // Deliberately ignore cancellation during sleep to model an uninterruptible sleep syscall.
            if (step_ns > 0) self.elapsed_ns += step_ns;
            if (self.overshoot_ns > 0) {
                self.elapsed_ns += self.overshoot_ns;
                self.overshoot_ns = 0;
            }
            if (self.flag_at_ns) |at| {
                if (self.elapsed_ns >= at) {
                    if (self.cancel_flag) |flag| flag.store(true, .release);
                }
            }
        }

        fn checkCancel(ptr: ?*anyopaque) std.Io.Cancelable!void {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            if (self.cancel_at_ns) |at| {
                if (self.elapsed_ns >= at) return error.Canceled;
            }
        }
    };

    var table = std.testing.io.vtable.*;
    table.now = FakeIo.now;
    table.sleep = FakeIo.sleep;
    table.checkCancel = FakeIo.checkCancel;

    // Canceling a 5-second Retry-After backoff without a timeout finishes well under 2000ms.
    {
        var fake: FakeIo = .{ .cancel_at_ns = 10 * std.time.ns_per_ms };
        const io: std.Io = .{ .userdata = &fake, .vtable = &table };
        try std.testing.expectError(error.Canceled, sleepBeforeRetry(io, null, 5_000, null));
        try std.testing.expect(fake.elapsed_ns < 2_000 * std.time.ns_per_ms);
        try std.testing.expect(fake.max_slice_ns <= max_sleep_slice_ns);
        try std.testing.expectEqual(@as(usize, 1), fake.sleep_calls);
    }

    // Canceling a 5-second Retry-After backoff with a 10-second deadline also finishes well under 2000ms.
    {
        var fake: FakeIo = .{ .cancel_at_ns = 10 * std.time.ns_per_ms };
        const io: std.Io = .{ .userdata = &fake, .vtable = &table };
        const deadline = (std.Io.Timeout{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } }).toTimestamp(io).?;
        try std.testing.expectError(error.Canceled, sleepBeforeRetry(io, deadline, 5_000, null));
        try std.testing.expect(fake.elapsed_ns < 2_000 * std.time.ns_per_ms);
        try std.testing.expect(fake.max_slice_ns <= max_sleep_slice_ns);
        try std.testing.expectEqual(@as(usize, 1), fake.sleep_calls);
    }

    // Shared stop flag cancels both backoff and deadline waiters even if io.checkCancel never observes cancellation.
    {
        var flag: std.atomic.Value(bool) = .init(false);
        var fake: FakeIo = .{ .flag_at_ns = 10 * std.time.ns_per_ms, .cancel_flag = &flag };
        const io: std.Io = .{ .userdata = &fake, .vtable = &table };
        const deadline = (std.Io.Timeout{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } }).toTimestamp(io).?;
        try std.testing.expectError(error.Canceled, sleepBeforeRetry(io, deadline, 5_000, &flag));
        try std.testing.expect(fake.elapsed_ns < 2_000 * std.time.ns_per_ms);
        try std.testing.expectEqual(@as(usize, 1), fake.sleep_calls);
    }
    {
        var flag: std.atomic.Value(bool) = .init(false);
        var fake: FakeIo = .{ .flag_at_ns = 10 * std.time.ns_per_ms, .cancel_flag = &flag };
        const io: std.Io = .{ .userdata = &fake, .vtable = &table };
        const deadline = (std.Io.Timeout{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } }).toTimestamp(io).?;
        try std.testing.expectError(error.Canceled, waitDeadline(deadline, io, &flag));
        try std.testing.expect(fake.elapsed_ns < 2_000 * std.time.ns_per_ms);
        try std.testing.expectEqual(@as(usize, 1), fake.sleep_calls);
    }

    // Canceling a 10-second deadline waiter under uninterruptible sleep finishes well under 2000ms.
    {
        var fake: FakeIo = .{ .cancel_at_ns = 10 * std.time.ns_per_ms };
        const io: std.Io = .{ .userdata = &fake, .vtable = &table };
        const deadline = (std.Io.Timeout{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } }).toTimestamp(io).?;
        try std.testing.expectError(error.Canceled, waitDeadline(deadline, io, null));
        try std.testing.expect(fake.elapsed_ns < 2_000 * std.time.ns_per_ms);
        try std.testing.expect(fake.max_slice_ns <= max_sleep_slice_ns);
        try std.testing.expectEqual(@as(usize, 1), fake.sleep_calls);
    }

    // Uncanceled backoff preserves the full requested delay without busy spinning.
    {
        var fake: FakeIo = .{};
        const io: std.Io = .{ .userdata = &fake, .vtable = &table };
        try sleepBeforeRetry(io, null, 125, null);
        try std.testing.expectEqual(@as(i96, 125 * std.time.ns_per_ms), fake.elapsed_ns);
        try std.testing.expect(fake.max_slice_ns <= max_sleep_slice_ns);
        try std.testing.expect(fake.sleep_calls >= 2 and fake.sleep_calls <= 5);
    }

    // Uncanceled deadline waiter waits until the exact deadline without busy spinning.
    {
        var fake: FakeIo = .{};
        const io: std.Io = .{ .userdata = &fake, .vtable = &table };
        const deadline = (std.Io.Timeout{ .duration = .{ .raw = .fromMilliseconds(125), .clock = .awake } }).toTimestamp(io).?;
        try waitDeadline(deadline, io, null);
        try std.testing.expectEqual(@as(i96, 125 * std.time.ns_per_ms), fake.elapsed_ns);
        try std.testing.expect(fake.max_slice_ns <= max_sleep_slice_ns);
        try std.testing.expect(fake.sleep_calls >= 2 and fake.sleep_calls <= 5);
    }

    // Mid-wait overshoot past the request deadline aborts the wait with Timeout.
    {
        var fake: FakeIo = .{ .overshoot_ns = 120 * std.time.ns_per_ms };
        const io: std.Io = .{ .userdata = &fake, .vtable = &table };
        const deadline = (std.Io.Timeout{ .duration = .{ .raw = .fromMilliseconds(160), .clock = .awake } }).toTimestamp(io).?;
        try std.testing.expectError(error.Timeout, sleepBeforeRetry(io, deadline, 150, null));
        try std.testing.expectEqual(@as(usize, 1), fake.sleep_calls);
    }
}

test "validateRequest enforces header syntax, duplicates, redirect policy and loopback credentials" {
    const https_uri = try parseAndValidateUri("https://matrix.example.org/_matrix/client/v3/login");
    const loopback_ip = try parseAndValidateUri("http://127.0.0.2:8008/_matrix/client/v3/login");
    const loopback_name = try parseAndValidateUri("HTTP://LOCALHOST:8008/_matrix/client/v3/login");
    const remote_http = try parseAndValidateUri("http://matrix.example.org/_matrix/client/v3/login");

    // Valid HTTPS request with JSON content type, Authorization and custom User-Agent.
    const auth_ua = [_]Header{
        .{ .name = "Authorization", .value = "Bearer synthetic_tok" },
        .{ .name = "User-Agent", .value = "MatrixSdk/0.1" },
        .{ .name = "X-Custom", .value = "a\tb" },
    };
    const validated = try validateRequest(https_uri, &auth_ua, json_content_type, .https_only, .none);
    try std.testing.expect(validated.has_user_agent);

    // Loopback hosts allow credentials only when opted in; non-loopback never does.
    try std.testing.expectError(error.InsecureCredentials, validateRequest(loopback_ip, &auth_ua, null, .https_only, .none));
    try std.testing.expectError(error.InsecureCredentials, validateRequest(loopback_name, &auth_ua, null, .https_only, .none));
    _ = try validateRequest(loopback_ip, &auth_ua, null, .allow_loopback_http, .none);
    _ = try validateRequest(loopback_name, &auth_ua, null, .allow_loopback_http, .none);
    try std.testing.expectError(error.InsecureCredentials, validateRequest(remote_http, &auth_ua, null, .allow_loopback_http, .none));

    // Non-credential custom headers are allowed on plaintext without loopback opt-in,
    // but never when redirect following is enabled.
    const custom = [_]Header{.{ .name = "Accept", .value = "application/json" }};
    const plain_ok = try validateRequest(remote_http, &custom, "application/vnd.matrix+json; charset=utf-8", .https_only, .none);
    try std.testing.expect(!plain_ok.has_user_agent);
    try std.testing.expectError(error.UnsupportedOptions, validateRequest(https_uri, &custom, null, .https_only, .{ .follow = 1 }));

    // Conflicting Content-Type, malformed media types and trailing-space Authorization fail.
    try std.testing.expectError(error.InvalidHeader, validateRequest(https_uri, &.{
        .{ .name = "Content-Type", .value = "application/json" },
    }, json_content_type, .https_only, .none));
    try std.testing.expectError(error.InvalidHeader, validateRequest(https_uri, &.{
        .{ .name = "Content-Type", .value = "invalid/type/extra" },
    }, null, .https_only, .none));
    try std.testing.expectError(error.InvalidHeader, validateRequest(https_uri, &.{
        .{ .name = "Authorization", .value = "Bearer " },
    }, null, .https_only, .none));
}
