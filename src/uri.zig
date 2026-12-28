//! Internal URI helpers shared by legacy SSO and OAuth. Not part of the public module.
const std = @import("std");

/// Percent-encodes everything outside the RFC 3986 unreserved set.
pub fn encode(w: *std.Io.Writer, raw: []const u8) std.Io.Writer.Error!void {
    return std.Uri.Component.percentEncode(w, raw, isUnreserved);
}

/// `encode` for the `{f}` placeholder.
pub fn escaped(raw: []const u8) std.fmt.Alt(std.Uri.Component, std.Uri.Component.formatEscaped) {
    return std.fmt.alt(std.Uri.Component{ .raw = raw }, .formatEscaped);
}

pub fn isUnreserved(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "-._~", byte) != null;
}

/// UTF-8 without NUL, and not `.` or `..`, which proxies remove from paths even when percent-encoded.
/// Accepts an empty segment.
pub fn isSegment(segment: []const u8) bool {
    if (std.mem.findScalar(u8, segment, 0) != null) return false;
    return !std.mem.eql(u8, segment, ".") and !std.mem.eql(u8, segment, "..") and std.unicode.utf8ValidateSlice(segment);
}

/// Nonempty, ASCII, no control characters or spaces, and parseable with an explicit scheme.
pub fn isAbsolute(url: []const u8) bool {
    if (url.len == 0) return false;
    for (url) |byte| {
        if (byte <= 0x20 or byte >= 0x7f) return false;
    }
    _ = std.Uri.parse(url) catch return false;
    return true;
}

/// Accepts `https`, loopback `http` and private-use app schemes.
/// Rejects schemes that run script or read local files in a user agent.
pub fn isSafeRedirect(url: []const u8) bool {
    if (!isAbsolute(url)) return false;
    const parsed = std.Uri.parse(url) catch return false;
    for ([_][]const u8{ "javascript", "data", "vbscript", "file" }) |scheme| {
        if (std.ascii.eqlIgnoreCase(parsed.scheme, scheme)) return false;
    }
    const is_http = std.ascii.eqlIgnoreCase(parsed.scheme, "http");
    if (!is_http and !std.ascii.eqlIgnoreCase(parsed.scheme, "https")) return true;
    if (parsed.user != null or parsed.password != null) return false;
    const host = switch (parsed.host orelse return false) {
        .raw, .percent_encoded => |bytes| bytes,
    };
    if (!is_http) return host.len != 0;
    if (std.ascii.eqlIgnoreCase(host, "localhost") or std.mem.eql(u8, host, "[::1]")) return true;
    const ip4 = std.Io.net.Ip4Address.parse(host, 0) catch return false;
    return ip4.bytes[0] == 127;
}

/// An `https` URL, or a loopback `http` one.
pub fn isSecureHttp(url: []const u8) bool {
    const scheme = (std.Uri.parse(url) catch return false).scheme;
    return (std.ascii.eqlIgnoreCase(scheme, "https") or std.ascii.eqlIgnoreCase(scheme, "http")) and isSafeRedirect(url);
}

/// The query of `url`, without `?` and ignoring the fragment.
pub fn query(url: []const u8) []const u8 {
    const end = std.mem.findScalar(u8, url, '#') orelse url.len;
    const start = std.mem.findScalar(u8, url[0..end], '?') orelse return "";
    return url[start + 1 .. end];
}

/// The still-encoded value of parameter `name`, or null. Rejects a repeated name.
pub fn queryParam(encoded_query: []const u8, name: []const u8) error{DuplicateParameter}!?[]const u8 {
    var found: ?[]const u8 = null;
    var pairs = std.mem.splitScalar(u8, encoded_query, '&');
    while (pairs.next()) |pair| {
        const equals = std.mem.findScalar(u8, pair, '=');
        if (!std.mem.eql(u8, pair[0 .. equals orelse pair.len], name)) continue;
        if (found != null) return error.DuplicateParameter;
        found = if (equals) |index| pair[index + 1 ..] else "";
    }
    return found;
}

/// Percent-decodes into a single exact-sized allocation, so no unzeroed copy of a secret is left
/// behind. `plus_as_space` applies `application/x-www-form-urlencoded` decoding.
/// The result must be nonempty UTF-8 without NUL.
pub fn decodeAlloc(
    allocator: std.mem.Allocator,
    encoded: []const u8,
    plus_as_space: bool,
) error{ InvalidEncoding, OutOfMemory }![]u8 {
    var len: usize = 0;
    var i: usize = 0;
    while (i < encoded.len) : (len += 1) {
        if (encoded[i] != '%') {
            i += 1;
            continue;
        }
        if (i + 2 >= encoded.len or !std.ascii.isHex(encoded[i + 1]) or !std.ascii.isHex(encoded[i + 2]))
            return error.InvalidEncoding;
        i += 3;
    }
    if (len == 0) return error.InvalidEncoding;

    const out = try allocator.alloc(u8, len);
    errdefer {
        std.crypto.secureZero(u8, out);
        allocator.free(out);
    }
    i = 0;
    for (out) |*byte| {
        if (encoded[i] == '%') {
            byte.* = std.fmt.parseInt(u8, encoded[i + 1 ..][0..2], 16) catch unreachable;
            i += 3;
        } else {
            byte.* = if (plus_as_space and encoded[i] == '+') ' ' else encoded[i];
            i += 1;
        }
    }
    if (std.mem.findScalar(u8, out, 0) != null or !std.unicode.utf8ValidateSlice(out)) return error.InvalidEncoding;
    return out;
}
