//! Internal helpers for authenticated endpoints. Not part of the public module.
const std = @import("std");
const discovery = @import("discovery.zig");
const HttpClient = @import("HttpClient.zig");

const bearer_prefix = "Bearer ";

/// Validates and normalizes `raw_base_url`, then appends `path`.
pub fn url(
    allocator: std.mem.Allocator,
    raw_base_url: []const u8,
    policy: discovery.SchemePolicy,
    path: []const u8,
) discovery.BaseUrlError![]u8 {
    const normalized = try discovery.validateBaseUrl(allocator, raw_base_url, policy);
    defer allocator.free(normalized);

    const out = try allocator.alloc(u8, normalized.len + path.len);
    @memcpy(out[0..normalized.len], normalized);
    @memcpy(out[normalized.len..], path);
    return out;
}

pub fn credentialPolicy(policy: discovery.SchemePolicy) HttpClient.CredentialPolicy {
    return switch (policy) {
        .https_only => .https_only,
        .allow_loopback_http => .allow_loopback_http,
    };
}

/// Exact-sized `Bearer <token>` header value so no reallocation leaves unzeroed copies behind.
/// Free with `freeSecret`.
pub fn formatBearerHeader(allocator: std.mem.Allocator, access_token: []const u8) std.mem.Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, bearer_prefix.len + access_token.len);
    @memcpy(out[0..bearer_prefix.len], bearer_prefix);
    @memcpy(out[bearer_prefix.len..], access_token);
    return out;
}
