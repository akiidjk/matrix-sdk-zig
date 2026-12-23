//! Signs in with OAuth 2.0 at a real authorization server, from discovery to revocation. Run it with
//! `zig build test-oauth`.
const std = @import("std");
const matrix = @import("matrix");
const oauth = matrix.oauth;

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };
const policy = .allow_loopback_http;
const token_options: oauth.TokenOptions = .{ .scheme_policy = policy, .timeout = timeout };
const user_id = "@alice:matrix.test";
const device_id = "OAUTHPROBE";
/// Registered without a port, and used with the one that the application listens on.
const registered_redirect = "http://127.0.0.1/callback";
const redirect_uri = "http://127.0.0.1:9/callback";

/// Takes the homeserver URL and the script that plays the browser. Reads the password from stdin.
pub fn main(init: std.process.Init) !void {
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    if (args.len != 3) return error.ExpectedBaseUrlAndBrowser;
    const base_url = args[1];
    var buffer: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const password = buffer[0..try stdin.interface.readSliceShort(&buffer)];
    var http = matrix.HttpClient.init(init.gpa, init.io);
    defer http.deinit();

    const discovered = try oauth.getAuthMetadata(&http, a, base_url, .{ .scheme_policy = policy, .timeout = timeout });
    if (discovered != .metadata) return error.DiscoveryFailed;
    const metadata = discovered.metadata;

    const registered = try oauth.registerClient(&http, a, metadata.registration_endpoint orelse return error.MissingEndpoint, .{
        .client_uri = "https://client.example.org/",
        .client_name = "Probe",
        .redirect_uris = &.{ registered_redirect, "org.example.client:/callback" },
        .application_type = .native,
    }, .{ .scheme_policy = policy, .timeout = timeout });
    if (registered != .registration) return error.RegistrationFailed;
    const client_id = registered.registration.client_id;
    if ((registered.registration.redirect_uris orelse return error.MissingRedirectUris).len != 2) return error.RedirectUriDropped;

    var pkce: oauth.Pkce = .generate(init.io);
    defer pkce.deinit();
    const state = matrix.send.newTransactionId(init.io);
    const url = try oauth.buildAuthorizationUrl(a, metadata.authorization_endpoint, .{
        .client_id = client_id,
        .redirect_uri = redirect_uri,
        .scope = try oauth.buildMatrixScope(a, device_id),
        .state = &state,
        .code_challenge = &pkce.challenge,
        .scheme_policy = policy,
    });
    const callback = try browse(init.io, a, args[2], url, password);
    if (!std.mem.startsWith(u8, callback, redirect_uri ++ "?")) return error.UnexpectedRedirect;
    const authorized = try oauth.parseAuthorizationCallback(a, callback, &state, metadata.issuer);
    if (authorized != .authorized) return error.AuthorizationRefused;

    const exchange: oauth.CodeExchangeRequest = .{
        .client_id = client_id,
        .code = authorized.authorized.code,
        .redirect_uri = redirect_uri,
        .code_verifier = &pkce.verifier,
    };
    const first = try oauth.exchangeAuthorizationCode(&http, a, metadata.token_endpoint, exchange, token_options);
    if (first != .tokens) return error.ExchangeFailed;
    if (first.tokens.expires_in_s == null) return error.MissingExpiry;
    try expectAccount(&http, a, base_url, first.tokens.access_token);
    // The tokens carry a normal session: sync needs nothing from the authorization server.
    const session: matrix.auth.Session = try .init(a, .{
        .base_url = base_url,
        .scheme_policy = policy,
        .user_id = user_id,
        .device_id = device_id,
        .access_token = first.tokens.access_token,
    });
    var syncer: matrix.SyncClient = .init(init.gpa, &http, &session);
    defer syncer.deinit();
    var update = try syncer.next(.{ .timeout = timeout });
    defer update.deinit(init.gpa);
    if (update != .updated) return error.SyncFailed;

    const second = try refresh(&http, a, metadata.token_endpoint, client_id, first.tokens);
    try expectAccount(&http, a, base_url, second.access_token);
    // Synapse remembers for a while that a token is valid, so the one to revoke is new to it.
    const last = try refresh(&http, a, metadata.token_endpoint, client_id, second);

    const revoked = try oauth.revokeToken(&http, a, metadata.revocation_endpoint orelse return error.MissingEndpoint, .{
        .token = last.access_token,
        .client_id = client_id,
        .token_type_hint = .access_token,
    }, .{ .scheme_policy = policy, .timeout = timeout });
    if (revoked != .revoked) return error.RevocationFailed;
    const signed_out = try matrix.auth.whoami(&http, a, base_url, last.access_token, .{ .scheme_policy = policy, .timeout = timeout });
    if (signed_out != .failed or signed_out.failed != .matrix_error) return error.TokenStillValid;
    if (!std.mem.eql(u8, signed_out.failed.matrix_error.value.errcode, "M_UNKNOWN_TOKEN")) return error.UnexpectedError;

    try expectInvalidGrant(try oauth.refreshOAuthToken(&http, a, metadata.token_endpoint, .{
        .client_id = client_id,
        .refresh_token = last.refresh_token orelse return error.MissingRefreshToken,
    }, token_options));
    try expectInvalidGrant(try oauth.exchangeAuthorizationCode(&http, a, metadata.token_endpoint, exchange, token_options));
}

fn browse(io: std.Io, a: std.mem.Allocator, script: []const u8, url: []const u8, password: []const u8) ![]const u8 {
    var browser = try std.process.spawn(io, .{ .argv = &.{ "sh", script, url }, .stdin = .pipe, .stdout = .pipe });
    defer browser.kill(io);
    try browser.stdin.?.writeStreamingAll(io, password);
    var reader = browser.stdout.?.reader(io, &.{});
    const callback = try reader.interface.allocRemaining(a, .limited(8192));
    const status = try browser.wait(io);
    if (status != .exited or status.exited != 0) return error.BrowserFailed;
    return callback;
}

fn refresh(http: *matrix.HttpClient, a: std.mem.Allocator, endpoint: []const u8, client_id: []const u8, old: oauth.OAuthTokens) !oauth.OAuthTokens {
    const outcome = try oauth.refreshOAuthToken(http, a, endpoint, .{
        .client_id = client_id,
        .refresh_token = old.refresh_token orelse return error.MissingRefreshToken,
    }, token_options);
    if (outcome != .tokens) return error.RefreshFailed;
    if (std.mem.eql(u8, outcome.tokens.access_token, old.access_token)) return error.TokenNotReplaced;
    return outcome.tokens;
}

fn expectAccount(http: *matrix.HttpClient, a: std.mem.Allocator, base_url: []const u8, access_token: []const u8) !void {
    const outcome = try matrix.auth.whoami(http, a, base_url, access_token, .{ .scheme_policy = policy, .timeout = timeout });
    if (outcome != .authenticated) return error.WhoamiFailed;
    if (!std.mem.eql(u8, outcome.authenticated.user_id, user_id)) return error.UnexpectedUserId;
    if (!std.mem.eql(u8, outcome.authenticated.device_id orelse return error.MissingDeviceId, device_id)) return error.UnexpectedDeviceId;
}

fn expectInvalidGrant(outcome: oauth.TokenOutcome) !void {
    if (outcome != .failed or outcome.failed != .oauth_error) return error.ExpectedOAuthError;
    if (!std.mem.eql(u8, outcome.failed.oauth_error.info.err, "invalid_grant")) return error.UnexpectedOAuthError;
}
