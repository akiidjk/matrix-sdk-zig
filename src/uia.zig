//! Matrix v1.19 User-Interactive Authentication: the HTTP 401 challenge and the `auth` request object.
//! Shared by every endpoint that requires UIA.
const std = @import("std");
const discovery = @import("discovery.zig");
const endpoint = @import("endpoint.zig");
const json = @import("json.zig");
const uri = @import("uri.zig");

pub const default_max_challenge_bytes: usize = 64 * 1024;

pub const UiaFlow = struct {
    stages: [][]u8,

    pub fn deinit(self: *UiaFlow, allocator: std.mem.Allocator) void {
        freeStrings(allocator, self.stages);
        self.* = undefined;
    }
};

/// Caller-owned HTTP 401 UIA response. Release with `deinit`.
pub const UiaChallenge = struct {
    flows: []UiaFlow,
    completed: [][]u8 = &.{},
    /// Echo back in `UiaAuth` when set.
    session: ?[]u8 = null,
    /// Set together with `err` when the submitted stage failed.
    errcode: ?[]u8 = null,
    err: ?[]u8 = null,
    /// `value` is the `params` object. Numbers stay lossless `number_string`s.
    params_parsed: ?std.json.Parsed(std.json.Value) = null,

    pub fn deinit(self: *UiaChallenge, allocator: std.mem.Allocator) void {
        for (self.flows) |*flow| flow.deinit(allocator);
        allocator.free(self.flows);
        freeStrings(allocator, self.completed);
        if (self.session) |value| allocator.free(value);
        if (self.errcode) |value| allocator.free(value);
        if (self.err) |value| allocator.free(value);
        if (self.params_parsed) |parsed| parsed.deinit();
        self.* = undefined;
    }

    /// Borrows from this challenge until `deinit`.
    pub fn stageParams(self: UiaChallenge, stage: []const u8) ?std.json.Value {
        const parsed = self.params_parsed orelse return null;
        return parsed.value.object.get(stage);
    }

    pub fn isStageCompleted(self: UiaChallenge, stage: []const u8) bool {
        for (self.completed) |done| {
            if (std.mem.eql(u8, done, stage)) return true;
        }
        return false;
    }

    /// First stage of `flows[flow_index]` not yet completed. Borrows from this challenge.
    /// Null when the index is out of bounds or the flow is complete.
    pub fn nextStageForFlow(self: UiaChallenge, flow_index: usize) ?[]const u8 {
        if (flow_index >= self.flows.len) return null;
        for (self.flows[flow_index].stages) |stage| {
            if (!self.isStageCompleted(stage)) return stage;
        }
        return null;
    }

    /// True when the server offers a flow with exactly these stages in this order.
    pub fn supportsFlow(self: UiaChallenge, stages: []const []const u8) bool {
        next_flow: for (self.flows) |flow| {
            if (flow.stages.len != stages.len) continue;
            for (flow.stages, stages) |offered, wanted| {
                if (!std.mem.eql(u8, offered, wanted)) continue :next_flow;
            }
            return true;
        }
        return false;
    }
};

pub const ParseUiaError = error{ InvalidUiaChallenge, ResponseTooLarge, OutOfMemory };

/// Parses an HTTP 401 UIA response body. Ignores unknown top-level fields and rejects malformed
/// shapes, duplicate keys, deep nesting and oversized input.
pub fn parseUiaChallenge(allocator: std.mem.Allocator, body: []const u8, max_bytes: usize) ParseUiaError!UiaChallenge {
    if (body.len > max_bytes) return error.ResponseTooLarge;
    if (body.len == 0) return error.InvalidUiaChallenge;

    const doc = json.parse(std.json.Value, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidUiaChallenge,
    };
    // `params` keeps the whole document alive instead of being copied out of it.
    var keep_doc = false;
    defer if (!keep_doc) doc.deinit();
    if (doc.value != .object) return error.InvalidUiaChallenge;
    const root = doc.value.object;

    var challenge: UiaChallenge = .{ .flows = &.{} };
    errdefer challenge.deinit(allocator);
    challenge.flows = try dupeFlows(allocator, root.get("flows") orelse return error.InvalidUiaChallenge);
    if (root.get("completed")) |value| challenge.completed = try dupeStages(allocator, value);
    if (root.get("session")) |value| {
        if (value != .string or !isValidText(value.string)) return error.InvalidUiaChallenge;
        challenge.session = try allocator.dupe(u8, value.string);
    }
    if (root.get("errcode")) |value| challenge.errcode = try dupeString(allocator, value);
    if (root.get("error")) |value| challenge.err = try dupeString(allocator, value);
    // Last, so no failure can follow the ownership transfer.
    if (root.get("params")) |value| {
        if (value != .object) return error.InvalidUiaChallenge;
        challenge.params_parsed = .{ .arena = doc.arena, .value = value };
        keep_doc = true;
    }
    return challenge;
}

const BuildError = error{ InvalidUiaChallenge, OutOfMemory };

fn dupeString(allocator: std.mem.Allocator, value: std.json.Value) BuildError![]u8 {
    if (value != .string) return error.InvalidUiaChallenge;
    return allocator.dupe(u8, value.string);
}

fn dupeStages(allocator: std.mem.Allocator, value: std.json.Value) BuildError![][]u8 {
    if (value != .array) return error.InvalidUiaChallenge;
    const items = value.array.items;
    const out = try allocator.alloc([]u8, items.len);
    var built: usize = 0;
    errdefer {
        for (out[0..built]) |stage| allocator.free(stage);
        allocator.free(out);
    }
    for (items, out) |item, *slot| {
        if (item != .string or !isValidText(item.string)) return error.InvalidUiaChallenge;
        slot.* = try allocator.dupe(u8, item.string);
        built += 1;
    }
    return out;
}

fn dupeFlows(allocator: std.mem.Allocator, value: std.json.Value) BuildError![]UiaFlow {
    if (value != .array) return error.InvalidUiaChallenge;
    const items = value.array.items;
    const out = try allocator.alloc(UiaFlow, items.len);
    var built: usize = 0;
    errdefer {
        for (out[0..built]) |*flow| flow.deinit(allocator);
        allocator.free(out);
    }
    for (items, out) |item, *slot| {
        if (item != .object) return error.InvalidUiaChallenge;
        const stages = item.object.get("stages") orelse return error.InvalidUiaChallenge;
        slot.* = .{ .stages = try dupeStages(allocator, stages) };
        built += 1;
    }
    return out;
}

/// The `auth` object of a UIA request. Slices are borrowed.
pub const UiaAuth = union(enum) {
    dummy: struct { session: ?[]const u8 = null },
    /// `user` is a full user ID or a localpart, sent as an `m.id.user` identifier.
    password: struct { user: []const u8, password: []const u8, session: ?[]const u8 = null },
    registration_token: struct { token: []const u8, session: ?[]const u8 = null },
    terms: struct { session: ?[]const u8 = null },
    recaptcha: struct { response: []const u8, session: ?[]const u8 = null },
    /// A stage that takes no fields besides `type` and `session`.
    custom: struct { auth_type: []const u8, session: ?[]const u8 = null },
    /// Sends no `type`. Continues after the user finished a stage in the browser: `m.oauth`, or the
    /// fallback page of any stage.
    session_only: struct { session: []const u8 },

    /// Empty for `session_only`.
    pub fn authType(self: UiaAuth) []const u8 {
        return switch (self) {
            .dummy => "m.login.dummy",
            .password => "m.login.password",
            .registration_token => "m.login.registration_token",
            .terms => "m.login.terms",
            .recaptcha => "m.login.recaptcha",
            .custom => |stage| stage.auth_type,
            .session_only => "",
        };
    }

    fn sessionId(self: UiaAuth) ?[]const u8 {
        return switch (self) {
            inline else => |stage| stage.session,
        };
    }

    /// Every present string must be nonempty UTF-8 without NUL.
    pub fn isValid(self: UiaAuth) bool {
        switch (self) {
            .password => |stage| if (!isValidText(stage.user) or !isValidText(stage.password)) return false,
            .registration_token => |stage| if (!isValidText(stage.token)) return false,
            .recaptcha => |stage| if (!isValidText(stage.response)) return false,
            .custom => |stage| if (!isValidText(stage.auth_type)) return false,
            .dummy, .terms, .session_only => {},
        }
        return if (self.sessionId()) |session| isValidText(session) else true;
    }

    pub fn writeJson(self: UiaAuth, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginObject();
        if (self != .session_only) {
            try w.objectField("type");
            try w.write(self.authType());
        }
        switch (self) {
            .password => |stage| {
                try w.objectField("identifier");
                try w.write(.{ .type = "m.id.user", .user = stage.user });
                try w.objectField("password");
                try w.write(stage.password);
            },
            .registration_token => |stage| {
                try w.objectField("token");
                try w.write(stage.token);
            },
            .recaptcha => |stage| {
                try w.objectField("response");
                try w.write(stage.response);
            },
            .dummy, .terms, .custom, .session_only => {},
        }
        if (self.sessionId()) |session| {
            try w.objectField("session");
            try w.write(session);
        }
        try w.endObject();
    }

    /// Never prints the password, registration token or reCAPTCHA response. `{any}` bypasses this and prints secrets.
    pub fn format(self: UiaAuth, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll(if (self == .session_only) "session_only" else self.authType());
        switch (self) {
            .password => try w.writeAll("(password=[REDACTED])"),
            .registration_token => try w.writeAll("(token=[REDACTED])"),
            .recaptcha => try w.writeAll("(response=[REDACTED])"),
            .dummy, .terms, .custom, .session_only => {},
        }
    }
};

pub const FallbackUrlError = error{ InvalidBaseUrl, InsecureBaseUrl, InvalidStage, InvalidSession, OutOfMemory };

/// Builds `<base_url>/_matrix/client/v3/auth/{stage}/fallback/web?session=...`, the page of the
/// homeserver on which the user can finish `stage`. Open it in a browser and then repeat the request
/// with `UiaAuth.session_only`. Caller owns the returned slice.
pub fn fallbackUrlAlloc(
    allocator: std.mem.Allocator,
    raw_base_url: []const u8,
    policy: discovery.SchemePolicy,
    stage: []const u8,
    session: []const u8,
) FallbackUrlError![]u8 {
    if (stage.len == 0 or !uri.isSegment(stage)) return error.InvalidStage;
    if (!isValidText(session)) return error.InvalidSession;
    const path = try std.fmt.allocPrint(allocator, "/_matrix/client/v3/auth/{f}/fallback/web?session={f}", .{ uri.escaped(stage), uri.escaped(session) });
    defer allocator.free(path);
    return endpoint.url(allocator, raw_base_url, policy, path);
}

fn isValidText(bytes: []const u8) bool {
    return bytes.len != 0 and std.mem.findScalar(u8, bytes, 0) == null and std.unicode.utf8ValidateSlice(bytes);
}

fn freeStrings(allocator: std.mem.Allocator, strings: [][]u8) void {
    for (strings) |value| allocator.free(value);
    allocator.free(strings);
}

const fixture =
    \\{
    \\  "flows": [
    \\    { "stages": ["m.login.registration_token", "m.login.terms", "m.login.dummy"] },
    \\    { "stages": ["m.login.recaptcha", "m.login.terms"] }
    \\  ],
    \\  "completed": ["m.login.registration_token"],
    \\  "params": {
    \\    "m.login.terms": {
    \\      "policies": {
    \\        "privacy_policy": {
    \\          "version": "1.0",
    \\          "en": { "name": "Privacy Policy", "url": "https://example.org/privacy-1.0.html" }
    \\        }
    \\      }
    \\    },
    \\    "m.login.recaptcha": { "public_key": "synthetic-public-key" }
    \\  },
    \\  "session": "synthetic-uia-session"
    \\}
;

test "parseUiaChallenge decodes flows, progress, params and session" {
    const allocator = std.testing.allocator;
    var challenge = try parseUiaChallenge(allocator, fixture, default_max_challenge_bytes);
    defer challenge.deinit(allocator);

    try std.testing.expectEqual(2, challenge.flows.len);
    try std.testing.expectEqualStrings("m.login.terms", challenge.flows[0].stages[1]);
    try std.testing.expectEqualStrings("synthetic-uia-session", challenge.session.?);
    try std.testing.expect(challenge.errcode == null and challenge.err == null);

    try std.testing.expect(challenge.isStageCompleted("m.login.registration_token"));
    try std.testing.expect(!challenge.isStageCompleted("m.login.terms"));
    try std.testing.expectEqualStrings("m.login.terms", challenge.nextStageForFlow(0).?);
    try std.testing.expectEqualStrings("m.login.recaptcha", challenge.nextStageForFlow(1).?);
    try std.testing.expect(challenge.nextStageForFlow(2) == null);

    try std.testing.expect(challenge.supportsFlow(&.{ "m.login.recaptcha", "m.login.terms" }));
    try std.testing.expect(!challenge.supportsFlow(&.{ "m.login.terms", "m.login.recaptcha" }));
    try std.testing.expect(!challenge.supportsFlow(&.{"m.login.recaptcha"}));

    const policies = challenge.stageParams("m.login.terms").?.object.get("policies").?;
    try std.testing.expectEqualStrings("1.0", policies.object.get("privacy_policy").?.object.get("version").?.string);
    try std.testing.expectEqualStrings("synthetic-public-key", challenge.stageParams("m.login.recaptcha").?.object.get("public_key").?.string);
    try std.testing.expect(challenge.stageParams("m.login.dummy") == null);
}

test "parseUiaChallenge accepts minimal, failed-stage and extended challenges" {
    const allocator = std.testing.allocator;
    {
        var challenge = try parseUiaChallenge(allocator, "{\"flows\":[{\"stages\":[\"m.login.dummy\"]}]}", default_max_challenge_bytes);
        defer challenge.deinit(allocator);
        try std.testing.expectEqual(0, challenge.completed.len);
        try std.testing.expect(challenge.session == null and challenge.params_parsed == null);
        try std.testing.expect(challenge.stageParams("m.login.dummy") == null);
    }
    {
        var challenge = try parseUiaChallenge(allocator,
            \\{"errcode":"M_FORBIDDEN","error":"Invalid token","flows":[{"stages":["m.login.dummy"],"extra":1}],
            \\ "completed":["m.login.dummy"],"params":{"org.example.stage":{"big":123456789012345678901234567890}},"org.example":[null]}
        , default_max_challenge_bytes);
        defer challenge.deinit(allocator);
        try std.testing.expectEqualStrings("M_FORBIDDEN", challenge.errcode.?);
        try std.testing.expectEqualStrings("Invalid token", challenge.err.?);
        try std.testing.expect(challenge.nextStageForFlow(0) == null);
        const big = challenge.stageParams("org.example.stage").?.object.get("big").?;
        try std.testing.expectEqualStrings("123456789012345678901234567890", big.number_string);
    }
}

test "parseUiaChallenge rejects malformed, duplicate, deeply nested and oversized bodies" {
    const allocator = std.testing.allocator;
    const flows = "{\"flows\":[{\"stages\":[\"m.login.dummy\"]}]";
    const deep = @as([200]u8, @splat('[')) ++ @as([200]u8, @splat(']'));
    for ([_][]const u8{
        "",
        "{",
        "[]",
        "null",
        "{}",
        flows ++ "} {}",
        "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"x\"}",
        "{\"flows\":{}}",
        "{\"flows\":[1]}",
        "{\"flows\":[{}]}",
        "{\"flows\":[{\"stages\":\"m.login.dummy\"}]}",
        "{\"flows\":[{\"stages\":[1]}]}",
        "{\"flows\":[{\"stages\":[\"\"]}]}",
        "{\"flows\":[{\"stages\":[\"a\\u0000\"]}]}",
        "{\"flows\":[{\"stages\":[\"a\",\"b\"]},{\"stages\":[\"c\",2]}]}",
        flows ++ ",\"completed\":\"m.login.dummy\"}",
        flows ++ ",\"completed\":[\"a\",null]}",
        flows ++ ",\"session\":1}",
        flows ++ ",\"session\":null}",
        flows ++ ",\"session\":\"\"}",
        flows ++ ",\"session\":\"a\\u0000\"}",
        flows ++ ",\"errcode\":1}",
        flows ++ ",\"error\":[65]}",
        flows ++ ",\"params\":[]}",
        flows ++ ",\"session\":\"s\",\"params\":null}",
        flows ++ ",\"flows\":[]}",
        flows ++ ",\"x\":{\"a\":1,\"a\":2}}",
        flows ++ ",\"x\":" ++ deep ++ "}",
    }) |bad| {
        try std.testing.expectError(error.InvalidUiaChallenge, parseUiaChallenge(allocator, bad, default_max_challenge_bytes));
    }
    try std.testing.expectError(error.ResponseTooLarge, parseUiaChallenge(allocator, fixture, fixture.len - 1));
}

fn expectAuthJson(expected: []const u8, auth: UiaAuth) !void {
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    var w: std.json.Stringify = .{ .writer = &out.writer };
    try auth.writeJson(&w);
    try std.testing.expectEqualStrings(expected, out.written());
}

test "UiaAuth serializes every stage and omits an absent session" {
    try expectAuthJson("{\"type\":\"m.login.dummy\"}", .{ .dummy = .{} });
    try expectAuthJson("{\"type\":\"m.login.dummy\",\"session\":\"s\"}", .{ .dummy = .{ .session = "s" } });
    try expectAuthJson("{\"type\":\"m.login.registration_token\",\"token\":\"t\\\"k\",\"session\":\"s\"}", .{ .registration_token = .{ .token = "t\"k", .session = "s" } });
    try expectAuthJson(
        \\{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@u:example.org"},"password":"p\"w","session":"s"}
    , .{ .password = .{ .user = "@u:example.org", .password = "p\"w", .session = "s" } });
    try expectAuthJson("{\"type\":\"m.login.terms\",\"session\":\"s\"}", .{ .terms = .{ .session = "s" } });
    try expectAuthJson("{\"type\":\"m.login.recaptcha\",\"response\":\"r\"}", .{ .recaptcha = .{ .response = "r" } });
    try expectAuthJson("{\"type\":\"org.example.stage\",\"session\":\"s\"}", .{ .custom = .{ .auth_type = "org.example.stage", .session = "s" } });
    try expectAuthJson("{\"session\":\"s\\\"s\"}", .{ .session_only = .{ .session = "s\"s" } });
}

test "fallbackUrlAlloc keeps the base path and encodes the stage and session" {
    const allocator = std.testing.allocator;
    const url = try fallbackUrlAlloc(allocator, "https://example.org/matrix/", .https_only, "org.example/a b", "s&a=1#\u{e9}");
    defer allocator.free(url);
    try std.testing.expectEqualStrings("https://example.org/matrix/_matrix/client/v3/auth/org.example%2Fa%20b/fallback/web?session=s%26a%3D1%23%C3%A9", url);
    const local = try fallbackUrlAlloc(allocator, "http://127.0.0.1:8008", .allow_loopback_http, "m.login.terms", "s");
    defer allocator.free(local);
    try std.testing.expectEqualStrings("http://127.0.0.1:8008/_matrix/client/v3/auth/m.login.terms/fallback/web?session=s", local);

    try std.testing.expectError(error.InsecureBaseUrl, fallbackUrlAlloc(allocator, "http://127.0.0.1", .https_only, "a", "s"));
    try std.testing.expectError(error.InsecureBaseUrl, fallbackUrlAlloc(allocator, "http://example.org", .allow_loopback_http, "a", "s"));
    try std.testing.expectError(error.InvalidBaseUrl, fallbackUrlAlloc(allocator, "https://example.org?a", .https_only, "a", "s"));
    for ([_][]const u8{ "", ".", "..", "a\x00", "\xff" }) |bad| try std.testing.expectError(error.InvalidStage, fallbackUrlAlloc(allocator, "https://example.org", .https_only, bad, "s"));
    for ([_][]const u8{ "", "a\x00", "\xff" }) |bad| try std.testing.expectError(error.InvalidSession, fallbackUrlAlloc(allocator, "https://example.org", .https_only, "a", bad));
}

test "UiaAuth rejects empty, NUL and non-UTF-8 strings" {
    try std.testing.expect((UiaAuth{ .dummy = .{} }).isValid());
    try std.testing.expect((UiaAuth{ .registration_token = .{ .token = "t", .session = "s" } }).isValid());
    for ([_][]const u8{ "", "a\x00b", "\xff" }) |bad| {
        for ([_]UiaAuth{
            .{ .dummy = .{ .session = bad } },
            .{ .terms = .{ .session = bad } },
            .{ .password = .{ .user = bad, .password = "p" } },
            .{ .password = .{ .user = "u", .password = bad } },
            .{ .password = .{ .user = "u", .password = "p", .session = bad } },
            .{ .registration_token = .{ .token = bad } },
            .{ .registration_token = .{ .token = "t", .session = bad } },
            .{ .recaptcha = .{ .response = bad } },
            .{ .recaptcha = .{ .response = "r", .session = bad } },
            .{ .custom = .{ .auth_type = bad } },
            .{ .custom = .{ .auth_type = "t", .session = bad } },
            .{ .session_only = .{ .session = bad } },
        }) |auth| try std.testing.expect(!auth.isValid());
    }
}

test "UiaAuth formatting redacts the password, registration token and reCAPTCHA response" {
    var buf: [128]u8 = undefined;
    for ([_]UiaAuth{
        .{ .password = .{ .user = "u", .password = "synthetic-secret" } },
        .{ .registration_token = .{ .token = "synthetic-secret" } },
        .{ .recaptcha = .{ .response = "synthetic-secret" } },
    }) |auth| {
        const text = try std.fmt.bufPrint(&buf, "{f}", .{auth});
        try std.testing.expect(std.mem.find(u8, text, "synthetic-secret") == null);
        try std.testing.expect(std.mem.find(u8, text, "[REDACTED]") != null);
    }
}

test "parseUiaChallenge cleans up after every allocation failure" {
    // Not checkAllAllocationFailures: see the getLoginFlows OOM sweep in auth.zig.
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        if (parseUiaChallenge(failing.allocator(), fixture, default_max_challenge_bytes)) |parsed| {
            var challenge = parsed;
            challenge.deinit(failing.allocator());
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        }
    }
    try std.testing.expect(fail_index > 0);
}
