const std = @import("std");
const matrix = @import("matrix");
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const account = matrix.account;
const reply = TestServer.replyJson;
const gpa = std.testing.allocator;

const token = "synthetic-token";
const password_path = "/_matrix/client/v3/account/password";
const deactivate_path = "/_matrix/client/v3/account/deactivate";
const list_path = "/_matrix/client/v3/account/3pid";
const email_path = list_path ++ "/email/requestToken";
const msisdn_path = list_path ++ "/msisdn/requestToken";
const add_path = list_path ++ "/add";
const delete_path = list_path ++ "/delete";
const challenge = "\"flows\":[{\"stages\":[\"m.login.password\"]}],\"session\":\"synthetic-session\"}";

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    // Validation requests need no login, so they must not carry the token.
    if (std.mem.endsWith(u8, target, "/requestToken")) {
        if (state.lastHeader("authorization") != null) return error.UnexpectedCredentials;
    } else if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token)) return error.MissingToken;
    const at = std.mem.find(u8, target, "/_matrix/") orelse return error.UnexpectedTarget;
    const prefix = target[0..at];
    if (std.mem.eql(u8, prefix, "/revoked")) return reply(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"No\"}");
    if (std.mem.eql(u8, prefix, "/weak")) return reply(w, "400 Bad Request", "{\"errcode\":\"M_WEAK_PASSWORD\",\"error\":\"No\"}");
    if (std.mem.eql(u8, prefix, "/limited")) return reply(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
    if (std.mem.eql(u8, prefix, "/gateway")) return reply(w, "502 Bad Gateway", "oops");
    if (std.mem.eql(u8, prefix, "/unauthorized")) return reply(w, "401 Unauthorized", "oops");
    if (std.mem.eql(u8, prefix, "/malformed")) return reply(w, "200 OK", "[]");
    if (std.mem.eql(u8, prefix, "/truncated")) return reply(w, "200 OK", "{\"id_server_unbind_result\":");
    if (std.mem.eql(u8, prefix, "/empty")) return reply(w, "200 OK", "{}");
    if (std.mem.eql(u8, prefix, "/partial")) return reply(w, "200 OK", "{\"id_server_unbind_result\":\"no-support\"}");
    if (std.mem.eql(u8, prefix, "/new")) return reply(w, "200 OK", "{\"id_server_unbind_result\":\"org.example.new\"}");
    if (std.mem.eql(u8, prefix, "/odd")) return reply(w, "200 OK", "{\"id_server_unbind_result\":1}");
    if (std.mem.eql(u8, prefix, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, prefix, "/uia")) {
        const body = state.lastBody();
        if (std.mem.find(u8, body, "\"auth\"") == null) return reply(w, "401 Unauthorized", "{" ++ challenge);
        if (std.mem.find(u8, body, "wrong") != null) return reply(w, "401 Unauthorized", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Invalid password\"," ++ challenge);
    }
    if (std.mem.eql(u8, prefix, "/bare")) return reply(w, "200 OK", "{\"sid\":\"synthetic-sid\"}");
    if (std.mem.eql(u8, prefix, "/bad-sid")) return reply(w, "200 OK", "{\"sid\":\"a b\"}");
    if (std.mem.eql(u8, prefix, "/bad-url")) return reply(w, "200 OK", "{\"sid\":\"synthetic-sid\",\"submit_url\":\"javascript:1\"}");
    if (std.mem.eql(u8, prefix, "/odd-scheme")) return reply(w, "200 OK", "{\"sid\":\"synthetic-sid\",\"submit_url\":\"httpx://example.org/\"}");
    if (std.mem.eql(u8, prefix, "/bad-list")) return reply(w, "200 OK", "{\"threepids\":[{\"medium\":\"email\",\"address\":\"a@example.org\",\"validated_at\":\"1\",\"added_at\":2}]}");
    if (std.mem.eql(u8, target[at..], list_path)) return reply(w, "200 OK", "{\"threepids\":[{\"medium\":\"email\",\"address\":\"alice@example.org\",\"validated_at\":1,\"added_at\":2},{\"medium\":\"org.example.new\",\"address\":\"x\",\"validated_at\":3,\"added_at\":4}]}");
    if (std.mem.eql(u8, target[at..], email_path) or std.mem.eql(u8, target[at..], msisdn_path)) return reply(w, "200 OK", "{\"sid\":\"synthetic-sid\",\"submit_url\":\"https://example.org/submit\"}");
    if (std.mem.eql(u8, target[at..], add_path)) return reply(w, "200 OK", "{}");
    if (std.mem.eql(u8, target[at..], delete_path)) return reply(w, "200 OK", "{\"id_server_unbind_result\":\"success\"}");
    if (std.mem.eql(u8, target[at..], password_path)) return reply(w, "200 OK", "{}");
    if (std.mem.eql(u8, target[at..], deactivate_path)) return reply(w, "200 OK", "{\"id_server_unbind_result\":\"success\"}");
    return error.UnexpectedTarget;
}

const Fixture = struct {
    server: TestServer,
    client: matrix.HttpClient,
    session: matrix.auth.Session,

    fn init(self: *Fixture) !void {
        try self.server.start(std.testing.io, handle);
        errdefer self.server.deinit();
        self.client = .init(gpa, std.testing.io);
        errdefer self.client.deinit();
        self.session = try self.newSession("");
    }

    fn deinit(self: *Fixture) void {
        self.session.deinit(gpa);
        self.client.deinit();
        self.server.deinit();
    }

    fn newSession(self: *Fixture, prefix: []const u8) !matrix.auth.Session {
        var buf: [128]u8 = undefined;
        return .init(gpa, .{
            .base_url = try self.server.url(&buf, prefix),
            .scheme_policy = .allow_loopback_http,
            .user_id = "@alice:x",
            .access_token = token,
        });
    }

    fn usePath(self: *Fixture, prefix: []const u8) !void {
        const session = try self.newSession(prefix);
        self.session.deinit(gpa);
        self.session = session;
    }

    fn expectGet(self: *Fixture, target: []const u8) !void {
        try std.testing.expectEqualStrings("GET", self.server.lastMethod());
        try std.testing.expectEqualStrings(target, self.server.lastTarget());
    }

    fn expectPost(self: *Fixture, target: []const u8, body: []const u8) !void {
        try std.testing.expectEqualStrings("POST", self.server.lastMethod());
        try std.testing.expectEqualStrings(target, self.server.lastTarget());
        try std.testing.expectEqualStrings(body, self.server.lastBody());
    }
};

fn expectFailure(expected: std.meta.Tag(account.Failure), outcome: anytype) !void {
    var owned = outcome;
    defer owned.deinit(gpa);
    try std.testing.expectEqual(expected, std.meta.activeTag(owned.failed));
}

test "changePassword and deactivate send only the fields that are set" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const PasswordCase = struct { request: account.PasswordRequest, json: []const u8 };
    for ([_]PasswordCase{
        .{ .request = .{ .new_password = "new \"è\"" }, .json = "{\"new_password\":\"new \\\"è\\\"\"}" },
        .{ .request = .{ .new_password = "new", .logout_devices = false }, .json = "{\"new_password\":\"new\",\"logout_devices\":false}" },
        .{ .request = .{ .new_password = "new", .logout_devices = true }, .json = "{\"new_password\":\"new\",\"logout_devices\":true}" },
    }) |case| {
        var changed = try account.changePassword(&f.client, gpa, &f.session, case.request, .{});
        defer changed.deinit(gpa);
        try std.testing.expect(changed == .changed);
        try f.expectPost(password_path, case.json);
    }
    const DeactivateCase = struct { request: account.DeactivateRequest, json: []const u8 };
    for ([_]DeactivateCase{
        .{ .request = .{}, .json = "{}" },
        .{ .request = .{ .erase = false }, .json = "{\"erase\":false}" },
        .{ .request = .{ .id_server = "id.example", .erase = true }, .json = "{\"id_server\":\"id.example\",\"erase\":true}" },
    }) |case| {
        var gone = try account.deactivate(&f.client, gpa, &f.session, case.request, .{});
        defer gone.deinit(gpa);
        try std.testing.expectEqual(.success, gone.deactivated.id_server_unbind_result);
        try f.expectPost(deactivate_path, case.json);
    }
}

test "deactivate succeeds whatever the unbind result is" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "/partial", "/new", "/odd", "/empty" }, [_]account.UnbindResult{ .@"no-support", .unknown, .unknown, .unknown }) |path, expected| {
        try f.usePath(path);
        var gone = try account.deactivate(&f.client, gpa, &f.session, .{}, .{});
        defer gone.deinit(gpa);
        try std.testing.expectEqual(expected, gone.deactivated.id_server_unbind_result);
    }
}

test "account refuses invalid input before connecting" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "a\x00b", "\xff" }) |bad| {
        try expectFailure(.invalid_request, try account.changePassword(&f.client, gpa, &f.session, .{ .new_password = bad }, .{}));
        for ([_]matrix.uia.UiaAuth{ .{ .session_only = .{ .session = bad } }, .{ .password = .{ .user = "@alice:x", .password = bad } } }) |auth| {
            try expectFailure(.invalid_request, try account.changePassword(&f.client, gpa, &f.session, .{ .new_password = "new", .auth = auth }, .{}));
            try expectFailure(.invalid_request, try account.deactivate(&f.client, gpa, &f.session, .{ .auth = auth }, .{}));
        }
    }
    try expectFailure(.invalid_request, try account.deactivate(&f.client, gpa, &f.session, .{ .id_server = "\xff" }, .{}));
    try std.testing.expectEqual(0, f.server.accepted.load(.acquire));
}

test "account goes from a challenge over a wrong password to success" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.usePath("/uia");
    var first = try account.changePassword(&f.client, gpa, &f.session, .{ .new_password = "new" }, .{});
    defer first.deinit(gpa);
    const uia_session = first.uia_required.session.?;
    try std.testing.expect(first.uia_required.supportsFlow(&.{"m.login.password"}));
    try std.testing.expect(first.uia_required.errcode == null);
    var asked = try account.deactivate(&f.client, gpa, &f.session, .{}, .{});
    defer asked.deinit(gpa);
    try std.testing.expectEqualStrings(uia_session, asked.uia_required.session.?);

    const wrong: matrix.uia.UiaAuth = .{ .password = .{ .user = "@alice:x", .password = "wrong", .session = uia_session } };
    var refused = try account.changePassword(&f.client, gpa, &f.session, .{ .new_password = "new", .auth = wrong }, .{});
    defer refused.deinit(gpa);
    var kept = try account.deactivate(&f.client, gpa, &f.session, .{ .auth = wrong }, .{});
    defer kept.deinit(gpa);
    for ([_]matrix.uia.UiaChallenge{ refused.uia_required, kept.uia_required }) |again| {
        try std.testing.expectEqualStrings("M_FORBIDDEN", again.errcode.?);
        try std.testing.expectEqualStrings("Invalid password", again.err.?);
        try std.testing.expectEqualStrings(uia_session, again.session.?);
    }

    const Case = struct { auth: matrix.uia.UiaAuth, json: []const u8 };
    for ([_]Case{
        .{
            .auth = .{ .password = .{ .user = "@alice:x", .password = "synthetic", .session = uia_session } },
            .json = "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"@alice:x\"},\"password\":\"synthetic\",\"session\":\"synthetic-session\"}",
        },
        .{ .auth = .{ .session_only = .{ .session = uia_session } }, .json = "{\"session\":\"synthetic-session\"}" },
    }) |case| {
        var buf: [256]u8 = undefined;
        var changed = try account.changePassword(&f.client, gpa, &f.session, .{ .new_password = "new", .logout_devices = false, .auth = case.auth }, .{});
        defer changed.deinit(gpa);
        try std.testing.expect(changed == .changed);
        try f.expectPost("/uia" ++ password_path, try std.fmt.bufPrint(&buf, "{{\"new_password\":\"new\",\"logout_devices\":false,\"auth\":{s}}}", .{case.json}));
        var gone = try account.deactivate(&f.client, gpa, &f.session, .{ .erase = true, .auth = case.auth }, .{});
        defer gone.deinit(gpa);
        try std.testing.expect(gone == .deactivated);
        try f.expectPost("/uia" ++ deactivate_path, try std.fmt.bufPrint(&buf, "{{\"erase\":true,\"auth\":{s}}}", .{case.json}));
    }
}

test "account classifies failures after one attempt" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const Case = struct { path: []const u8, max_body_bytes: usize = account.default_max_body_bytes, expected: std.meta.Tag(account.Failure), errcode: []const u8 = "", status: u16 = 0 };
    var count: usize = 0;
    for ([_]Case{
        .{ .path = "/revoked", .expected = .matrix_error, .errcode = "M_UNKNOWN_TOKEN", .status = 401 },
        .{ .path = "/weak", .expected = .matrix_error, .errcode = "M_WEAK_PASSWORD", .status = 400 },
        .{ .path = "/limited", .expected = .matrix_error, .errcode = "M_LIMIT_EXCEEDED", .status = 429 },
        .{ .path = "/gateway", .expected = .http_status, .status = 502 },
        .{ .path = "/unauthorized", .expected = .http_status, .status = 401 },
        .{ .path = "/redirect", .expected = .http_status, .status = 307 },
        .{ .path = "/malformed", .expected = .invalid_response },
        .{ .path = "/truncated", .expected = .invalid_response },
        .{ .path = "", .max_body_bytes = 1, .expected = .response_too_large },
    }) |case| {
        try f.usePath(case.path);
        const options: account.Options = .{ .max_body_bytes = case.max_body_bytes };
        var changed = try account.changePassword(&f.client, gpa, &f.session, .{ .new_password = "new" }, options);
        defer changed.deinit(gpa);
        var gone = try account.deactivate(&f.client, gpa, &f.session, .{}, options);
        defer gone.deinit(gpa);
        for ([_]account.Failure{ changed.failed, gone.failed }) |reason| {
            try std.testing.expectEqual(case.expected, std.meta.activeTag(reason));
            switch (reason) {
                .matrix_error => |err| {
                    try std.testing.expectEqualStrings(case.errcode, err.value.errcode);
                    try std.testing.expectEqual(case.status, err.value.status);
                },
                .http_status => |status| try std.testing.expectEqual(case.status, status.status),
                else => {},
            }
        }
        count += 2;
        try std.testing.expectEqual(count, f.server.requests.load(.acquire));
    }
}

test "account cleans up after every allocation failure" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "/uia", "/revoked", "/malformed" }) |prefix| {
        try f.usePath(prefix);
        try oom.sweep(struct {
            fn run(a: std.mem.Allocator, x: *Fixture) !void {
                var changed = try account.changePassword(&x.client, a, &x.session, .{ .new_password = "new" }, .{});
                changed.deinit(a);
                var gone = try account.deactivate(&x.client, a, &x.session, .{ .id_server = "id.example" }, .{});
                gone.deinit(a);
            }
        }.run, .{&f});
    }
}

test "formatting a password request hides the password" {
    var buf: [128]u8 = undefined;
    const request: account.PasswordRequest = .{ .new_password = "synthetic-new" };
    try std.testing.expect(std.mem.find(u8, try std.fmt.bufPrint(&buf, "{f}", .{request}), "synthetic-new") == null);
}

const email: account.EmailTokenRequest = .{ .client_secret = "synthetic.secret", .email = "alice@example.org", .send_attempt = 1 };
const msisdn: account.MsisdnTokenRequest = .{ .client_secret = "synthetic.secret", .country = "GB", .phone_number = "07700900001", .send_attempt = 2 };
const add: account.Add3pidRequest = .{ .client_secret = "synthetic.secret", .sid = "synthetic-sid" };
const delete: account.Delete3pidRequest = .{ .medium = "email", .address = "alice@example.org" };

test "get3pids lists every medium with its timestamps" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var outcome = try account.get3pids(&f.client, gpa, &f.session, .{});
    defer outcome.deinit(gpa);
    try f.expectGet(list_path);
    const found = outcome.list.threepids;
    try std.testing.expectEqual(2, found.len);
    try std.testing.expectEqualStrings("email", found[0].medium);
    try std.testing.expectEqualStrings("alice@example.org", found[0].address);
    try std.testing.expectEqual(1, found[0].validated_at);
    try std.testing.expectEqual(2, found[0].added_at);
    try std.testing.expectEqualStrings("org.example.new", found[1].medium);

    try f.usePath("/empty");
    var none = try account.get3pids(&f.client, gpa, &f.session, .{});
    defer none.deinit(gpa);
    try std.testing.expectEqual(0, none.list.threepids.len);
    for ([_][]const u8{ "/bad-list", "/malformed" }) |path| {
        try f.usePath(path);
        try expectFailure(.invalid_response, try account.get3pids(&f.client, gpa, &f.session, .{}));
    }
}

test "3PID requests send only the fields that are set" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var by_email = try account.requestEmailToken(&f.client, gpa, &f.session, email, .{});
    defer by_email.deinit(gpa);
    try f.expectPost(email_path, "{\"client_secret\":\"synthetic.secret\",\"email\":\"alice@example.org\",\"send_attempt\":1}");
    try std.testing.expectEqualStrings("synthetic-sid", by_email.token.sid);
    try std.testing.expectEqualStrings("https://example.org/submit", by_email.token.submit_url.?);
    var linked = msisdn;
    linked.next_link = "https://example.org/next";
    var by_phone = try account.requestMsisdnToken(&f.client, gpa, &f.session, linked, .{});
    defer by_phone.deinit(gpa);
    try f.expectPost(msisdn_path, "{\"client_secret\":\"synthetic.secret\",\"country\":\"GB\",\"phone_number\":\"07700900001\",\"send_attempt\":2,\"next_link\":\"https://example.org/next\"}");
    var added = try account.add3pid(&f.client, gpa, &f.session, add, .{});
    defer added.deinit(gpa);
    try std.testing.expect(added == .added);
    try f.expectPost(add_path, "{\"client_secret\":\"synthetic.secret\",\"sid\":\"synthetic-sid\"}");
    var deleted = try account.delete3pid(&f.client, gpa, &f.session, delete, .{});
    defer deleted.deinit(gpa);
    try std.testing.expectEqual(.success, deleted.deleted.id_server_unbind_result);
    try f.expectPost(delete_path, "{\"medium\":\"email\",\"address\":\"alice@example.org\"}");

    try f.usePath("/bare");
    var bare = try account.requestEmailToken(&f.client, gpa, &f.session, email, .{});
    defer bare.deinit(gpa);
    try std.testing.expect(bare.token.submit_url == null);
    for ([_][]const u8{ "/bad-sid", "/bad-url", "/odd-scheme", "/empty" }) |path| {
        try f.usePath(path);
        try expectFailure(.invalid_response, try account.requestEmailToken(&f.client, gpa, &f.session, email, .{}));
        try expectFailure(.invalid_response, try account.requestMsisdnToken(&f.client, gpa, &f.session, msisdn, .{}));
    }
    try f.usePath("/partial");
    var partial = try account.delete3pid(&f.client, gpa, &f.session, .{ .medium = "msisdn", .address = "447700900001", .id_server = "id.example" }, .{});
    defer partial.deinit(gpa);
    try std.testing.expectEqual(.@"no-support", partial.deleted.id_server_unbind_result);
    try f.expectPost("/partial" ++ delete_path, "{\"medium\":\"msisdn\",\"address\":\"447700900001\",\"id_server\":\"id.example\"}");
}

test "3PID requests refuse invalid input before connecting" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "a b", "a/b", "\xff", &@as([256]u8, @splat('a')) }) |bad| {
        try expectFailure(.invalid_request, try account.requestEmailToken(&f.client, gpa, &f.session, .{ .client_secret = bad, .email = "a@b", .send_attempt = 1 }, .{}));
        try expectFailure(.invalid_request, try account.requestMsisdnToken(&f.client, gpa, &f.session, .{ .client_secret = bad, .country = "GB", .phone_number = "1", .send_attempt = 1 }, .{}));
        try expectFailure(.invalid_request, try account.add3pid(&f.client, gpa, &f.session, .{ .client_secret = bad, .sid = "s" }, .{}));
        try expectFailure(.invalid_request, try account.add3pid(&f.client, gpa, &f.session, .{ .client_secret = "s", .sid = bad }, .{}));
    }
    for ([_][]const u8{ "", "a\x00b", "\xff" }) |bad| {
        try expectFailure(.invalid_request, try account.requestEmailToken(&f.client, gpa, &f.session, .{ .client_secret = "s", .email = bad, .send_attempt = 1 }, .{}));
        try expectFailure(.invalid_request, try account.requestEmailToken(&f.client, gpa, &f.session, .{ .client_secret = "s", .email = "a@b", .send_attempt = 1, .next_link = bad }, .{}));
        try expectFailure(.invalid_request, try account.requestMsisdnToken(&f.client, gpa, &f.session, .{ .client_secret = "s", .country = "GB", .phone_number = bad, .send_attempt = 1 }, .{}));
        try expectFailure(.invalid_request, try account.delete3pid(&f.client, gpa, &f.session, .{ .medium = bad, .address = "a" }, .{}));
        try expectFailure(.invalid_request, try account.delete3pid(&f.client, gpa, &f.session, .{ .medium = "email", .address = bad }, .{}));
        try expectFailure(.invalid_request, try account.delete3pid(&f.client, gpa, &f.session, .{ .medium = "email", .address = "a", .id_server = bad }, .{}));
        try expectFailure(.invalid_request, try account.add3pid(&f.client, gpa, &f.session, .{ .client_secret = "s", .sid = "s", .auth = .{ .session_only = .{ .session = bad } } }, .{}));
    }
    for ([_][]const u8{ "org.example.new", "Email", "msisdn " }) |medium| {
        try expectFailure(.invalid_request, try account.delete3pid(&f.client, gpa, &f.session, .{ .medium = medium, .address = "a" }, .{}));
    }
    for ([_][]const u8{ "", "gb", "GBR", "G1" }) |bad| {
        try expectFailure(.invalid_request, try account.requestMsisdnToken(&f.client, gpa, &f.session, .{ .client_secret = "s", .country = bad, .phone_number = "1", .send_attempt = 1 }, .{}));
    }
    try std.testing.expectEqual(0, f.server.accepted.load(.acquire));
}

test "add3pid goes from a challenge to success" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.usePath("/uia");
    var first = try account.add3pid(&f.client, gpa, &f.session, add, .{});
    defer first.deinit(gpa);
    var authorized = add;
    authorized.auth = .{ .password = .{ .user = "@alice:x", .password = "synthetic", .session = first.uia_required.session.? } };
    var added = try account.add3pid(&f.client, gpa, &f.session, authorized, .{});
    defer added.deinit(gpa);
    try std.testing.expect(added == .added);
    try f.expectPost("/uia" ++ add_path, "{\"client_secret\":\"synthetic.secret\",\"sid\":\"synthetic-sid\",\"auth\":{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"@alice:x\"},\"password\":\"synthetic\",\"session\":\"synthetic-session\"}}");
}

test "3PID requests classify failures and clean up after every allocation failure" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "/revoked", "/limited", "/gateway", "/unauthorized", "/redirect", "/malformed" }, [_]std.meta.Tag(account.Failure){ .matrix_error, .matrix_error, .http_status, .http_status, .http_status, .invalid_response }) |path, expected| {
        try f.usePath(path);
        const before = f.server.requests.load(.acquire);
        try expectFailure(expected, try account.get3pids(&f.client, gpa, &f.session, .{}));
        try expectFailure(expected, try account.requestEmailToken(&f.client, gpa, &f.session, email, .{}));
        try expectFailure(expected, try account.requestMsisdnToken(&f.client, gpa, &f.session, msisdn, .{}));
        try expectFailure(expected, try account.add3pid(&f.client, gpa, &f.session, add, .{}));
        try expectFailure(expected, try account.delete3pid(&f.client, gpa, &f.session, delete, .{}));
        try std.testing.expectEqual(before + 5, f.server.requests.load(.acquire));
    }
    for ([_][]const u8{ "", "/uia", "/revoked", "/malformed" }) |prefix| {
        try f.usePath(prefix);
        try oom.sweep(struct {
            fn run(a: std.mem.Allocator, x: *Fixture) !void {
                var found = try account.get3pids(&x.client, a, &x.session, .{});
                found.deinit(a);
                var token_outcome = try account.requestEmailToken(&x.client, a, &x.session, email, .{});
                token_outcome.deinit(a);
                var added = try account.add3pid(&x.client, a, &x.session, add, .{});
                added.deinit(a);
                var deleted = try account.delete3pid(&x.client, a, &x.session, delete, .{});
                deleted.deinit(a);
            }
        }.run, .{&f});
    }
}

test "formatting 3PID requests and tokens hides the credentials" {
    var buf: [256]u8 = undefined;
    var sid = "synthetic-sid".*;
    const issued: account.ValidationToken = .{ .sid = &sid, .submit_url = null };
    inline for (.{ email, msisdn, add, issued }) |value| {
        const text = try std.fmt.bufPrint(&buf, "{f}", .{value});
        for ([_][]const u8{ "synthetic", "alice", "07700" }) |hidden| try std.testing.expect(std.mem.find(u8, text, hidden) == null);
    }
}
