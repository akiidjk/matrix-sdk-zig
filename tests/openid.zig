const std = @import("std");
const matrix = @import("matrix");
const Fixture = @import("support/Fixture.zig");
const TestServer = @import("support/TestServer.zig");
const openid = matrix.openid;
const gpa = std.testing.allocator;

const secret = "synthetic-openid-token";
const reply = "{\"access_token\":\"" ++ secret ++ "\",\"token_type\":\"Bearer\",\"matrix_server_name\":\"x\",\"expires_in\":3600}";

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
    const Bad = struct { []const u8, []const u8 };
    for ([_]Bad{
        .{ "/type", "{\"access_token\":\"" ++ secret ++ "\",\"token_type\":\"MAC\",\"matrix_server_name\":\"x\",\"expires_in\":1}" },
        .{ "/token", "{\"access_token\":\"a b\",\"token_type\":\"Bearer\",\"matrix_server_name\":\"x\",\"expires_in\":1}" },
        .{ "/server", "{\"access_token\":\"" ++ secret ++ "\",\"token_type\":\"Bearer\",\"matrix_server_name\":\"x y\",\"expires_in\":1}" },
        .{ "/expiry", "{\"access_token\":\"" ++ secret ++ "\",\"token_type\":\"Bearer\",\"matrix_server_name\":\"x\",\"expires_in\":-1}" },
        .{ "/partial", "{\"access_token\":\"" ++ secret ++ "\"}" },
    }) |bad| if (std.mem.startsWith(u8, target, bad[0])) return TestServer.replyJson(w, "200 OK", bad[1]);
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/busy")) return TestServer.replyJson(w, "503 Service Unavailable", "");
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    return TestServer.replyJson(w, "200 OK", reply);
}

test "requestToken asks for the session user and redacts the token" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    var outcome = try openid.requestToken(&fixture.client, gpa, &fixture.session, .{});
    defer outcome.deinit(gpa);
    try fixture.expectRequest("POST", "/_matrix/client/v3/user/%40alice%3Ax/openid/request_token", "{}");
    try std.testing.expectEqualStrings(secret, outcome.token.access_token);
    try std.testing.expectEqualStrings("Bearer", outcome.token.token_type);
    try std.testing.expectEqualStrings("x", outcome.token.matrix_server_name);
    try std.testing.expectEqual(3600, outcome.token.expires_in);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try out.writer.print("{f}", .{outcome.token});
    try std.testing.expect(std.mem.find(u8, out.written(), secret) == null);
}

test "requestToken refuses unusable tokens and neither retries nor follows redirects" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    const Case = struct { []const u8, std.meta.Tag(matrix.rooms.Failure) };
    const cases = [_]Case{
        .{ "/type", .invalid_response },
        .{ "/token", .invalid_response },
        .{ "/server", .invalid_response },
        .{ "/expiry", .invalid_response },
        .{ "/partial", .invalid_response },
        .{ "/forbidden", .matrix_error },
        .{ "/busy", .http_status },
        .{ "/redirect", .http_status },
    };
    for (cases) |case| {
        try fixture.usePath(case[0]);
        var outcome = try openid.requestToken(&fixture.client, gpa, &fixture.session, .{});
        defer outcome.deinit(gpa);
        try std.testing.expectEqual(case[1], std.meta.activeTag(outcome.failed));
    }
    try std.testing.expectEqual(cases.len, fixture.server.requests.load(.acquire));
}

test "requestToken wipes the token on success, failure and every failed allocation" {
    var fixture: Fixture = undefined;
    try fixture.init(handle);
    defer fixture.deinit();
    for ([_][]const u8{ "", "/type", "/server", "/partial" }) |prefix| {
        try fixture.usePath(prefix);
        try Fixture.expectWiped(run, .{&fixture}, secret);
        try Fixture.expectWiped(run, .{&fixture}, Fixture.token);
    }
}

fn run(allocator: std.mem.Allocator, fixture: *Fixture) !openid.Outcome {
    return openid.requestToken(&fixture.client, allocator, &fixture.session, .{});
}
