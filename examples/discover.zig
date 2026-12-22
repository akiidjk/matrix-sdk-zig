const std = @import("std");
const matrix = @import("matrix");

const discovery_timeout: std.Io.Timeout = .{
    .duration = .{ .raw = .fromSeconds(15), .clock = .awake },
};

pub fn main(init: std.process.Init) !u8 {
    var out_buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &out_buf);
    var err_buf: [1024]u8 = undefined;
    var stderr = std.Io.File.stderr().writerStreaming(init.io, &err_buf);

    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const server = selectServerName(args) catch |err| {
        try writeCliError(&stderr.interface, err);
        try stderr.interface.flush();
        return 2;
    };

    const deadline = discovery_timeout.toDeadline(init.io);
    var client = matrix.HttpClient.init(init.gpa, init.io);
    defer client.deinit();

    var outcome = matrix.discovery.discover(&client, init.gpa, server, .{
        .timeout = deadline,
    }) catch |err| {
        try writeDiscoverError(&stderr.interface, err);
        try stderr.interface.flush();
        return 1;
    };
    defer outcome.deinit(init.gpa);

    switch (outcome) {
        .discovered => |homeserver| {
            try writeHomeserver(&stdout.interface, homeserver);
            try stdout.interface.flush();
            return 0;
        },
        else => {
            try writeOutcomeError(&stderr.interface, outcome);
            try stderr.interface.flush();
            return 1;
        },
    }
}

const CliError = error{ Usage, InvalidServerName };

fn selectServerName(args: []const [:0]const u8) CliError!matrix.ServerName {
    if (args.len != 2) return error.Usage;
    return parseServerName(args[1]);
}

/// Accepts a Matrix server name (`matrix.org`, `example.org:8448`, `[::1]:8448`).
/// Borrows `input` and rejects Matrix user IDs or port 0 before any network activity.
fn parseServerName(input: []const u8) error{InvalidServerName}!matrix.ServerName {
    const server = matrix.ServerName.parse(input) catch return error.InvalidServerName;
    if (server.port) |port| {
        if (port == 0) return error.InvalidServerName;
    }
    return server;
}

fn writeCliError(w: *std.Io.Writer, err: CliError) std.Io.Writer.Error!void {
    switch (err) {
        error.Usage => try w.writeAll("usage: example-discover <server-name>\n"),
        error.InvalidServerName => try w.writeAll("error: invalid server name\n"),
    }
}

fn writeDiscoverError(w: *std.Io.Writer, err: matrix.discovery.DiscoverError) std.Io.Writer.Error!void {
    const message = switch (err) {
        error.InvalidServerName => "invalid server name",
        error.Canceled => "discovery canceled",
        error.ConcurrencyUnavailable => "concurrent I/O is required for timed discovery",
        error.OutOfMemory => "out of memory",
    };
    try w.print("error: {s}\n", .{message});
}

fn writeHomeserver(w: *std.Io.Writer, homeserver: matrix.discovery.Homeserver) std.Io.Writer.Error!void {
    try w.writeAll("homeserver: ");
    try writeSanitized(w, homeserver.base_url);
    try w.writeAll("\nversions: ");
    for (homeserver.versions.versions, 0..) |version, index| {
        if (index > 0) try w.writeAll(", ");
        try writeSanitized(w, version);
    }
    try w.writeByte('\n');
}

fn writeOutcomeError(w: *std.Io.Writer, outcome: matrix.discovery.Outcome) std.Io.Writer.Error!void {
    switch (outcome) {
        .discovered => unreachable,
        .ignore => try w.writeAll("discovery ignored: well-known endpoint returned HTTP 404\n"),
        .fail_prompt => |reason| switch (reason) {
            .http_status => |status| try w.print("discovery failed (prompt): well-known endpoint returned HTTP {d}\n", .{status.status}),
            .empty_body => try w.writeAll("discovery failed (prompt): well-known response body was empty\n"),
            .response_too_large => try w.writeAll("discovery failed (prompt): well-known response exceeded size limit\n"),
            .invalid_json => try w.writeAll("discovery failed (prompt): well-known response was not valid JSON\n"),
            .missing_homeserver => try w.writeAll("discovery failed (prompt): well-known response omitted m.homeserver\n"),
            .missing_base_url => try w.writeAll("discovery failed (prompt): well-known response omitted m.homeserver.base_url\n"),
            .transport => |failure| try w.print("discovery failed (prompt): well-known request failed ({t})\n", .{failure}),
        },
        .fail_error => |reason| switch (reason) {
            .invalid_base_url => try w.writeAll("discovery failed (error): advertised homeserver base URL is invalid\n"),
            .insecure_base_url => try w.writeAll("discovery failed (error): advertised homeserver base URL must use HTTPS\n"),
            .http_status => |status| try w.print("discovery failed (error): /_matrix/client/versions returned HTTP {d}\n", .{status.status}),
            .response_too_large => try w.writeAll("discovery failed (error): /_matrix/client/versions response exceeded size limit\n"),
            .invalid_response => try w.writeAll("discovery failed (error): /_matrix/client/versions response was invalid\n"),
            .transport => |failure| try w.print("discovery failed (error): /_matrix/client/versions request failed ({t})\n", .{failure}),
        },
    }
}

fn writeSanitized(w: *std.Io.Writer, text: []const u8) std.Io.Writer.Error!void {
    for (text) |byte| {
        try w.writeByte(if (byte >= 0x20 and byte <= 0x7e) byte else '?');
    }
}

test "parseServerName rejects syntactically valid synthetic user IDs before network" {
    for ([_][]const u8{ "@alice:example.org", "@alice:example.org:8448" }) |user_id| {
        _ = try matrix.UserId.parse(user_id);
        try std.testing.expectError(error.InvalidServerName, parseServerName(user_id));
    }
    try std.testing.expectError(error.InvalidServerName, selectServerName(&.{ "example-discover", "@alice:example.org" }));
}

test "parseServerName accepts valid server names and rejects invalid inputs" {
    for ([_][]const u8{ "matrix.org", "example.org:8448", "[::1]:8448" }) |valid| {
        const server = try parseServerName(valid);
        try std.testing.expectEqualStrings(valid, server.bytes);
    }

    for ([_][]const u8{ "", "https://example.org", "bad host", "example.org:0", "@missing", "@alice:example.org:0" }) |bad| {
        try std.testing.expectError(error.InvalidServerName, parseServerName(bad));
    }
}

test "selectServerName requires exactly one server name argument" {
    try std.testing.expectError(error.Usage, selectServerName(&.{"example-discover"}));
    try std.testing.expectError(error.Usage, selectServerName(&.{ "example-discover", "matrix.org", "extra" }));
    const server = try selectServerName(&.{ "example-discover", "example.org" });
    try std.testing.expectEqualStrings("example.org", server.bytes);
}

test "output formatting prints normalized homeserver and sanitized versions" {
    var base = "https://matrix.example.org/client".*;
    var v1 = "v1.11".*;
    var v2 = "v1.19\x1b[31m".*;
    var versions = [_][]u8{ &v1, &v2 };

    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeHomeserver(&w, .{
        .base_url = &base,
        .versions = .{ .versions = &versions, .unstable_features = &.{} },
    });
    try std.testing.expectEqualStrings(
        "homeserver: https://matrix.example.org/client\nversions: v1.11, v1.19?[31m\n",
        w.buffered(),
    );
}

test "sanitized failure messages omit raw input" {
    var buf: [256]u8 = undefined;

    var w = std.Io.Writer.fixed(&buf);
    try writeCliError(&w, error.Usage);
    try std.testing.expectEqualStrings("usage: example-discover <server-name>\n", w.buffered());

    w = std.Io.Writer.fixed(&buf);
    try writeCliError(&w, error.InvalidServerName);
    try std.testing.expectEqualStrings("error: invalid server name\n", w.buffered());

    w = std.Io.Writer.fixed(&buf);
    try writeOutcomeError(&w, .{ .fail_prompt = .{ .transport = .timeout } });
    try std.testing.expectEqualStrings("discovery failed (prompt): well-known request failed (timeout)\n", w.buffered());

    w = std.Io.Writer.fixed(&buf);
    try writeOutcomeError(&w, .{ .fail_error = .{ .http_status = .{ .status = 503 } } });
    try std.testing.expectEqualStrings("discovery failed (error): /_matrix/client/versions returned HTTP 503\n", w.buffered());
}
