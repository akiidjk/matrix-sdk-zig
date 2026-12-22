//! Fuzz tests for parsers of untrusted input that need more than their own file, and the seed encoding for all.
const std = @import("std");
const matrix = @import("root.zig");
const json = @import("json.zig");
const redaction = @import("redaction.zig");
const uri = @import("uri.zig");

const Value = std.json.Value;
const gpa = std.testing.allocator;

/// Encodes a corpus entry as `Smith.slice` reads it. Without the length prefix the text itself is taken as a length.
pub fn seed(comptime text: []const u8) []const u8 {
    // Comptime, because a runtime call would return a pointer to its own stack.
    const encoded = comptime std.mem.toBytes(std.mem.nativeToLittle(u32, text.len)) ++ text[0..text.len].*;
    return &encoded;
}

/// Runs `check` on arbitrary bytes and on edited copies of `corpus`, which reach deeper than bytes alone.
pub fn fuzz(comptime check: fn ([]const u8) anyerror!void, comptime corpus: []const []const u8) !void {
    const seeds = comptime seeds: {
        var list: [corpus.len][]const u8 = undefined;
        for (&list, corpus) |*encoded, text| encoded.* = seed(text);
        break :seeds list;
    };
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) !void {
            var buffer: [2048]u8 = undefined;
            // An empty slice selects an edited copy, as often as all other lengths together.
            const len = smith.sliceWeighted(&buffer, &.{ .value(u32, 0, buffer.len), .rangeAtMost(u32, 1, buffer.len, 1) }, &.{.rangeAtMost(u8, 0, 255, 1)});
            var text: std.ArrayList(u8) = .empty;
            defer text.deinit(gpa);
            try text.appendSlice(gpa, if (len != 0) buffer[0..len] else corpus[smith.index(corpus.len)]);
            if (len == 0) for (0..8) |_| {
                if (smith.eos()) break;
                try edit(smith, &text);
            };
            // An exact allocation, so that a read past the end is caught.
            const input = try gpa.dupe(u8, text.items);
            defer gpa.free(input);
            try check(input);
        }
    }.run, .{ .corpus = &seeds });
}

/// Replaces a range with a byte, a token that parsers treat specially, or another range of the same text.
fn edit(smith: *std.testing.Smith, text: *std.ArrayList(u8)) !void {
    const tokens = [_][]const u8{
        "",  "null", "true", "0",  "-1",   "1.5",     "1e999",   "9223372036854775808", "99999999999999999999", "\"\"", "\"a\"", "[]", "{}", "[",
        "{", "]",    "}",    "\"", "%00",  "\\u0000", "\\ud800", "\xff",
        "é",
        " ", "&",    "=",    "$",  "@a:x",
    };
    const start, const len = range(smith, text.items.len);
    var byte: [1]u8 = undefined;
    var copy: [256]u8 = undefined;
    const replacement: []const u8 = switch (smith.value(enum { byte, token, copy })) {
        .byte => blk: {
            byte[0] = smith.value(u8);
            break :blk &byte;
        },
        .token => tokens[smith.index(tokens.len)],
        .copy => blk: {
            const from, const size = range(smith, text.items.len);
            const taken = text.items[from..][0..@min(size, copy.len)];
            @memcpy(copy[0..taken.len], taken);
            break :blk copy[0..taken.len];
        },
    };
    try text.replaceRange(gpa, start, len, replacement);
}

/// A range within `total` bytes, usually short.
fn range(smith: *std.testing.Smith, total: usize) struct { usize, usize } {
    const start = smith.index(total + 1);
    const long = smith.boolWeighted(3, 1);
    return .{ start, smith.index(@min(total - start, @as(usize, if (long) 256 else 8)) + 1) };
}

test "seeds reach the fuzzed function unchanged" {
    var smith: std.testing.Smith = .{ .in = seed("abc") };
    var buffer: [8]u8 = undefined;
    try std.testing.expectEqualStrings("abc", buffer[0..smith.slice(&buffer)]);
}

test "fuzz JSON trees" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            // The typed parser skips what the tree parser builds, but both must reject the same documents.
            const typed = if (json.parse(struct {}, gpa, input)) |doc| typed: {
                doc.deinit();
                break :typed true;
            } else |_| false;
            try std.testing.expectEqual(try json.isObject(gpa, input), typed);

            const doc = json.parse(Value, gpa, input) catch return;
            defer doc.deinit();
            const once = try std.json.Stringify.valueAlloc(gpa, doc.value, .{});
            defer gpa.free(once);
            const again = try json.parse(Value, gpa, once);
            defer again.deinit();
            const twice = try std.json.Stringify.valueAlloc(gpa, again.value, .{});
            defer gpa.free(twice);
            try std.testing.expectEqualStrings(once, twice);
        }
    }.check, &.{ "{\"a\":[1,2.5e3,{\"b\":null}],\"\\u00e9\":\"\\ud83d\\ude00\"}", "{\"a\":{\"b\":1,\"b\":2}}", "[[[[true]]]]", "-0" });
}

test "fuzz messages page" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            const doc = matrix.messages.parsePage(gpa, input) catch return;
            defer doc.deinit();
            for (doc.value.chunk) |raw| try checkEvent(raw);
            for (doc.value.state) |raw| try checkEvent(raw);
        }
    }.check, &.{
        "{\"start\":\"a\",\"end\":\"b\",\"chunk\":[{\"type\":\"m.room.message\",\"event_id\":\"$1\",\"sender\":\"@a:x\",\"content\":{\"msgtype\":\"m.text\",\"body\":\"hi\"},\"unsigned\":{\"transaction_id\":\"t\"}}],\"state\":[{\"type\":\"x\",\"content\":{}}]}",
        "{\"start\":\"a\",\"chunk\":[ 1 , null]}",
    });
}

fn checkEvent(raw: matrix.sync.RawEvent) !void {
    if (try raw.eventIdAlloc(gpa)) |id| gpa.free(id);
    if (try raw.transactionIdAlloc(gpa)) |id| gpa.free(id);
    var event = raw.decode(gpa) catch return;
    defer event.deinit();
    const version: matrix.community_events.RoomVersion = .{ .known = 12 };
    const ce = matrix.community_events;
    _ = ce.SpaceChild.parse(event.value) catch null;
    _ = ce.SpaceParent.parse(event.value) catch null;
    if (ce.Create.parse(event.value)) |create| _ = create.isCreator("@a:x") else |_| {}
    if (ce.Member.parse(event.value)) |_| {} else |_| {}
    if (ce.JoinRules.parse(event.value)) |_| {} else |_| {}
    for ([_]ce.RoomVersion{ version, .{ .known = 1 }, .{ .known = 9 } }) |known| {
        const levels = ce.PowerLevels.parse(event.value, known) catch continue;
        _ = levels.userLevel("@a:x");
        _ = levels.eventLevel("m.room.name", true);
        _ = levels.notificationLevel("room");
    }
}

test "fuzz room state events" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            try checkEvent(.{ .bytes = input });
        }
    }.check, &.{
        "{\"type\":\"m.room.create\",\"state_key\":\"\",\"event_id\":\"$1\",\"sender\":\"@a:x\",\"content\":{\"room_version\":\"12\",\"additional_creators\":[\"@b:x\"],\"type\":\"m.space\"}}",
        "{\"type\":\"m.room.power_levels\",\"state_key\":\"\",\"event_id\":\"$1\",\"sender\":\"@a:x\",\"content\":{\"users\":{\"@a:x\":\"100\"},\"events\":{\"m.room.name\":50.5},\"ban\":-1,\"notifications\":{\"room\":20}}}",
        "{\"type\":\"m.room.member\",\"state_key\":\"@a:x\",\"event_id\":\"$1\",\"sender\":\"@a:x\",\"content\":{\"membership\":\"join\",\"displayname\":\"a\"}}",
        "{\"type\":\"m.room.join_rules\",\"state_key\":\"\",\"event_id\":\"$1\",\"sender\":\"@a:x\",\"content\":{\"join_rule\":\"restricted\",\"allow\":[{\"type\":\"m.room_membership\",\"room_id\":\"!r:x\"}]}}",
        "{\"type\":\"m.space.child\",\"state_key\":\"!r:x\",\"event_id\":\"$1\",\"sender\":\"@a:x\",\"origin_server_ts\":1,\"content\":{\"via\":[\"x\"],\"order\":\"a\",\"suggested\":true}}",
        "{\"type\":\"m.space.parent\",\"state_key\":\"!r:x\",\"event_id\":\"$1\",\"sender\":\"@a:x\",\"content\":{\"via\":[\"x\"],\"canonical\":true}}",
    });
}

test "fuzz redaction" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            var arena = std.heap.ArenaAllocator.init(gpa);
            defer arena.deinit();
            const a = arena.allocator();
            const event: matrix.sync.RawEvent = .{ .bytes = input };
            const marker: matrix.sync.RawEvent = .{ .bytes = "{\"type\":\"m.room.redaction\",\"content\":{\"redacts\":\"$1\"}}" };
            _ = try redaction.roomVersion(a, event);
            const decodable = if (event.decode(a)) |_| true else |_| false;
            for ([_]?u8{ null, 1, 8, 9, 11 }) |version| {
                _ = try redaction.target(a, event, version);
                // As the event that redacts, hostile input must leave the target decodable.
                const target: matrix.sync.RawEvent = .{ .bytes = "{\"type\":\"m.room.name\",\"state_key\":\"\",\"content\":{\"name\":\"n\"}}" };
                _ = try (try redaction.apply(a, target, event, version)).?.decode(a);
                const once = try redaction.apply(a, event, marker, version) orelse continue;
                if (!decodable) continue;
                // A redacted message without content decodes, and a second redaction changes nothing.
                _ = try once.decode(a);
                const twice = (try redaction.apply(a, once, marker, version)).?;
                try std.testing.expectEqualStrings(once.bytes, twice.bytes);
            }
        }
    }.check, &.{
        "{\"type\":\"m.room.member\",\"event_id\":\"$1\",\"sender\":\"@a:x\",\"state_key\":\"@a:x\",\"content\":{\"membership\":\"join\",\"displayname\":\"a\",\"third_party_invite\":{\"signed\":{\"token\":\"t\"}}},\"origin\":\"x\"}",
        "{\"type\":\"m.room.power_levels\",\"content\":{\"users\":{\"@a:x\":100},\"invite\":0,\"x\":1},\"state_key\":\"\"}",
        "{\"type\":\"m.room.create\",\"content\":{\"creator\":\"@a:x\",\"room_version\":\"11\"},\"state_key\":\"\"}",
        "{\"type\":\"m.room.redaction\",\"redacts\":\"$1\",\"content\":{\"redacts\":\"$1\"}}",
    });
}

test "fuzz relation view" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            const doc = json.parse(Value, gpa, input) catch return;
            defer doc.deinit();
            if (doc.value != .array) return;
            var view = try matrix.RelationView.init(gpa, doc.value.array.items);
            defer view.deinit();
            for (doc.value.array.items) |event| {
                if (event != .object) continue;
                const id = event.object.get("event_id") orelse continue;
                if (id != .string) continue;
                if (view.content(id.string)) |content| try std.testing.expect(content == .object);
                _ = view.replyTo(id.string);
                try std.testing.expect(view.threadCount(id.string) <= doc.value.array.items.len);
                try std.testing.expect(view.reactionCount(id.string, "+") <= doc.value.array.items.len);
            }
        }
    }.check, &.{
        "[{\"type\":\"m.room.message\",\"event_id\":\"$o\",\"sender\":\"@a:x\",\"origin_server_ts\":1,\"content\":{\"body\":\"o\",\"m.relates_to\":{\"m.in_reply_to\":{\"event_id\":\"$p\"}}}},{\"type\":\"m.room.message\",\"event_id\":\"$e\",\"sender\":\"@a:x\",\"origin_server_ts\":2,\"content\":{\"m.new_content\":{\"body\":\"n\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$o\"}}},{\"type\":\"m.reaction\",\"event_id\":\"$r\",\"sender\":\"@a:x\",\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$o\",\"key\":\"+\"}}}]",
        "[{\"type\":\"m.room.message\",\"event_id\":\"$t\",\"sender\":\"@a:x\",\"content\":{\"m.relates_to\":{\"rel_type\":\"m.thread\",\"event_id\":\"$o\",\"is_falling_back\":true,\"m.in_reply_to\":{\"event_id\":\"$o\"}}}},{\"type\":\"m.room.redaction\",\"event_id\":\"$x\",\"redacts\":\"$t\",\"content\":{\"redacts\":\"$t\"}}]",
    });
}

test "fuzz sync store" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            const doc = matrix.sync.parseBatch(gpa, input) catch return;
            defer doc.deinit();
            var store: matrix.SyncStore = .init(gpa);
            defer store.deinit();
            var first = try store.apply(null, &doc.value);
            first.deinit();
            // The same batch again replaces every event it stored.
            var second = try store.apply(doc.value.next_batch, &doc.value);
            second.deinit();
            try std.testing.expectError(error.StaleBatch, store.apply(null, &doc.value));

            const own_user = matrix.UserId.parse("@a:x") catch unreachable;
            for (store.rooms.keys(), store.rooms.values()) |id, *room| {
                try std.testing.expect(room.recent_event_ids.items.len <= 2 * input.len);
                var tree = try matrix.spaces.walk(gpa, &store, id, .{});
                tree.deinit();
                var parents = try matrix.spaces.parents(gpa, &store, own_user, id);
                parents.arena.deinit();
                var context = try matrix.push_rules.roomContext(gpa, room, id, own_user);
                context.arena.deinit();
                for ([_]matrix.permissions.Action{ .{ .send_message = "m.room.message" }, .{ .send_state = .{ .event_type = "m.room.name" } }, .join, .knock, .leave, .{ .invite = own_user }, .{ .ban = own_user } }) |action|
                    _ = try matrix.permissions.check(gpa, room, own_user, own_user, action);
            }
        }
    }.check, &.{
        "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"!r:x\":{\"summary\":{\"m.heroes\":[\"@b:x\"],\"m.joined_member_count\":2},\"state\":{\"events\":[{\"type\":\"m.room.create\",\"state_key\":\"\",\"event_id\":\"$1\",\"sender\":\"@a:x\",\"content\":{\"type\":\"m.space\",\"room_version\":\"12\"}},{\"type\":\"m.space.child\",\"state_key\":\"!r:x\",\"event_id\":\"$2\",\"sender\":\"@a:x\",\"origin_server_ts\":1,\"content\":{\"via\":[\"x\"]}}]},\"timeline\":{\"limited\":true,\"prev_batch\":\"p\",\"events\":[{\"type\":\"m.room.member\",\"state_key\":\"@a:x\",\"event_id\":\"$3\",\"sender\":\"@a:x\",\"content\":{\"membership\":\"join\"}}]},\"unread_notifications\":{\"highlight_count\":1}}}}}",
        "{\"next_batch\":\"s\",\"account_data\":{\"events\":[{\"type\":\"m.direct\",\"content\":{}}]},\"rooms\":{\"invite\":{\"!i:x\":{\"invite_state\":{\"events\":[{\"type\":\"m.room.name\",\"state_key\":\"\",\"sender\":\"@b:x\",\"content\":{}}]}}},\"leave\":{\"!i:x\":{\"state_after\":{\"events\":[]}},\"!l:x\":{\"timeline\":{\"events\":[1]}}}}}",
    });
}

test "fuzz space hierarchy page" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            var page = matrix.spaces.parsePage(gpa, input) catch return;
            page.deinit();
        }
    }.check, &.{"{\"rooms\":[{\"room_id\":\"!r:x\",\"num_joined_members\":2,\"world_readable\":true,\"guest_can_join\":false,\"room_type\":\"m.space\",\"children_state\":[{\"type\":\"m.space.child\",\"state_key\":\"!c:x\",\"sender\":\"@a:x\",\"origin_server_ts\":1,\"content\":{\"via\":[\"x\"]}}]}],\"next_batch\":\"n\"}"});
}

test "fuzz media content round trip" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            var content = matrix.media_events.parseFromSlice(gpa, input) catch return;
            defer content.deinit(gpa);
            const once = try matrix.media_events.toJsonAlloc(gpa, content);
            defer gpa.free(once);
            var again = try matrix.media_events.parseFromSlice(gpa, once);
            defer again.deinit(gpa);
            const twice = try matrix.media_events.toJsonAlloc(gpa, again);
            defer gpa.free(twice);
            try std.testing.expectEqualStrings(once, twice);
        }
    }.check, &.{
        "{\"msgtype\":\"m.image\",\"body\":\"b\",\"filename\":\"f\",\"url\":\"mxc://x/a\",\"info\":{\"mimetype\":\"image/png\",\"size\":1,\"w\":2,\"h\":3,\"is_animated\":false,\"thumbnail_url\":\"mxc://x/t\",\"thumbnail_info\":{\"w\":1,\"h\":1}}}",
        "{\"msgtype\":\"m.file\",\"body\":\"b\",\"file\":{\"v\":\"v2\",\"url\":\"mxc://x/a\",\"key\":{\"kty\":\"oct\",\"alg\":\"A256CTR\",\"ext\":true,\"key_ops\":[\"encrypt\",\"decrypt\"],\"k\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"},\"iv\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"hashes\":{\"sha256\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}}",
    });
}

test "fuzz authentication responses" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            const max = 1 << 20;
            // Not chained, so that every parser sees every input.
            if (matrix.auth.parseLoginFlows(gpa, input, max)) |flows| {
                var owned = flows;
                owned.deinit(gpa);
            } else |_| {}
            if (matrix.auth.parseLoginResponse(gpa, input, max)) |session| {
                var owned = session;
                _ = owned.userId();
                owned.deinit(gpa);
            } else |_| {}
            if (matrix.auth.parseWhoamiResponse(gpa, input, max)) |whoami| {
                var owned = whoami;
                _ = owned.userId();
                owned.deinit(gpa);
            } else |_| {}
            if (matrix.auth.parseRefreshResponse(gpa, input, max)) |tokens| {
                var owned = tokens;
                owned.deinit(gpa);
            } else |_| {}
            if (matrix.uia.parseUiaChallenge(gpa, input, max)) |challenge| {
                var owned = challenge;
                defer owned.deinit(gpa);
                _ = owned.stageParams("m.login.dummy");
                _ = owned.nextStageForFlow(0);
                _ = owned.supportsFlow(&.{"m.login.dummy"});
            } else |_| {}
        }
    }.check, &.{
        "{\"flows\":[{\"type\":\"m.login.password\"},{\"type\":\"m.login.token\",\"get_login_token\":true},{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"i\",\"name\":\"n\",\"icon\":\"mxc://x/a\",\"brand\":\"b\"}]}]}",
        "{\"user_id\":\"@a:x\",\"access_token\":\"t\",\"device_id\":\"D\",\"refresh_token\":\"r\",\"expires_in_ms\":1000,\"well_known\":{\"m.homeserver\":{\"base_url\":\"https://x\"}}}",
        "{\"flows\":[{\"stages\":[\"m.login.dummy\"]}],\"completed\":[\"a\"],\"session\":\"s\",\"params\":{\"m.login.dummy\":{}},\"errcode\":\"M_FORBIDDEN\",\"error\":\"e\"}",
    });
}

test "fuzz discovery responses" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            var outcome = try matrix.discovery.parseWellKnownResponse(gpa, 200, input, 1 << 20);
            outcome.deinit(gpa);
            var versions = matrix.discovery.parseVersions(gpa, input, 1 << 20) catch return;
            defer versions.deinit(gpa);
            _ = versions.supportsVersion("v1.19");
            _ = versions.supportsUnstableFeature("a");
        }
    }.check, &.{
        "{\"m.homeserver\":{\"base_url\":\"https://x.org/\"},\"m.identity_server\":{\"base_url\":\"https://i.org\"}}",
        "{\"versions\":[\"r0.6.1\",\"v1.19\"],\"unstable_features\":{\"a\":true}}",
    });
}

test "fuzz homeserver base URL" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            const once = matrix.discovery.validateBaseUrl(gpa, input, .allow_loopback_http) catch return;
            defer gpa.free(once);
            const twice = try matrix.discovery.validateBaseUrl(gpa, once, .allow_loopback_http);
            defer gpa.free(twice);
            try std.testing.expectEqualStrings(once, twice);
        }
    }.check, &.{ "HTTPS://Matrix.Example.org:8448/base/", "http://127.0.0.1:80", "https://[::1]/a%20b", "http://localhost" });
}

test "fuzz OAuth responses" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            if (matrix.oauth.parseAuthMetadata(gpa, input, 1 << 20, .https_only)) |metadata| {
                var owned = metadata;
                _ = owned.supportsPrompt("create");
                owned.deinit(gpa);
            } else |_| {}
            if (matrix.oauth.parseTokenResponse(gpa, input, 1 << 20)) |tokens| {
                var owned = tokens;
                owned.deinit(gpa);
            } else |_| {}
        }
    }.check, &.{
        "{\"issuer\":\"https://x/\",\"authorization_endpoint\":\"https://x/a\",\"token_endpoint\":\"https://x/t\",\"revocation_endpoint\":\"https://x/r\",\"registration_endpoint\":\"https://x/c\",\"response_types_supported\":[\"code\"],\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"],\"response_modes_supported\":[\"query\",\"fragment\"],\"code_challenge_methods_supported\":[\"S256\"],\"prompt_values_supported\":[\"create\"]}",
        "{\"access_token\":\"a\",\"token_type\":\"Bearer\",\"refresh_token\":\"r\",\"expires_in\":300,\"scope\":\"s\"}",
    });
}

test "fuzz login callback URL" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            if (matrix.auth.extractSsoLoginTokenAlloc(gpa, input)) |token| {
                defer gpa.free(token);
                try std.testing.expect(token.len != 0 and std.unicode.utf8ValidateSlice(token));
            } else |_| {}
            if (matrix.oauth.parseAuthorizationCallback(gpa, input, "s", "https://x/")) |callback| {
                var owned = callback;
                owned.deinit(gpa);
            } else |_| {}
            _ = uri.isSafeRedirect(input);
        }
    }.check, &.{ "app://cb?loginToken=a%2Bb#f", "http://127.0.0.1:1/?state=s&code=c+d&iss=https%3A%2F%2Fx%2F", "app:/cb?state=s&error=access_denied&error_description=no+way&error_uri=https://x" });
}

test "fuzz error responses" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            for ([_]i64{ 0, std.math.minInt(i64), std.math.maxInt(i64), 1_800_000_000_000 }) |now|
                _ = matrix.RetryPolicy.parseRetryAfterMs(input, now);
            const doc = json.parse(Value, gpa, input) catch return;
            defer doc.deinit();
            const failure = matrix.MatrixError.fromValue(429, doc.value) catch return;
            try std.testing.expect(failure.errcode.len != 0);
        }
    }.check, &.{ "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"e\",\"retry_after_ms\":5}", "120", "Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994" });
}

test "fuzz server name round trip" {
    try fuzz(struct {
        fn check(input: []const u8) !void {
            const name = matrix.ServerName.parse(input) catch return;
            try std.testing.expectEqualStrings(input, name.bytes);
            try std.testing.expect(std.unicode.utf8ValidateSlice(input));
        }
    }.check, &.{ "example.org:8448", "[2001:db8::1]:443", "1.2.3.4" });
}
