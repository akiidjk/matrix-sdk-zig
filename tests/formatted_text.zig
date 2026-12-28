const std = @import("std");
const matrix = @import("matrix");
const FormattedText = matrix.FormattedText;

const alice = "@alice:example.org";

fn expectText(body: []const u8, html: []const u8, mentions: []const u8, parts: []const FormattedText.Part) !void {
    var text = try FormattedText.init(std.testing.allocator, parts);
    defer text.deinit();
    try std.testing.expectEqualStrings(body, text.body);
    try std.testing.expectEqualStrings(html, text.formatted_body);
    const encoded = try std.json.Stringify.valueAlloc(std.testing.allocator, text.mentions, .{});
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualStrings(mentions, encoded);
}

test "untrusted text is escaped and notifies nobody" {
    try expectText(
        "<a href=\"https://matrix.to/#/@alice:example.org\">@room</a> & '@alice:example.org'\nend",
        "&lt;a href=&quot;https://matrix.to/#/@alice:example.org&quot;&gt;@room&lt;/a&gt; &amp; &#39;@alice:example.org&#39;<br>end",
        "{}",
        &.{.{ .text = "<a href=\"https://matrix.to/#/@alice:example.org\">@room</a> & '@alice:example.org'\nend" }},
    );
    try expectText("", "", "{}", &.{});
}

test "formatted text fills relation and plain messages" {
    const a = std.testing.allocator;
    var text = try FormattedText.init(a, &.{.{ .text = "a<b" }});
    defer text.deinit();
    const reply = try matrix.relations.replyContentAlloc(a, "$a", text.message(.notice));
    defer a.free(reply);
    try std.testing.expectEqualStrings(
        \\{"msgtype":"m.notice","body":"a<b","format":"org.matrix.custom.html","formatted_body":"a&lt;b","m.mentions":{},"m.relates_to":{"m.in_reply_to":{"event_id":"$a"}}}
    , reply);
    const message = text.textMessage(.text, .{ .room_id = "!r:example.org", .transaction_id = "t1" });
    try std.testing.expect(matrix.send.isValid(message));
    const plain = try matrix.send.textContentAlloc(a, message);
    defer a.free(plain);
    try std.testing.expectEqualStrings(
        \\{"msgtype":"m.text","body":"a<b","format":"org.matrix.custom.html","formatted_body":"a&lt;b","m.mentions":{}}
    , plain);
}

test "bold, code and links escape their text and attributes" {
    try expectText(
        "a <b> c&d Docs (https://example.org/?a=\"b\"&c='d'<e>) mailto:a@example.org",
        "a <strong>&lt;b&gt;</strong> <code>c&amp;d</code> " ++
            "<a href=\"https://example.org/?a=&quot;b&quot;&amp;c=&#39;d&#39;&lt;e&gt;\">Docs</a> " ++
            "<a href=\"mailto:a@example.org\">mailto:a@example.org</a>",
        "{}",
        &.{
            .{ .text = "a " },
            .{ .bold = "<b>" },
            .{ .text = " " },
            .{ .code = "c&d" },
            .{ .text = " " },
            .{ .link = .{ .url = "https://example.org/?a=\"b\"&c='d'<e>", .label = "Docs" } },
            .{ .text = " " },
            .{ .link = .{ .url = "mailto:a@example.org", .label = "" } },
        },
    );
}

test "a link to a user does not mention them" {
    try expectText(
        "@alice (https://matrix.to/#/@alice:example.org)",
        "<a href=\"https://matrix.to/#/@alice:example.org\">@alice</a>",
        "{}",
        &.{.{ .link = .{ .url = "https://matrix.to/#/@alice:example.org", .label = "@alice" } }},
    );
}

test "links accept only absolute URLs with a scheme that Matrix permits" {
    for ([_][]const u8{
        "https://example.org", "HTTP://example.org/", "ftp://example.org/a", "mailto:a@example.org", "magnet:?xt=urn:btih:abc",
    }) |url| {
        var text = try FormattedText.init(std.testing.allocator, &.{.{ .link = .{ .url = url } }});
        text.deinit();
    }
    for ([_][]const u8{
        "",                         "example.org",           "/path",                "//example.org",          "#anchor",
        "javascript:alert(1)",      "JavaScript:alert(1)",   "data:text/html,x",     "vbscript:x",             "file:///etc/passwd",
        "matrix:u/a:b",             "java\nscript:alert(1)", " https://example.org", "https://example.org/ a", "https://example.org/\n",
        "https://example.org/é",
        "https://example.org/\xff", "https://e.org/\x00",    "https:",               "https:///path",          "https:example.org",
        "httpsx://example.org",
    }) |url| {
        try std.testing.expectError(error.InvalidLink, FormattedText.init(std.testing.allocator, &.{.{ .link = .{ .url = url, .label = "x" } }}));
    }
}

test "invalid UTF-8 is refused in every text" {
    for ([_]FormattedText.Part{
        .{ .text = "\xff" },
        .{ .bold = "\xc3" },
        .{ .code = "\xed\xa0\x80" },
        .{ .link = .{ .url = "https://example.org", .label = "\xff" } },
    }) |part| try std.testing.expectError(error.InvalidText, FormattedText.init(std.testing.allocator, &.{ .{ .text = "ok" }, part }));
}

test "only explicit mentions notify, each user once" {
    try expectText(
        "Bob <3, @alice:example.org and Bob: @room",
        "<a href=\"https://matrix.to/#/@bob:example.org\">Bob &lt;3</a>, " ++
            "<a href=\"https://matrix.to/#/@alice:example.org\">@alice:example.org</a> and " ++
            "<a href=\"https://matrix.to/#/@bob:example.org\">Bob</a>: @room",
        "{\"user_ids\":[\"@bob:example.org\",\"@alice:example.org\"],\"room\":true}",
        &.{
            .{ .mention_user = .{ .user_id = "@bob:example.org", .name = "Bob <3" } },
            .{ .text = ", " },
            .{ .mention_user = .{ .user_id = alice, .name = "" } },
            .{ .text = " and " },
            .{ .mention_user = .{ .user_id = "@bob:example.org", .name = "Bob" } },
            .{ .text = ": " },
            .mention_room,
        },
    );
}

test "a mentioned user ID cannot leave its link" {
    try expectText(
        "x",
        "<a href=\"https://matrix.to/#/@a%2Fb%22%3E%3Cb%3E%3Fc%23d%20%C3%A8:example.org:8448\">x</a>",
        "{\"user_ids\":[\"@a/b\\\"><b>?c#d è:example.org:8448\"]}",
        &.{.{ .mention_user = .{ .user_id = "@a/b\"><b>?c#d è:example.org:8448", .name = "x" } }},
    );
}

test "invalid mentions are refused" {
    for ([_][]const u8{ "", "@room", "alice", "@a", "@a:", "#a:example.org", "@\xff:example.org", "@a\x00:example.org" }) |id|
        try std.testing.expectError(error.InvalidUserId, FormattedText.init(std.testing.allocator, &.{.{ .mention_user = .{ .user_id = id, .name = "x" } }}));
    try std.testing.expectError(error.InvalidText, FormattedText.init(std.testing.allocator, &.{.{ .mention_user = .{ .user_id = alice, .name = "\xff" } }}));
}

test "lists keep their structure in plain text and HTML" {
    try expectText(
        "Commands:\n- !ping <x>\n- ask Alice\n  1. one\n  2. two\n- last\nDone",
        "Commands:<ul><li><code>!ping &lt;x&gt;</code></li>" ++
            "<li>ask <a href=\"https://matrix.to/#/@alice:example.org\">Alice</a><ol><li>one</li><li>two</li></ol></li>" ++
            "<li>last</li></ul>Done",
        "{\"user_ids\":[\"@alice:example.org\"]}",
        &.{
            .{ .text = "Commands:" },
            .{ .list = &.{
                &.{.{ .code = "!ping <x>" }},
                &.{
                    .{ .text = "ask " },
                    .{ .mention_user = .{ .user_id = alice, .name = "Alice" } },
                    .{ .ordered_list = &.{ &.{.{ .text = "one" }}, &.{.{ .text = "two" }} } },
                },
                &.{.{ .text = "last" }},
            } },
            .{ .text = "Done" },
        },
    );
    // No blank line, and nothing for a list without items.
    try expectText("a\n- b\n1. c", "a<br><ul><li>b</li></ul><ol><li>c</li></ol>", "{}", &.{
        .{ .text = "a\n" },
        .{ .list = &.{} },
        .{ .list = &.{&.{.{ .text = "b" }}} },
        .{ .ordered_list = &.{&.{.{ .text = "c" }}} },
    });
}

test "invalid parts of a list are refused, and so is deep nesting" {
    const a = std.testing.allocator;
    try std.testing.expectError(error.InvalidLink, FormattedText.init(a, &.{.{ .list = &.{&.{.{ .link = .{ .url = "javascript:x" } }}} }}));
    var parts: [40][1]FormattedText.Part = undefined;
    var items: [40][1][]const FormattedText.Part = undefined;
    parts[0] = .{.{ .text = "deep" }};
    for (parts[1..], items[1..], 0..) |*part, *item, i| {
        item.* = .{&parts[i]};
        part.* = .{.{ .list = item }};
    }
    var text = try FormattedText.init(a, &parts[FormattedText.max_list_depth]);
    text.deinit();
    try std.testing.expectError(error.ListTooDeep, FormattedText.init(a, &parts[FormattedText.max_list_depth + 1]));
}

test "formatted text owns its content and releases it on allocation failure" {
    const Check = struct {
        fn run(a: std.mem.Allocator) !void {
            var name = "Alice".*;
            var user_id = "@alice:example.org".*;
            var url = "https://example.org".*;
            var text = try FormattedText.init(a, &.{
                .{ .mention_user = .{ .user_id = &user_id, .name = &name } },
                .{ .list = &.{&.{.{ .link = .{ .url = &url, .label = &name } }}} },
            });
            defer text.deinit();
            for ([_][]u8{ &name, &user_id, &url }) |input| @memset(input, 'x');
            const content = try matrix.relations.editContentAlloc(a, .{ .event_id = "$a", .previous_mentions = .{} }, text.message(.text));
            defer a.free(content);
            try std.testing.expectEqualStrings("Alice\n- Alice (https://example.org)", text.body);
            try std.testing.expectEqualStrings(alice, text.mentions.user_ids[0]);
            try std.testing.expect(std.mem.find(u8, content, "xx") == null);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Check.run, .{});
}
