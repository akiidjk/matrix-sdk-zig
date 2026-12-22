//! Matrix v1.19 push rules: the `/_matrix/client/v3/pushrules/` endpoints, decoding the
//! `m.push_rules` account data and deciding locally which rule matches an event. The decision is for
//! display: it contacts no push gateway, and the server keeps its own unread counts.
//!
//! `Ruleset`, `Rule` and `Actions` borrow the decoded tree and allocate nothing. Keep the tree alive
//! while using them.
//!
//! Matching ignores case for ASCII letters only. Evaluate an encrypted event after decrypting it:
//! before that, only rules on the `m.room.encrypted` envelope can match.
//!
//! Every request function sends one authenticated request, without retries or redirects. A write does
//! not change a `SyncStore`: the next sync brings the authoritative `m.push_rules`.
const std = @import("std");
const ce = @import("community_events.zig");
const endpoint = @import("endpoint.zig");
const Event = @import("Event.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const rooms = @import("rooms.zig");
const Session = @import("auth.zig").Session;
const SyncStore = @import("SyncStore.zig");
const uri = @import("uri.zig");
const UserId = @import("UserId.zig");
const Value = std.json.Value;

/// In the order they are evaluated.
pub const Kind = enum { override, content, room, sender, underride };

pub const Action = union(enum) {
    notify,
    sound: []const u8,
    highlight: bool,
    /// An action or tweak that this SDK does not know, as sent.
    other: Value,

    pub fn jsonStringify(self: Action, w: *std.json.Stringify) std.json.Stringify.Error!void {
        switch (self) {
            .notify => try w.write("notify"),
            .sound => |name| try w.write(.{ .set_tweak = "sound", .value = name }),
            .highlight => |on| if (on) try w.write(.{ .set_tweak = "highlight" }) else try w.write(.{ .set_tweak = "highlight", .value = false }),
            .other => |value| try w.write(value),
        }
    }

    fn isValid(self: Action) bool {
        return switch (self) {
            .notify, .highlight => true,
            .sound => |name| std.unicode.utf8ValidateSlice(name),
            .other => |value| value == .string or value == .object,
        };
    }

    /// Null for the historical actions that the specification says to ignore.
    fn parse(value: Value) ?Action {
        if (value == .string) {
            if (std.mem.eql(u8, value.string, "notify")) return .notify;
            if (std.mem.eql(u8, value.string, "dont_notify") or std.mem.eql(u8, value.string, "coalesce")) return null;
        }
        const tweak = stringField(value, "set_tweak") orelse return .{ .other = value };
        const setting = value.object.get("value");
        if (std.mem.eql(u8, tweak, "highlight")) {
            const on = setting orelse return .{ .highlight = true };
            if (on == .bool) return .{ .highlight = on.bool };
        } else if (std.mem.eql(u8, tweak, "sound")) {
            if (stringField(value, "value")) |sound_name| return .{ .sound = sound_name };
        }
        return .{ .other = value };
    }
};

/// The actions of one rule.
pub const Actions = struct {
    items: []const Value = &.{},

    pub const Iterator = struct {
        items: []const Value,
        index: usize = 0,

        pub fn next(self: *Iterator) ?Action {
            while (self.index < self.items.len) {
                defer self.index += 1;
                if (Action.parse(self.items[self.index])) |action| return action;
            }
            return null;
        }
    };

    pub fn iterator(self: Actions) Iterator {
        return .{ .items = self.items };
    }

    pub fn notify(self: Actions) bool {
        var it = self.iterator();
        while (it.next()) |action| if (action == .notify) return true;
        return false;
    }

    pub fn highlight(self: Actions) bool {
        var on = false;
        var it = self.iterator();
        while (it.next()) |action| if (action == .highlight) {
            on = action.highlight;
        };
        return on;
    }

    pub fn sound(self: Actions) ?[]const u8 {
        var found: ?[]const u8 = null;
        var it = self.iterator();
        while (it.next()) |action| if (action == .sound) {
            found = action.sound;
        };
        return found;
    }
};

pub const Condition = union(enum) {
    event_match: struct { key: []const u8, pattern: []const u8 },
    event_property_is: struct { key: []const u8, value: Value },
    event_property_contains: struct { key: []const u8, value: Value },
    /// Deprecated by the specification.
    contains_display_name,
    /// The `is` expression, such as `<=10`.
    room_member_count: []const u8,
    /// The key in `notifications` of the power levels.
    sender_notification_permission: []const u8,
    /// A kind this SDK does not know, or a known one without its parameters. Never matches.
    unknown: Value,

    pub fn jsonStringify(self: Condition, w: *std.json.Stringify) std.json.Stringify.Error!void {
        const kind = @tagName(self);
        switch (self) {
            .event_match => |match| try w.write(.{ .kind = kind, .key = match.key, .pattern = match.pattern }),
            inline .event_property_is, .event_property_contains => |match| try w.write(.{ .kind = kind, .key = match.key, .value = match.value }),
            .contains_display_name => try w.write(.{ .kind = kind }),
            .room_member_count => |is| try w.write(.{ .kind = kind, .is = is }),
            .sender_notification_permission => |key| try w.write(.{ .kind = kind, .key = key }),
            .unknown => |value| try w.write(value),
        }
    }

    fn isValid(self: Condition) bool {
        const utf8 = std.unicode.utf8ValidateSlice;
        return switch (self) {
            .event_match => |match| utf8(match.key) and utf8(match.pattern),
            inline .event_property_is, .event_property_contains => |match| utf8(match.key) and switch (match.value) {
                .string => |string| utf8(string),
                .bool, .null => true,
                else => integer(match.value) != null,
            },
            .contains_display_name => true,
            .room_member_count, .sender_notification_permission => |string| utf8(string),
            .unknown => |value| stringField(value, "kind") != null,
        };
    }

    fn parse(value: Value) Condition {
        const unknown: Condition = .{ .unknown = value };
        const Tag = std.meta.Tag(Condition);
        const kind = std.meta.stringToEnum(Tag, stringField(value, "kind") orelse return unknown) orelse return unknown;
        switch (kind) {
            .event_match => return .{ .event_match = .{
                .key = stringField(value, "key") orelse return unknown,
                .pattern = stringField(value, "pattern") orelse return unknown,
            } },
            inline .event_property_is, .event_property_contains => |tag| return @unionInit(Condition, @tagName(tag), .{
                .key = stringField(value, "key") orelse return unknown,
                .value = value.object.get("value") orelse return unknown,
            }),
            .contains_display_name => return .contains_display_name,
            .room_member_count => return .{ .room_member_count = stringField(value, "is") orelse return unknown },
            .sender_notification_permission => return .{ .sender_notification_permission = stringField(value, "key") orelse return unknown },
            .unknown => return unknown,
        }
    }
};

pub const Rule = struct {
    kind: Kind,
    rule_id: []const u8,
    /// Predefined by the server.
    default: bool,
    enabled: bool,
    actions: Actions,
    /// The glob of a `content` rule, null for the other kinds.
    pattern: ?[]const u8,
    /// Of an `override` or `underride` rule. See `conditions`.
    condition_items: []const Value,
    raw: Value,

    pub const ConditionIterator = struct {
        items: []const Value,
        index: usize = 0,

        pub fn next(self: *ConditionIterator) ?Condition {
            if (self.index >= self.items.len) return null;
            defer self.index += 1;
            return .parse(self.items[self.index]);
        }
    };

    pub fn conditions(self: Rule) ConditionIterator {
        return .{ .items = self.condition_items };
    }

    /// Null when a field that the specification requires is missing or of the wrong type.
    pub fn parse(kind: Kind, value: Value) ?Rule {
        const rule_id = stringField(value, "rule_id") orelse return null;
        if (rule_id.len == 0) return null;
        const actions = value.object.get("actions") orelse return null;
        if (actions != .array) return null;
        var condition_items: []const Value = &.{};
        if (kind == .override or kind == .underride) if (value.object.get("conditions")) |list| {
            if (list != .array) return null;
            condition_items = list.array.items;
        };
        return .{
            .kind = kind,
            .rule_id = rule_id,
            .default = boolField(value, "default") orelse return null,
            .enabled = boolField(value, "enabled") orelse return null,
            .actions = .{ .items = actions.array.items },
            .pattern = if (kind == .content) stringField(value, "pattern") orelse return null else null,
            .condition_items = condition_items,
            .raw = value,
        };
    }
};

pub const Ruleset = struct {
    global: std.json.ObjectMap,

    pub const Iterator = struct {
        kind: Kind,
        items: []const Value,
        index: usize = 0,

        /// Skips malformed rules.
        pub fn next(self: *Iterator) ?Rule {
            while (self.index < self.items.len) {
                defer self.index += 1;
                if (Rule.parse(self.kind, self.items[self.index])) |rule| return rule;
            }
            return null;
        }
    };

    /// `content` is that of `m.push_rules` or the response of `GET /pushrules/`, both
    /// `{"global": {...}}`.
    pub fn parse(content: Value) error{InvalidRuleset}!Ruleset {
        if (content != .object) return error.InvalidRuleset;
        const global = content.object.get("global") orelse return error.InvalidRuleset;
        if (global != .object) return error.InvalidRuleset;
        return .{ .global = global.object };
    }

    /// The rules of one kind, the most important first.
    pub fn iterator(self: Ruleset, kind: Kind) Iterator {
        const list = self.global.get(@tagName(kind));
        return .{ .kind = kind, .items = if (list != null and list.? == .array) list.?.array.items else &.{} };
    }
};

pub const default_max_body_bytes: usize = 1024 * 1024;

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

/// As `rooms.Failure`, including which failures can leave a write applied.
pub const Failure = rooms.Failure;
/// The result of a write.
pub const Outcome = rooms.Outcome;
pub const Error = endpoint.Error;

/// A rule of the `global` ruleset.
pub const RuleRef = struct {
    kind: Kind,
    /// Nonempty UTF-8 without `/`, `\` or NUL, and not `.` or `..`. For a `room` rule the room ID,
    /// for a `sender` rule the user ID.
    rule_id: []const u8,
};

/// Owns the tree that `ruleset` borrows.
pub const Rules = struct {
    doc: std.json.Parsed(Value),
    ruleset: Ruleset,

    pub fn deinit(self: *Rules) void {
        self.doc.deinit();
        self.* = undefined;
    }
};

pub const RulesOutcome = union(enum) {
    rules: Rules,
    failed: Failure,

    pub fn deinit(self: *RulesOutcome, _: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*payload| payload.deinit(),
        }
        self.* = undefined;
    }
};

/// Owns the tree that `rule` borrows.
pub const FoundRule = struct {
    doc: std.json.Parsed(Value),
    rule: Rule,

    pub fn deinit(self: *FoundRule) void {
        self.doc.deinit();
        self.* = undefined;
    }
};

pub const RuleOutcome = union(enum) {
    found: FoundRule,
    failed: Failure,

    pub fn deinit(self: *RuleOutcome, _: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*payload| payload.deinit(),
        }
        self.* = undefined;
    }
};

const rules_path = "/_matrix/client/v3/pushrules/";

/// `GET /_matrix/client/v3/pushrules/`.
pub fn getAll(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, options: Options) Error!RulesOutcome {
    var doc = switch (try fetch(client, allocator, session, rules_path, options)) {
        .doc => |doc| doc,
        .failed => |reason| return .{ .failed = reason },
    };
    const ruleset = Ruleset.parse(doc.value) catch {
        doc.deinit();
        return .{ .failed = .invalid_response };
    };
    return .{ .rules = .{ .doc = doc, .ruleset = ruleset } };
}

/// `GET /_matrix/client/v3/pushrules/global/{kind}/{ruleId}`, which carries whether the rule is
/// enabled and its actions.
pub fn get(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, ref: RuleRef, options: Options) Error!RuleOutcome {
    if (!isRuleId(ref.rule_id)) return .{ .failed = .invalid_request };
    const path = try rulePath(allocator, ref, "");
    defer allocator.free(path);
    var doc = switch (try fetch(client, allocator, session, path, options)) {
        .doc => |doc| doc,
        .failed => |reason| return .{ .failed = reason },
    };
    const rule = Rule.parse(ref.kind, doc.value) orelse {
        doc.deinit();
        return .{ .failed = .invalid_response };
    };
    return .{ .found = .{ .doc = doc, .rule = rule } };
}

/// Slices are borrowed for the duration of the call.
pub const PutRequest = struct {
    kind: Kind,
    /// As `RuleRef.rule_id`, and not starting with `.`, which is reserved for predefined rules.
    rule_id: []const u8,
    actions: []const Action,
    /// Only for `override` and `underride` rules. Without any, the rule matches every event.
    conditions: []const Condition = &.{},
    /// Required for `content` rules, and only for them.
    pattern: ?[]const u8 = null,
    /// Place the rule just above this user-defined rule of the same kind.
    before: ?[]const u8 = null,
    /// Place the rule just below this user-defined rule of the same kind.
    after: ?[]const u8 = null,
};

/// `PUT /_matrix/client/v3/pushrules/global/{kind}/{ruleId}`. Creates or replaces a user rule.
pub fn put(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: PutRequest, options: Options) Error!Outcome {
    if (!isValidPut(request)) return .{ .failed = .invalid_request };
    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writePutPath(&path.writer, request) catch return error.OutOfMemory;
    const takes_conditions = request.kind == .override or request.kind == .underride;
    return perform(client, allocator, session, .put, path.written(), .{
        .actions = request.actions,
        .conditions = if (takes_conditions) request.conditions else null,
        .pattern = request.pattern,
    }, options);
}

/// `DELETE /_matrix/client/v3/pushrules/global/{kind}/{ruleId}`. Predefined rules cannot be deleted.
pub fn delete(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, ref: RuleRef, options: Options) Error!Outcome {
    if (!isUserRuleId(ref.rule_id)) return .{ .failed = .invalid_request };
    const path = try rulePath(allocator, ref, "");
    defer allocator.free(path);
    return perform(client, allocator, session, .delete, path, null, options);
}

/// `PUT /_matrix/client/v3/pushrules/global/{kind}/{ruleId}/enabled`.
pub fn setEnabled(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, ref: RuleRef, enabled: bool, options: Options) Error!Outcome {
    if (!isRuleId(ref.rule_id)) return .{ .failed = .invalid_request };
    const path = try rulePath(allocator, ref, "/enabled");
    defer allocator.free(path);
    return perform(client, allocator, session, .put, path, .{ .enabled = enabled }, options);
}

/// `PUT /_matrix/client/v3/pushrules/global/{kind}/{ruleId}/actions`.
pub fn setActions(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, ref: RuleRef, actions: []const Action, options: Options) Error!Outcome {
    if (!isRuleId(ref.rule_id)) return .{ .failed = .invalid_request };
    for (actions) |action| if (!action.isValid()) return .{ .failed = .invalid_request };
    const path = try rulePath(allocator, ref, "/actions");
    defer allocator.free(path);
    return perform(client, allocator, session, .put, path, .{ .actions = actions }, options);
}

fn isRuleId(rule_id: []const u8) bool {
    if (rule_id.len == 0 or std.mem.findAny(u8, rule_id, "/\\\x00") != null) return false;
    // Proxies remove dot segments, even percent-encoded ones, which would change the endpoint.
    if (std.mem.eql(u8, rule_id, ".") or std.mem.eql(u8, rule_id, "..")) return false;
    return std.unicode.utf8ValidateSlice(rule_id);
}

fn isUserRuleId(rule_id: []const u8) bool {
    return isRuleId(rule_id) and rule_id[0] != '.';
}

fn isValidPut(request: PutRequest) bool {
    if (!isUserRuleId(request.rule_id)) return false;
    for ([_]?[]const u8{ request.before, request.after }) |other| if (other) |rule_id| if (!isUserRuleId(rule_id)) return false;
    if ((request.pattern != null) != (request.kind == .content)) return false;
    if (request.pattern) |pattern| if (!std.unicode.utf8ValidateSlice(pattern)) return false;
    if (request.kind != .override and request.kind != .underride and request.conditions.len != 0) return false;
    for (request.conditions) |condition| if (!condition.isValid()) return false;
    for (request.actions) |action| if (!action.isValid()) return false;
    return true;
}

fn rulePath(allocator: std.mem.Allocator, ref: RuleRef, attribute: []const u8) error{OutOfMemory}![]u8 {
    return std.fmt.allocPrint(allocator, rules_path ++ "global/{s}/{f}{s}", .{ @tagName(ref.kind), uri.escaped(ref.rule_id), attribute });
}

fn writePutPath(w: *std.Io.Writer, request: PutRequest) std.Io.Writer.Error!void {
    try w.print(rules_path ++ "global/{s}/{f}", .{ @tagName(request.kind), uri.escaped(request.rule_id) });
    var separator: u8 = '?';
    if (request.before) |rule_id| {
        try w.print("{c}before={f}", .{ separator, uri.escaped(rule_id) });
        separator = '&';
    }
    if (request.after) |rule_id| try w.print("{c}after={f}", .{ separator, uri.escaped(rule_id) });
}

fn perform(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, method: endpoint.Method, path: []const u8, value: anytype, options: Options) Error!Outcome {
    return endpoint.perform(Outcome, client, allocator, session, method, path, value, .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout });
}

const Fetched = union(enum) {
    doc: std.json.Parsed(Value),
    failed: Failure,
};

/// A GET whose 200 response is JSON.
fn fetch(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, path: []const u8, options: Options) Error!Fetched {
    var result = try endpoint.send(Failure, client, allocator, session, .get, path, "", .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout });
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = json.parse(Value, allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    return .{ .doc = doc };
}

/// What evaluation knows besides the event. A condition that needs an unknown value does not match.
pub const Context = struct {
    own_user: UserId,
    /// The room of the event. Events from sync do not name it.
    room_id: []const u8,
    /// Of the own user in this room, for `contains_display_name`.
    display_name: ?[]const u8 = null,
    /// Joined members, for `room_member_count`.
    member_count: ?u64 = null,
    /// For `sender_notification_permission`.
    power_levels: ?ce.PowerLevels = null,
    /// Names the creators, who need no level from room version 12 on.
    create: ?ce.Create = null,
};

/// Owns the decoded state that `context` borrows.
pub const RoomContext = struct {
    arena: std.heap.ArenaAllocator,
    context: Context,

    pub fn deinit(self: *RoomContext) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

/// The context of a room in a `SyncStore` of `own_user`. The result is independent of the store and
/// the arguments. Member count, power levels and creators are read from joined rooms only, because
/// invites carry unproven state. A room without a power level event leaves them unknown, since a sync
/// filter can hide the event. Without a member count in the room summary, the joined members in the
/// state are counted, which undercounts when a sync filter drops member events.
pub fn roomContext(
    allocator: std.mem.Allocator,
    room: *const SyncStore.Room,
    room_id: []const u8,
    own_user: UserId,
) error{OutOfMemory}!RoomContext {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    var context: Context = .{
        .own_user = UserId.parseHistorical(try a.dupe(u8, own_user.bytes)) catch unreachable,
        .room_id = try a.dupe(u8, room_id),
    };
    if (try decodeState(a, room, "m.room.member", own_user.bytes)) |event| {
        context.display_name = if (event.raw.object.get("content")) |content| stringField(content, "displayname") else null;
    }
    if (room.membership == .join) {
        context.member_count = if (room.joined_member_count != 0) room.joined_member_count else try countJoined(allocator, room);
        if (try decodeState(a, room, "m.room.create", "")) |event| context.create = ce.Create.parse(event) catch null;
        const version: ce.RoomVersion = if (context.create) |create| create.room_version else .{ .unknown = "" };
        if (try decodeState(a, room, "m.room.power_levels", "")) |event| context.power_levels = ce.PowerLevels.parse(event, version) catch null;
    }
    return .{ .arena = arena, .context = context };
}

/// Synapse sends the summary only with lazy-loaded members, and the state then holds them all.
fn countJoined(allocator: std.mem.Allocator, room: *const SyncStore.Room) error{OutOfMemory}!?u64 {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    var count: u64 = 0;
    for (room.state.keys()) |key| {
        if (!std.mem.eql(u8, key.event_type, "m.room.member")) continue;
        _ = scratch.reset(.retain_capacity);
        const event = try decodeState(scratch.allocator(), room, key.event_type, key.state_key) orelse continue;
        const member = ce.Member.parse(event) catch continue;
        if (member.membership == .join) count += 1;
    }
    return if (count == 0) null else count;
}

/// `a` must be an arena: the decoded event is never freed on its own.
fn decodeState(a: std.mem.Allocator, room: *const SyncStore.Room, event_type: []const u8, state_key: []const u8) error{OutOfMemory}!?Event {
    const raw = room.stateEvent(event_type, state_key) orelse return null;
    const decoded = raw.decode(a) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEvent => return null,
    };
    return decoded.value;
}

/// Borrows the ruleset.
pub const Match = struct {
    kind: Kind,
    rule_id: []const u8,
    actions: Actions,
};

/// The first enabled rule that matches `event`, or null. Events of the own user never match.
/// Relies on the server listing `.m.rule.master` first, as the specification gives it priority.
pub fn evaluate(ruleset: Ruleset, event: Event, context: Context) ?Match {
    if (event.sender) |sender| if (std.mem.eql(u8, sender.bytes, context.own_user.bytes)) return null;
    const input: Input = .{ .event = event, .context = context };
    const body = input.string("content.body");
    // As Synapse does: the rules for mentions in the text give way to `m.mentions`.
    const has_mentions = if (event.raw.object.get("content")) |content| content == .object and content.object.contains("m.mentions") else false;
    for (std.enums.values(Kind)) |kind| {
        var rules = ruleset.iterator(kind);
        while (rules.next()) |rule| {
            if (!rule.enabled or (has_mentions and isLegacyMention(rule.rule_id))) continue;
            const matched = switch (kind) {
                .override, .underride => input.meetsAll(rule),
                .content => globMatches(rule.pattern.?, body orelse continue, true),
                .room => std.mem.eql(u8, rule.rule_id, context.room_id),
                .sender => if (event.sender) |sender| std.mem.eql(u8, rule.rule_id, sender.bytes) else false,
            };
            if (matched) return .{ .kind = kind, .rule_id = rule.rule_id, .actions = rule.actions };
        }
    }
    return null;
}

fn isLegacyMention(rule_id: []const u8) bool {
    for ([_][]const u8{ ".m.rule.contains_display_name", ".m.rule.contains_user_name", ".m.rule.roomnotif" }) |legacy| {
        if (std.mem.eql(u8, rule_id, legacy)) return true;
    }
    return false;
}

const Input = struct {
    event: Event,
    context: Context,

    fn meetsAll(self: Input, rule: Rule) bool {
        var conditions = rule.conditions();
        while (conditions.next()) |condition| if (!self.meets(condition)) return false;
        return true;
    }

    fn meets(self: Input, condition: Condition) bool {
        switch (condition) {
            .event_match => |match| return globMatches(
                match.pattern,
                self.string(match.key) orelse return false,
                std.mem.eql(u8, match.key, "content.body"),
            ),
            .event_property_is => |match| return scalarEql(self.property(match.key) orelse return false, match.value),
            .event_property_contains => |match| {
                const found = self.property(match.key) orelse return false;
                if (found != .array) return false;
                for (found.array.items) |item| if (scalarEql(item, match.value)) return true;
                return false;
            },
            .contains_display_name => return containsWord(
                self.string("content.body") orelse return false,
                self.context.display_name orelse return false,
            ),
            .room_member_count => |is| return countMatches(is, self.context.member_count orelse return false),
            .sender_notification_permission => |key| return self.senderMayNotify(key),
            .unknown => return false,
        }
    }

    fn senderMayNotify(self: Input, key: []const u8) bool {
        const sender = (self.event.sender orelse return false).bytes;
        if (self.context.create) |create| if (create.room_version.hasAdditionalCreators() and create.isCreator(sender)) return true;
        const levels = self.context.power_levels orelse return false;
        // The specification defines the default for `room`. Synapse applies it to every key.
        return levels.userLevel(sender) >= levels.notifications.get(key) orelse 50;
    }

    fn string(self: Input, path: []const u8) ?[]const u8 {
        const found = self.property(path) orelse return null;
        return if (found == .string) found.string else null;
    }

    /// The value at a dot-separated property path.
    fn property(self: Input, path: []const u8) ?Value {
        var current = self.event.raw;
        var start: usize = 0;
        var end: usize = 0;
        while (end <= path.len) : (end += 1) {
            if (end < path.len and path[end] != '.') {
                if (isEscape(path[end..])) end += 1;
                continue;
            }
            if (current != .object) return null;
            const segment = path[start..end];
            current = for (current.object.keys(), current.object.values()) |key, value| {
                if (segmentNames(segment, key)) break value;
            } else if (start == 0 and end == path.len and std.mem.eql(u8, path, "room_id"))
                return .{ .string = self.context.room_id }
            else
                return null;
            start = end + 1;
        }
        return current;
    }
};

/// Whether `path` starts with `\.` or `\\`. Any other backslash is literal.
fn isEscape(path: []const u8) bool {
    return path.len >= 2 and path[0] == '\\' and (path[1] == '.' or path[1] == '\\');
}

fn segmentNames(segment: []const u8, key: []const u8) bool {
    var i: usize = 0;
    for (key) |byte| {
        if (i >= segment.len) return false;
        if (isEscape(segment[i..])) i += 1;
        if (segment[i] != byte) return false;
        i += 1;
    }
    return i == segment.len;
}

/// Strings, booleans, null and integers in the Canonical JSON range, without casts.
fn scalarEql(a: Value, b: Value) bool {
    return switch (a) {
        .string => |text| b == .string and std.mem.eql(u8, text, b.string),
        .bool => |on| b == .bool and on == b.bool,
        .null => b == .null,
        else => (integer(a) orelse return false) == (integer(b) orelse return false),
    };
}

fn integer(value: Value) ?i64 {
    const number: i64 = switch (value) {
        .integer => |n| n,
        .number_string => |text| if (std.json.Scanner.isNumberFormattedLikeAnInteger(text))
            std.fmt.parseInt(i64, text, 10) catch return null
        else
            return null,
        else => return null,
    };
    const limit = (1 << 53) - 1;
    return if (number >= -limit and number <= limit) number else null;
}

fn countMatches(is: []const u8, count: u64) bool {
    const Operator = enum { @"==", @"<=", @">=", @"<", @">" };
    var operator: Operator = .@"==";
    var digits = is;
    for (std.enums.values(Operator)) |candidate| if (std.mem.startsWith(u8, is, @tagName(candidate))) {
        operator = candidate;
        digits = is[@tagName(candidate).len..];
        break;
    };
    if (digits.len == 0) return false;
    for (digits) |byte| if (!std.ascii.isDigit(byte)) return false;
    const wanted = std.fmt.parseInt(u64, digits, 10) catch return false;
    return switch (operator) {
        .@"==" => count == wanted,
        .@"<=" => count <= wanted,
        .@">=" => count >= wanted,
        .@"<" => count < wanted,
        .@">" => count > wanted,
    };
}

/// Whether the text around `index` allows a word to start or end there, as Synapse does with the
/// word characters of the specification.
fn isBoundary(text: []const u8, index: usize) bool {
    return index == 0 or index == text.len or !isWord(text[index - 1]) or !isWord(text[index]);
}

fn isWord(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_';
}

/// The length of the UTF-8 character at `index`, so that positions stay between characters.
fn charLength(text: []const u8, index: usize) usize {
    return @min(std.unicode.utf8ByteSequenceLength(text[index]) catch 1, text.len - index);
}

/// Whether `word`, taken literally, occurs in `text` between word boundaries. Never for an empty word.
fn containsWord(text: []const u8, word: []const u8) bool {
    if (word.len == 0 or word.len > text.len) return false;
    for (0..text.len - word.len + 1) |start| {
        const end = start + word.len;
        if (std.ascii.eqlIgnoreCase(text[start..end], word) and isBoundary(text, start) and isBoundary(text, end)) return true;
    }
    return false;
}

/// Where a match of `segment`, which holds no `*`, ends when it starts at `start`.
fn segmentEnd(segment: []const u8, text: []const u8, start: usize) ?usize {
    var at = start;
    for (segment) |byte| {
        // Continuation bytes of a literal character match byte by byte, so only `?` skips whole ones.
        if (at >= text.len) return null;
        if (byte == '?') {
            at += charLength(text, at);
        } else if (std.ascii.toLower(byte) == std.ascii.toLower(text[at])) {
            at += 1;
        } else return null;
    }
    return at;
}

/// Glob matching with `*` and `?` over the whole text, or, with `words`, over any part of it between
/// word boundaries. Each `*` takes the earliest match of what follows, so the time is bounded by the
/// length of the text times that of the pattern.
fn globMatches(pattern: []const u8, text: []const u8, words: bool) bool {
    var segments = std.mem.splitScalar(u8, pattern, '*');
    var segment = segments.first();
    var at: usize = 0;
    var first = true;
    while (true) {
        const following = segments.next();
        var start = at;
        const end = while (true) {
            // Only the first segment is bound to where the match may start, the last to where it may end.
            const may_start = !first or (if (words) isBoundary(text, start) else start == 0);
            if (may_start) if (segmentEnd(segment, text, start)) |end| {
                if (following != null or (if (words) isBoundary(text, end) else end == text.len)) break end;
            };
            if (start >= text.len or (first and !words)) return false;
            start += charLength(text, start);
        };
        segment = following orelse return true;
        at = end;
        first = false;
    }
}

fn stringField(value: Value, name: []const u8) ?[]const u8 {
    if (value != .object) return null;
    const found = value.object.get(name) orelse return null;
    return if (found == .string) found.string else null;
}

fn boolField(value: Value, name: []const u8) ?bool {
    if (value != .object) return null;
    const found = value.object.get(name) orelse return null;
    return if (found == .bool) found.bool else null;
}

/// A backtracking matcher to check `globMatches` against on short input.
fn referenceMatches(pattern: []const u8, text: []const u8, words: bool) bool {
    const at = struct {
        fn at(p: []const u8, t: []const u8, i: usize, w: bool) bool {
            if (p.len == 0) return if (w) isBoundary(t, i) else i == t.len;
            if (p[0] == '*') return at(p[1..], t, i, w) or (i < t.len and at(p, t, i + charLength(t, i), w));
            if (i >= t.len) return false;
            if (p[0] == '?') return at(p[1..], t, i + charLength(t, i), w);
            return std.ascii.toLower(p[0]) == std.ascii.toLower(t[i]) and at(p[1..], t, i + 1, w);
        }
    }.at;
    var start: usize = 0;
    while (true) : (start += charLength(text, start)) {
        if ((if (words) isBoundary(text, start) else start == 0) and at(pattern, text, start, words)) return true;
        if (start >= text.len) return false;
    }
}

fn expectAgreement(pattern: []const u8, text: []const u8) !void {
    for ([_]bool{ false, true }) |words| {
        std.testing.expectEqual(referenceMatches(pattern, text, words), globMatches(pattern, text, words)) catch |err| {
            std.debug.print("pattern \"{s}\" text \"{s}\" words {}\n", .{ pattern, text, words });
            return err;
        };
    }
}

test "glob matching agrees with a backtracking matcher on every short input" {
    const alphabet = [_][]const u8{ "a", "B", " ", "-", "*", "?", "é" };
    const texts = [_][]const u8{ "", "a", "b", "ab", "a b", "-a-", "aab", "a-b a", "é", "aé b", "  ", "ba_ab" };
    var buffer: [16]u8 = undefined;
    var index: usize = 0;
    while (index < 7 * 7 * 7 * 7) : (index += 1) {
        var rest = index;
        var len: usize = 0;
        for (0..4) |_| {
            const piece = alphabet[rest % alphabet.len];
            rest /= alphabet.len;
            @memcpy(buffer[len..][0..piece.len], piece);
            len += piece.len;
        }
        for (texts) |text| try expectAgreement(buffer[0..len], text);
    }
}

test "fuzz glob matcher" {
    const seed = @import("fuzz.zig").seed;
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) !void {
            var pattern: [8]u8 = undefined;
            var text: [16]u8 = undefined;
            const found = pattern[0..smith.slice(&pattern)];
            const input = text[0..smith.slice(&text)];
            if (!std.unicode.utf8ValidateSlice(found) or !std.unicode.utf8ValidateSlice(input)) return;
            try expectAgreement(found, input);
        }
    }.run, .{ .corpus = &.{ comptime (seed("a*b") ++ seed("axb")), comptime (seed("?") ++ seed("é")) } });
}

test "fuzz ruleset" {
    try @import("fuzz.zig").fuzz(struct {
        fn check(input: []const u8) !void {
            const doc = @import("json.zig").parse(Value, std.testing.allocator, input) catch return;
            defer doc.deinit();
            const ruleset = Ruleset.parse(doc.value) catch return;
            var raw: std.json.ObjectMap = .empty;
            defer raw.deinit(std.testing.allocator);
            try raw.put(std.testing.allocator, "content", doc.value);
            const event: Event = .{ .raw = .{ .object = raw }, .event_type = "a", .event_id = null, .sender = null, .state_key = null, .content = .unknown };
            _ = evaluate(ruleset, event, .{
                .own_user = UserId.parseHistorical("@a:x") catch unreachable,
                .room_id = "!r:x",
                .display_name = "a",
                .member_count = 2,
            });
        }
    }.check, &.{"{\"global\":{\"override\":[{\"rule_id\":\"r\",\"default\":true,\"enabled\":true,\"actions\":[],\"conditions\":[{\"kind\":\"event_match\",\"key\":\"content.global\",\"pattern\":\"*\"}]}]}}"});
}
