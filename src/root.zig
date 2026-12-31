const std = @import("std");

pub const version = std.SemanticVersion.parse(@import("package").version) catch @compileError("Invalid SDK package version");

pub const ServerName = @import("ServerName.zig");
pub const UserId = @import("UserId.zig");

const identifiers = @import("identifiers.zig");
pub const RoomId = identifiers.RoomId;
pub const EventId = identifiers.EventId;
pub const RoomAlias = identifiers.RoomAlias;
pub const DeviceId = identifiers.DeviceId;
pub const MxcUri = @import("MxcUri.zig");

pub const Event = @import("Event.zig");
pub const encrypted_media = @import("encrypted_media.zig");
pub const media_events = @import("media_events.zig");
pub const MediaCache = @import("MediaCache.zig");

pub const MatrixError = @import("MatrixError.zig");
pub const errors = @import("errors.zig");
pub const RetryPolicy = @import("RetryPolicy.zig");
pub const HttpClient = @import("HttpClient.zig");
pub const discovery = @import("discovery.zig");
pub const auth = @import("auth.zig");
pub const oauth = @import("oauth.zig");
pub const qr_login = @import("qr_login.zig");
pub const uia = @import("uia.zig");
pub const send = @import("send.zig");
pub const Outbox = @import("Outbox.zig");
pub const RelationView = @import("RelationView.zig");
pub const sync = @import("sync.zig");
pub const sliding_sync = @import("sliding_sync.zig");
pub const SyncStore = @import("SyncStore.zig");
pub const SyncClient = @import("SyncClient.zig");
pub const messages = @import("messages.zig");
pub const relations = @import("relations.zig");
pub const FormattedText = @import("FormattedText.zig");
pub const polls = @import("polls.zig");
pub const rooms = @import("rooms.zig");
pub const account_data = @import("account_data.zig");
pub const community_events = @import("community_events.zig");
pub const spaces = @import("spaces.zig");
pub const directory = @import("directory.zig");
pub const permissions = @import("permissions.zig");
pub const profile = @import("profile.zig");
pub const devices = @import("devices.zig");
pub const presence = @import("presence.zig");
pub const account = @import("account.zig");
pub const report = @import("report.zig");
pub const search = @import("search.zig");
pub const push_rules = @import("push_rules.zig");
pub const notifications = @import("notifications.zig");
pub const calls = @import("calls.zig");
pub const openid = @import("openid.zig");
pub const delayed_events = @import("delayed_events.zig");
pub const rtc = @import("rtc.zig");
pub const sticky = @import("sticky.zig");
pub const media = @import("media.zig");
pub const ZeroingAllocator = @import("secret.zig").ZeroingAllocator;
const json = @import("json.zig");
pub const JsonError = json.Error;

/// Owns the decoded tree. Call deinit after releasing all views.
/// Limit nesting to 128 containers and keep number tokens lossless.
pub fn parseJson(allocator: std.mem.Allocator, input: []const u8) JsonError!std.json.Parsed(std.json.Value) {
    return json.parse(std.json.Value, allocator, input);
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("connect.zig");
    _ = @import("retry.zig");
    _ = @import("fuzz.zig");
}
