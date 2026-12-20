//! Matrix v1.19 media message content types for `m.image`, `m.file`,
//! `m.audio` and `m.video` (`m.room.message` events).
const std = @import("std");
const MxcUri = @import("MxcUri.zig");
const encrypted_media = @import("encrypted_media.zig");
const json = @import("json.zig");
const secret = @import("secret.zig");

pub const ValidationError = error{InvalidMediaEvent};
pub const ParseError = ValidationError || std.mem.Allocator.Error;
pub const ParseSliceError = ParseError || json.Error;
pub const EncodeError = ValidationError || std.mem.Allocator.Error;

/// Matrix canonical JSON integer upper bound (`2^53 - 1`).
pub const max_safe_int: u64 = (1 << 53) - 1;

pub const MediaMsgType = enum {
    image,
    file,
    audio,
    video,

    pub fn wireName(self: MediaMsgType) []const u8 {
        return switch (self) {
            .image => "m.image",
            .file => "m.file",
            .audio => "m.audio",
            .video => "m.video",
        };
    }

    pub fn parse(raw: []const u8) ?MediaMsgType {
        if (std.mem.eql(u8, raw, "m.image")) return .image;
        if (std.mem.eql(u8, raw, "m.file")) return .file;
        if (std.mem.eql(u8, raw, "m.audio")) return .audio;
        if (std.mem.eql(u8, raw, "m.video")) return .video;
        return null;
    }
};

/// Media location: plaintext `"url"` or encrypted `"file"` (mutually exclusive).
pub const Source = union(enum) {
    plain: MxcUri,
    encrypted: encrypted_media.EncryptedFile,

    pub fn deinit(self: *Source, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .plain => |uri| allocator.free(uri.bytes),
            .encrypted => |*file| file.deinit(allocator),
        }
    }

    /// Redacts encrypted attachment key material. `{any}` bypasses this.
    pub fn format(self: Source, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .plain => |uri| try w.print("Source.plain({f})", .{uri}),
            .encrypted => |file| try w.print("Source.encrypted({f})", .{file}),
        }
    }
};

/// Thumbnail location: plaintext `"thumbnail_url"` or encrypted `"thumbnail_file"`.
pub const ThumbnailSource = union(enum) {
    plain: MxcUri,
    encrypted: encrypted_media.EncryptedFile,

    pub fn deinit(self: *ThumbnailSource, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .plain => |uri| allocator.free(uri.bytes),
            .encrypted => |*file| file.deinit(allocator),
        }
    }

    /// Redacts encrypted thumbnail key material. `{any}` bypasses this.
    pub fn format(self: ThumbnailSource, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .plain => |uri| try w.print("ThumbnailSource.plain({f})", .{uri}),
            .encrypted => |file| try w.print("ThumbnailSource.encrypted({f})", .{file}),
        }
    }
};

pub const ThumbnailInfo = struct {
    mimetype: ?[]const u8 = null,
    size: ?u64 = null,
    w: ?u64 = null,
    h: ?u64 = null,

    pub fn deinit(self: *ThumbnailInfo, allocator: std.mem.Allocator) void {
        if (self.mimetype) |m| allocator.free(m);
    }
};

pub const MediaInfo = struct {
    mimetype: ?[]const u8 = null,
    size: ?u64 = null,
    w: ?u64 = null,
    h: ?u64 = null,
    duration: ?u64 = null,
    is_animated: ?bool = null,
    thumbnail_source: ?ThumbnailSource = null,
    thumbnail_info: ?ThumbnailInfo = null,

    pub fn deinit(self: *MediaInfo, allocator: std.mem.Allocator) void {
        if (self.mimetype) |m| allocator.free(m);
        if (self.thumbnail_source) |*ts| ts.deinit(allocator);
        if (self.thumbnail_info) |*ti| ti.deinit(allocator);
    }

    /// Redacts thumbnail key material and omits mimetype. `{any}` bypasses this.
    pub fn format(self: MediaInfo, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const encrypted_thumb = if (self.thumbnail_source) |ts| ts == .encrypted else false;
        try w.print("MediaInfo(has_thumbnail={}, encrypted_thumbnail={})", .{
            self.thumbnail_source != null,
            encrypted_thumb,
        });
    }
};

/// Content of a Matrix v1.19 `m.room.message` media event.
///
/// Represents typed media fields only; unknown extension fields (such as
/// `formatted_body`, `m.mentions` or `m.relates_to`) are not retained across
/// a parse/re-encode round trip.
///
/// Values returned by `parseFromValue` or `parseFromSlice` own all nested
/// slices and encrypted key material; release them with `deinit`. Formatting
/// omits the message body and redacts encrypted attachment keys.
pub const MediaContent = struct {
    msgtype: MediaMsgType,
    body: []const u8,
    filename: ?[]const u8 = null,
    source: Source,
    info: ?MediaInfo = null,

    pub fn deinit(self: *MediaContent, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
        if (self.filename) |f| allocator.free(f);
        self.source.deinit(allocator);
        if (self.info) |*info| info.deinit(allocator);
    }

    /// Validates UTF-8 strings, `mxc://` URIs, encrypted-thumbnail safety,
    /// canonical JSON integer bounds (`<= 2^53 - 1`), and Matrix v1.19
    /// `msgtype`-specific `info` field compatibility:
    /// - `mimetype`, `size`: all media types
    /// - `w`, `h`: `m.image`, `m.video`
    /// - `duration`: `m.audio`, `m.video`
    /// - `is_animated`: `m.image`
    /// - `thumbnail_source`, `thumbnail_info`: `m.image`, `m.file`, `m.video`
    pub fn validate(self: MediaContent) ValidationError!void {
        if (!std.unicode.utf8ValidateSlice(self.body)) return error.InvalidMediaEvent;
        if (self.filename) |f| {
            if (!std.unicode.utf8ValidateSlice(f)) return error.InvalidMediaEvent;
        }
        switch (self.source) {
            .plain => |uri| try validateMxcUri(uri),
            .encrypted => |file| _ = file.mxcUri() catch return error.InvalidMediaEvent,
        }
        if (self.info) |info| {
            if (info.mimetype) |m| {
                if (!std.unicode.utf8ValidateSlice(m)) return error.InvalidMediaEvent;
            }
            if (info.size) |n| if (n > max_safe_int) return error.InvalidMediaEvent;
            if (info.w) |n| {
                if (self.msgtype != .image and self.msgtype != .video) return error.InvalidMediaEvent;
                if (n > max_safe_int) return error.InvalidMediaEvent;
            }
            if (info.h) |n| {
                if (self.msgtype != .image and self.msgtype != .video) return error.InvalidMediaEvent;
                if (n > max_safe_int) return error.InvalidMediaEvent;
            }
            if (info.duration) |n| {
                if (self.msgtype != .audio and self.msgtype != .video) return error.InvalidMediaEvent;
                if (n > max_safe_int) return error.InvalidMediaEvent;
            }
            if (info.is_animated != null and self.msgtype != .image) return error.InvalidMediaEvent;
            if (info.thumbnail_source != null or info.thumbnail_info != null) {
                if (self.msgtype == .audio) return error.InvalidMediaEvent;
            }
            if (info.thumbnail_source) |ts| {
                switch (ts) {
                    .plain => |uri| {
                        if (self.source == .encrypted) return error.InvalidMediaEvent;
                        try validateMxcUri(uri);
                    },
                    .encrypted => |file| _ = file.mxcUri() catch return error.InvalidMediaEvent,
                }
            }
            if (info.thumbnail_info) |ti| {
                if (ti.mimetype) |m| {
                    if (!std.unicode.utf8ValidateSlice(m)) return error.InvalidMediaEvent;
                }
                if (ti.size) |n| if (n > max_safe_int) return error.InvalidMediaEvent;
                if (ti.w) |n| if (n > max_safe_int) return error.InvalidMediaEvent;
                if (ti.h) |n| if (n > max_safe_int) return error.InvalidMediaEvent;
            }
        }
    }

    /// Redacts message body, filename and encrypted attachment keys.
    pub fn format(self: MediaContent, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("MediaContent(msgtype={s}, encrypted={}, body=[REDACTED])", .{
            self.msgtype.wireName(),
            self.source == .encrypted,
        });
    }

    /// Serializes `MediaContent` in Matrix v1.19 `m.room.message` shape.
    /// Returns `error.WriteFailed` if `validate()` fails; prefer calling
    /// `validate()` or `toJsonAlloc` because `std.json.Stringify.valueAlloc`
    /// maps `error.WriteFailed` to `error.OutOfMemory`.
    pub fn jsonStringify(self: MediaContent, writer: *std.json.Stringify) std.json.Stringify.Error!void {
        self.validate() catch return error.WriteFailed;

        try writer.beginObject();
        try writer.objectField("msgtype");
        try writer.write(self.msgtype.wireName());
        try writer.objectField("body");
        try writer.write(self.body);
        if (self.filename) |filename| {
            try writer.objectField("filename");
            try writer.write(filename);
        }
        switch (self.source) {
            .plain => |uri| {
                try writer.objectField("url");
                try writer.write(uri);
            },
            .encrypted => |file| {
                try writer.objectField("file");
                try writer.write(file);
            },
        }
        if (self.info) |info| {
            try writer.objectField("info");
            try writer.beginObject();
            if (info.mimetype) |mimetype| {
                try writer.objectField("mimetype");
                try writer.write(mimetype);
            }
            if (info.size) |size| {
                try writer.objectField("size");
                try writer.write(size);
            }
            if (info.w) |w| {
                try writer.objectField("w");
                try writer.write(w);
            }
            if (info.h) |h| {
                try writer.objectField("h");
                try writer.write(h);
            }
            if (info.duration) |duration| {
                try writer.objectField("duration");
                try writer.write(duration);
            }
            if (info.is_animated) |is_animated| {
                try writer.objectField("is_animated");
                try writer.write(is_animated);
            }
            if (info.thumbnail_source) |ts| {
                switch (ts) {
                    .plain => |uri| {
                        try writer.objectField("thumbnail_url");
                        try writer.write(uri);
                    },
                    .encrypted => |file| {
                        try writer.objectField("thumbnail_file");
                        try writer.write(file);
                    },
                }
            }
            if (info.thumbnail_info) |ti| {
                try writer.objectField("thumbnail_info");
                try writer.beginObject();
                if (ti.mimetype) |mimetype| {
                    try writer.objectField("mimetype");
                    try writer.write(mimetype);
                }
                if (ti.size) |size| {
                    try writer.objectField("size");
                    try writer.write(size);
                }
                if (ti.w) |w| {
                    try writer.objectField("w");
                    try writer.write(w);
                }
                if (ti.h) |h| {
                    try writer.objectField("h");
                    try writer.write(h);
                }
                try writer.endObject();
            }
            try writer.endObject();
        }
        try writer.endObject();
    }
};

/// Parses a `m.room.message` media event content object into an owned `MediaContent`.
///
/// Rejects mutually inclusive `url`+`file` or `thumbnail_url`+`thumbnail_file`,
/// plain `thumbnail_url` on encrypted messages, invalid UTF-8, `null` optional
/// fields, and negative or fractional numeric fields in `info`.
pub fn parseFromValue(allocator: std.mem.Allocator, value: std.json.Value) ParseError!MediaContent {
    if (value != .object) return error.InvalidMediaEvent;
    const obj = value.object;

    const msgtype_str = expectString(obj, "msgtype") orelse return error.InvalidMediaEvent;
    const msgtype = MediaMsgType.parse(msgtype_str) orelse return error.InvalidMediaEvent;

    const body_src = expectString(obj, "body") orelse return error.InvalidMediaEvent;
    if (!std.unicode.utf8ValidateSlice(body_src)) return error.InvalidMediaEvent;

    const filename_src = try parseOptionalString(obj, "filename");

    const url_val = obj.get("url");
    const file_val = obj.get("file");
    if ((url_val != null) == (file_val != null)) return error.InvalidMediaEvent;

    // Validate all non-allocating fields in `info` before allocating where easy,
    // and guard every allocation with `errdefer`.
    var source: Source = if (url_val) |uv| blk: {
        if (uv != .string) return error.InvalidMediaEvent;
        _ = MxcUri.parse(uv.string) catch return error.InvalidMediaEvent;
        const copy = try allocator.dupe(u8, uv.string);
        break :blk .{ .plain = MxcUri.parse(copy) catch unreachable };
    } else blk: {
        const fv = file_val.?;
        const enc = encrypted_media.EncryptedFile.parseFromValue(allocator, fv) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidEncryptedFile => return error.InvalidMediaEvent,
        };
        break :blk .{ .encrypted = enc };
    };
    errdefer source.deinit(allocator);

    const info: ?MediaInfo = if (obj.get("info")) |info_val|
        try parseMediaInfo(allocator, info_val, msgtype, source == .encrypted)
    else
        null;
    errdefer if (info) |i| {
        var mut = i;
        mut.deinit(allocator);
    };

    const body = try allocator.dupe(u8, body_src);
    errdefer allocator.free(body);

    const filename: ?[]const u8 = if (filename_src) |f| try allocator.dupe(u8, f) else null;
    errdefer if (filename) |f| allocator.free(f);

    const content: MediaContent = .{
        .msgtype = msgtype,
        .body = body,
        .filename = filename,
        .source = source,
        .info = info,
    };
    try content.validate();
    return content;
}

/// Parses JSON using a zeroing allocator so temporary copies of encrypted keys are wiped.
pub fn parseFromSlice(allocator: std.mem.Allocator, input: []const u8) ParseSliceError!MediaContent {
    var zeroing: secret.ZeroingAllocator = .{ .child = allocator };
    const doc = try json.parse(std.json.Value, zeroing.allocator(), input);
    defer doc.deinit();
    return parseFromValue(allocator, doc.value);
}

/// Serializes `content` as Matrix v1.19 `m.room.message` content JSON using a
/// zeroing allocator so intermediate growth buffers containing base64 keys are
/// wiped before freeing.
///
/// Validates `content` before serializing. When serializing encrypted media,
/// the returned slice contains plaintext base64 key material; callers MUST
/// wipe it (e.g. with `std.crypto.secureZero`) before freeing it.
pub fn toJsonAlloc(allocator: std.mem.Allocator, content: MediaContent) EncodeError![]u8 {
    try content.validate();
    var zeroing: secret.ZeroingAllocator = .{ .child = allocator };
    return std.json.Stringify.valueAlloc(zeroing.allocator(), content, .{});
}

fn parseMediaInfo(
    allocator: std.mem.Allocator,
    value: std.json.Value,
    msgtype: MediaMsgType,
    parent_encrypted: bool,
) ParseError!MediaInfo {
    if (value != .object) return error.InvalidMediaEvent;
    const obj = value.object;

    const allows_dimensions = msgtype == .image or msgtype == .video;
    const allows_duration = msgtype == .audio or msgtype == .video;
    const allows_animated = msgtype == .image;
    const allows_thumbnail = msgtype != .audio;

    const mimetype_src = try parseOptionalString(obj, "mimetype");
    const size = try parseOptionalU64(obj, "size");
    const w = if (allows_dimensions) try parseOptionalU64(obj, "w") else null;
    const h = if (allows_dimensions) try parseOptionalU64(obj, "h") else null;
    const duration = if (allows_duration) try parseOptionalU64(obj, "duration") else null;
    const is_animated = if (allows_animated) try parseOptionalBool(obj, "is_animated") else null;

    var thumb_source: ?ThumbnailSource = null;
    var thumb_info: ?ThumbnailInfo = null;
    if (allows_thumbnail) {
        const thumb_url_val = obj.get("thumbnail_url");
        const thumb_file_val = obj.get("thumbnail_file");
        if (thumb_url_val != null and thumb_file_val != null) return error.InvalidMediaEvent;
        if (parent_encrypted and thumb_url_val != null) return error.InvalidMediaEvent;

        if (thumb_url_val) |uv| {
            if (uv != .string) return error.InvalidMediaEvent;
            _ = MxcUri.parse(uv.string) catch return error.InvalidMediaEvent;
            const copy = try allocator.dupe(u8, uv.string);
            thumb_source = .{ .plain = MxcUri.parse(copy) catch unreachable };
        } else if (thumb_file_val) |fv| {
            const enc = encrypted_media.EncryptedFile.parseFromValue(allocator, fv) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidEncryptedFile => return error.InvalidMediaEvent,
            };
            thumb_source = .{ .encrypted = enc };
        }
    }
    errdefer if (thumb_source) |*ts| ts.deinit(allocator);

    if (allows_thumbnail) {
        thumb_info = if (obj.get("thumbnail_info")) |ti_val|
            try parseThumbnailInfo(allocator, ti_val)
        else
            null;
    }
    errdefer if (thumb_info) |*ti| ti.deinit(allocator);

    const mimetype: ?[]const u8 = if (mimetype_src) |m| try allocator.dupe(u8, m) else null;

    return .{
        .mimetype = mimetype,
        .size = size,
        .w = w,
        .h = h,
        .duration = duration,
        .is_animated = is_animated,
        .thumbnail_source = thumb_source,
        .thumbnail_info = thumb_info,
    };
}

fn parseThumbnailInfo(allocator: std.mem.Allocator, value: std.json.Value) ParseError!ThumbnailInfo {
    if (value != .object) return error.InvalidMediaEvent;
    const obj = value.object;

    const mimetype_src = try parseOptionalString(obj, "mimetype");
    const size = try parseOptionalU64(obj, "size");
    const w = try parseOptionalU64(obj, "w");
    const h = try parseOptionalU64(obj, "h");

    const mimetype: ?[]const u8 = if (mimetype_src) |m| try allocator.dupe(u8, m) else null;
    return .{
        .mimetype = mimetype,
        .size = size,
        .w = w,
        .h = h,
    };
}

fn expectString(obj: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const val = obj.get(name) orelse return null;
    if (val != .string) return null;
    return val.string;
}

fn parseOptionalString(obj: std.json.ObjectMap, name: []const u8) error{InvalidMediaEvent}!?[]const u8 {
    const val = obj.get(name) orelse return null;
    if (val != .string or !std.unicode.utf8ValidateSlice(val.string)) return error.InvalidMediaEvent;
    return val.string;
}

fn parseOptionalBool(obj: std.json.ObjectMap, name: []const u8) error{InvalidMediaEvent}!?bool {
    const val = obj.get(name) orelse return null;
    if (val != .bool) return error.InvalidMediaEvent;
    return val.bool;
}

fn validateMxcUri(uri: MxcUri) ValidationError!void {
    const parsed = MxcUri.parse(uri.bytes) catch return error.InvalidMediaEvent;
    if (!std.mem.eql(u8, parsed.server_name.bytes, uri.server_name.bytes) or
        !std.mem.eql(u8, parsed.media_id, uri.media_id))
    {
        return error.InvalidMediaEvent;
    }
}

fn parseOptionalU64(obj: std.json.ObjectMap, name: []const u8) error{InvalidMediaEvent}!?u64 {
    const val = obj.get(name) orelse return null;
    const parsed: u64 = switch (val) {
        .integer => |n| if (n < 0) return error.InvalidMediaEvent else @intCast(n),
        .number_string => |s| parsePlainUnsigned(s) catch return error.InvalidMediaEvent,
        else => return error.InvalidMediaEvent,
    };
    if (parsed > max_safe_int) return error.InvalidMediaEvent;
    return parsed;
}

fn parsePlainUnsigned(text: []const u8) error{InvalidNumber}!u64 {
    if (text.len == 0) return error.InvalidNumber;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) return error.InvalidNumber;
    }
    return std.fmt.parseUnsigned(u64, text, 10) catch error.InvalidNumber;
}
