//! MatrixRTC: call rooms, transports, slots and memberships. Matrix v1.20 defines `m.rtc.slot`,
//! `m.rtc.member` and transport discovery. The state event memberships and the well-known foci are the
//! older MSC3401 and MSC4143 forms that deployed clients still use. LiveKit tokens follow MSC4195.
//!
//! The SDK connects to no media server, keeps no call state and runs no timer.
const membership = @import("rtc_membership.zig");
const transports = @import("rtc_transports.zig");

/// The `type` of an `m.room.create` event that makes the room a persistent call room.
pub const room_type = "org.matrix.msc3401.call";
/// For `rooms.CreateRequest.creation_content`.
pub const creation_content = "{\"type\":\"org.matrix.msc3401.call\"}";

pub const MembershipMode = enum {
    /// A state event of MSC3401, one per device.
    legacy_state,
    /// A sticky `m.rtc.member` event.
    sticky,
};

/// How members agree on a media server.
pub const FocusSelection = enum {
    /// Everyone uses the server of the oldest membership. See `selectOldestFocus`.
    oldest_membership,
    /// Everyone publishes to their own server and subscribes to those of the others.
    multi_sfu,
};

pub const ParseError = error{
    /// Required content is missing or malformed.
    InvalidRtc,
    /// The content names an encryption mechanism that this SDK does not know. Do not connect.
    UnsupportedEncryption,
    OutOfMemory,
};
pub const EncodeError = error{ InvalidRtc, OutOfMemory };

pub const TransportMode = transports.TransportMode;
pub const LiveKit = transports.LiveKit;
pub const Transport = transports.Transport;
pub const TransportList = transports.TransportList;
pub const TransportsOutcome = transports.TransportsOutcome;
pub const LiveKitTokenRequest = transports.LiveKitTokenRequest;
pub const LiveKitToken = transports.LiveKitToken;
pub const LiveKitTokenOutcome = transports.LiveKitTokenOutcome;
pub const Error = transports.Error;
pub const parseWellKnownFoci = transports.parseWellKnownFoci;
pub const getTransports = transports.getTransports;
pub const requestLiveKitToken = transports.requestLiveKitToken;

pub const Membership = membership.Membership;
pub const MembershipList = membership.MembershipList;
pub const MembershipContent = membership.MembershipContent;
pub const Slot = membership.Slot;
pub const legacyStateKeyAlloc = membership.legacyStateKeyAlloc;
pub const parseMembership = membership.parseMembership;
pub const membershipJsonAlloc = membership.membershipJsonAlloc;
pub const parseSlot = membership.parseSlot;
pub const selectOldestFocus = membership.selectOldestFocus;
