pub const Machine = @import("Machine.zig").Machine;
pub const Error = Machine.Error;
pub const Account = Machine.Account;
pub const EncryptionSettings = Machine.EncryptionSettings;
pub const IdentityKeys = Machine.IdentityKeys;
pub const RequestKind = Machine.RequestKind;
pub const SyncChanges = Machine.SyncChanges;
const http = @import("endpoints.zig");
pub const HttpFailure = http.Failure;
pub const GetOptions = http.GetOptions;
pub const BackupVersion = http.BackupVersion;
/// Internal, and empty outside of the tests of this SDK. Its functions send what they get, even
/// plaintext to an encrypted room. `Client` checks first.
pub const endpoints = if (@import("builtin").is_test) http else struct {};
pub const Client = @import("Client.zig");
pub const verification = @import("verification.zig");
pub const Outbox = @import("Outbox.zig");
pub const replay = @import("replay.zig");
pub const backup = @import("backup.zig");
