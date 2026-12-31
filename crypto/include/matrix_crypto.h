#ifndef MATRIX_CRYPTO_H
#define MATRIX_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct MatrixCryptoMachine MatrixCryptoMachine;
typedef uint32_t MatrixCryptoErrorCode;
typedef uint32_t MatrixCryptoRequestKind;

enum {
    MATRIX_CRYPTO_OK = 0,
    MATRIX_CRYPTO_ERR_INVALID_ARGUMENT = 1,
    MATRIX_CRYPTO_ERR_INVALID_UTF8 = 2,
    MATRIX_CRYPTO_ERR_INVALID_JSON = 3,
    MATRIX_CRYPTO_ERR_STORE = 4,
    MATRIX_CRYPTO_ERR_RUNTIME = 5,
    MATRIX_CRYPTO_ERR_CRYPTO = 6,
    MATRIX_CRYPTO_ERR_PANIC = 7,
    MATRIX_CRYPTO_ERR_SERIALIZATION = 8,
    MATRIX_CRYPTO_ERR_ROOM_KEY_REQUIRED = 9,
    MATRIX_CRYPTO_ERR_INVALID_STATE = 10,
};

enum {
    MATRIX_CRYPTO_KEYS_UPLOAD = 1,
    MATRIX_CRYPTO_KEYS_QUERY = 2,
    MATRIX_CRYPTO_KEYS_CLAIM = 3,
    MATRIX_CRYPTO_TO_DEVICE = 4,
    MATRIX_CRYPTO_SIGNATURE_UPLOAD = 5,
    MATRIX_CRYPTO_ROOM_MESSAGE = 6,
    MATRIX_CRYPTO_KEYS_BACKUP = 7,
    MATRIX_CRYPTO_SIGNING_KEYS_UPLOAD = 8,
};

/* Device trust values. */
enum {
    MATRIX_CRYPTO_DEVICE_VERIFIED = 1,
    MATRIX_CRYPTO_DEVICE_BLACKLISTED = 2,
    MATRIX_CRYPTO_DEVICE_IGNORED = 3,
    MATRIX_CRYPTO_DEVICE_UNSET = 4,
};

/* User trust operations. */
enum {
    MATRIX_CRYPTO_USER_VERIFY = 1,
    MATRIX_CRYPTO_USER_PIN = 2,
    MATRIX_CRYPTO_USER_WITHDRAW = 3,
};

/* Verification actions. */
enum {
    MATRIX_CRYPTO_VERIFICATION_ACCEPT_REQUEST = 1,
    MATRIX_CRYPTO_VERIFICATION_START_SAS = 2,
    MATRIX_CRYPTO_VERIFICATION_ACCEPT_SAS = 3,
    MATRIX_CRYPTO_VERIFICATION_CONFIRM = 4,
    MATRIX_CRYPTO_VERIFICATION_CANCEL = 5,
    MATRIX_CRYPTO_VERIFICATION_MISMATCH = 6,
    MATRIX_CRYPTO_VERIFICATION_CONFIRM_SCANNING = 7,
};

/* QR code verification methods, combined as bits. */
enum {
    MATRIX_CRYPTO_QR_SHOW = 1,
    MATRIX_CRYPTO_QR_SCAN = 2,
};

typedef struct {
    const uint8_t *ptr;
    size_t len;
} MatrixCryptoSlice;

typedef struct {
    uint8_t *ptr;
    size_t len;
} MatrixCryptoBytes;

typedef struct {
    MatrixCryptoBytes detail;
} MatrixCryptoError;

/* Optional room encryption overrides; set has_* to 1 to apply the field, 0 for upstream default. */
typedef struct {
    uint64_t rotation_period_ms;
    uint64_t rotation_period_msgs;
    uint8_t has_rotation_period_ms;
    uint8_t has_rotation_period_msgs;
} MatrixCryptoEncryptionSettings;

/*
 * Input slices are UTF-8, at most 16 MiB each, borrowed through the call.
 * NULL with zero length denotes an empty slice (or an absent passphrase).
 * A non-NULL passphrase must be nonempty UTF-8; an empty non-NULL passphrase
 * is rejected with MATRIX_CRYPTO_ERR_INVALID_ARGUMENT.
 * All supplied pointers must refer to live, aligned, non-overlapping memory
 * valid for the indicated access and length. Handles and a store directory
 * must be used by at most one caller at a time. Open a store with the same
 * account, device and passphrase mode on each use.
 *
 * This shared library owns a private Rust runtime and replaces the process-wide
 * Rust panic hook on first call to prevent upstream panics from writing to stderr.
 *
 * Output slots need no initialization. On failure required outputs are empty;
 * optional out_error may be NULL. Free owned outputs before reusing a slot.
 * Output text is length-delimited. The free functions clear output slots.
 */
MatrixCryptoErrorCode matrix_crypto_machine_open_memory(
    MatrixCryptoSlice user_id, MatrixCryptoSlice device_id,
    MatrixCryptoMachine **out_machine, MatrixCryptoError *out_error);

/* store_path is a directory. The passphrase protects private store data. */
MatrixCryptoErrorCode matrix_crypto_machine_open_sqlite(
    MatrixCryptoSlice store_path, MatrixCryptoSlice passphrase,
    MatrixCryptoSlice user_id, MatrixCryptoSlice device_id,
    MatrixCryptoMachine **out_machine, MatrixCryptoError *out_error);

/* Consumes the handle even if shutdown returns an error. NULL is allowed. */
MatrixCryptoErrorCode matrix_crypto_machine_free(MatrixCryptoMachine *machine);
MatrixCryptoErrorCode matrix_crypto_bytes_free(MatrixCryptoBytes *bytes);
MatrixCryptoErrorCode matrix_crypto_error_free(MatrixCryptoError *error);

/* Returns {"user_id":"...","device_id":"..."} for the open machine. */
MatrixCryptoErrorCode matrix_crypto_machine_account(
    MatrixCryptoMachine *machine, MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

MatrixCryptoErrorCode matrix_crypto_machine_identity_keys(
    MatrixCryptoMachine *machine, MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Inputs are /sync values: arrays for events, changed users and left users,
 * an object for one-time key counts and either an array or JSON null for
 * absent fallback key types. Output is an array of tagged processed events:
 *   {"status":"decrypted","event":{...},"encryption_info":{...}}
 *   {"status":"unable_to_decrypt","event":{...},"reason":"..."}
 *   {"status":"plain_text","event":{...}}
 *   {"status":"invalid","event":{...}}
 * Upstream blanks room session keys in returned events after storing them internally.
 */
MatrixCryptoErrorCode matrix_crypto_machine_receive_sync_changes(
    MatrixCryptoMachine *machine, MatrixCryptoSlice to_device_json,
    MatrixCryptoSlice changed_users_json, MatrixCryptoSlice left_users_json,
    MatrixCryptoSlice otks_counts_json, MatrixCryptoSlice fallback_key_types_json,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Request objects have "id", "kind" (lowercase snake_case request kind), and "body".
 * To-device and room sends add "event_type", room sends add "room_id", and
 * backups add "version". Use "id" both for acknowledgement and URL transaction IDs.
 */
MatrixCryptoErrorCode matrix_crypto_machine_outgoing_requests(
    MatrixCryptoMachine *machine, MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/* Returns an array with the claim request, or an empty array. */
MatrixCryptoErrorCode matrix_crypto_machine_get_missing_sessions(
    MatrixCryptoMachine *machine, MatrixCryptoSlice users_json,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Returns an array with a key query for these users, even if their keys are already known. Changes
 * nothing until its response is acknowledged.
 */
MatrixCryptoErrorCode matrix_crypto_machine_query_keys(
    MatrixCryptoMachine *machine, MatrixCryptoSlice users_json,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

MatrixCryptoErrorCode matrix_crypto_machine_mark_request_as_sent(
    MatrixCryptoMachine *machine, MatrixCryptoSlice request_id,
    MatrixCryptoRequestKind request_kind, MatrixCryptoSlice response_json,
    MatrixCryptoError *out_error);

MatrixCryptoErrorCode matrix_crypto_machine_update_tracked_users(
    MatrixCryptoMachine *machine, MatrixCryptoSlice users_json, MatrixCryptoError *out_error);

/* Marks every tracked user as dirty so device keys are re-queried after a sync reset (e.g. MSC4186). */
MatrixCryptoErrorCode matrix_crypto_machine_mark_all_tracked_users_as_dirty(
    MatrixCryptoMachine *machine, MatrixCryptoError *out_error);

/* Writes 1 if the store holds any Megolm session for room_id, so the room was encrypted once. */
MatrixCryptoErrorCode matrix_crypto_machine_has_room_keys(
    MatrixCryptoMachine *machine, MatrixCryptoSlice room_id, uint8_t *out, MatrixCryptoError *out_error);

/* Writes 1 if user_id is tracked and its known devices and identity can be out of date. Unlike the outgoing
 * requests, this includes a user whose server failed to answer and is not asked again for a while. */
MatrixCryptoErrorCode matrix_crypto_machine_is_user_outdated(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id, uint8_t *out, MatrixCryptoError *out_error);

/* Marks the current outbound Megolm session for room_id invalidated so the next share rotates. */
MatrixCryptoErrorCode matrix_crypto_machine_invalidate_group_session(
    MatrixCryptoMachine *machine, MatrixCryptoSlice room_id, MatrixCryptoError *out_error);

/* Uses upstream default room settings. Acknowledge the returned sends. */
MatrixCryptoErrorCode matrix_crypto_machine_share_room_key(
    MatrixCryptoMachine *machine, MatrixCryptoSlice room_id, MatrixCryptoSlice users_json,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Like matrix_crypto_machine_share_room_key, applying optional rotation settings when non-NULL.
 * Invalidates an active outbound session if the supplied rotation thresholds are tighter than
 * the session's stored settings. Note: matrix-sdk-crypto 0.20.0 enforces a 1-hour minimum on
 * rotation_period_ms (and clamps rotation_period_msgs to 1..=10000).
 */
MatrixCryptoErrorCode matrix_crypto_machine_share_room_key_with_settings(
    MatrixCryptoMachine *machine, MatrixCryptoSlice room_id, MatrixCryptoSlice users_json,
    const MatrixCryptoEncryptionSettings *settings,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/* Share the room key before encrypting. content_json must be a JSON object. */
MatrixCryptoErrorCode matrix_crypto_machine_encrypt_room_event(
    MatrixCryptoMachine *machine, MatrixCryptoSlice room_id, MatrixCryptoSlice event_type,
    MatrixCryptoSlice content_json, MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/* Returns event and encryption_info. The caller decides which senders to trust. */
MatrixCryptoErrorCode matrix_crypto_machine_decrypt_room_event(
    MatrixCryptoMachine *machine, MatrixCryptoSlice room_id, MatrixCryptoSlice event_json,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/* {"has_master","has_self_signing","has_user_signing","is_complete"}: private keys held here. */
MatrixCryptoErrorCode matrix_crypto_machine_cross_signing_status(
    MatrixCryptoMachine *machine, MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Returns {"signing_keys_upload":request,"signature_upload":request|null}. Returns
 * MATRIX_CRYPTO_ERR_INVALID_STATE until the device keys are uploaded and acknowledged. Also query
 * the keys of our own user first (matrix_crypto_machine_query_keys), or an identity that another
 * device created since the last query stays unnoticed.
 *
 * With reset 0, returns the uploads of the existing identity, or prepares one if the account has
 * none. If the account has an identity whose private keys are not all held here, returns
 * MATRIX_CRYPTO_ERR_INVALID_STATE instead of replacing it. With reset 1, always prepares a new one.
 *
 * A prepared identity is stored only when signing_keys_upload is acknowledged, and only then
 * replaces the current one. Until then every call returns the same keys, so the upload can be
 * repeated with user-interactive authentication. signature_upload is null: call with reset 0 after
 * the acknowledgement to get it. A call with reset 0 while the current identity is complete, or
 * freeing the machine, drops a prepared identity.
 */
MatrixCryptoErrorCode matrix_crypto_machine_bootstrap_cross_signing(
    MatrixCryptoMachine *machine, uint8_t reset,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/* Identity object of a tracked user, or JSON null. */
MatrixCryptoErrorCode matrix_crypto_machine_user_identity(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/* Array of the known devices of a user. Devices removed by a key query are absent. */
MatrixCryptoErrorCode matrix_crypto_machine_user_devices(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * The functions below that return requests hand them out once: keep them until each one is sent
 * and acknowledged. An unknown user, device or flow, or an operation out of order, returns
 * MATRIX_CRYPTO_ERR_INVALID_STATE.
 */

/*
 * Sets the local trust of a device and returns an array of requests. Verifying one of our own
 * devices while holding the self-signing key returns a signature upload. The other values do not
 * revoke published signatures.
 */
MatrixCryptoErrorCode matrix_crypto_machine_set_device_trust(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id, MatrixCryptoSlice device_id,
    uint32_t trust, MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Returns an array of requests. Verifying returns a signature upload; another user counts as
 * verified once a key query returns that signature. Pinning accepts a changed identity.
 * Withdrawing also drops the requirement that a verified identity stays verified.
 */
MatrixCryptoErrorCode matrix_crypto_machine_set_user_trust(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id, uint32_t operation,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Requests verification over to-device messages and returns {"flow_id","requests":[...]}.
 * An empty device_id asks all our other cross-signed devices and needs our own user_id.
 */
MatrixCryptoErrorCode matrix_crypto_machine_request_verification(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id, MatrixCryptoSlice device_id,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * In-room verification of another user: send the returned content as m.room.message, then
 * register the event ID from the server, which becomes the flow ID. Pass decrypted verification
 * events of the room to the receive function; it ignores unrelated events.
 */
MatrixCryptoErrorCode matrix_crypto_machine_room_verification_content(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);
MatrixCryptoErrorCode matrix_crypto_machine_request_room_verification(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id, MatrixCryptoSlice room_id,
    MatrixCryptoSlice event_id, MatrixCryptoError *out_error);
MatrixCryptoErrorCode matrix_crypto_machine_receive_room_verification_event(
    MatrixCryptoMachine *machine, MatrixCryptoSlice room_id, MatrixCryptoSlice event_json,
    MatrixCryptoError *out_error);

/*
 * State of a flow with user_id, or JSON null. "phase" is requested, received, ready, started,
 * start_received, accepted, keys_exchanged, qr_scanned, qr_reciprocated, confirmed, done or
 * cancelled. "can_show_qr" and "can_scan_qr" say which QR code functions a ready flow allows. Read
 * the result of a finished flow before the next receive_sync_changes call, which drops it.
 */
MatrixCryptoErrorCode matrix_crypto_machine_verification(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id, MatrixCryptoSlice flow_id,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/* Performs a verification action and returns a nonempty array of requests. */
MatrixCryptoErrorCode matrix_crypto_machine_verification_action(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id, MatrixCryptoSlice flow_id,
    uint32_t action, MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Offers MATRIX_CRYPTO_QR_* methods next to SAS in the requests made or accepted from now on. Not
 * stored, and 0 at first.
 */
MatrixCryptoErrorCode matrix_crypto_machine_set_qr_methods(
    MatrixCryptoMachine *machine, uint32_t methods, MatrixCryptoError *out_error);

/*
 * Returns the raw payload of the QR code of a ready flow, and the same one on every call. It holds
 * the secret of the flow: matrix_crypto_bytes_free zeroes it, zero your own copies.
 */
MatrixCryptoErrorCode matrix_crypto_machine_verification_qr_code(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id, MatrixCryptoSlice flow_id,
    MatrixCryptoBytes *out_secret, MatrixCryptoError *out_error);

/*
 * Takes the raw payload of a scanned QR code, at most 2953 bytes, and returns an array of requests to
 * send. A malformed code or one of another flow returns MATRIX_CRYPTO_ERR_INVALID_ARGUMENT and leaves
 * the flow ready. If the code is of this flow but has other keys, the call succeeds, sets
 * out_key_mismatch to 1 instead of 0, and returns the cancellation of the flow. The requests hold the
 * secret of the flow: matrix_crypto_bytes_free zeroes them, zero your own copies.
 */
MatrixCryptoErrorCode matrix_crypto_machine_scan_qr_code(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id, MatrixCryptoSlice flow_id,
    MatrixCryptoSlice payload, uint8_t *out_key_mismatch, MatrixCryptoBytes *out_secret,
    MatrixCryptoError *out_error);

/*
 * Renders 1 to 2953 raw bytes as a QR code without its quiet zone: one byte for each module of a
 * square, row by row, 1 for dark. Needs no machine.
 */
MatrixCryptoErrorCode matrix_crypto_qr_code_modules(
    MatrixCryptoSlice payload, MatrixCryptoBytes *out_secret, MatrixCryptoError *out_error);

/*
 * Room key backup (m.megolm_backup.v1.curve25519-aes-sha2).
 *
 * Outputs named out_secret hold private keys in plain text. matrix_crypto_bytes_free zeroes them;
 * zero your own copies. A backup key is unpadded base64. Inputs also accept the recovery key
 * format, which old clients used for backup keys.
 */

/* Creates a random backup key. */
MatrixCryptoErrorCode matrix_crypto_backup_key_create(
    MatrixCryptoBytes *out_secret, MatrixCryptoError *out_error);

/*
 * Returns {"algorithm","auth_data"} for POST /room_keys/version, signed by this device and, if its
 * private key is held here, by our master key.
 */
MatrixCryptoErrorCode matrix_crypto_machine_backup_info(
    MatrixCryptoMachine *machine, MatrixCryptoSlice backup_key,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Checks the signatures of a backup version. Returns {"device_signature","identity_signature",
 * "is_trusted"}. A signature is missing, invalid, valid_but_not_trusted or valid_and_trusted.
 * Other algorithms return MATRIX_CRYPTO_ERR_INVALID_ARGUMENT.
 */
MatrixCryptoErrorCode matrix_crypto_machine_verify_backup(
    MatrixCryptoMachine *machine, MatrixCryptoSlice info_json,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Stores the key and backs up room keys to this version, also after the store is opened again.
 * Returns MATRIX_CRYPTO_ERR_INVALID_STATE if the key does not belong to info_json. Changing the
 * version or its key marks every room key as not backed up, except that a memory machine remembers
 * the room keys of each version. The backup request is the last one of
 * matrix_crypto_machine_outgoing_requests and holds at most 100 room keys.
 */
MatrixCryptoErrorCode matrix_crypto_machine_enable_backup(
    MatrixCryptoMachine *machine, MatrixCryptoSlice info_json, MatrixCryptoSlice version,
    MatrixCryptoSlice backup_key, MatrixCryptoError *out_error);

/* Stops the backup for good and marks every room key as not backed up. */
MatrixCryptoErrorCode matrix_crypto_machine_disable_backup(
    MatrixCryptoMachine *machine, MatrixCryptoError *out_error);

/* {"version":string|null,"total","backed_up"}: version is null while no backup is enabled. */
MatrixCryptoErrorCode matrix_crypto_machine_backup_status(
    MatrixCryptoMachine *machine, MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Imports the answer of GET /room_keys/keys, or of /room_keys/keys/{roomId} with a nonempty
 * room_id, for the enabled version. Returns {"imported","total","failed"}: a key that is already
 * known at least as well counts in neither "imported" nor "failed". An unsupported algorithm or a
 * session ID that does not belong to the room key counts as failed. A backup does not prove who
 * created its room keys, and decrypted events report that in encryption_info.
 */
MatrixCryptoErrorCode matrix_crypto_machine_import_backup(
    MatrixCryptoMachine *machine, MatrixCryptoSlice room_id, MatrixCryptoSlice keys_json,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Secret storage (m.secret_storage.v1.aes-hmac-sha2).
 *
 * key_id and key_json describe the recovery key: key_json is the content of the account data
 * event m.secret_storage.key.{key_id}. Every function checks the recovery key against its MAC and
 * returns MATRIX_CRYPTO_ERR_CRYPTO if it is another key, MATRIX_CRYPTO_ERR_INVALID_ARGUMENT if it
 * is not a recovery key, and MATRIX_CRYPTO_ERR_INVALID_STATE for other algorithms. Passphrases
 * are not supported.
 */

/* out_secret is a new recovery key. out_json is {"key_id","content"}, with content as key_json. */
MatrixCryptoErrorCode matrix_crypto_secret_storage_key_create(
    MatrixCryptoBytes *out_secret, MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/* A description without a MAC accepts every well-formed recovery key. */
MatrixCryptoErrorCode matrix_crypto_secret_storage_key_check(
    MatrixCryptoSlice recovery_key, MatrixCryptoSlice key_id, MatrixCryptoSlice key_json,
    MatrixCryptoError *out_error);

/* Returns the content of the account data event called name. */
MatrixCryptoErrorCode matrix_crypto_secret_encrypt(
    MatrixCryptoSlice recovery_key, MatrixCryptoSlice key_id, MatrixCryptoSlice key_json,
    MatrixCryptoSlice name, MatrixCryptoSlice secret,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/*
 * Returns MATRIX_CRYPTO_ERR_CRYPTO if the MAC is wrong and MATRIX_CRYPTO_ERR_INVALID_STATE if
 * secret_json has no entry for this key. The MAC does not cover the initialization vector, so
 * compare the secret with its public key before use. The functions that take a backup key or
 * cross-signing keys do.
 */
MatrixCryptoErrorCode matrix_crypto_secret_decrypt(
    MatrixCryptoSlice recovery_key, MatrixCryptoSlice key_id, MatrixCryptoSlice key_json,
    MatrixCryptoSlice name, MatrixCryptoSlice secret_json,
    MatrixCryptoBytes *out_secret, MatrixCryptoError *out_error);

/*
 * name is m.megolm_backup.v1 or m.cross_signing.master, .self_signing or .user_signing. The output
 * is empty if the machine does not hold the secret.
 */
MatrixCryptoErrorCode matrix_crypto_machine_export_secret(
    MatrixCryptoMachine *machine, MatrixCryptoSlice name,
    MatrixCryptoBytes *out_secret, MatrixCryptoError *out_error);

/*
 * Imports our private cross-signing keys and verifies our identity. Query our own keys first.
 * Returns MATRIX_CRYPTO_ERR_INVALID_STATE if no identity is known or a key does not belong to it.
 * All three keys are required.
 */
MatrixCryptoErrorCode matrix_crypto_machine_import_cross_signing(
    MatrixCryptoMachine *machine, MatrixCryptoSlice master, MatrixCryptoSlice self_signing,
    MatrixCryptoSlice user_signing, MatrixCryptoError *out_error);

/*
 * Room key files ("MEGOLM SESSION DATA"), encrypted with a passphrase. An empty room_id exports
 * every room. rounds must be within 10000..=10000000. The import returns the counts of
 * matrix_crypto_machine_import_backup, or MATRIX_CRYPTO_ERR_CRYPTO for a wrong passphrase or a
 * changed file.
 */
MatrixCryptoErrorCode matrix_crypto_machine_export_room_keys(
    MatrixCryptoMachine *machine, MatrixCryptoSlice room_id, MatrixCryptoSlice passphrase,
    uint32_t rounds, MatrixCryptoBytes *out_text, MatrixCryptoError *out_error);
MatrixCryptoErrorCode matrix_crypto_machine_import_room_keys(
    MatrixCryptoMachine *machine, MatrixCryptoSlice file_text, MatrixCryptoSlice passphrase,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

#ifdef __cplusplus
}
#endif

#endif
