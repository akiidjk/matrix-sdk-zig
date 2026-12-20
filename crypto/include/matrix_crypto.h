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
 * Requests SAS verification over to-device messages and returns {"flow_id","requests":[...]}.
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
 * start_received, accepted, keys_exchanged, confirmed, done or cancelled. Read the result of a
 * finished flow before the next receive_sync_changes call, which drops it.
 */
MatrixCryptoErrorCode matrix_crypto_machine_verification(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id, MatrixCryptoSlice flow_id,
    MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

/* Performs a verification action and returns a nonempty array of requests. */
MatrixCryptoErrorCode matrix_crypto_machine_verification_action(
    MatrixCryptoMachine *machine, MatrixCryptoSlice user_id, MatrixCryptoSlice flow_id,
    uint32_t action, MatrixCryptoBytes *out_json, MatrixCryptoError *out_error);

#ifdef __cplusplus
}
#endif

#endif
