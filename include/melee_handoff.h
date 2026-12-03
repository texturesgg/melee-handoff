/*
 * melee_handoff.h - C99 ABI for melee-handoff (MEP-3: Session & Scenario Handoff)
 *
 * Strictly local-only, token-authenticated, capability-gated NDJSON handoff
 * host for Melee ports, emulators, and bridges.
 *
 * All boolean flags use explicit `uint8_t` (0 = false, non-zero = true) and
 * return codes use `int32_t` — zero `bool` in the ABI so hosts compiled with
 * `-Dbool=int` (such as Melee decomp ports) never mismatch ABI.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef MELEE_HANDOFF_H
#define MELEE_HANDOFF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MELEE_HANDOFF_VERSION_MAJOR 0
#define MELEE_HANDOFF_VERSION_MINOR 2
#define MELEE_HANDOFF_VERSION_PATCH 0

#ifndef MELEE_HANDOFF_API
#if defined(_WIN32) && !defined(MELEE_HANDOFF_STATIC)
#if defined(MELEE_HANDOFF_EXPORTS)
#define MELEE_HANDOFF_API __declspec(dllexport)
#else
#define MELEE_HANDOFF_API __declspec(dllimport)
#endif
#else
#define MELEE_HANDOFF_API
#endif
#endif

/* Opaque handle to a running MEP-3 HandoffHost. */
typedef struct MeleeHandoffHost MeleeHandoffHost;

/* Action kind inside `MeleeHandoffCommand.kind`. */
typedef uint8_t MeleeHandoffActionKind;
enum {
    MELEE_HANDOFF_ACTION_NONE = 0,
    MELEE_HANDOFF_ACTION_FOCUS = 1,
    MELEE_HANDOFF_ACTION_QUIT = 2,
    MELEE_HANDOFF_ACTION_LOAD_REPLAY = 3,
    MELEE_HANDOFF_ACTION_LOAD_SAVESTATE = 4,
    MELEE_HANDOFF_ACTION_START_MATCH = 5,
    MELEE_HANDOFF_ACTION_JOIN_ROOM = 6,
    MELEE_HANDOFF_ACTION_RESUME = 7,
    MELEE_HANDOFF_ACTION_SET_ONLINE = 8
};

/* Structured ack status code for `melee_handoff_host_ack`. */
typedef uint8_t MeleeHandoffAckCode;
enum {
    MELEE_HANDOFF_ACK_OK = 0,
    MELEE_HANDOFF_ACK_UNAUTHORIZED = 1,
    MELEE_HANDOFF_ACK_UNSUPPORTED_NEED = 2,
    MELEE_HANDOFF_ACK_BUSY = 3,
    MELEE_HANDOFF_ACK_INVALID_ARGUMENT = 4,
    MELEE_HANDOFF_ACK_NOT_FOUND = 5,
    MELEE_HANDOFF_ACK_REJECTED = 6,
    MELEE_HANDOFF_ACK_INTERNAL = 7
};

/* Participant role inside `join_room` commands. */
typedef uint8_t MeleeHandoffRoomRole;
enum {
    MELEE_HANDOFF_ROLE_PLAYER = 0,
    MELEE_HANDOFF_ROLE_SPECTATOR = 1,
    MELEE_HANDOFF_ROLE_HOST = 2
};

/* Validated command dequeued by `melee_handoff_host_poll`.
 * All non-NULL string pointers are owned by `MeleeHandoffHost` and remain
 * valid until the next `melee_handoff_host_poll` or `melee_handoff_host_destroy`. */
typedef struct MeleeHandoffCommand {
    uint64_t conn_id;               /* connection ID to pass back to `melee_handoff_host_ack` */
    const char* id;                 /* correlation ID to pass back to `melee_handoff_host_ack` */
    MeleeHandoffActionKind kind;    /* MELEE_HANDOFF_ACTION_* */
    const char* path;               /* `load_replay` / `load_savestate` path, else NULL */
    uint8_t has_start_frame;        /* non-zero if `start_frame` is present */
    int32_t start_frame;            /* `load_replay` seek frame */
    uint8_t has_takeover_frame;     /* non-zero if `takeover_frame` is present */
    int32_t takeover_frame;         /* `load_replay` live takeover frame */
    uint8_t takeover_port;          /* `load_replay` 1-based port (1..=8), or 0 if absent */
    const char* room_id;            /* `join_room` room_id, else NULL */
    MeleeHandoffRoomRole room_role; /* `join_room` role */
    const char* endpoint;           /* `join_room` optional endpoint URL, else NULL */
    const char* resume_token;       /* `resume` opaque token, else NULL */
    const char* online_state;       /* `set_online` state string, else NULL */
    const char* online_queue;       /* `set_online` optional queue string, else NULL */
    const char* action_json;        /* compact JSON of the full `action` object (always non-NULL) */
} MeleeHandoffCommand;

/* Starts a listening MEP-3 handoff host in the default platform registry dir
 * (or `dir_override` if non-NULL and non-empty), generating a fresh 32-byte
 * CSPRNG hex bearer token. Returns NULL on error. */
MELEE_HANDOFF_API MeleeHandoffHost* melee_handoff_host_create(
    const char* host_name,
    const char* host_version,
    const char* const* capabilities,
    size_t capability_count,
    const char* dir_override);

/* Connects outbound to a launcher-provided `MEP3_HANDOFF` local endpoint.
 * If `env_value` is NULL or empty, reads the `MEP3_HANDOFF` environment variable.
 * Rejects non-loopback endpoints and invalid tokens. Returns NULL on error. */
MELEE_HANDOFF_API MeleeHandoffHost* melee_handoff_host_connect_env(
    const char* host_name,
    const char* host_version,
    const char* const* capabilities,
    size_t capability_count,
    const char* env_value);

/* Returns the `MEP3_HANDOFF` connection string for a listening host (valid
 * until `melee_handoff_host_destroy`), or NULL for outbound-connected hosts. */
MELEE_HANDOFF_API const char* melee_handoff_host_handoff_env(const MeleeHandoffHost* host);

/* Non-blocking per-frame poll: accepts local controllers, verifies session
 * tokens in constant time, rejects unsupported `need` flags automatically,
 * and dequeues at most one validated command into `out_cmd`.
 *
 * Returns:
 *   1 if a validated command was written into `out_cmd`
 *   0 if no command is ready
 *  -1 on invalid arguments (`host == NULL` or `out_cmd == NULL`) */
MELEE_HANDOFF_API int32_t melee_handoff_host_poll(
    MeleeHandoffHost* host,
    MeleeHandoffCommand* out_cmd);

/* Sends a structured MEP-3 `ack` reply for a dequeued command.
 * `ok` is automatically `true` iff `code == MELEE_HANDOFF_ACK_OK`.
 * `message` and `resume_token` may be NULL or empty.
 * Returns 0 on success, -1 on error. */
MELEE_HANDOFF_API int32_t melee_handoff_host_ack(
    MeleeHandoffHost* host,
    uint64_t conn_id,
    const char* command_id,
    MeleeHandoffAckCode code,
    const char* message,
    const char* resume_token);

/* Broadcasts a private MEP-3 `event` notification to all currently authenticated
 * controllers without blocking. `event_kind` must be non-empty printable
 * non-whitespace ASCII (<= 128 bytes). `data_json` may be NULL or empty, in
 * which case `{}` is emitted.
 *
 * Returns the number of controllers notified (>= 0), or -1 on invalid arguments,
 * malformed JSON, or line exceeding 16 KiB. */
MELEE_HANDOFF_API int32_t melee_handoff_host_emit_event(
    MeleeHandoffHost* host,
    const char* event_kind,
    const char* data_json);

/* Returns the number of currently authenticated controllers. */
MELEE_HANDOFF_API size_t melee_handoff_host_controller_count(const MeleeHandoffHost* host);

/* Stops the host, removes any descriptor/socket files, and frees it. */
MELEE_HANDOFF_API void melee_handoff_host_destroy(MeleeHandoffHost* host);

#ifdef __cplusplus
}
#endif

#endif /* MELEE_HANDOFF_H */
