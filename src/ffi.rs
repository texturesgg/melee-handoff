//! C99 / C++17 FFI implementation for `melee-handoff` (MEP-3).
//!
//! Enabled via the opt-in `c-api` feature. Pure C/C++ hosts link the prebuilt
//! `melee-handoff-c` (`bindings/c`) static/shared library; Rust-bundling hosts
//! can enable `features = ["c-api"]` and invoke [`crate::export_c_api!`] in
//! their staticlib crate so all `melee_handoff_host_*` symbols are exported
//! with zero boilerplate.
//!
//! All boolean flags use explicit `u8` (`0` = false, non-zero = true) and return
//! codes use `i32` rather than C `bool` so hosts compiled with `-Dbool=int`
//! (such as Melee decomp ports) never hit ABI mismatches.

use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;
use std::slice;

use crate::schema::action_to_value;
use crate::{
    Ack, AckCode, Capability, ClientInfo, HANDOFF_ENV_VAR, HandoffAction, HandoffEvent, HandoffHost, HandoffMessage,
    ResumeToken, RoomRole, encode_line,
};

/// Canonical C99/C++17 header (`include/melee_handoff.h`) bundled in the crate
/// tarball so C/C++ and Rust-bundling hosts can emit or include it directly.
pub const C_HEADER: &str = include_str!("../include/melee_handoff.h");

#[derive(Default)]
struct CommandScratch {
    id: Option<CString>,
    path: Option<CString>,
    room_id: Option<CString>,
    endpoint: Option<CString>,
    resume_token: Option<CString>,
    online_state: Option<CString>,
    online_queue: Option<CString>,
    action_json: Option<CString>,
}

/// Opaque C handle wrapping [`HandoffHost`] plus owned string storage for the
/// most recently polled [`MeleeHandoffCommand`].
pub struct MeleeHandoffHost {
    inner: HandoffHost,
    handoff_env: Option<CString>,
    scratch: CommandScratch,
}

/// C-compatible dequeued MEP-3 command.
///
/// String pointers remain valid until the next [`host_poll`] or [`host_destroy`] call.
#[repr(C)]
pub struct MeleeHandoffCommand {
    /// Connection ID to pass back to [`host_ack`].
    pub conn_id: u64,
    /// Correlation ID string to pass back to [`host_ack`].
    pub id: *const c_char,
    /// Action kind (`MELEE_HANDOFF_ACTION_*`).
    pub kind: u8,
    /// Path for `load_replay` / `load_savestate`, else `NULL`.
    pub path: *const c_char,
    /// Non-zero when `start_frame` is present.
    pub has_start_frame: u8,
    /// Seek frame for `load_replay`.
    pub start_frame: i32,
    /// Non-zero when `takeover_frame` is present.
    pub has_takeover_frame: u8,
    /// Takeover frame for `load_replay`.
    pub takeover_frame: i32,
    /// 1-based takeover port (`1..=8`), or `0` when absent.
    pub takeover_port: u8,
    /// Room ID for `join_room`, else `NULL`.
    pub room_id: *const c_char,
    /// Room role (`MELEE_HANDOFF_ROLE_*`).
    pub room_role: u8,
    /// Optional room signaling/relay endpoint for `join_room`, else `NULL`.
    pub endpoint: *const c_char,
    /// Opaque resume token for `resume`, else `NULL`.
    pub resume_token: *const c_char,
    /// Online state string for `set_online`, else `NULL`.
    pub online_state: *const c_char,
    /// Optional online queue string for `set_online`, else `NULL`.
    pub online_queue: *const c_char,
    /// Compact JSON representation of the full `action` object.
    pub action_json: *const c_char,
}

unsafe fn opt_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(ptr) }.to_str().ok()?;
    if s.is_empty() { None } else { Some(s.to_owned()) }
}

unsafe fn cap_array(ptr: *const *const c_char, count: usize) -> Vec<Capability> {
    if ptr.is_null() || count == 0 {
        return Vec::new();
    }
    let slice = unsafe { slice::from_raw_parts(ptr, count.min(64)) };
    slice
        .iter()
        .filter_map(|&p| unsafe { opt_cstr(p) })
        .map(Capability::from)
        .collect()
}

fn to_cstring(s: &str) -> Option<CString> {
    CString::new(s).ok()
}

fn cstr_ptr(opt: &Option<CString>) -> *const c_char {
    opt.as_ref().map_or(ptr::null(), |c| c.as_ptr())
}

fn ack_code_from_u8(code: u8) -> Option<AckCode> {
    match code {
        0 => Some(AckCode::Ok),
        1 => Some(AckCode::Unauthorized),
        2 => Some(AckCode::UnsupportedNeed),
        3 => Some(AckCode::Busy),
        4 => Some(AckCode::InvalidArgument),
        5 => Some(AckCode::NotFound),
        6 => Some(AckCode::Rejected),
        7 => Some(AckCode::Internal),
        _ => None,
    }
}

fn room_role_to_u8(role: RoomRole) -> u8 {
    match role {
        RoomRole::Player => 0,
        RoomRole::Spectator => 1,
        RoomRole::Host => 2,
    }
}

fn wrap_host(inner: HandoffHost) -> *mut MeleeHandoffHost {
    let handoff_env = inner.handoff_env().and_then(to_cstring);
    Box::into_raw(Box::new(MeleeHandoffHost {
        inner,
        handoff_env,
        scratch: CommandScratch::default(),
    }))
}

/// Starts a listening MEP-3 handoff host in the default platform registry directory
/// (or `dir_override` if non-NULL and non-empty). Returns `NULL` on error.
///
/// # Safety
/// All non-NULL string pointers and `capabilities` array entries must point to
/// valid NUL-terminated UTF-8 strings.
pub unsafe extern "C" fn host_create(
    host_name: *const c_char,
    host_version: *const c_char,
    capabilities: *const *const c_char,
    capability_count: usize,
    dir_override: *const c_char,
) -> *mut MeleeHandoffHost {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(name) = (unsafe { opt_cstr(host_name) }) else {
            return ptr::null_mut();
        };
        let version = unsafe { opt_cstr(host_version) }.unwrap_or_else(|| "0.0.0".into());
        let client = ClientInfo { name, version };
        let caps = unsafe { cap_array(capabilities, capability_count) };
        let res = match unsafe { opt_cstr(dir_override) } {
            Some(dir) => HandoffHost::bind_in(Path::new(&dir), client, caps),
            None => HandoffHost::bind(client, caps),
        };
        match res {
            Ok(inner) => wrap_host(inner),
            Err(_) => ptr::null_mut(),
        }
    }))
    .unwrap_or(ptr::null_mut())
}

/// Connects outbound to a launcher-provided `MEP3_HANDOFF` endpoint.
/// If `env_value` is NULL or empty, reads the `MEP3_HANDOFF` environment variable.
///
/// # Safety
/// All non-NULL string pointers and `capabilities` array entries must point to
/// valid NUL-terminated UTF-8 strings.
pub unsafe extern "C" fn host_connect_env(
    host_name: *const c_char,
    host_version: *const c_char,
    capabilities: *const *const c_char,
    capability_count: usize,
    env_value: *const c_char,
) -> *mut MeleeHandoffHost {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(name) = (unsafe { opt_cstr(host_name) }) else {
            return ptr::null_mut();
        };
        let version = unsafe { opt_cstr(host_version) }.unwrap_or_else(|| "0.0.0".into());
        let client = ClientInfo { name, version };
        let caps = unsafe { cap_array(capabilities, capability_count) };
        let raw_env = match unsafe { opt_cstr(env_value) } {
            Some(v) => v,
            None => match std::env::var(HANDOFF_ENV_VAR) {
                Ok(v) if !v.trim().is_empty() => v,
                _ => return ptr::null_mut(),
            },
        };
        match HandoffHost::connect_env(&raw_env, client, caps) {
            Ok(inner) => wrap_host(inner),
            Err(_) => ptr::null_mut(),
        }
    }))
    .unwrap_or(ptr::null_mut())
}

/// Returns the `MEP3_HANDOFF` connection string for a listening host, or `NULL`.
///
/// # Safety
/// `host` must be NULL or a valid pointer returned by [`host_create`] or [`host_connect_env`].
pub unsafe extern "C" fn host_handoff_env(host: *const MeleeHandoffHost) -> *const c_char {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { host.as_ref() }.map_or(ptr::null(), |h| cstr_ptr(&h.handoff_env))
    }))
    .unwrap_or(ptr::null())
}

/// Non-blocking per-frame poll. Writes at most one validated command into `out_cmd`.
///
/// Returns `1` if a command was written, `0` if none is ready, or `-1` on invalid arguments.
///
/// # Safety
/// `host` must be valid and `out_cmd` must point to writable memory for [`MeleeHandoffCommand`].
pub unsafe extern "C" fn host_poll(host: *mut MeleeHandoffHost, out_cmd: *mut MeleeHandoffCommand) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = (unsafe { host.as_mut() }) else {
            return -1;
        };
        let Some(out) = (unsafe { out_cmd.as_mut() }) else {
            return -1;
        };

        h.inner.poll();
        let Some(pending) = h.inner.next_command() else {
            return 0;
        };

        let mut scratch = CommandScratch {
            id: to_cstring(&pending.command.id),
            ..CommandScratch::default()
        };
        let action_json_str = action_to_value(&pending.command.action)
            .and_then(|v| serde_json::to_string(&v).map_err(Into::into))
            .unwrap_or_else(|_| "{}".into());
        scratch.action_json = to_cstring(&action_json_str);

        let mut cmd = MeleeHandoffCommand {
            conn_id: pending.conn_id,
            id: ptr::null(),
            kind: 0,
            path: ptr::null(),
            has_start_frame: 0,
            start_frame: 0,
            has_takeover_frame: 0,
            takeover_frame: 0,
            takeover_port: 0,
            room_id: ptr::null(),
            room_role: 0,
            endpoint: ptr::null(),
            resume_token: ptr::null(),
            online_state: ptr::null(),
            online_queue: ptr::null(),
            action_json: ptr::null(),
        };

        match pending.command.action {
            HandoffAction::Focus => cmd.kind = 1,
            HandoffAction::Quit => cmd.kind = 2,
            HandoffAction::LoadReplay {
                path,
                start_frame,
                takeover_frame,
                takeover_port,
            } => {
                cmd.kind = 3;
                scratch.path = to_cstring(&path);
                if let Some(f) = start_frame {
                    cmd.has_start_frame = 1;
                    cmd.start_frame = f;
                }
                if let Some(f) = takeover_frame {
                    cmd.has_takeover_frame = 1;
                    cmd.takeover_frame = f;
                }
                cmd.takeover_port = takeover_port.unwrap_or(0);
            }
            HandoffAction::LoadSavestate { path } => {
                cmd.kind = 4;
                scratch.path = to_cstring(&path);
            }
            HandoffAction::StartMatch { .. } => {
                cmd.kind = 5;
            }
            HandoffAction::JoinRoom {
                room_id,
                role,
                endpoint,
            } => {
                cmd.kind = 6;
                scratch.room_id = to_cstring(&room_id);
                cmd.room_role = room_role_to_u8(role);
                scratch.endpoint = endpoint.as_deref().and_then(to_cstring);
            }
            HandoffAction::Resume { resume_token } => {
                cmd.kind = 7;
                scratch.resume_token = to_cstring(resume_token.as_str());
            }
            HandoffAction::SetOnline { state, queue } => {
                cmd.kind = 8;
                scratch.online_state = to_cstring(&state);
                scratch.online_queue = queue.as_deref().and_then(to_cstring);
            }
            HandoffAction::Unknown { .. } => {
                cmd.kind = 0;
            }
        }

        h.scratch = scratch;
        cmd.id = cstr_ptr(&h.scratch.id);
        cmd.path = cstr_ptr(&h.scratch.path);
        cmd.room_id = cstr_ptr(&h.scratch.room_id);
        cmd.endpoint = cstr_ptr(&h.scratch.endpoint);
        cmd.resume_token = cstr_ptr(&h.scratch.resume_token);
        cmd.online_state = cstr_ptr(&h.scratch.online_state);
        cmd.online_queue = cstr_ptr(&h.scratch.online_queue);
        cmd.action_json = cstr_ptr(&h.scratch.action_json);

        *out = cmd;
        1
    }))
    .unwrap_or(-1)
}

/// Sends a structured MEP-3 `ack` reply for a dequeued command.
///
/// Returns `0` on success, `-1` on invalid arguments or encoding error.
///
/// # Safety
/// `host` must be valid; `command_id`, `message`, and `resume_token` must be NULL
/// or valid NUL-terminated UTF-8 strings.
pub unsafe extern "C" fn host_ack(
    host: *mut MeleeHandoffHost,
    conn_id: u64,
    command_id: *const c_char,
    code: u8,
    message: *const c_char,
    resume_token: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = (unsafe { host.as_mut() }) else {
            return -1;
        };
        let Some(id) = (unsafe { opt_cstr(command_id) }) else {
            return -1;
        };
        let Some(ack_code) = ack_code_from_u8(code) else {
            return -1;
        };
        let msg = unsafe { opt_cstr(message) };
        let rt = match unsafe { opt_cstr(resume_token) } {
            Some(s) => match ResumeToken::new(s) {
                Ok(t) => Some(t),
                Err(_) => return -1,
            },
            None => None,
        };
        let ack = if ack_code == AckCode::Ok {
            Ack::ok(id, msg, rt)
        } else {
            Ack::err(id, ack_code, msg)
        };
        match h.inner.send_ack(conn_id, ack) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }))
    .unwrap_or(-1)
}

/// Broadcasts a private MEP-3 `event` notification to all currently authenticated
/// controllers without blocking.
///
/// `data_json` may be NULL or empty, in which case an empty JSON object `{}` is
/// emitted. Returns the number of controllers notified (`>= 0`), or `-1` on
/// invalid arguments, invalid `event_kind`, malformed JSON, or oversized line.
///
/// # Safety
/// `host` must be valid; `event_kind` and `data_json` must be NULL or valid
/// NUL-terminated UTF-8 strings.
pub unsafe extern "C" fn host_emit_event(
    host: *mut MeleeHandoffHost,
    event_kind: *const c_char,
    data_json: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = (unsafe { host.as_mut() }) else {
            return -1;
        };
        let Some(kind) = (unsafe { opt_cstr(event_kind) }) else {
            return -1;
        };
        let data: serde_json::Value = if data_json.is_null() {
            serde_json::Value::Object(serde_json::Map::new())
        } else {
            let Ok(raw) = (unsafe { CStr::from_ptr(data_json) }).to_str() else {
                return -1;
            };
            if raw.is_empty() {
                serde_json::Value::Object(serde_json::Map::new())
            } else {
                match serde_json::from_str(raw) {
                    Ok(v) => v,
                    Err(_) => return -1,
                }
            }
        };
        let Ok(ev) = HandoffEvent::new(kind, data) else {
            return -1;
        };
        if encode_line(&HandoffMessage::Event(ev.clone())).is_err() {
            return -1;
        }
        i32::try_from(h.inner.emit_event(&ev)).unwrap_or(i32::MAX)
    }))
    .unwrap_or(-1)
}

/// Returns the number of currently authenticated controllers.
///
/// # Safety
/// `host` must be NULL or a valid pointer returned by [`host_create`] or [`host_connect_env`].
pub unsafe extern "C" fn host_controller_count(host: *const MeleeHandoffHost) -> usize {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { host.as_ref() }.map_or(0, |h| h.inner.controller_count())
    }))
    .unwrap_or(0)
}

/// Stops the host, removes any descriptor/socket files, and frees it.
///
/// # Safety
/// `host` must be NULL or a pointer previously returned by [`host_create`] or
/// [`host_connect_env`] that has not already been destroyed.
pub unsafe extern "C" fn host_destroy(host: *mut MeleeHandoffHost) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !host.is_null() {
            drop(unsafe { Box::from_raw(host) });
        }
    }));
}

/// Defines and exports all 8 `#[unsafe(no_mangle)]` `melee_handoff_host_*`
/// C99 ABI symbols in the invoking crate.
///
/// Invoke this once in a `staticlib`/`cdylib` crate (such as `melee-handoff-c`
/// or a single-staticlib C/Rust game host) so every symbol is exported cleanly
/// on Linux, macOS, and Windows DLL/LIB targets without duplicating FFI code.
#[macro_export]
macro_rules! export_c_api {
    () => {
        /// Starts a listening MEP-3 handoff host.
        ///
        /// # Safety
        /// See [`melee_handoff::ffi::host_create`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_handoff_host_create(
            host_name: *const ::std::ffi::c_char,
            host_version: *const ::std::ffi::c_char,
            capabilities: *const *const ::std::ffi::c_char,
            capability_count: usize,
            dir_override: *const ::std::ffi::c_char,
        ) -> *mut $crate::ffi::MeleeHandoffHost {
            unsafe {
                $crate::ffi::host_create(
                    host_name,
                    host_version,
                    capabilities,
                    capability_count,
                    dir_override,
                )
            }
        }

        /// Connects outbound to a `MEP3_HANDOFF` local controller endpoint.
        ///
        /// # Safety
        /// See [`melee_handoff::ffi::host_connect_env`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_handoff_host_connect_env(
            host_name: *const ::std::ffi::c_char,
            host_version: *const ::std::ffi::c_char,
            capabilities: *const *const ::std::ffi::c_char,
            capability_count: usize,
            env_value: *const ::std::ffi::c_char,
        ) -> *mut $crate::ffi::MeleeHandoffHost {
            unsafe { $crate::ffi::host_connect_env(host_name, host_version, capabilities, capability_count, env_value) }
        }

        /// Returns the `MEP3_HANDOFF` connection string for a listening host.
        ///
        /// # Safety
        /// See [`melee_handoff::ffi::host_handoff_env`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_handoff_host_handoff_env(
            host: *const $crate::ffi::MeleeHandoffHost,
        ) -> *const ::std::ffi::c_char {
            unsafe { $crate::ffi::host_handoff_env(host) }
        }

        /// Non-blocking per-frame poll.
        ///
        /// # Safety
        /// See [`melee_handoff::ffi::host_poll`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_handoff_host_poll(
            host: *mut $crate::ffi::MeleeHandoffHost,
            out_cmd: *mut $crate::ffi::MeleeHandoffCommand,
        ) -> i32 {
            unsafe { $crate::ffi::host_poll(host, out_cmd) }
        }

        /// Sends a structured MEP-3 `ack` reply.
        ///
        /// # Safety
        /// See [`melee_handoff::ffi::host_ack`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_handoff_host_ack(
            host: *mut $crate::ffi::MeleeHandoffHost,
            conn_id: u64,
            command_id: *const ::std::ffi::c_char,
            code: u8,
            message: *const ::std::ffi::c_char,
            resume_token: *const ::std::ffi::c_char,
        ) -> i32 {
            unsafe { $crate::ffi::host_ack(host, conn_id, command_id, code, message, resume_token) }
        }

        /// Broadcasts a private MEP-3 `event` notification to authenticated controllers.
        ///
        /// # Safety
        /// See [`melee_handoff::ffi::host_emit_event`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_handoff_host_emit_event(
            host: *mut $crate::ffi::MeleeHandoffHost,
            event_kind: *const ::std::ffi::c_char,
            data_json: *const ::std::ffi::c_char,
        ) -> i32 {
            unsafe { $crate::ffi::host_emit_event(host, event_kind, data_json) }
        }

        /// Returns the number of currently authenticated controllers.
        ///
        /// # Safety
        /// See [`melee_handoff::ffi::host_controller_count`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_handoff_host_controller_count(
            host: *const $crate::ffi::MeleeHandoffHost,
        ) -> usize {
            unsafe { $crate::ffi::host_controller_count(host) }
        }

        /// Stops and destroys a MEP-3 handoff host.
        ///
        /// # Safety
        /// See [`melee_handoff::ffi::host_destroy`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn melee_handoff_host_destroy(host: *mut $crate::ffi::MeleeHandoffHost) {
            unsafe { $crate::ffi::host_destroy(host) }
        }
    };
}
