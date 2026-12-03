//! Clean-room reference implementation of **MEP-3 (Session & Scenario Handoff)** —
//! a small, client-agnostic, strictly **local-only**, **token-authenticated**, and
//! **capability-gated** NDJSON control and handoff protocol for *Super Smash Bros.
//! Melee* ports, emulators, launchers, replay viewers, coaching tools, and
//! tournament runners.
//!
//! `melee-handoff` complements read-only MEP-2 (`melee-status`) by providing:
//! - Complete typed MEP-3 v1 NDJSON schema (`"schema": "mep.handoff/1"`):
//!   [`Hello`], [`Command`], [`HandoffAction`], [`Ack`], [`AckCode`], [`HandoffEvent`],
//!   [`Capability`], [`ResumeToken`], [`HandoffMessage`], [`Descriptor`], and `16 KiB` line bounds.
//! - Security primitives: constant-time bearer token comparison
//!   ([`constant_time_eq`]), strict loopback-only endpoint validation
//!   ([`is_loopback_address`], [`parse_handoff_env`]), and fail-closed `need`
//!   capability checks ([`check_needs`]).
//! - Local-only transport (feature `transport`, enabled by default):
//!   OS CSPRNG ephemeral 32-byte hex session tokens ([`generate_session_token`]),
//!   non-blocking [`HandoffHost`], [`HandoffController`] (with [`HandoffController::split`]
//!   into [`HandoffControllerReader`] / [`HandoffControllerWriter`]), and
//!   [`HandoffControllerListener`].
//! - Optional C99/C++17 FFI (`c-api` feature): [`C_HEADER`] and [`export_c_api!`].
//!
//! Compile with `--no-default-features` for a pure-Rust, `wasm32-unknown-unknown`-compatible
//! core (schema, framing, capability checks, and loopback/token validation).

#![cfg_attr(not(feature = "c-api"), forbid(unsafe_code))]

/// Optional C99/C++17 FFI bindings (`c-api` feature).
#[cfg(feature = "c-api")]
pub mod ffi;
#[forbid(unsafe_code)]
mod schema;
#[cfg(feature = "transport")]
#[forbid(unsafe_code)]
mod transport;

use std::path::PathBuf;

#[cfg(feature = "c-api")]
pub use ffi::C_HEADER;
pub use schema::{
    Ack, AckCode, Capability, ClientInfo, Command, Descriptor, HANDOFF_ENV_VAR, HandoffAction, HandoffEndpoint,
    HandoffEvent, HandoffMessage, HandoffTarget, Hello, MAX_LINE_BYTES, MatchPlayerSpec, MatchRules, PROTOCOL_VERSION,
    PlayerKind, ResumeToken, RoomRole, SCHEMA, StageSpec, TOKEN_BYTES, TOKEN_HEX_LEN, Transport, action_to_value,
    check_needs, constant_time_eq, decode_line, encode_line, is_loopback_address, parse_handoff_env, validate_action,
    validate_token,
};
#[cfg(feature = "transport")]
pub use transport::{
    HandoffController, HandoffControllerListener, HandoffControllerReader, HandoffControllerWriter, HandoffHost,
    MAX_CONTROLLERS, MAX_PENDING_COMMANDS, PendingCommand, discover_hosts, discover_hosts_in, generate_session_token,
    registry_dir,
};

/// Error encoding, decoding, authenticating, discovering, or transporting MEP-3 messages.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Underlying I/O error.
    #[error("I/O error: {source}")]
    Io {
        /// Optional path associated with the error.
        path: Option<PathBuf>,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid UTF-8 or malformed JSON payload.
    #[error("invalid MEP-3 JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// Line exceeded the 16 KiB MEP-3 framing limit.
    #[error("MEP-3 line length {len} exceeds maximum of {MAX_LINE_BYTES} bytes")]
    LineTooLong {
        /// Actual byte length (excluding `\n`).
        len: usize,
    },
    /// Unsupported schema/version or structurally invalid MEP-3 object.
    #[error("invalid MEP-3 protocol payload: {0}")]
    Protocol(String),
    /// Non-loopback address rejected by the MEP-3 local-only threat model.
    #[error("non-loopback MEP-3 address rejected: `{0}`")]
    NonLoopback(String),
    /// Session bearer token was missing, invalid, or rejected by the peer.
    #[error("MEP-3 session authentication failed")]
    Unauthorized,
    /// One or more required `need` capability keys are unsupported.
    #[error("unsupported MEP-3 capability keys: {}", .0.join(", "))]
    UnsupportedNeed(Vec<String>),
    /// Descriptor had no supported transport for this platform.
    #[error("descriptor has no supported transport (`unix` or loopback `tcp`)")]
    NoSupportedTransport,
    /// OS CSPRNG failed while generating an ephemeral session token.
    #[error("failed to generate MEP-3 session token entropy: {0}")]
    Entropy(String),
}

impl Error {
    #[cfg(feature = "transport")]
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source,
        }
    }

    #[cfg(feature = "transport")]
    pub(crate) fn io_plain(source: std::io::Error) -> Self {
        Self::Io { path: None, source }
    }
}
