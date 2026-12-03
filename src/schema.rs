use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::Error;

/// Versioned MEP-3 v1 envelope schema identifier.
pub const SCHEMA: &str = "mep.handoff/1";
/// Current MEP-3 protocol major version (`1`).
pub const PROTOCOL_VERSION: u32 = 1;
/// Maximum NDJSON line length in bytes, excluding trailing `\n` (16 KiB, matching MEP-2).
pub const MAX_LINE_BYTES: usize = 16 * 1024;
/// Environment variable used for launcher-initiated MEP-3 handoff endpoints.
pub const HANDOFF_ENV_VAR: &str = "MEP3_HANDOFF";
/// Number of random bytes in a standard ephemeral MEP-3 session token.
pub const TOKEN_BYTES: usize = 32;
/// Hex-encoded length of a standard 32-byte MEP-3 session token.
pub const TOKEN_HEX_LEN: usize = TOKEN_BYTES * 2;

const MAX_COMMAND_ID_BYTES: usize = 128;
const MAX_EVENT_KIND_BYTES: usize = 128;
const MAX_TOKEN_BYTES: usize = 256;
const MAX_RESUME_TOKEN_BYTES: usize = 1024;
const MAX_PLAYER_PORT: u8 = 8;

/// Compares two byte slices in constant time with respect to their contents.
///
/// Used to verify ephemeral MEP-3 bearer tokens without timing side channels.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let len = a.len().min(b.len());
    for i in 0..len {
        diff |= usize::from(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

/// Validates a MEP-3 bearer token string.
///
/// Tokens must be non-empty, at most 256 bytes, and contain only printable
/// non-whitespace ASCII characters (`0x21..=0x7E`).
pub fn validate_token(token: &str) -> Result<(), Error> {
    if token.is_empty() {
        return Err(Error::Protocol("MEP-3 session token must not be empty".into()));
    }
    if token.len() > MAX_TOKEN_BYTES {
        return Err(Error::Protocol(format!(
            "MEP-3 session token exceeds maximum of {MAX_TOKEN_BYTES} bytes"
        )));
    }
    if !token.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(Error::Protocol(
            "MEP-3 session token must contain only printable non-whitespace ASCII".into(),
        ));
    }
    Ok(())
}

/// Returns `true` if `addr` is a valid `SocketAddr` on a loopback IP
/// (`127.0.0.0/8` or `::1`) with a non-zero port.
#[must_use]
pub fn is_loopback_address(addr: &str) -> bool {
    addr.parse::<SocketAddr>()
        .is_ok_and(|sa| sa.port() != 0 && sa.ip().is_loopback())
}

/// Peer client/host identity reported in `hello` messages and descriptors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInfo {
    /// Application or host name (e.g. `"example-host"`, `"example-launcher"`).
    pub name: String,
    /// Application or host version string (e.g. `"1.0.0"`).
    pub version: String,
}

/// MEP-3 capability key advertised in `hello.capabilities` and required in `command.need`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Capability {
    /// Bring the host window to the foreground (`"focus"`).
    Focus,
    /// Request graceful host shutdown (`"quit"`).
    Quit,
    /// Load a local replay file and optional start frame (`"load_replay"`).
    LoadReplay,
    /// Enable live player takeover during replay playback (`"replay_takeover"`).
    ReplayTakeover,
    /// Load a local training/scenario savestate file (`"load_savestate"`).
    LoadSavestate,
    /// Start a local match with stage, players, and rules (`"start_match"`).
    StartMatch,
    /// Join or host a networked room/lobby (`"join_room"`).
    JoinRoom,
    /// Resume a host-issued opaque resume token (`"resume"`).
    Resume,
    /// Optional online queue/session transition (`"set_online"`).
    SetOnline,
    /// Extension or future capability key (preserved for fail-closed `need` checking).
    Other(String),
}

impl Capability {
    /// Returns the wire string representation of this capability key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Focus => "focus",
            Self::Quit => "quit",
            Self::LoadReplay => "load_replay",
            Self::ReplayTakeover => "replay_takeover",
            Self::LoadSavestate => "load_savestate",
            Self::StartMatch => "start_match",
            Self::JoinRoom => "join_room",
            Self::Resume => "resume",
            Self::SetOnline => "set_online",
            Self::Other(s) => s.as_str(),
        }
    }

    /// Parses a wire string into a [`Capability`].
    #[must_use]
    pub fn from_wire(s: &str) -> Self {
        match s {
            "focus" => Self::Focus,
            "quit" => Self::Quit,
            "load_replay" => Self::LoadReplay,
            "replay_takeover" => Self::ReplayTakeover,
            "load_savestate" => Self::LoadSavestate,
            "start_match" => Self::StartMatch,
            "join_room" => Self::JoinRoom,
            "resume" => Self::Resume,
            "set_online" => Self::SetOnline,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for Capability {
    fn from(value: &str) -> Self {
        Self::from_wire(value)
    }
}

impl From<String> for Capability {
    fn from(value: String) -> Self {
        Self::from_wire(&value)
    }
}

impl Serialize for Capability {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Capability {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s.is_empty() || s.bytes().any(|b| !(0x21..=0x7E).contains(&b)) {
            return Err(serde::de::Error::custom(
                "capability key must be non-empty printable ASCII without whitespace",
            ));
        }
        Ok(Self::from_wire(&s))
    }
}

/// Checks whether every capability listed in `required` (`command.need`) is
/// supported by `supported` (`hello.capabilities`).
///
/// Fails closed: returns `Err(missing)` containing every unsupported capability key
/// in the order requested.
pub fn check_needs(required: &[Capability], supported: &[Capability]) -> Result<(), Vec<Capability>> {
    let missing: Vec<Capability> = required
        .iter()
        .filter(|need| !supported.contains(*need))
        .cloned()
        .collect();
    if missing.is_empty() { Ok(()) } else { Err(missing) }
}

/// Host-issued opaque resume token returned in [`Ack`] and accepted by
/// [`HandoffAction::Resume`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResumeToken(pub String);

impl ResumeToken {
    /// Creates and validates a new opaque [`ResumeToken`].
    pub fn new(token: impl Into<String>) -> Result<Self, Error> {
        let token = token.into();
        let rt = Self(token);
        rt.validate()?;
        Ok(rt)
    }

    /// Returns the opaque token string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Validates that the resume token is non-empty, within 1024 bytes, and free
    /// of ASCII control characters or embedded NULs.
    pub fn validate(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            return Err(Error::Protocol("resume_token must not be empty".into()));
        }
        if self.0.len() > MAX_RESUME_TOKEN_BYTES {
            return Err(Error::Protocol(format!(
                "resume_token exceeds maximum of {MAX_RESUME_TOKEN_BYTES} bytes"
            )));
        }
        if self.0.chars().any(char::is_control) {
            return Err(Error::Protocol(
                "resume_token must not contain control characters".into(),
            ));
        }
        Ok(())
    }
}

/// Transport endpoints advertised in a `0600` MEP-3 host descriptor file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transport {
    /// POSIX Unix domain stream socket path (mode `0600`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix: Option<String>,
    /// Loopback-only TCP address (`"127.0.0.1:<port>"` or `"[::1]:<port>"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<String>,
}

impl Transport {
    /// Validates that at least one transport is present and that any TCP address
    /// is strictly loopback.
    pub fn validate(&self) -> Result<(), Error> {
        if self.unix.is_none() && self.tcp.is_none() {
            return Err(Error::NoSupportedTransport);
        }
        if let Some(path) = &self.unix
            && (path.is_empty() || path.contains('\0'))
        {
            return Err(Error::Protocol("invalid Unix socket path in descriptor".into()));
        }
        if let Some(addr) = &self.tcp
            && !is_loopback_address(addr)
        {
            return Err(Error::NonLoopback(addr.clone()));
        }
        Ok(())
    }
}

/// Local `0600` runtime descriptor written by a listening MEP-3 host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Descriptor {
    /// Versioned MEP-3 schema (`"mep.handoff/1"`).
    pub schema: String,
    /// Protocol major version (`1`).
    pub protocol_version: u32,
    /// Host OS process ID.
    pub pid: u32,
    /// Host startup time in Unix epoch milliseconds.
    pub started_at_ms: u64,
    /// Host identity.
    pub client: ClientInfo,
    /// Capabilities advertised by the host.
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    /// Local-only transport endpoints.
    pub transport: Transport,
    /// Ephemeral per-session bearer token.
    pub token: String,
}

impl Descriptor {
    /// Validates schema, protocol version, token, client info, and local-only transport bounds.
    pub fn validate(&self) -> Result<(), Error> {
        if self.schema != SCHEMA {
            return Err(Error::Protocol(format!(
                "unsupported MEP-3 schema `{}` (expected `{SCHEMA}`)",
                self.schema
            )));
        }
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(Error::Protocol(format!(
                "unsupported MEP-3 protocol_version {} (expected {PROTOCOL_VERSION})",
                self.protocol_version
            )));
        }
        if self.client.name.trim().is_empty() {
            return Err(Error::Protocol("descriptor `client.name` must not be empty".into()));
        }
        validate_token(&self.token)?;
        self.transport.validate()
    }
}

/// Local endpoint address for a [`HandoffTarget`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandoffEndpoint {
    /// Absolute POSIX Unix domain stream socket path.
    Unix(String),
    /// Loopback-only TCP socket address (`127.0.0.1:<port>` or `[::1]:<port>`).
    Tcp(SocketAddr),
}

/// Parsed `MEP3_HANDOFF` target endpoint and ephemeral session bearer token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffTarget {
    /// Local-only endpoint (Unix socket or loopback TCP).
    pub endpoint: HandoffEndpoint,
    /// Ephemeral session bearer token.
    pub token: String,
}

impl HandoffTarget {
    /// Formats this target as a canonical `MEP3_HANDOFF` environment variable value.
    #[must_use]
    pub fn to_env_string(&self) -> String {
        match &self.endpoint {
            HandoffEndpoint::Unix(path) => format!("unix://{path}#{}", self.token),
            HandoffEndpoint::Tcp(addr) => format!("tcp://{addr}#{}", self.token),
        }
    }
}

/// Parses and validates a `MEP3_HANDOFF` environment variable value.
///
/// Supported forms:
/// - `unix://<abs-path>#<token>`
/// - `tcp://127.0.0.1:<port>#<token>` / `tcp://[::1]:<port>#<token>`
/// - Shorthand `127.0.0.1:<port>:<token>` / `[::1]:<port>:<token>`
///
/// Rejects non-loopback TCP addresses, port `0`, relative or NUL-containing Unix
/// paths, and empty or invalid tokens.
pub fn parse_handoff_env(raw: &str) -> Result<HandoffTarget, Error> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("unix://") {
        let Some((path, token)) = rest.rsplit_once('#') else {
            return Err(Error::Protocol(
                "MEP3_HANDOFF unix:// target must be `unix://<abs-path>#<token>`".into(),
            ));
        };
        if path.is_empty() || !path.starts_with('/') || path.contains('\0') {
            return Err(Error::Protocol(
                "MEP3_HANDOFF unix:// path must be an absolute path without NUL bytes".into(),
            ));
        }
        validate_token(token)?;
        return Ok(HandoffTarget {
            endpoint: HandoffEndpoint::Unix(path.to_owned()),
            token: token.to_owned(),
        });
    }

    if let Some(rest) = trimmed.strip_prefix("tcp://") {
        let Some((host_port, token)) = rest.rsplit_once('#') else {
            return Err(Error::Protocol(
                "MEP3_HANDOFF tcp:// target must be `tcp://<loopback>:<port>#<token>`".into(),
            ));
        };
        validate_token(token)?;
        if !is_loopback_address(host_port) {
            return Err(Error::NonLoopback(host_port.to_owned()));
        }
        let addr: SocketAddr = host_port
            .parse()
            .map_err(|e| Error::Protocol(format!("invalid MEP3_HANDOFF TCP address `{host_port}`: {e}")))?;
        return Ok(HandoffTarget {
            endpoint: HandoffEndpoint::Tcp(addr),
            token: token.to_owned(),
        });
    }

    // Shorthand `<loopback>:<port>:<token>` (e.g. `127.0.0.1:45123:<token>`).
    let Some((host_port, token)) = trimmed.rsplit_once(':') else {
        return Err(Error::Protocol(
            "MEP3_HANDOFF must be `unix://<path>#<token>`, `tcp://<loopback>:<port>#<token>`, or `<loopback>:<port>:<token>`".into(),
        ));
    };
    validate_token(token)?;
    if !is_loopback_address(host_port) {
        return Err(Error::NonLoopback(host_port.to_owned()));
    }
    let addr: SocketAddr = host_port
        .parse()
        .map_err(|e| Error::Protocol(format!("invalid MEP3_HANDOFF TCP address `{host_port}`: {e}")))?;
    Ok(HandoffTarget {
        endpoint: HandoffEndpoint::Tcp(addr),
        token: token.to_owned(),
    })
}

/// Mutual `hello` handshake frame exchanged at the start of every MEP-3 connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// Protocol major version (MUST be `1`).
    pub protocol_version: u32,
    /// Ephemeral session bearer token verified in constant time.
    pub token: String,
    /// Identity of the sending host or controller.
    pub client: ClientInfo,
    /// Capabilities advertised by the sender.
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    /// Optional OS process ID of the sending peer (e.g. reported by outbound `MEP3_HANDOFF` hosts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// Player controller kind inside [`MatchPlayerSpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlayerKind {
    /// Human-controlled player.
    Human,
    /// CPU-controlled player.
    Cpu,
    /// Attract/demo-controlled player.
    Demo,
}

/// Stage selector inside [`HandoffAction::StartMatch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageSpec {
    /// Canonical Melee stage ID (`stkind`), optional if `slug` is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u16>,
    /// Stable lowercase stage slug (e.g. `"battlefield"`), optional if `id` is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
}

/// Player slot specification inside [`HandoffAction::StartMatch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchPlayerSpec {
    /// 1-based port number (`1..=8`).
    pub port: u8,
    /// Controller kind (`human`, `cpu`, `demo`).
    pub kind: PlayerKind,
    /// Canonical external CSS character ID (`CKIND_*`), optional if `character_slug` is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub character_id: Option<u16>,
    /// Stable lowercase character slug (e.g. `"fox"`), optional if `character_id` is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub character_slug: Option<String>,
    /// Optional costume index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub costume: Option<u8>,
    /// Optional team index (`0..3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<u8>,
    /// Optional CPU difficulty level (`1..=9`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_level: Option<u8>,
    /// Optional in-game nametag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

/// Match ruleset specification inside [`HandoffAction::StartMatch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchRules {
    /// Ruleset kind (`"stock"`, `"time"`, `"coin"`, ...).
    pub match_kind: String,
    /// Starting stock count (for stock matches).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stocks: Option<u8>,
    /// Match time limit in seconds (`None` or `Some(0)` when untimed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_limit_secs: Option<u32>,
    /// Whether team battle is enabled.
    #[serde(default)]
    pub teams: bool,
    /// Optional pause-enabled flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause: Option<bool>,
}

/// Participant role when joining a networked room via [`HandoffAction::JoinRoom`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoomRole {
    /// Active player in the room.
    #[default]
    Player,
    /// Non-playing spectator.
    Spectator,
    /// Create/host the room.
    Host,
}

/// Structured handoff action inside a [`Command`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandoffAction {
    /// Bring the host window to the foreground.
    Focus,
    /// Request graceful host shutdown.
    Quit,
    /// Load a local replay file with optional seek (`replay@frame`) and live takeover.
    LoadReplay {
        /// Local filesystem path to the replay file.
        path: String,
        /// Optional frame index to seek to on load.
        start_frame: Option<i32>,
        /// Optional frame index at which live takeover activates.
        takeover_frame: Option<i32>,
        /// Optional 1-based port (`1..=8`) controlled during takeover.
        takeover_port: Option<u8>,
    },
    /// Load a local training/scenario savestate file.
    LoadSavestate {
        /// Local filesystem path to the savestate file.
        path: String,
    },
    /// Launch directly into a local match.
    StartMatch {
        /// Stage ID and/or slug.
        stage: StageSpec,
        /// Active player slots.
        players: Vec<MatchPlayerSpec>,
        /// Match ruleset.
        rules: MatchRules,
    },
    /// Join or host a networked room/lobby.
    JoinRoom {
        /// Opaque room/lobby identifier or join code.
        room_id: String,
        /// Desired role (`player`, `spectator`, `host`).
        role: RoomRole,
        /// Optional signaling/relay endpoint URL (untrusted; subject to host policy).
        endpoint: Option<String>,
    },
    /// Resume a previously issued opaque [`ResumeToken`].
    Resume {
        /// Opaque host-issued token from an earlier [`Ack`].
        resume_token: ResumeToken,
    },
    /// Optional online queue/session transition (`set_online`).
    SetOnline {
        /// Desired online state transition (e.g. `"searching"`, `"idle"`, `"leave_room"`).
        state: String,
        /// Optional queue/mode label (e.g. `"unranked"`, `"ranked"`).
        queue: Option<String>,
    },
    /// Unrecognized `action.kind` preserved during decoding so hosts can evaluate
    /// `command.need` first and fail closed with [`AckCode::UnsupportedNeed`].
    Unknown {
        /// Action `kind` string as sent on the wire.
        kind: String,
        /// Raw JSON action object.
        raw: Value,
    },
}

/// Validates structural arguments for a [`HandoffAction`].
///
/// Returns `Err(reason)` suitable for [`AckCode::InvalidArgument`] when required
/// arguments are empty, out of range, or contain embedded NUL bytes.
pub fn validate_action(action: &HandoffAction) -> Result<(), String> {
    match action {
        HandoffAction::Focus | HandoffAction::Quit => Ok(()),
        HandoffAction::LoadReplay {
            path, takeover_port, ..
        } => {
            if path.trim().is_empty() || path.contains('\0') {
                return Err("load_replay `path` must be non-empty without NUL bytes".into());
            }
            if let Some(port) = takeover_port
                && (*port == 0 || *port > MAX_PLAYER_PORT)
            {
                return Err(format!(
                    "load_replay `takeover_port` must be in 1..={MAX_PLAYER_PORT}, got {port}"
                ));
            }
            Ok(())
        }
        HandoffAction::LoadSavestate { path } => {
            if path.trim().is_empty() || path.contains('\0') {
                return Err("load_savestate `path` must be non-empty without NUL bytes".into());
            }
            Ok(())
        }
        HandoffAction::StartMatch { stage, players, rules } => {
            let has_stage_slug = stage.slug.as_deref().is_some_and(|s| !s.trim().is_empty());
            if stage.id.is_none() && !has_stage_slug {
                return Err("start_match `stage` must specify `id` or non-empty `slug`".into());
            }
            if players.is_empty() || players.len() > usize::from(MAX_PLAYER_PORT) {
                return Err(format!(
                    "start_match `players` must contain 1..={MAX_PLAYER_PORT} entries"
                ));
            }
            let mut seen_ports = HashSet::with_capacity(players.len());
            for p in players {
                if p.port == 0 || p.port > MAX_PLAYER_PORT {
                    return Err(format!(
                        "start_match player port must be in 1..={MAX_PLAYER_PORT}, got {}",
                        p.port
                    ));
                }
                if !seen_ports.insert(p.port) {
                    return Err(format!("start_match duplicate player port {}", p.port));
                }
                let has_char_slug = p.character_slug.as_deref().is_some_and(|s| !s.trim().is_empty());
                if p.character_id.is_none() && !has_char_slug {
                    return Err(format!(
                        "start_match player port {} must specify `character_id` or non-empty `character_slug`",
                        p.port
                    ));
                }
                if let Some(level) = p.cpu_level
                    && (level == 0 || level > 9)
                {
                    return Err(format!("start_match `cpu_level` must be in 1..=9, got {level}"));
                }
            }
            if rules.match_kind.trim().is_empty() {
                return Err("start_match `rules.match_kind` must not be empty".into());
            }
            Ok(())
        }
        HandoffAction::JoinRoom { room_id, endpoint, .. } => {
            if room_id.trim().is_empty() || room_id.contains('\0') {
                return Err("join_room `room_id` must be non-empty without NUL bytes".into());
            }
            if let Some(ep) = endpoint
                && (ep.trim().is_empty() || ep.contains('\0'))
            {
                return Err("join_room `endpoint` must not be empty or contain NUL bytes".into());
            }
            Ok(())
        }
        HandoffAction::Resume { resume_token } => resume_token.validate().map_err(|e| e.to_string()),
        HandoffAction::SetOnline { state, .. } => {
            if state.trim().is_empty() || state.contains('\0') {
                return Err("set_online `state` must be non-empty without NUL bytes".into());
            }
            Ok(())
        }
        HandoffAction::Unknown { kind, .. } => Err(format!("unsupported action kind `{kind}`")),
    }
}

/// Controller-to-host command message (`type == "command"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    /// Non-empty correlation ID echoed in the host's [`Ack`].
    pub id: String,
    /// Capabilities required for this command (host fails closed if any are unsupported).
    pub need: Vec<Capability>,
    /// Action to execute.
    pub action: HandoffAction,
}

/// Structured result code inside [`Ack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckCode {
    /// Command accepted/executed (`ok == true`).
    Ok,
    /// Missing/invalid bearer token or command sent before authenticated `hello`.
    Unauthorized,
    /// One or more required `need` capability keys are unsupported.
    UnsupportedNeed,
    /// Host is busy or command queue is full.
    Busy,
    /// Invalid or out-of-range command arguments.
    InvalidArgument,
    /// Referenced file, stage, character, room, or resume token not found.
    NotFound,
    /// Host policy or user confirmation declined the command.
    Rejected,
    /// Unexpected internal host failure.
    Internal,
}

impl AckCode {
    /// Returns the wire snake_case string for this code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unauthorized => "unauthorized",
            Self::UnsupportedNeed => "unsupported_need",
            Self::Busy => "busy",
            Self::InvalidArgument => "invalid_argument",
            Self::NotFound => "not_found",
            Self::Rejected => "rejected",
            Self::Internal => "internal",
        }
    }
}

/// Host-to-controller command acknowledgement (`type == "ack"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    /// Correlation ID matching the originating [`Command::id`] (or `"hello"` for handshake failures).
    pub id: String,
    /// `true` if and only if `code == AckCode::Ok`.
    pub ok: bool,
    /// Structured status/error code.
    pub code: AckCode,
    /// Optional human-readable diagnostic message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Optional host-issued opaque resume token for later [`HandoffAction::Resume`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_token: Option<ResumeToken>,
}

impl Ack {
    /// Creates a successful acknowledgement (`ok = true, code = AckCode::Ok`).
    #[must_use]
    pub fn ok(id: impl Into<String>, message: Option<impl Into<String>>, resume_token: Option<ResumeToken>) -> Self {
        Self {
            id: id.into(),
            ok: true,
            code: AckCode::Ok,
            message: message.map(Into::into),
            resume_token,
        }
    }

    /// Creates a failure acknowledgement (`ok = false`, `code` must not be [`AckCode::Ok`]).
    ///
    /// If [`AckCode::Ok`] is accidentally passed, it is coerced to [`AckCode::Internal`]
    /// so the MEP-3 invariant (`ok == (code == Ok)`) always holds.
    #[must_use]
    pub fn err(id: impl Into<String>, code: AckCode, message: Option<impl Into<String>>) -> Self {
        let safe_code = if code == AckCode::Ok { AckCode::Internal } else { code };
        Self {
            id: id.into(),
            ok: false,
            code: safe_code,
            message: message.map(Into::into),
            resume_token: None,
        }
    }

    /// Validates correlation ID, `ok`/`code` consistency, and optional `resume_token`.
    pub fn validate(&self) -> Result<(), Error> {
        validate_id(&self.id)?;
        let expected_ok = self.code == AckCode::Ok;
        if self.ok != expected_ok {
            return Err(Error::Protocol(format!(
                "inconsistent MEP-3 ack: ok={} with code=`{}`",
                self.ok,
                self.code.as_str()
            )));
        }
        if let Some(rt) = &self.resume_token {
            rt.validate()?;
        }
        Ok(())
    }
}

/// One-way host-to-authenticated-controller notification (`type == "event"`).
///
/// Intended for private launcher-only session updates that must not be broadcast
/// on public MEP-2 streams (such as private invite/room codes, device sign-in
/// codes/URLs, or `restarting` handoff notices).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffEvent {
    /// Non-empty printable non-whitespace ASCII event kind (`0x21..=0x7E`, `<= 128` bytes).
    pub event: String,
    /// Structured JSON payload associated with the event (defaults to `{}` when omitted).
    #[serde(default = "default_event_data")]
    pub data: Value,
}

fn default_event_data() -> Value {
    Value::Object(serde_json::Map::new())
}

impl HandoffEvent {
    /// Creates and validates a new [`HandoffEvent`].
    pub fn new(event: impl Into<String>, data: Value) -> Result<Self, Error> {
        let ev = Self {
            event: event.into(),
            data,
        };
        ev.validate()?;
        Ok(ev)
    }

    /// Validates that `event` is non-empty, at most 128 bytes, and contains only
    /// printable non-whitespace ASCII characters (`0x21..=0x7E`).
    pub fn validate(&self) -> Result<(), Error> {
        validate_event_kind(&self.event)
    }
}

fn validate_event_kind(kind: &str) -> Result<(), Error> {
    if kind.is_empty() {
        return Err(Error::Protocol("MEP-3 `event` kind must not be empty".into()));
    }
    if kind.len() > MAX_EVENT_KIND_BYTES {
        return Err(Error::Protocol(format!(
            "MEP-3 `event` kind exceeds maximum of {MAX_EVENT_KIND_BYTES} bytes"
        )));
    }
    if !kind.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(Error::Protocol(
            "MEP-3 `event` kind must contain only printable non-whitespace ASCII".into(),
        ));
    }
    Ok(())
}

/// One MEP-3 NDJSON wire message (`schema == "mep.handoff/1"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandoffMessage {
    /// Mutual handshake (`type == "hello"`).
    Hello(Hello),
    /// Controller-to-host command (`type == "command"`).
    Command(Command),
    /// Host-to-controller acknowledgement (`type == "ack"`).
    Ack(Ack),
    /// Host-to-authenticated-controller one-way private notification (`type == "event"`).
    Event(HandoffEvent),
}

fn validate_id(id: &str) -> Result<(), Error> {
    if id.is_empty() {
        return Err(Error::Protocol("MEP-3 `id` must not be empty".into()));
    }
    if id.len() > MAX_COMMAND_ID_BYTES {
        return Err(Error::Protocol(format!(
            "MEP-3 `id` exceeds maximum of {MAX_COMMAND_ID_BYTES} bytes"
        )));
    }
    if id.chars().any(char::is_control) {
        return Err(Error::Protocol("MEP-3 `id` must not contain control characters".into()));
    }
    Ok(())
}

/// Serializes a [`HandoffAction`] to its wire JSON object representation.
pub fn action_to_value(action: &HandoffAction) -> Result<Value, Error> {
    match action {
        HandoffAction::Focus => Ok(serde_json::json!({ "kind": "focus" })),
        HandoffAction::Quit => Ok(serde_json::json!({ "kind": "quit" })),
        HandoffAction::LoadReplay {
            path,
            start_frame,
            takeover_frame,
            takeover_port,
        } => {
            let mut map = serde_json::Map::new();
            map.insert("kind".into(), Value::String("load_replay".into()));
            map.insert("path".into(), Value::String(path.clone()));
            if let Some(f) = start_frame {
                map.insert("start_frame".into(), Value::from(*f));
            }
            if let Some(f) = takeover_frame {
                map.insert("takeover_frame".into(), Value::from(*f));
            }
            if let Some(p) = takeover_port {
                map.insert("takeover_port".into(), Value::from(*p));
            }
            Ok(Value::Object(map))
        }
        HandoffAction::LoadSavestate { path } => Ok(serde_json::json!({
            "kind": "load_savestate",
            "path": path,
        })),
        HandoffAction::StartMatch { stage, players, rules } => Ok(serde_json::json!({
            "kind": "start_match",
            "stage": stage,
            "players": players,
            "rules": rules,
        })),
        HandoffAction::JoinRoom {
            room_id,
            role,
            endpoint,
        } => {
            let mut map = serde_json::Map::new();
            map.insert("kind".into(), Value::String("join_room".into()));
            map.insert("room_id".into(), Value::String(room_id.clone()));
            map.insert("role".into(), serde_json::to_value(role)?);
            if let Some(ep) = endpoint {
                map.insert("endpoint".into(), Value::String(ep.clone()));
            }
            Ok(Value::Object(map))
        }
        HandoffAction::Resume { resume_token } => Ok(serde_json::json!({
            "kind": "resume",
            "resume_token": resume_token,
        })),
        HandoffAction::SetOnline { state, queue } => {
            let mut map = serde_json::Map::new();
            map.insert("kind".into(), Value::String("set_online".into()));
            map.insert("state".into(), Value::String(state.clone()));
            if let Some(q) = queue {
                map.insert("queue".into(), Value::String(q.clone()));
            }
            Ok(Value::Object(map))
        }
        HandoffAction::Unknown { raw, .. } => Ok(raw.clone()),
    }
}

fn value_to_action(val: Value) -> Result<HandoffAction, Error> {
    let Some(obj) = val.as_object() else {
        return Err(Error::Protocol("MEP-3 `action` must be a JSON object".into()));
    };
    let Some(kind) = obj.get("kind").and_then(Value::as_str) else {
        return Err(Error::Protocol("MEP-3 `action` missing string `kind`".into()));
    };
    if kind.is_empty() {
        return Err(Error::Protocol("MEP-3 `action.kind` must not be empty".into()));
    }

    match kind {
        "focus" => Ok(HandoffAction::Focus),
        "quit" => Ok(HandoffAction::Quit),
        "load_replay" => {
            #[derive(Deserialize)]
            struct WireLoadReplay {
                path: String,
                #[serde(default)]
                start_frame: Option<i32>,
                #[serde(default)]
                takeover_frame: Option<i32>,
                #[serde(default)]
                takeover_port: Option<u8>,
            }
            let w: WireLoadReplay = serde_json::from_value(val)?;
            Ok(HandoffAction::LoadReplay {
                path: w.path,
                start_frame: w.start_frame,
                takeover_frame: w.takeover_frame,
                takeover_port: w.takeover_port,
            })
        }
        "load_savestate" => {
            #[derive(Deserialize)]
            struct WireLoadSavestate {
                path: String,
            }
            let w: WireLoadSavestate = serde_json::from_value(val)?;
            Ok(HandoffAction::LoadSavestate { path: w.path })
        }
        "start_match" => {
            #[derive(Deserialize)]
            struct WireStartMatch {
                stage: StageSpec,
                players: Vec<MatchPlayerSpec>,
                rules: MatchRules,
            }
            let w: WireStartMatch = serde_json::from_value(val)?;
            Ok(HandoffAction::StartMatch {
                stage: w.stage,
                players: w.players,
                rules: w.rules,
            })
        }
        "join_room" => {
            #[derive(Deserialize)]
            struct WireJoinRoom {
                room_id: String,
                #[serde(default)]
                role: RoomRole,
                #[serde(default)]
                endpoint: Option<String>,
            }
            let w: WireJoinRoom = serde_json::from_value(val)?;
            Ok(HandoffAction::JoinRoom {
                room_id: w.room_id,
                role: w.role,
                endpoint: w.endpoint,
            })
        }
        "resume" => {
            #[derive(Deserialize)]
            struct WireResume {
                resume_token: ResumeToken,
            }
            let w: WireResume = serde_json::from_value(val)?;
            Ok(HandoffAction::Resume {
                resume_token: w.resume_token,
            })
        }
        "set_online" => {
            #[derive(Deserialize)]
            struct WireSetOnline {
                state: String,
                #[serde(default)]
                queue: Option<String>,
            }
            let w: WireSetOnline = serde_json::from_value(val)?;
            Ok(HandoffAction::SetOnline {
                state: w.state,
                queue: w.queue,
            })
        }
        other => Ok(HandoffAction::Unknown {
            kind: other.to_owned(),
            raw: val,
        }),
    }
}

/// Encodes one MEP-3 [`HandoffMessage`] into a compact UTF-8 NDJSON line
/// (WITHOUT trailing `\n`), enforcing the `16 KiB` MEP-3 line limit and schema invariants.
pub fn encode_line(msg: &HandoffMessage) -> Result<String, Error> {
    let val = match msg {
        HandoffMessage::Hello(h) => {
            if h.protocol_version != PROTOCOL_VERSION {
                return Err(Error::Protocol(format!(
                    "unsupported MEP-3 protocol_version {} (expected {PROTOCOL_VERSION})",
                    h.protocol_version
                )));
            }
            validate_token(&h.token)?;
            if h.client.name.trim().is_empty() {
                return Err(Error::Protocol("MEP-3 hello `client.name` must not be empty".into()));
            }
            let mut map = serde_json::Map::new();
            map.insert("schema".into(), Value::String(SCHEMA.into()));
            map.insert("type".into(), Value::String("hello".into()));
            map.insert("protocol_version".into(), Value::from(h.protocol_version));
            map.insert("token".into(), Value::String(h.token.clone()));
            map.insert("client".into(), serde_json::to_value(&h.client)?);
            map.insert("capabilities".into(), serde_json::to_value(&h.capabilities)?);
            if let Some(pid) = h.pid {
                map.insert("pid".into(), Value::from(pid));
            }
            Value::Object(map)
        }
        HandoffMessage::Command(cmd) => {
            validate_id(&cmd.id)?;
            let action = action_to_value(&cmd.action)?;
            serde_json::json!({
                "schema": SCHEMA,
                "type": "command",
                "id": cmd.id,
                "need": cmd.need,
                "action": action,
            })
        }
        HandoffMessage::Ack(ack) => {
            ack.validate()?;
            let mut map = match serde_json::to_value(ack)? {
                Value::Object(m) => m,
                _ => unreachable!(),
            };
            map.insert("schema".into(), Value::String(SCHEMA.into()));
            map.insert("type".into(), Value::String("ack".into()));
            Value::Object(map)
        }
        HandoffMessage::Event(ev) => {
            ev.validate()?;
            serde_json::json!({
                "schema": SCHEMA,
                "type": "event",
                "event": ev.event,
                "data": ev.data,
            })
        }
    };

    let line = serde_json::to_string(&val)?;
    if line.len() > MAX_LINE_BYTES {
        return Err(Error::LineTooLong { len: line.len() });
    }
    if line.contains('\n') || line.contains('\r') || line.contains('\0') {
        return Err(Error::Protocol(
            "encoded MEP-3 NDJSON line contained raw newline or NUL byte".into(),
        ));
    }
    Ok(line)
}

/// Decodes one MEP-3 NDJSON line (with or without trailing `\r\n` / `\n`),
/// enforcing the `16 KiB` limit, `"schema": "mep.handoff/1"`, `protocol_version == 1`,
/// token syntax, and `ack` consistency while preserving unknown `action.kind`
/// variants so hosts can fail closed on `command.need`.
pub fn decode_line(raw: &str) -> Result<HandoffMessage, Error> {
    let line = raw.strip_suffix('\n').unwrap_or(raw);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.len() > MAX_LINE_BYTES {
        return Err(Error::LineTooLong { len: line.len() });
    }
    if line.contains('\0') {
        return Err(Error::Protocol("MEP-3 line contains embedded NUL byte".into()));
    }
    let val: Value = serde_json::from_str(line)?;
    let Some(obj) = val.as_object() else {
        return Err(Error::Protocol("MEP-3 message must be a JSON object".into()));
    };
    let Some(schema) = obj.get("schema").and_then(Value::as_str) else {
        return Err(Error::Protocol("MEP-3 message missing string `schema`".into()));
    };
    if schema != SCHEMA {
        return Err(Error::Protocol(format!(
            "unsupported MEP-3 schema `{schema}` (expected `{SCHEMA}`)"
        )));
    }
    let Some(msg_type) = obj.get("type").and_then(Value::as_str) else {
        return Err(Error::Protocol("MEP-3 message missing string `type`".into()));
    };

    match msg_type {
        "hello" => {
            let hello: Hello = serde_json::from_value(val)?;
            if hello.protocol_version != PROTOCOL_VERSION {
                return Err(Error::Protocol(format!(
                    "unsupported MEP-3 protocol_version {} (expected {PROTOCOL_VERSION})",
                    hello.protocol_version
                )));
            }
            validate_token(&hello.token)?;
            if hello.client.name.trim().is_empty() {
                return Err(Error::Protocol("MEP-3 hello `client.name` must not be empty".into()));
            }
            Ok(HandoffMessage::Hello(hello))
        }
        "command" => {
            let Some(id) = obj.get("id").and_then(Value::as_str) else {
                return Err(Error::Protocol("MEP-3 command missing string `id`".into()));
            };
            validate_id(id)?;
            let need: Vec<Capability> = match obj.get("need") {
                None => Vec::new(),
                Some(v) => serde_json::from_value(v.clone())?,
            };
            let Some(action_val) = obj.get("action").cloned() else {
                return Err(Error::Protocol("MEP-3 command missing `action` object".into()));
            };
            let action = value_to_action(action_val)?;
            Ok(HandoffMessage::Command(Command {
                id: id.to_owned(),
                need,
                action,
            }))
        }
        "ack" => {
            let ack: Ack = serde_json::from_value(val)?;
            ack.validate()?;
            Ok(HandoffMessage::Ack(ack))
        }
        "event" => {
            let ev: HandoffEvent = serde_json::from_value(val)?;
            ev.validate()?;
            Ok(HandoffMessage::Event(ev))
        }
        other => Err(Error::Protocol(format!("unsupported MEP-3 message type `{other}`"))),
    }
}
