use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{
    Ack, AckCode, Capability, ClientInfo, Command, Descriptor, Error, HandoffAction, HandoffEndpoint, HandoffEvent,
    HandoffMessage, HandoffTarget, Hello, MAX_LINE_BYTES, PROTOCOL_VERSION, SCHEMA, TOKEN_BYTES, Transport,
    check_needs, constant_time_eq, decode_line, encode_line, is_loopback_address, parse_handoff_env, validate_action,
    validate_token,
};

/// Maximum concurrent controller connections permitted per [`HandoffHost`].
pub const MAX_CONTROLLERS: usize = 4;
/// Maximum validated commands buffered in [`HandoffHost`] before replying [`AckCode::Busy`].
pub const MAX_PENDING_COMMANDS: usize = 64;

const MAX_PENDING_EVENTS: usize = 1024;
const PER_CLIENT_TX_CAP: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Generates an ephemeral 32-byte OS CSPRNG session token encoded as 64 lowercase hex characters.
pub fn generate_session_token() -> Result<String, Error> {
    let mut bytes = [0u8; TOKEN_BYTES];
    getrandom::fill(&mut bytes).map_err(|e| Error::Entropy(e.to_string()))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(TOKEN_BYTES * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Returns the platform-standard MEP-3 local runtime descriptor directory:
/// - Linux: `$XDG_RUNTIME_DIR/melee-handoff` (fallback: `<temp>/melee-handoff-<user>`)
/// - macOS: `$TMPDIR/melee-handoff`
/// - Windows: `%LOCALAPPDATA%\melee-handoff`
#[must_use]
pub fn registry_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Ok(tmp) = std::env::var("TMPDIR")
            && !tmp.is_empty()
        {
            return PathBuf::from(tmp).join("melee-handoff");
        }
        std::env::temp_dir().join("melee-handoff")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("melee-handoff");
        }
        let suffix = std::env::var("USER").unwrap_or_else(|_| "user".into());
        std::env::temp_dir().join(format!("melee-handoff-{suffix}"))
    }
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.is_empty()
        {
            return PathBuf::from(local).join("melee-handoff");
        }
        std::env::temp_dir().join("melee-handoff")
    }
}

/// Discovers running MEP-3 host descriptors in the default platform [`registry_dir`].
///
/// Invalid, malformed, or non-loopback descriptors are skipped cleanly.
pub fn discover_hosts() -> Result<Vec<Descriptor>, Error> {
    discover_hosts_in(&registry_dir())
}

/// Discovers running MEP-3 host descriptors in a specific directory.
pub fn discover_hosts_in(dir: &Path) -> Result<Vec<Descriptor>, Error> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::io(dir, e)),
    };

    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if bytes.len() > MAX_LINE_BYTES {
            continue;
        }
        let Ok(desc) = serde_json::from_slice::<Descriptor>(&bytes) else {
            continue;
        };
        if desc.validate().is_err() {
            continue;
        }
        found.push(desc);
    }
    found.sort_by_key(|d| (d.started_at_ms, d.pid));
    Ok(found)
}

enum Listener {
    #[cfg(unix)]
    Unix {
        listener: UnixListener,
        path: PathBuf,
    },
    Tcp {
        listener: TcpListener,
        addr: SocketAddr,
    },
}

enum LocalStream {
    #[cfg(unix)]
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl LocalStream {
    fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.set_nonblocking(nonblocking),
            Self::Tcp(s) => s.set_nonblocking(nonblocking),
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.set_read_timeout(timeout),
            Self::Tcp(s) => s.set_read_timeout(timeout),
        }
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.set_write_timeout(timeout),
            Self::Tcp(s) => s.set_write_timeout(timeout),
        }
    }

    fn try_clone(&self) -> std::io::Result<Self> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.try_clone().map(Self::Unix),
            Self::Tcp(s) => s.try_clone().map(Self::Tcp),
        }
    }
}

impl Read for LocalStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for LocalStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

fn connect_endpoint(endpoint: &HandoffEndpoint) -> Result<LocalStream, Error> {
    match endpoint {
        HandoffEndpoint::Unix(path) => {
            #[cfg(unix)]
            {
                let stream = UnixStream::connect(path).map_err(|e| Error::io(path, e))?;
                Ok(LocalStream::Unix(stream))
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(Error::NoSupportedTransport)
            }
        }
        HandoffEndpoint::Tcp(addr) => {
            if !addr.ip().is_loopback() || addr.port() == 0 {
                return Err(Error::NonLoopback(addr.to_string()));
            }
            let stream = TcpStream::connect_timeout(addr, CONNECT_TIMEOUT).map_err(Error::io_plain)?;
            let _ = stream.set_nodelay(true);
            Ok(LocalStream::Tcp(stream))
        }
    }
}

/// A validated, authenticated MEP-3 [`Command`] queued for execution by the host's main loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingCommand {
    /// Connection identifier to pass back to [`HandoffHost::send_ack`].
    pub conn_id: u64,
    /// Authenticated, capability-checked, structurally valid command.
    pub command: Command,
}

struct PeerConn {
    id: u64,
    stream: LocalStream,
    authenticated: bool,
    hello_sent: bool,
    close_after_flush: bool,
    rx: Vec<u8>,
    tx: VecDeque<u8>,
}

impl PeerConn {
    fn new(id: u64, stream: LocalStream) -> Self {
        Self {
            id,
            stream,
            authenticated: false,
            hello_sent: false,
            close_after_flush: false,
            rx: Vec::new(),
            tx: VecDeque::new(),
        }
    }

    fn enqueue_line(&mut self, line: &str) -> bool {
        let needed = line.len() + 1;
        if self.tx.len() + needed > PER_CLIENT_TX_CAP {
            return false;
        }
        self.tx.extend(line.as_bytes());
        self.tx.push_back(b'\n');
        true
    }

    fn flush_tx(&mut self) -> bool {
        while !self.tx.is_empty() {
            let (front, _) = self.tx.as_slices();
            if front.is_empty() {
                self.tx.make_contiguous();
                continue;
            }
            match self.stream.write(front) {
                Ok(0) => return false,
                Ok(n) => {
                    self.tx.drain(..n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        true
    }

    /// Reads available non-blocking bytes and extracts complete lines up to `MAX_LINE_BYTES`.
    /// Returns `(lines, alive)` where `alive == false` on EOF, fatal I/O error, or >16 KiB line.
    fn read_lines(&mut self) -> (Vec<String>, bool) {
        let mut lines = Vec::new();
        let mut buf = [0u8; 4096];
        let max_with_crlf = MAX_LINE_BYTES + 2;

        loop {
            match self.stream.read(&mut buf) {
                Ok(0) => return (lines, false),
                Ok(n) => {
                    self.rx.extend_from_slice(&buf[..n]);
                    loop {
                        if let Some(pos) = self.rx.iter().position(|&b| b == b'\n') {
                            let raw_line: Vec<u8> = self.rx.drain(..=pos).collect();
                            let trimmed_len = raw_line
                                .strip_suffix(b"\n")
                                .unwrap_or(&raw_line)
                                .strip_suffix(b"\r")
                                .unwrap_or(raw_line.strip_suffix(b"\n").unwrap_or(&raw_line))
                                .len();
                            if trimmed_len > MAX_LINE_BYTES {
                                return (lines, false);
                            }
                            match String::from_utf8(raw_line) {
                                Ok(s) => lines.push(s),
                                Err(_) => return (lines, false),
                            }
                        } else {
                            if self.rx.len() > max_with_crlf {
                                return (lines, false);
                            }
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return (lines, false),
            }
        }
        (lines, true)
    }
}

/// Non-blocking, local-only, token-authenticated MEP-3 host endpoint.
///
/// Supports both connection topologies:
/// - **Host-listening mode** ([`HandoffHost::bind`], [`HandoffHost::bind_in`],
///   [`HandoffHost::bind_loopback_tcp`], `bind_unix`): binds a local socket, generates
///   an ephemeral 32-byte hex session token, and waits for authenticated controllers.
///   In this mode, connecting controllers must authenticate via `hello` first so the
///   host never reveals its token to unauthenticated local processes.
/// - **Launcher-spawned outbound mode** ([`HandoffHost::connect_env`],
///   [`HandoffHost::connect_target`]): connects outbound to a local `MEP3_HANDOFF`
///   controller endpoint, sends `hello`, and verifies the controller's `hello` token
///   in constant time before queuing commands.
pub struct HandoffHost {
    client: ClientInfo,
    capabilities: Vec<Capability>,
    token: String,
    listener: Option<Listener>,
    descriptor: Option<Descriptor>,
    descriptor_path: Option<PathBuf>,
    handoff_env: Option<String>,
    next_conn_id: u64,
    peers: Vec<PeerConn>,
    pending: VecDeque<PendingCommand>,
}

impl HandoffHost {
    /// Starts a listening MEP-3 host in the default platform [`registry_dir`].
    pub fn bind(client: ClientInfo, capabilities: Vec<Capability>) -> Result<Self, Error> {
        Self::bind_in(&registry_dir(), client, capabilities)
    }

    /// Starts a listening MEP-3 host in a custom directory (Unix `0600` socket on POSIX,
    /// loopback TCP `127.0.0.1:0` on Windows) and writes a `0600` descriptor file.
    pub fn bind_in(dir: &Path, client: ClientInfo, capabilities: Vec<Capability>) -> Result<Self, Error> {
        ensure_private_dir(dir)?;
        let token = generate_session_token()?;
        let pid = std::process::id();
        let started_at_ms = now_unix_ms();

        #[cfg(unix)]
        let (listener, transport, handoff_env) = {
            let sock_path = dir.join(format!("{pid}.sock"));
            let _ = fs::remove_file(&sock_path);
            let ul = UnixListener::bind(&sock_path).map_err(|e| Error::io(&sock_path, e))?;
            ul.set_nonblocking(true).map_err(|e| Error::io(&sock_path, e))?;
            fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).map_err(|e| Error::io(&sock_path, e))?;
            let path_str = sock_path.to_string_lossy().into_owned();
            let env = HandoffTarget {
                endpoint: HandoffEndpoint::Unix(path_str.clone()),
                token: token.clone(),
            }
            .to_env_string();
            let transport = Transport {
                unix: Some(path_str),
                tcp: None,
            };
            (
                Listener::Unix {
                    listener: ul,
                    path: sock_path,
                },
                transport,
                env,
            )
        };

        #[cfg(not(unix))]
        let (listener, transport, handoff_env) = Self::bind_tcp_parts(&token)?;

        Self::finish_bind(
            Some(dir),
            pid,
            started_at_ms,
            client,
            capabilities,
            token,
            listener,
            transport,
            handoff_env,
        )
    }

    /// Starts a listening MEP-3 host explicitly using loopback TCP (`127.0.0.1:0`)
    /// and writes a `0600` descriptor file in `dir`.
    pub fn bind_tcp_in(dir: &Path, client: ClientInfo, capabilities: Vec<Capability>) -> Result<Self, Error> {
        ensure_private_dir(dir)?;
        let token = generate_session_token()?;
        let pid = std::process::id();
        let started_at_ms = now_unix_ms();
        let (listener, transport, handoff_env) = Self::bind_tcp_parts(&token)?;
        Self::finish_bind(
            Some(dir),
            pid,
            started_at_ms,
            client,
            capabilities,
            token,
            listener,
            transport,
            handoff_env,
        )
    }

    /// Starts an ephemeral loopback-only TCP (`127.0.0.1:0`) MEP-3 host without
    /// writing a registry descriptor file. If `token` is `None`, generates a fresh
    /// 32-byte OS CSPRNG hex token.
    pub fn bind_loopback_tcp(
        client: ClientInfo,
        capabilities: Vec<Capability>,
        token: Option<String>,
    ) -> Result<Self, Error> {
        let token = match token {
            Some(t) => {
                validate_token(&t)?;
                t
            }
            None => generate_session_token()?,
        };
        let (listener, transport, handoff_env) = Self::bind_tcp_parts(&token)?;
        Self::finish_bind(
            None,
            std::process::id(),
            now_unix_ms(),
            client,
            capabilities,
            token,
            listener,
            transport,
            handoff_env,
        )
    }

    /// Starts an ephemeral `0600` Unix domain socket MEP-3 host at `path` without
    /// writing a registry descriptor file.
    #[cfg(unix)]
    pub fn bind_unix(
        path: &Path,
        client: ClientInfo,
        capabilities: Vec<Capability>,
        token: Option<String>,
    ) -> Result<Self, Error> {
        let token = match token {
            Some(t) => {
                validate_token(&t)?;
                t
            }
            None => generate_session_token()?,
        };
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let _ = fs::remove_file(path);
        let ul = UnixListener::bind(path).map_err(|e| Error::io(path, e))?;
        ul.set_nonblocking(true).map_err(|e| Error::io(path, e))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| Error::io(path, e))?;
        let path_str = path.to_string_lossy().into_owned();
        let handoff_env = HandoffTarget {
            endpoint: HandoffEndpoint::Unix(path_str.clone()),
            token: token.clone(),
        }
        .to_env_string();
        let transport = Transport {
            unix: Some(path_str),
            tcp: None,
        };
        Self::finish_bind(
            None,
            std::process::id(),
            now_unix_ms(),
            client,
            capabilities,
            token,
            Listener::Unix {
                listener: ul,
                path: path.to_path_buf(),
            },
            transport,
            handoff_env,
        )
    }

    /// Connects outbound to a launcher-provided `MEP3_HANDOFF` environment string,
    /// sending the host `hello` immediately and verifying the controller's `hello`
    /// non-blocking during [`HandoffHost::poll`].
    pub fn connect_env(env_value: &str, client: ClientInfo, capabilities: Vec<Capability>) -> Result<Self, Error> {
        let target = parse_handoff_env(env_value)?;
        Self::connect_target(&target, client, capabilities)
    }

    /// Connects outbound to a validated local [`HandoffTarget`].
    pub fn connect_target(
        target: &HandoffTarget,
        client: ClientInfo,
        capabilities: Vec<Capability>,
    ) -> Result<Self, Error> {
        validate_token(&target.token)?;
        if client.name.trim().is_empty() {
            return Err(Error::Protocol("host `client.name` must not be empty".into()));
        }
        let stream = connect_endpoint(&target.endpoint)?;
        stream.set_nonblocking(true).map_err(Error::io_plain)?;

        let hello_line = encode_line(&HandoffMessage::Hello(Hello {
            protocol_version: PROTOCOL_VERSION,
            token: target.token.clone(),
            client: client.clone(),
            capabilities: capabilities.clone(),
            pid: Some(std::process::id()),
        }))?;

        let mut peer = PeerConn::new(1, stream);
        peer.hello_sent = true;
        peer.enqueue_line(&hello_line);
        let _ = peer.flush_tx();

        Ok(Self {
            client,
            capabilities,
            token: target.token.clone(),
            listener: None,
            descriptor: None,
            descriptor_path: None,
            handoff_env: None,
            next_conn_id: 2,
            peers: vec![peer],
            pending: VecDeque::new(),
        })
    }

    fn bind_tcp_parts(token: &str) -> Result<(Listener, Transport, String), Error> {
        let tl = TcpListener::bind("127.0.0.1:0").map_err(Error::io_plain)?;
        tl.set_nonblocking(true).map_err(Error::io_plain)?;
        let addr = tl.local_addr().map_err(Error::io_plain)?;
        let handoff_env = HandoffTarget {
            endpoint: HandoffEndpoint::Tcp(addr),
            token: token.to_owned(),
        }
        .to_env_string();
        let transport = Transport {
            unix: None,
            tcp: Some(addr.to_string()),
        };
        Ok((Listener::Tcp { listener: tl, addr }, transport, handoff_env))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_bind(
        dir: Option<&Path>,
        pid: u32,
        started_at_ms: u64,
        client: ClientInfo,
        capabilities: Vec<Capability>,
        token: String,
        listener: Listener,
        transport: Transport,
        handoff_env: String,
    ) -> Result<Self, Error> {
        if client.name.trim().is_empty() {
            return Err(Error::Protocol("host `client.name` must not be empty".into()));
        }
        let descriptor = Descriptor {
            schema: SCHEMA.into(),
            protocol_version: PROTOCOL_VERSION,
            pid,
            started_at_ms,
            client: client.clone(),
            capabilities: capabilities.clone(),
            transport,
            token: token.clone(),
        };
        descriptor.validate()?;

        let (published_desc, descriptor_path) = if let Some(dir) = dir {
            let descriptor_path = dir.join(format!("{pid}.json"));
            let tmp_path = dir.join(format!("{pid}.json.tmp"));
            let mut json = serde_json::to_string_pretty(&descriptor)?;
            json.push('\n');
            fs::write(&tmp_path, json.as_bytes()).map_err(|e| Error::io(&tmp_path, e))?;
            #[cfg(unix)]
            {
                fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| Error::io(&tmp_path, e))?;
            }
            fs::rename(&tmp_path, &descriptor_path).map_err(|e| Error::io(&descriptor_path, e))?;
            (Some(descriptor), Some(descriptor_path))
        } else {
            (None, None)
        };

        Ok(Self {
            client,
            capabilities,
            token,
            listener: Some(listener),
            descriptor: published_desc,
            descriptor_path,
            handoff_env: Some(handoff_env),
            next_conn_id: 1,
            peers: Vec::new(),
            pending: VecDeque::new(),
        })
    }

    /// Returns the ephemeral session bearer token for this host.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Returns the published `0600` descriptor if bound with a registry directory.
    #[must_use]
    pub fn descriptor(&self) -> Option<&Descriptor> {
        self.descriptor.as_ref()
    }

    /// Returns the `MEP3_HANDOFF` connection string for a listening host.
    #[must_use]
    pub fn handoff_env(&self) -> Option<&str> {
        self.handoff_env.as_deref()
    }

    /// Returns the bound loopback TCP socket address if listening on TCP.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        match &self.listener {
            Some(Listener::Tcp { addr, .. }) => Some(*addr),
            _ => None,
        }
    }

    /// Returns the number of currently authenticated controllers.
    #[must_use]
    pub fn controller_count(&self) -> usize {
        self.peers.iter().filter(|p| p.authenticated).count()
    }

    /// Performs one non-blocking poll cycle:
    /// 1. Accepts any pending local controller connections (up to [`MAX_CONTROLLERS`]).
    /// 2. Reads bounded (`<= 16 KiB`) NDJSON frames from each peer.
    /// 3. Enforces constant-time bearer token authentication on `hello` and rejects
    ///    unauthenticated commands with [`AckCode::Unauthorized`].
    /// 4. Enforces fail-closed `need` capability checks ([`AckCode::UnsupportedNeed`])
    ///    and structural validation ([`AckCode::InvalidArgument`]) automatically.
    /// 5. Enqueues validated commands up to [`MAX_PENDING_COMMANDS`] (else replies
    ///    [`AckCode::Busy`]) and flushes outbound buffers without blocking.
    pub fn poll(&mut self) {
        self.accept_pending();

        let host_hello_line = encode_line(&HandoffMessage::Hello(Hello {
            protocol_version: PROTOCOL_VERSION,
            token: self.token.clone(),
            client: self.client.clone(),
            capabilities: self.capabilities.clone(),
            pid: Some(std::process::id()),
        }))
        .ok();

        let mut i = 0;
        while i < self.peers.len() {
            let (lines, mut alive) = self.peers[i].read_lines();

            for raw_line in lines {
                if self.peers[i].close_after_flush {
                    break;
                }
                match decode_line(&raw_line) {
                    Ok(HandoffMessage::Hello(hello)) => {
                        if constant_time_eq(hello.token.as_bytes(), self.token.as_bytes()) {
                            self.peers[i].authenticated = true;
                            if !self.peers[i].hello_sent
                                && let Some(ref line) = host_hello_line
                            {
                                self.peers[i].hello_sent = true;
                                let _ = self.peers[i].enqueue_line(line);
                            }
                        } else {
                            let ack = Ack::err("hello", AckCode::Unauthorized, Some("invalid session token"));
                            if let Ok(line) = encode_line(&HandoffMessage::Ack(ack)) {
                                let _ = self.peers[i].enqueue_line(&line);
                            }
                            self.peers[i].close_after_flush = true;
                        }
                    }
                    Ok(HandoffMessage::Command(cmd)) => {
                        if !self.peers[i].authenticated {
                            let ack = Ack::err(cmd.id, AckCode::Unauthorized, Some("authentication required"));
                            if let Ok(line) = encode_line(&HandoffMessage::Ack(ack)) {
                                let _ = self.peers[i].enqueue_line(&line);
                            }
                            self.peers[i].close_after_flush = true;
                            continue;
                        }
                        if let Err(missing) = check_needs(&cmd.need, &self.capabilities) {
                            let names: Vec<&str> = missing.iter().map(Capability::as_str).collect();
                            let ack = Ack::err(
                                cmd.id,
                                AckCode::UnsupportedNeed,
                                Some(format!("unsupported capabilities: {}", names.join(", "))),
                            );
                            if let Ok(line) = encode_line(&HandoffMessage::Ack(ack)) {
                                let _ = self.peers[i].enqueue_line(&line);
                            }
                            continue;
                        }
                        if let HandoffAction::Unknown { kind, .. } = &cmd.action {
                            let has_custom_need = cmd.need.iter().any(|cap| matches!(cap, Capability::Other(_)));
                            if !has_custom_need {
                                let ack = Ack::err(
                                    cmd.id,
                                    AckCode::UnsupportedNeed,
                                    Some(format!("unsupported action kind: {kind}")),
                                );
                                if let Ok(line) = encode_line(&HandoffMessage::Ack(ack)) {
                                    let _ = self.peers[i].enqueue_line(&line);
                                }
                                continue;
                            }
                        } else if let Err(reason) = validate_action(&cmd.action) {
                            let ack = Ack::err(cmd.id, AckCode::InvalidArgument, Some(reason));
                            if let Ok(line) = encode_line(&HandoffMessage::Ack(ack)) {
                                let _ = self.peers[i].enqueue_line(&line);
                            }
                            continue;
                        }
                        if self.pending.len() >= MAX_PENDING_COMMANDS {
                            let ack = Ack::err(cmd.id, AckCode::Busy, Some("host command queue full"));
                            if let Ok(line) = encode_line(&HandoffMessage::Ack(ack)) {
                                let _ = self.peers[i].enqueue_line(&line);
                            }
                            continue;
                        }
                        let conn_id = self.peers[i].id;
                        self.pending.push_back(PendingCommand { conn_id, command: cmd });
                    }
                    Ok(HandoffMessage::Ack(_) | HandoffMessage::Event(_)) => {
                        // Controllers should not send host-to-controller acks or events;
                        // ignore if authenticated, disconnect if not.
                        if !self.peers[i].authenticated {
                            self.peers[i].close_after_flush = true;
                        }
                    }
                    Err(e) => {
                        let code = if self.peers[i].authenticated {
                            AckCode::InvalidArgument
                        } else {
                            AckCode::Unauthorized
                        };
                        let ack = Ack::err("protocol", code, Some(e.to_string()));
                        if let Ok(line) = encode_line(&HandoffMessage::Ack(ack)) {
                            let _ = self.peers[i].enqueue_line(&line);
                        }
                        if !self.peers[i].authenticated {
                            self.peers[i].close_after_flush = true;
                        }
                    }
                }
            }

            if alive {
                alive = self.peers[i].flush_tx();
            }
            if !alive || (self.peers[i].close_after_flush && self.peers[i].tx.is_empty()) {
                self.peers.swap_remove(i);
            } else {
                i += 1;
            }
        }
    }

    /// Dequeues the next authenticated, validated [`PendingCommand`] for host execution.
    pub fn next_command(&mut self) -> Option<PendingCommand> {
        self.pending.pop_front()
    }

    /// Sends a structured [`Ack`] reply to the controller identified by `conn_id`
    /// and attempts an immediate non-blocking flush.
    pub fn send_ack(&mut self, conn_id: u64, ack: Ack) -> Result<(), Error> {
        let line = encode_line(&HandoffMessage::Ack(ack))?;
        if let Some(peer) = self.peers.iter_mut().find(|p| p.id == conn_id) {
            let _ = peer.enqueue_line(&line);
            let _ = peer.flush_tx();
        }
        Ok(())
    }

    /// Broadcasts a private MEP-3 [`HandoffEvent`] notification to all currently
    /// authenticated controllers without blocking and returns the number of
    /// controllers to which the event was written/queued.
    ///
    /// Returns `0` if `event` fails validation or encoding, or if no authenticated
    /// controllers are connected. Disconnected peers are cleaned up cleanly.
    pub fn emit_event(&mut self, event: &HandoffEvent) -> usize {
        let Ok(line) = encode_line(&HandoffMessage::Event(event.clone())) else {
            return 0;
        };
        let mut sent = 0;
        let mut i = 0;
        while i < self.peers.len() {
            if self.peers[i].authenticated && !self.peers[i].close_after_flush && self.peers[i].enqueue_line(&line) {
                if self.peers[i].flush_tx() {
                    sent += 1;
                } else {
                    self.peers.swap_remove(i);
                    continue;
                }
            }
            i += 1;
        }
        sent
    }

    fn accept_pending(&mut self) {
        let Some(listener) = &self.listener else {
            return;
        };
        loop {
            let accepted = match listener {
                #[cfg(unix)]
                Listener::Unix { listener, .. } => match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(true);
                        Some(LocalStream::Unix(stream))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
                    Err(_) => None,
                },
                Listener::Tcp { listener, .. } => match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(true);
                        let _ = stream.set_nodelay(true);
                        Some(LocalStream::Tcp(stream))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
                    Err(_) => None,
                },
            };

            let Some(stream) = accepted else {
                break;
            };
            if self.peers.len() >= MAX_CONTROLLERS {
                drop(stream);
                continue;
            }
            let conn_id = self.next_conn_id;
            self.next_conn_id = self.next_conn_id.wrapping_add(1);
            self.peers.push(PeerConn::new(conn_id, stream));
        }
    }
}

impl Drop for HandoffHost {
    fn drop(&mut self) {
        if let Some(path) = &self.descriptor_path {
            let _ = fs::remove_file(path);
        }
        #[cfg(unix)]
        if let Some(Listener::Unix { path, .. }) = &self.listener {
            let _ = fs::remove_file(path);
        }
    }
}

/// Blocking MEP-3 controller client (for launchers, replay viewers, coaching tools,
/// and tournament runners).
pub struct HandoffController {
    reader: BufReader<LocalStream>,
    writer: LocalStream,
    peer_hello: Hello,
    pending_events: VecDeque<HandoffEvent>,
}

/// Owned `Send` read half returned by [`HandoffController::split`].
pub struct HandoffControllerReader {
    reader: BufReader<LocalStream>,
    peer_hello: Hello,
    pending_events: VecDeque<HandoffEvent>,
}

/// Owned `Send` write half returned by [`HandoffController::split`].
pub struct HandoffControllerWriter {
    writer: LocalStream,
    peer_hello: Hello,
}

impl HandoffControllerReader {
    /// Returns the authenticated host's [`Hello`] metadata and advertised capabilities.
    #[must_use]
    pub fn peer_hello(&self) -> &Hello {
        &self.peer_hello
    }

    /// Returns `true` if the connected host advertised `cap` in its `hello.capabilities`.
    #[must_use]
    pub fn supports(&self, cap: &Capability) -> bool {
        self.peer_hello.capabilities.contains(cap)
    }

    /// Sets an optional read timeout for subsequent [`HandoffControllerReader::next_message`] calls.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), Error> {
        self.reader.get_ref().set_read_timeout(timeout).map_err(Error::io_plain)
    }

    /// Drains any [`HandoffEvent`] frames buffered before [`HandoffController::split`].
    pub fn drain_events(&mut self) -> Vec<HandoffEvent> {
        self.pending_events.drain(..).collect()
    }

    /// Reads the next MEP-3 message (`Ack` or `Event`) from the host, returning
    /// `Ok(None)` on clean EOF.
    ///
    /// Any [`HandoffEvent`] buffered prior to [`HandoffController::split`] is
    /// yielded first in arrival order.
    pub fn next_message(&mut self) -> Result<Option<HandoffMessage>, Error> {
        if let Some(ev) = self.pending_events.pop_front() {
            return Ok(Some(HandoffMessage::Event(ev)));
        }
        let Some(raw) = read_bounded_line(&mut self.reader)? else {
            return Ok(None);
        };
        decode_line(&raw).map(Some)
    }
}

impl HandoffControllerWriter {
    /// Returns the authenticated host's [`Hello`] metadata and advertised capabilities.
    #[must_use]
    pub fn peer_hello(&self) -> &Hello {
        &self.peer_hello
    }

    /// Returns `true` if the connected host advertised `cap` in its `hello.capabilities`.
    #[must_use]
    pub fn supports(&self, cap: &Capability) -> bool {
        self.peer_hello.capabilities.contains(cap)
    }

    /// Sets an optional write timeout for subsequent [`HandoffControllerWriter::send_command_async`] calls.
    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> Result<(), Error> {
        self.writer.set_write_timeout(timeout).map_err(Error::io_plain)
    }

    /// Writes one MEP-3 [`Command`] to the host without waiting for its [`Ack`].
    ///
    /// Pair with [`HandoffControllerReader::next_message`] on a dedicated reader thread.
    pub fn send_command_async(&mut self, cmd: &Command) -> Result<(), Error> {
        let line = encode_line(&HandoffMessage::Command(cmd.clone()))?;
        write_ndjson_line(&mut self.writer, &line)
    }
}

impl HandoffController {
    /// Connects to a discovered MEP-3 host [`Descriptor`], sends controller `hello`,
    /// and verifies the host's `hello` token in constant time.
    pub fn connect_descriptor(descriptor: &Descriptor, client: ClientInfo) -> Result<Self, Error> {
        descriptor.validate()?;
        #[cfg(unix)]
        if let Some(path) = &descriptor.transport.unix {
            let target = HandoffTarget {
                endpoint: HandoffEndpoint::Unix(path.clone()),
                token: descriptor.token.clone(),
            };
            return Self::connect(&target, client);
        }
        if let Some(addr) = &descriptor.transport.tcp {
            if !is_loopback_address(addr) {
                return Err(Error::NonLoopback(addr.clone()));
            }
            let sa: SocketAddr = addr
                .parse()
                .map_err(|e| Error::Protocol(format!("invalid descriptor tcp address `{addr}`: {e}")))?;
            let target = HandoffTarget {
                endpoint: HandoffEndpoint::Tcp(sa),
                token: descriptor.token.clone(),
            };
            return Self::connect(&target, client);
        }
        Err(Error::NoSupportedTransport)
    }

    /// Connects to a validated local [`HandoffTarget`], sends controller `hello`,
    /// and verifies the host's `hello` token in constant time.
    pub fn connect(target: &HandoffTarget, client: ClientInfo) -> Result<Self, Error> {
        Self::connect_with_timeout(target, client, Some(CONNECT_TIMEOUT))
    }

    /// Connects to a validated local [`HandoffTarget`] with a custom handshake timeout.
    pub fn connect_with_timeout(
        target: &HandoffTarget,
        client: ClientInfo,
        timeout: Option<Duration>,
    ) -> Result<Self, Error> {
        validate_token(&target.token)?;
        let stream = connect_endpoint(&target.endpoint)?;
        stream.set_read_timeout(timeout).map_err(Error::io_plain)?;
        stream.set_write_timeout(timeout).map_err(Error::io_plain)?;
        let mut writer = stream.try_clone().map_err(Error::io_plain)?;
        let mut reader = BufReader::new(stream);

        let hello_line = encode_line(&HandoffMessage::Hello(Hello {
            protocol_version: PROTOCOL_VERSION,
            token: target.token.clone(),
            client,
            capabilities: Vec::new(),
            pid: Some(std::process::id()),
        }))?;
        write_ndjson_line(&mut writer, &hello_line)?;

        let Some(raw) = read_bounded_line(&mut reader)? else {
            return Err(Error::Unauthorized);
        };
        match decode_line(&raw)? {
            HandoffMessage::Hello(peer_hello) => {
                if !constant_time_eq(peer_hello.token.as_bytes(), target.token.as_bytes()) {
                    return Err(Error::Unauthorized);
                }
                Ok(Self {
                    reader,
                    writer,
                    peer_hello,
                    pending_events: VecDeque::new(),
                })
            }
            HandoffMessage::Ack(ack) if ack.code == AckCode::Unauthorized => Err(Error::Unauthorized),
            other => Err(Error::Protocol(format!(
                "expected MEP-3 hello from host, got {other:?}"
            ))),
        }
    }

    /// Returns the authenticated host's [`Hello`] metadata and advertised capabilities.
    #[must_use]
    pub fn peer_hello(&self) -> &Hello {
        &self.peer_hello
    }

    /// Returns `true` if the connected host advertised `cap` in its `hello.capabilities`.
    #[must_use]
    pub fn supports(&self, cap: &Capability) -> bool {
        self.peer_hello.capabilities.contains(cap)
    }

    /// Sets an optional read timeout for subsequent [`HandoffController::send_command`]
    /// and [`HandoffController::next_message`] calls.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), Error> {
        self.reader.get_ref().set_read_timeout(timeout).map_err(Error::io_plain)
    }

    /// Writes one MEP-3 [`Command`] without waiting for its [`Ack`].
    pub fn write_command(&mut self, command: &Command) -> Result<(), Error> {
        let line = encode_line(&HandoffMessage::Command(command.clone()))?;
        write_ndjson_line(&mut self.writer, &line)
    }

    /// Reads the next MEP-3 message (`Ack` or `Event`) from the host, returning
    /// `Ok(None)` on clean EOF.
    ///
    /// Any [`HandoffEvent`] frames buffered during earlier [`HandoffController::send_command`]
    /// calls are yielded first in arrival order.
    pub fn next_message(&mut self) -> Result<Option<HandoffMessage>, Error> {
        if let Some(ev) = self.pending_events.pop_front() {
            return Ok(Some(HandoffMessage::Event(ev)));
        }
        let Some(raw) = read_bounded_line(&mut self.reader)? else {
            return Ok(None);
        };
        decode_line(&raw).map(Some)
    }

    /// Drains any [`HandoffEvent`] frames that arrived interleaved during earlier
    /// [`HandoffController::send_command`] calls, in arrival order.
    pub fn drain_events(&mut self) -> Vec<HandoffEvent> {
        self.pending_events.drain(..).collect()
    }

    /// Sends one MEP-3 [`Command`] and waits for its corresponding [`Ack`].
    ///
    /// Any asynchronous [`HandoffEvent`] frames arriving before the [`Ack`] are
    /// buffered in order and can be retrieved with [`HandoffController::drain_events`]
    /// or [`HandoffController::next_message`].
    pub fn send_command(&mut self, command: &Command) -> Result<Ack, Error> {
        self.write_command(command)?;
        loop {
            let Some(raw) = read_bounded_line(&mut self.reader)? else {
                return Err(Error::Io {
                    path: None,
                    source: std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "host closed handoff stream"),
                });
            };
            match decode_line(&raw)? {
                HandoffMessage::Ack(ack) => return Ok(ack),
                HandoffMessage::Event(ev) => {
                    if self.pending_events.len() >= MAX_PENDING_EVENTS {
                        self.pending_events.pop_front();
                    }
                    self.pending_events.push_back(ev);
                }
                other => {
                    return Err(Error::Protocol(format!(
                        "expected MEP-3 ack for command `{}`, got {other:?}",
                        command.id
                    )));
                }
            }
        }
    }

    /// Splits this controller into independent `Send` reader and writer halves so a
    /// background thread can read `Ack` and `Event` frames while another thread
    /// dispatches commands.
    #[must_use]
    pub fn split(self) -> (HandoffControllerReader, HandoffControllerWriter) {
        let writer = HandoffControllerWriter {
            writer: self.writer,
            peer_hello: self.peer_hello.clone(),
        };
        let reader = HandoffControllerReader {
            reader: self.reader,
            peer_hello: self.peer_hello,
            pending_events: self.pending_events,
        };
        (reader, writer)
    }
}

/// Controller-side local listener for launcher-spawned hosts (`MEP3_HANDOFF` flow).
///
/// The launcher binds this listener, sets `MEP3_HANDOFF` in the child host's
/// environment using [`HandoffControllerListener::handoff_env`], spawns the host,
/// and calls [`HandoffControllerListener::accept`] to obtain an authenticated
/// [`HandoffController`].
pub struct HandoffControllerListener {
    listener: Listener,
    token: String,
    handoff_env: String,
}

impl HandoffControllerListener {
    /// Binds a loopback-only TCP (`127.0.0.1:0`) controller listener with a fresh
    /// 32-byte OS CSPRNG hex token.
    pub fn bind_loopback_tcp() -> Result<Self, Error> {
        let token = generate_session_token()?;
        let tl = TcpListener::bind("127.0.0.1:0").map_err(Error::io_plain)?;
        let addr = tl.local_addr().map_err(Error::io_plain)?;
        let handoff_env = HandoffTarget {
            endpoint: HandoffEndpoint::Tcp(addr),
            token: token.clone(),
        }
        .to_env_string();
        Ok(Self {
            listener: Listener::Tcp { listener: tl, addr },
            token,
            handoff_env,
        })
    }

    /// Binds a `0600` POSIX Unix domain socket controller listener with a fresh
    /// 32-byte OS CSPRNG hex token.
    #[cfg(unix)]
    pub fn bind_unix(path: &Path) -> Result<Self, Error> {
        let token = generate_session_token()?;
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let _ = fs::remove_file(path);
        let ul = UnixListener::bind(path).map_err(|e| Error::io(path, e))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| Error::io(path, e))?;
        let path_str = path.to_string_lossy().into_owned();
        let handoff_env = HandoffTarget {
            endpoint: HandoffEndpoint::Unix(path_str),
            token: token.clone(),
        }
        .to_env_string();
        Ok(Self {
            listener: Listener::Unix {
                listener: ul,
                path: path.to_path_buf(),
            },
            token,
            handoff_env,
        })
    }

    /// Returns the `MEP3_HANDOFF` environment value to pass to the spawned host process.
    #[must_use]
    pub fn handoff_env(&self) -> &str {
        &self.handoff_env
    }

    /// Returns the ephemeral session bearer token.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Configures whether [`HandoffControllerListener::accept`] blocks or returns
    /// [`std::io::ErrorKind::WouldBlock`] immediately when no host is pending.
    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), Error> {
        match &self.listener {
            #[cfg(unix)]
            Listener::Unix { listener, .. } => listener.set_nonblocking(nonblocking).map_err(Error::io_plain),
            Listener::Tcp { listener, .. } => listener.set_nonblocking(nonblocking).map_err(Error::io_plain),
        }
    }

    /// Returns the bound loopback TCP socket address if listening on TCP.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        match &self.listener {
            Listener::Tcp { addr, .. } => Some(*addr),
            #[cfg(unix)]
            Listener::Unix { .. } => None,
        }
    }

    /// Accepts one connecting host, verifies its `hello` token in constant time,
    /// sends the controller's `hello`, and returns an authenticated [`HandoffController`].
    pub fn accept(&self, client: ClientInfo, io_timeout: Option<Duration>) -> Result<HandoffController, Error> {
        let stream = match &self.listener {
            #[cfg(unix)]
            Listener::Unix { listener, .. } => {
                let (s, _) = listener.accept().map_err(Error::io_plain)?;
                LocalStream::Unix(s)
            }
            Listener::Tcp { listener, .. } => {
                let (s, _) = listener.accept().map_err(Error::io_plain)?;
                let _ = s.set_nodelay(true);
                LocalStream::Tcp(s)
            }
        };
        // Reset accepted stream to blocking mode so `io_timeout` works consistently
        // on platforms (such as macOS) where accepted sockets inherit O_NONBLOCK.
        stream.set_nonblocking(false).map_err(Error::io_plain)?;
        stream.set_read_timeout(io_timeout).map_err(Error::io_plain)?;
        stream.set_write_timeout(io_timeout).map_err(Error::io_plain)?;
        let mut writer = stream.try_clone().map_err(Error::io_plain)?;
        let mut reader = BufReader::new(stream);

        let Some(raw) = read_bounded_line(&mut reader)? else {
            return Err(Error::Unauthorized);
        };
        let peer_hello = match decode_line(&raw)? {
            HandoffMessage::Hello(h) => h,
            other => {
                return Err(Error::Protocol(format!(
                    "expected MEP-3 hello from connecting host, got {other:?}"
                )));
            }
        };
        if !constant_time_eq(peer_hello.token.as_bytes(), self.token.as_bytes()) {
            return Err(Error::Unauthorized);
        }

        let ctrl_hello = encode_line(&HandoffMessage::Hello(Hello {
            protocol_version: PROTOCOL_VERSION,
            token: self.token.clone(),
            client,
            capabilities: Vec::new(),
            pid: Some(std::process::id()),
        }))?;
        write_ndjson_line(&mut writer, &ctrl_hello)?;

        Ok(HandoffController {
            reader,
            writer,
            peer_hello,
            pending_events: VecDeque::new(),
        })
    }
}

impl Drop for HandoffControllerListener {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Listener::Unix { path, .. } = &self.listener {
            let _ = fs::remove_file(path);
        }
    }
}

fn write_ndjson_line(writer: &mut LocalStream, line: &str) -> Result<(), Error> {
    writer.write_all(line.as_bytes()).map_err(Error::io_plain)?;
    writer.write_all(b"\n").map_err(Error::io_plain)?;
    writer.flush().map_err(Error::io_plain)
}

fn read_bounded_line(reader: &mut BufReader<LocalStream>) -> Result<Option<String>, Error> {
    let mut buf = Vec::new();
    let max_with_crlf = MAX_LINE_BYTES + 2;
    loop {
        let available = reader.fill_buf().map_err(Error::io_plain)?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + pos > max_with_crlf {
                reader.consume(take);
                return Err(Error::LineTooLong { len: buf.len() + pos });
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(take);
            break;
        }
        let n = available.len();
        if buf.len() + n > max_with_crlf {
            return Err(Error::LineTooLong { len: buf.len() + n });
        }
        buf.extend_from_slice(available);
        reader.consume(n);
    }

    while buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.len() > MAX_LINE_BYTES {
        return Err(Error::LineTooLong { len: buf.len() });
    }
    let line = String::from_utf8(buf).map_err(|e| Error::Protocol(format!("invalid UTF-8: {e}")))?;
    Ok(Some(line))
}

fn ensure_private_dir(dir: &Path) -> Result<(), Error> {
    fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| Error::io(dir, e))?;
    }
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
