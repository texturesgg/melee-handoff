# melee-handoff

Clean-room Rust reference implementation of **MEP-3 (Session & Scenario Handoff)** — a small, client-agnostic, strictly **local-only**, **token-authenticated**, and **capability-gated** NDJSON control and scenario handoff protocol for *Super Smash Bros. Melee* ports, emulators, launchers, replay viewers, coaching tools, and tournament runners.

`melee-handoff` complements read-only [`melee-status`](https://crates.io/crates/melee-status) (MEP-2), is MIT-licensed, zero-`unsafe` by default (`#![forbid(unsafe_code)]` on all Rust core modules), and has minimal dependencies (`serde`, `serde_json`, `thiserror`, plus `getrandom` under `transport` for OS CSPRNG ephemeral tokens — zero C dependencies or async runtime).

## Features

- **MEP-3 v1 typed NDJSON schema (`mep.handoff/1`)**: `hello` (with optional `pid`), `command` (`focus`, `quit`, `load_replay` / `replay@frame` + takeover, `load_savestate`, `start_match`, `join_room`, `resume`, `set_online`), structured `ack` (`ok`, `unauthorized`, `unsupported_need`, `busy`, `invalid_argument`, `not_found`, `rejected`, `internal`) with optional opaque `resume_token`s, and private host-to-authenticated-controller `event` notifications with strict `16 KiB` line bounds.
- **Security by default**:
  - Ephemeral 32-byte OS CSPRNG session tokens encoded as 64 lowercase hex characters, verified in constant time (`constant_time_eq`).
  - Strictly local-only transport: `0600` Unix domain sockets inside `0700` per-user directories on POSIX, or loopback-only TCP (`127.0.0.1` / `[::1]`). Non-loopback endpoints are rejected.
  - Fail-closed `need` capability gating: any command requesting an unsupported or unknown capability is automatically rejected with `unsupported_need` without side effects.
  - Receiver-owned trust: hosts validate paths and remote room endpoints under their own policy and always emit a structured `ack`.
- **Both connection topologies (`transport` feature, default on)**:
  - **Host-listening mode:** `HandoffHost::bind` / `bind_in` / `bind_loopback_tcp` publishes a `0600` descriptor file or returns a `MEP3_HANDOFF` string; `HandoffController::connect` / `connect_descriptor` attaches and sends commands.
  - **Launcher-spawned mode (`MEP3_HANDOFF`):** `HandoffControllerListener` binds a loopback endpoint, exports `MEP3_HANDOFF` to the child process, and accepts the authenticated host (`HandoffHost::connect_env`).
- **WASM-friendly core**: `--no-default-features` compiles cleanly to `wasm32-unknown-unknown`.
- **C99 / C++17 ABI (`bindings/c` & `c-api` feature)**: drop-in `melee_handoff.h` (explicit `uint8_t` / `int32_t` flags — zero `bool`, safe under `-Dbool=int`) + static/shared archives, plus `melee_handoff::export_c_api!()` for Rust-bundling hosts.

## Install

```sh
cargo add melee-handoff
```

## Quick example

```rust,no_run
use melee_handoff::{
    Ack, AckCode, Capability, ClientInfo, Command, HandoffAction, HandoffController, HandoffHost,
    parse_handoff_env,
};

let host_info = ClientInfo { name: "example-host".into(), version: "1.0.0".into() };
let caps = vec![Capability::Focus, Capability::LoadReplay, Capability::ReplayTakeover];
let mut host = HandoffHost::bind_loopback_tcp(host_info, caps, None)?;

let target = parse_handoff_env(&host.handoff_env().unwrap())?;
let ctrl_info = ClientInfo { name: "example-launcher".into(), version: "1.0.0".into() };
let mut ctrl = HandoffController::connect(&target, ctrl_info)?;

let cmd = Command {
    id: "cmd-1".into(),
    need: vec![Capability::Focus],
    action: HandoffAction::Focus,
};
// In a real app, host.poll() runs non-blocking on the main loop while the controller runs in another process/thread.
# let _ = (host, ctrl, cmd, Ack::ok("cmd-1", Some("focused"), None), AckCode::Ok);
# Ok::<(), melee_handoff::Error>(())
```

## License

MIT — see [LICENSE](LICENSE).
