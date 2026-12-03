# AGENTS.md

Standalone MIT-licensed Rust crate (`texturesgg/melee-handoff`) implementing
**MEP-3 (Session & Scenario Handoff)**: typed NDJSON framing (`mep.handoff/1`),
constant-time bearer-token authentication, fail-closed `need` capability gating,
non-blocking local-only `HandoffHost` & `HandoffController`, and a C99/C++17 ABI.

## Policy

- License: MIT (`Saavylab LLC`). Keep the crate standalone and client-agnostic
  with zero client-, port-, or catalog-specific keys or dependencies.
- Security: strictly local-only (`0700` dir / `0600` socket & descriptor on
  POSIX; loopback-only TCP `127.0.0.1` / `[::1]`), ephemeral 32-byte CSPRNG hex
  tokens verified in constant time, fail-closed `need` capability checks, and
  receiver-owned trust decisions.
- Changes land via branch + PR or direct commits to `main` after local checks pass.
- `v*` release tags and registry publishing are owner-only.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo clippy --locked --no-default-features --all-targets -- -D warnings
cargo clippy --locked --no-default-features --target wasm32-unknown-unknown -- -D warnings
cargo test --locked
cargo test --locked --all-features
cargo test --locked --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
cargo package --locked
```
