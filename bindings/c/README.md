# melee-handoff C99 ABI

Drop-in C99 / C++17 bindings (`melee_handoff.h`) for hosting **MEP-3 (Session & Scenario Handoff)** from C/C++ ports, emulators, and bridges with zero custom socket, token-auth, or NDJSON boilerplate.

## Build from source

```sh
cargo build --release --locked -p melee-handoff-c
```

Produces `target/release/libmelee_handoff.{a,so,dylib}` (or `melee_handoff.{lib,dll}` on Windows) alongside `include/melee_handoff.h`.
