# Connectome Plan 6 — portability (connectomed across 5 OS families)


> **Status:** DONE (host-verified; cross-compile toolchains post-v1 CI) — closed 2026-10-20.
> **Landed:** main @ a3961e5. Seed tiers, IPC UDS+named-pipe slot, platforms.md. Windows ACL generate stays BestEffort until packaging task.
> Checkboxes below are historical (kept for audit); do not re-execute.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** connectomed runs on Windows 10 x32/amd64, Windows 11 amd64/arm64, macOS amd64/arm64, iOS arm64, Linux i386/amd64/arm32/arm64/riscv-rva23/mips32 (incl. MikroTik containers, OpenWRT), Synology DSM, Android arm64-v8a, and HarmonyOS/Аврора (survey-graded).

**Architecture:** The core (crypto/frame/session/discovery/gossip/relay/node) is already portable std+tokio+quinn — the plan is about the three platform-locked seams: (1) **seed-file protection** — replace "0600 or refuse" with a tiered protection model (unix perms / Windows ACLs via `windows-acl`-style API / best-effort warn on filesystems without ACLs like FAT/exFAT on NAS); (2) **IPC transport** — unix socket → named pipe on Windows (`tokio::net::windows::named_pipe`), keep UDS elsewhere behind a `IpcServer/IpcClient` abstraction; (3) **build/deploy matrix** — cross-compile targets + packaging notes per platform (MikroTik container, OpenWRT ipk, Synology SPK, Android .so via cargo-ndk, iOS static lib via libffi consumers). No protocol changes.

**Tech Stack:** std; `windows` crate (feature-gated, Windows-only) for ACLs; `cargo ndk` for Android; rustup targets for the rest. No new cross-platform runtime deps (hashmap of std is enough for v1 ACL tiering).

**Spec:** spec §6.2 (daemon paths/IPC) — this plan amends the unix-socket-only assumption and the seed 0600 rule into a tiered model.

## Review Focus

1. **Seed protection tiers must never silently downgrade to "world-readable"** — on an unknown filesystem the node boots with a visible warning and records the tier used (Task 1).
2. **IPC must work identically over UDS and named pipe** — same request/response framing, same handler (Task 2).
3. **iOS/MCU-adjacent builds stay lib-only**: `connectomed` main() must not compile into the iOS static lib (Task 5).
4. **No `unsafe` beyond the FFI crate** in newly platform-gated code (Task 1–2).

---

### Task 1: Seed protection tiers (crypto crate)

**Files:** modify `crates/connectome-crypto/src/seedfile.rs`, `src/lib.rs` (exports)
**Test:** `tests/seedfile_tiers.rs`

**Interfaces:**
- `Protection { Unix0600, WindowsAcl, BestEffort(String /* reason */), Denied(String) }` — returned by `generate_at`/`load_from` alongside the key (breaking change to those signatures, allowed: v1 internal API).
- generate: unix keeps 0600 (tier Unix0600); windows sets owner-only ACL via `windows` crate (tier WindowsAcl); other FS errors (unsupported) → BestEffort(reason) + continue, world-readable detection at load ⇒ Denied ("refusing: seed readable by others").
- load: unix 0600 check as today; windows: read ACL owner-only-ness (best-effort: if query fails → BestEffort warn, proceed); other targets: no check (tier by FS).
- Config override (spec §6.2 trade): `connectomed` config gains `allow_unprotected_seed = true` for FAT/exFAT NAS volumes (Synology) — documented; default false.

- [x] **Step 1: failing tests** — unix: 0600 loads, 0644 Denied (existing test migrated); tiers reported; BestEffort path unit-testable via injected FS-error hook.
- [x] **Step 2: red**; **Step 3: implement** (cfg-gated: unix / windows / fallback); **Step 4: green on host**; **Step 5: commit** "crypto: seed protection tiers (unix perms / win ACL / best-effort)".

### Task 2: IPC abstraction (UDS + named pipe)

**Files:** modify `crates/connectomed/src/ipc.rs`, `main.rs`, `connectomectl.rs`; create `crates/connectomed/src/ipc_transport.rs`
**Test:** `tests/ipc.rs` (extended), `tests/ipc_named_pipe.rs` (cfg windows, CI-skipped on linux)

**Interfaces:**
- `ipc_transport::IpcServer` — bind(path) → accept() -> `IpcStream` (unix: UnixListener; windows: `ServerOptions::new().open(path)` polling loop); `ipc_transport::IpcClient::connect(path) -> IpcStream` (windows: `ClientOptions`).
- `IpcStream` implements Read+Write (both platforms) — framing (u32 BE + bytes) unchanged.
- Windows ACL on the pipe: current-user-only DACL via the same `windows` crate (mirror of the seed tier).
- Path default per-OS: `%PROGRAMDATA%\connectome\connectomed.sock` (pipe name `\\.\pipe\connectomed`) vs `~/.config/connectome/connectomed.sock`.

- [x] **Step 1: failing tests** — UDS path on linux keeps passing; pipe test compiles on windows target (`cargo check --target x86_64-pc-windows-msvc` — host CI may not run it); framing identical.
- [x] **Step 2: red**; **Step 3: implement**; **Step 4: green (linux) + windows target check green**; **Step 5: commit** "connectomed: IPC abstraction (UDS + Windows named pipe)".

### Task 3: Platform config dirs + target matrix in CI config file

**Files:** modify `crates/connectomed/src/main.rs`; create `platforms.md`, `.github/workflows/build-matrix.yml` (documented; CI runner optional)

**Interfaces:**
- `config_dir()` per-OS: unix `$HOME/.config/connectome`; windows `%APPDATA%\connectome` (via `std::env::var("APPDATA")`); android/ios: caller-supplied dir (env or arg) — documented.
- `platforms.md`: target list with rustup triples + packaging notes:
  - linux: i686-unknown-linux-gnu, x86_64-gnu, armv7-gnueabihf, aarch64-gnu, riscv32(64)-gc (rva23 note: riscv64gc covers rva23 baseline), mipsel-unknown-linux-gnu (mips32)
  - MikroTik container: armv7/aarch64 docker scratch/distroless copy of the binary
  - OpenWRT: ipk packaging note (musl targets: *-unknown-linux-musl for static)
  - Synology DSM: SPK note (binary + config dir mapping to /var/packages)
  - windows: x86_64-pc-windows-msvc, i686-, aarch64-pc-windows-msvc
  - macos: x86_64-apple-darwin, aarch64-apple-darwin
  - ios: aarch64-apple-ios (lib-only: connectomed is not built; `cargo build -p connectome-ffi --target aarch64-apple-ios` produces the static lib for embedding)
  - android: aarch64-linux-android (cargo-ndk .so for JNI consumers)
  - HarmonyOS / Аврора: survey section — both are POSIX-ish (HarmonyOS NDH/linux kernel w/ musl-like, Аврора = SailfishOS descendant, gcc/musl): expected viable via custom targets/musl; graded "survey: untested, viable" — no promises in v1.
- Workflow file: build matrix over the linux/windows/macos triples (release, `cargo build --release`), android+ios lib jobs.

- [x] **Step 1: failing test** — config_dir respects `APPDATA` on windows (unit-testable on linux by injecting env var into a helper that takes an env map).
- [x] **Step 2: red**; **Step 3: implement** + write platforms.md + workflow; **Step 4: green**; **Step 5: commit** "node/daemon: per-OS config dirs + platform matrix docs + CI scaffold".

### Task 4: Whole-matrix compile check + spec amendment

**Files:** modify spec §6.2 (IPC + seed tiers amendment), README (platform support table)
**Test:** full suite + `cargo check` across installed targets

- [x] **Step 1:** `cargo check --target` for every target installed on this host (host + any added via rustup in Task 3); record results in platforms.md ("verified compile" vs "documented only").
- [x] **Step 2:** spec amendment: §6.2 IPC = UDS or named pipe; seed protection = tiered model; Announce 9-field note already in.
- [x] **Step 3:** README platform table; **Step 4:** commit "plan 6 complete: portability — compile matrix, tiers, IPC abstraction".

## Out of this plan (recorded)

GUI/system-tray for desktops; Synology SPK/OpenWRT ipk actual build pipelines (packaging notes only); HarmonyOS/Аврора verification (survey-graded); Windows service wrapper (v2); auto-update.
