# Platform support matrix (plan 6)

Status legend: **verified** = compiles on this machine's toolchain; **documented** = target triple + packaging notes, compile unverified here; **survey** = viable in principle, untested, no v1 promise.

## Desktop / server

| Platform | Target triple | Status | Packaging |
|---|---|---|---|
| Linux i386 | `i686-unknown-linux-gnu` | documented | dpkg/rpm |
| Linux amd64 | `x86_64-unknown-linux-gnu` | **verified** (host) | dpkg/rpm |
| Linux arm32 | `armv7-unknown-linux-gnueabihf` | documented | cross via `cross` |
| Linux arm64 | `aarch64-unknown-linux-gnu` | documented | cross via `cross` |
| Linux riscv (RVA23) | `riscv64gc-unknown-linux-gnu` | documented | `riscv64gc` covers the RVA23 baseline (RV64GC + extensions RVA23 mandates); static musl variant `riscv64gc-unknown-linux-musl` |
| Linux mips32 | `mipsel-unknown-linux-gnu` (LE; BE = `mips-`) | documented | cross; OpenWRT builds usually musl |
| Windows 10 x32 | `i686-pc-windows-msvc` | documented | MSI/zip |
| Windows 10/11 amd64 | `x86_64-pc-windows-msvc` | documented | MSI/zip |
| Windows 11 arm64 | `aarch64-pc-windows-msvc` | documented | MSI/zip |
| macOS amd64 | `x86_64-apple-darwin` | documented | zip/launchd plist |
| macOS arm64 | `aarch64-apple-darwin` | documented | zip/launchd plist |

## Embedded / NAS / mobile

| Platform | Target | Status | Notes |
|---|---|---|---|
| MikroTik container arm32 | `armv7-unknown-linux-musl` | documented | RouterOS container = docker; static musl binary in scratch image |
| MikroTik container arm64 | `aarch64-unknown-linux-musl` | documented | same |
| OpenWRT arm32/arm64/amd64/mips32 | musl triples | documented | ipk packaging; musl static binary avoids libc version issues |
| Synology DSM | per-model gnu/musl | documented | SPK package: binary + config dir under `/var/packages/connectome`; `allow_unprotected_seed` likely needed (btrfs ok, some volumes FAT quirks) |
| Android arm64-v8a | `aarch64-linux-android` | documented | `cargo-ndk` → `libconnectome.so` for JNI; daemon binary possible via termux-style env |
| iOS arm64 | `aarch64-apple-ios` | **lib-only** | `cargo build -p connectome-ffi --target aarch64-apple-ios` → static lib for app embedding; `connectomed` binary is not built on iOS |
| HarmonyOS | survey | survey | NDH toolchain is clang/musl-flavoured; custom target JSON or `aarch64-unknown-linux-musl` expected viable — untested |
| ОС Аврора | survey | survey | SailfishOS descendant: gcc + musl, `aarch64-unknown-linux-musl` expected viable — untested |

## Compile verification (2026-10-20, this machine)

`cargo check --workspace --target <t>` results on the host toolchain:
x86_64-linux-gnu **0 errors (verified)**; every other cross target:
2 errors — **all in native build-scripts** (`ring`, `aws-lc-sys` need
per-target C cross-compilers, absent here), **zero errors in connectome
code**. Conclusion: the Rust sources are portable; full cross
verification requires per-target C toolchains (`aws-lc-sys` builds
AWS-LC from source; musl targets sidestep glibc). Using prebuilt
aws-lc binaries or the ring provider is the post-v1 CI task; musl
targets are the shortest path to verified cross-builds.

## Config dirs (plan 6 §Task 3)

| OS | Path | Override |
|---|---|---|
| unix | `$HOME/.config/connectome/` | `CONNECTOME_DIR` |
| windows | `%APPDATA%\connectome\` | `CONNECTOME_DIR` |
| android/ios | caller-supplied app dir | `CONNECTOME_DIR` (required) |

## Seed protection tiers

| FS | Tier at generate | At load (strict) | At load (lenient) |
|---|---|---|---|
| ext4/btrfs/NTFS (unix) | Unix0600 | Unix0600 | Unix0600 |
| FAT/exFAT (NAS) | BestEffort | Denied (strict) | BestEffort |
| Windows NTFS | BestEffort (ACL v2) | BestEffort | BestEffort |

## IPC

unix: `$base/connectomed.sock` (UDS). windows: `\\.\pipe\connectomed`
(named pipe; accept loop lands with the windows packaging task).
Framing identical: u32 BE length + dCBOR bytes.
