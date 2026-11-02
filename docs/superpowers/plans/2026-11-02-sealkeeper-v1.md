# Sealkeeper v1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A solo password manager (logins + TOTP + notes, generator, Bitwarden import) whose vault is a PDS store, synced across devices by pds-net rounds over connectome.

**Architecture:** Two crates in a new `sealkeeper/` workspace: `sk-schema` (pure: item dCBOR schema, UUID v7, TOTP, generator) and `sk-cli` (all commands over the store-dir layer). The store-dir layer itself is first extracted from `pds-cli/src/store.rs` into a new pds crate `pds-store-dir`, so both meshveil and sealkeeper consume the same library. No IPC in v1: `sk` commands open the store under the fs2 lock directly; `sk up` runs the pds-net serve/round loop in the same binary. Conflicts ride PDS semantics: merge makes one version with N contents; `sk pick` writes the chosen one on top.

**Tech Stack:** Rust 2024 / edition-2024 workspaces, path deps `../pds`, `../connectome`; dcbor 0.25, uuid 1.29 (`v7`), sha1 0.11 + hmac 0.13 (digest 0.11 — matches locked sha2 0.11), rpassword 7.5, fs2, clap 4, proptest.

**Spec:** `docs/superpowers/specs/2026-11-01-sealkeeper-v1-design.md` (this repo, commit `4f2b951`). The plan argues from it; executors read both. Spec moves into `sealkeeper/docs/superpowers/specs/` at repo birth (Task 1).

## Global Constraints

- Never touch anything under a directory named `librevault-keys/`; `Постановка задачи.md` never enters a commit.
- Shared cargo build dir: do **not** set `CARGO_BUILD_BUILD_DIR`/`CARGO_TARGET_DIR` for ordinary builds (`~/.cargo/config.toml` points build-dir at `/mnt/devenv/tmp/cargo-build`). Only a deliberate mutation-testing copy gets a private build dir, deleted after.
- English artifacts (code, comments, commits, docs); Russian is chat only.
- All secret files (seed, key, kem, endpoint) are written temp+rename at mode 0600 — the store-dir layer already does this; new files follow `write_secret` in `pds-store-dir/src/store.rs`.
- Decode all dCBOR via `CBOR::try_from_data`, never `try_from`; positional arrays only; byte fields via `CBOR::to_byte_string`.
- New workspace `sealkeeper` path-deps assume sibling layout: `../pds`, `../connectome`. quinn versions stay aligned between pds and connectome (no new quinn dep here).
- Security-relevant tests are mutation-pinned: each must be shown to fail when its guard is removed (the plan marks the pin and the mutation to try).
- Gates per repo: pds — `cargo nextest run --no-fail-fast`, `cargo clippy --all-targets -- -D warnings`, `cargo build --workspace --tests`; sealkeeper — `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`.

## Review Focus

Five inputs the spec implies but no task's tests fully exercise; each line's test is pinned in the owning task:

1. **Non-UTF-8 or oversized fields in an imported Bitwarden JSON** — a 10 MB "note" or a field with invalid UTF-8 should be skipped with a per-item warning, never abort the import or store raw bytes. Pinned in Task 8 (fuzz-ish fixture with an oversized field and invalid `\uD800` escape; expect: item skipped, warning printed, rest imported).
2. **A `sk` command racing an active `sk up` round** — `sk new` while a round holds the lock must fail with the `Locked` error message naming the store, not corrupt the log or hang. Pinned in Task 4 (concurrent round + command integration test asserting `Locked`, log still loads after).
3. **TOTP at period boundaries** — a code requested 1 s before/after period end must match the ±1-window reference value, not panic on subtraction overflow (`now - counter*period` at counter 0). Pinned in Task 3 (boundary vectors at t=29/30/31 for period 30, and t=0 exactly).
4. **An item node deleted on one device while edited on another** — after sync the tree must show whichever state won with no panic; `sk ls` must never list a node whose read fails. Pinned in Task 10 (two-store delete/edit race test asserting convergence and clean `ls`).
5. **`sk pick` on a node that a parallel round re-merged** — pick reads the version list under the lock; if the node is no longer conflicted by the time the user chooses, pick must report "already resolved" and write nothing. Pinned in Task 9 (re-check after lock acquisition; test simulates by resolving between two lock acquisitions).

---

### Task 0: Extract `pds-store-dir` from `pds-cli`

The spec's §7 precondition, done first so both meshveil and sealkeeper consume one library. Mechanical: code moves, names stay, behavior unchanged.

**Files:**
- Create: `pds/crates/pds-store-dir/Cargo.toml`, `pds/crates/pds-store-dir/src/lib.rs` (moved from `pds/crates/pds-cli/src/store.rs` verbatim, plus re-exports)
- Modify: `pds/Cargo.toml` (workspace member), `pds/crates/pds-cli/Cargo.toml` (add dep), `pds/crates/pds-cli/src/main.rs` (`use pds_store_dir::store::*` instead of local `mod store`), `pds/crates/pds-cli/src/store.rs` (delete), `pds/crates/pds-cli/tests/roundtrip.rs` (`#[path]` include → normal dep use), `pds/crates/pds-cli/tests/commands.rs` (same)

**Interfaces:**
- Produces: crate `pds-store-dir` with `pub mod store` containing `Store`, `StoreLock`, `StoreError`, `Appended`, `DeviceData`, `my_key_id`, `append`, `merge_data`, `applied_rotations`, `card_of`, `admit_now`, `invited_genesis`, `names`, and `fn serve_and_sync(store: Arc<Store>, every: u64, bind: Option<String>) -> Result<(), StoreError>` (moved from main.rs, it belongs here). Later tasks consume `Store::at`, `lock`, `create`, `create_root`, `load`, `save`, `root_base`, `data`, `signing_key`.
- The `#[allow(dead_code, reason = ...)]` attributes may need updating: library consumers (sealkeeper) use everything the binary used, so most flags can drop; keep any that still warn.

- [ ] **Step 1: Create the crate shell.** `crates/pds-store-dir/Cargo.toml` with deps exactly as pds-cli's current `[dependencies]` minus `clap` (store.rs uses none of it): `pds-blobstore`, `pds-log`, `pds-net`, `pds-rights`, `pds-store`, `pds-suite`, `getrandom`, `rand_core`, `sha2`, `connectome-crypto`, `fs2`, `tokio` (workspace-inherited where pds-cli inherits). `src/lib.rs`: `//! The store-dir layer: one directory holding a log, keys, and data.\npub mod store;` and move `store.rs` to `src/store.rs` unchanged.

- [ ] **Step 2: Point the workspace and pds-cli at it.** Add `"crates/pds-store-dir"` to workspace members; add `pds-store-dir = { path = "../pds-store-dir" }` to pds-cli deps. In `main.rs` replace `mod store;` with `use pds_store_dir::store::{...}` (same names). In both test files replace `#[path = "../src/store.rs"] mod store;` with `use pds_store_dir::store::{Store, StoreError};` and adjust `store::` paths to direct names.

- [ ] **Step 3: Move `serve_and_sync` (and its `half_ended` helper) from `main.rs` into `pds-store-dir/src/serve.rs`**, exported as `pub async fn serve_and_sync(store: Arc<Store>, every: u64, bind: Option<String>) -> Result<(), StoreError>`; `lib.rs` gains `pub mod serve;`. main.rs's daemon arm calls `pds_store_dir::serve::serve_and_sync(...)`. The `Inputs` closures move with it verbatim.

- [ ] **Step 4: Gates.**
Run: `cargo build --workspace --tests && cargo nextest run --no-fail-fast`
Expected: all 898 tests pass unchanged (same tests, new module path).
Run: `cargo clippy --all-targets -- -D warnings`
Expected: clean; adjust only `#[allow]` reasons, no code changes.

- [ ] **Step 5: Commit (pds repo).**
```bash
git add -A crates/pds-store-dir crates/pds-cli Cargo.toml
git commit -m "pds-store-dir: extract the store-dir layer from pds-cli

Code moves verbatim; pds-cli consumes the crate; serve_and_sync
moves in as the library's serve module. Behavior unchanged."
```

### Task 1: Repo birth — `sealkeeper/` workspace, spec+plan move in

**Files:**
- Create: `sealkeeper/Cargo.toml` (workspace), `sealkeeper/crates/sk-schema/Cargo.toml` + `src/lib.rs` (empty lib with crate docs), `sealkeeper/crates/sk-cli/Cargo.toml` + `src/main.rs` (skeleton), `sealkeeper/rust-toolchain.toml`, `sealkeeper/.gitignore` (`/target`), `sealkeeper/README.md` (stub)
- Move: `connectome/docs/superpowers/specs/2026-11-01-sealkeeper-v1-design.md` → `sealkeeper/docs/superpowers/specs/`; this plan → `sealkeeper/docs/superpowers/plans/`
- Modify: connectome `AGENTS.md` (fourth project: name, one-line description, commands row, dependency rule "sealkeeper path-deps on pds crates via pds-store-dir")

**Interfaces:**
- Produces: workspace `sealkeeper` with members `sk-schema`, `sk-cli`; `sk-cli` deps: `sk-schema` (path), `pds-store-dir`, `pds-store`, `pds-log`, `pds-rights`, `pds-suite`, `pds-net`, `clap`, `rpassword`, `getrandom`, `rand_core`; `sk-schema` deps: `dcbor`, `uuid` (`features = ["v7"]`), `sha1`, `hmac`, `getrandom`, `rand_core`, `proptest` (dev). Workspace `[workspace.package]`: edition 2024, rust-version 1.99, license MIT (ecosystem convention).

- [ ] **Step 1: Write the manifests and skeletons.** Workspace resolver "3". `sk-cli/src/main.rs` is a `fn main() { println!("sealkeeper"); }` stub; `sk-schema/src/lib.rs` carries the crate doc: "Item schema, UUID v7 ids, TOTP, and the password generator — pure, no I/O."
- [ ] **Step 2: `git init` sealkeeper, move spec and plan** (`git mv` from connectome after copying; connectome side: a one-line commit "docs: sealkeeper spec+plan move to the sealkeeper repo at birth").
- [ ] **Step 3: AGENTS.md row** in the connectome workspace root (three projects → four; add commands row: `cargo test --workspace` / `cargo clippy --workspace --all-targets -- -D warnings`; dependency line).
- [ ] **Step 4: Gates.** `cd sealkeeper && cargo build --workspace && cargo clippy --workspace --all-targets -- -D warnings` — clean, stub prints.
- [ ] **Step 5: Commit (sealkeeper repo): `git add -A && git commit -m "sealkeeper: workspace born — sk-schema, sk-cli; spec and plan move in"`.**

### Task 2: `sk-schema` — item document encode/decode

**Files:**
- Modify: `sealkeeper/crates/sk-schema/src/lib.rs` (re-exports), create `sealkeeper/crates/sk-schema/src/item.rs`
- Test: `sealkeeper/crates/sk-schema/tests/item.rs`

**Interfaces:**
- Produces:
```rust
pub enum Kind { Login = 1, Note = 2 }
pub struct Totp { pub secret: Vec<u8>, pub period: u32, pub digits: u8, pub algo: TotpAlgo }
pub enum TotpAlgo { Sha1 = 1, Sha256 = 2, Sha512 = 3 }
pub struct Item {
    pub kind: Kind,
    pub title: String,
    pub url: Option<String>,      // login only
    pub username: Option<String>, // login only
    pub password: Option<String>, // login only
    pub totp: Option<Totp>,
    pub notes: String,            // both kinds; login uses it too
    pub created_at: u64,
    pub updated_at: u64,
}
pub const SCHEMA_VER: u64 = 1;
pub enum ItemError { Malformed, UnknownKind(u64), UnknownVersion(u64), UnknownAlgo(u64), LoginFieldOnNote, BadTimestamp }
pub fn encode(item: &Item) -> Vec<u8>;
pub fn decode(bytes: &[u8]) -> Result<Item, ItemError>;
```
- Wire form (positional dCBOR array): `[SCHEMA_VER, kind, title, created_at, updated_at, fields…]` where login fields = `[url?, username?, password?, totp?]` each `Option` → `null` or value, then notes; note fields = `[notes]`. `Totp` encodes as its own array `[secret(bytes), period, digits, algo]`. `updated_at` untouched by decode; callers set both stamps.

- [ ] **Step 1: Failing tests.** Round-trip for a full login (every Option set, 8-digit SHA256 totp), a minimal note, unknown kind → `UnknownKind(9)`, unknown ver → `UnknownVersion(2)`, note carrying a password → `LoginFieldOnNote`, truncated bytes → `Malformed`, non-array top → `Malformed`, byte-string secret survives as bytes (guards the `try_from` misparse rule).
- [ ] **Step 2: Run** `cargo test -p sk-schema` — FAIL (module missing).
- [ ] **Step 3: Implement** `item.rs`: encode builds `CBOR::from(vec![...])` positionally, `CBOR::to_byte_string` for secret; decode `CBOR::try_from_data`, `as_array`, map indices, strict length checks (`Malformed` on extra/missing fields), fail loudly on unknown kind/ver/algo per spec §3.
- [ ] **Step 4: proptest round-trip** (same file): `proptest! { #[test] fn roundtrip(item in arbitrary_item()) { assert_eq!(decode(&encode(&item)).unwrap(), item) } }` with an `arbitrary_item()` strategy over unicode strings (filter surrogates), empty/long notes, all algos/digits/periods 15..=120.
- [ ] **Step 5: Gates:** `cargo test -p sk-schema && cargo clippy -p sk-schema --all-targets -- -D warnings`. Commit: `sk-schema: item document — positional dCBOR, strict decode`.

### Task 3: `sk-schema` — TOTP (RFC 6238) and password generator

**Files:**
- Create: `sealkeeper/crates/sk-schema/src/totp.rs`, `sealkeeper/crates/sk-schema/src/generator.rs`
- Test: `sealkeeper/crates/sk-schema/tests/totp.rs`, `tests/generator.rs`

**Interfaces:**
- Produces:
```rust
pub fn code(secret: &[u8], algo: TotpAlgo, digits: u8, period: u32, unix_now: u64) -> String;
pub fn current(item_t Secret…) // thin wrapper reading clock — kept in sk-cli, NOT here (pure crate)
pub struct Generated { pub password: String }
pub fn generate(len: usize, classes: Classes, rng: &mut impl rand_core::TryCryptoRng) -> Generated;
pub struct Classes { pub lower: bool, pub upper: bool, pub digits: bool, pub symbols: bool } // at least one required
```
- HOTP core: `HMAC(algo)(secret)`, big-endian u64 counter, dynamic truncation, `% 10^digits` zero-padded. deps: `hmac 0.13`, `sha1 0.11`, `sha2 0.11` (workspace-pinned path through sealkeeper Cargo.toml; all on digest 0.11).

- [ ] **Step 1: Failing tests — RFC 6238 appendix B vectors** (secret `12345678901234567890` repeated to 20/32/64 bytes for SHA1/256/512): t=59→`94287082` (8 digits, all algos), t=1111111109, t=1234567890, t=2000000000, t=20000000000. Plus boundary pins (Review Focus #3): period 30 with t=29/30/31 → codes of counters 0/1/1; t=0 → counter 0 (no underflow panic).
- [ ] **Step 2: Run — FAIL.** Step 3: implement `code()` (40 lines). Step 4: PASS.
- [ ] **Step 5: Generator failing tests:** length honored, every char from requested classes, each requested class actually appears (statistical: over 200 draws from a fixed-seed `rand_core`-compatible RNG, every class present; single-class mode yields only that class), `len < classes.len()` → `Err`. Implement `generate` (rejection sampling until all classes present, then shuffle via rng). Gates + commit: `sk-schema: TOTP per RFC 6238 vectors; password generator`.

### Task 4: `sk-cli` — `init`, store wiring, `ls`, `new`, `get`, `edit`, `rm`, `history`

The heart: sealkeeper's own commands over the extracted layer. One clap `Cli { dir: PathBuf, command: Command }` matching `pds-cli`'s shape.

**Files:**
- Modify: `sealkeeper/crates/sk-cli/src/main.rs` (real CLI), create `sealkeeper/crates/sk-cli/src/vault.rs` (tree addressing + item I/O over `Data`), `sealkeeper/crates/sk-cli/src/commands/` (`init.rs`, `list.rs`, `new_.rs`, `get.rs`, `edit.rs`, `remove.rs`, `history.rs`)
- Test: `sealkeeper/crates/sk-cli/tests/cli.rs` (integration over temp dirs), `tests/pin_plaintext.rs` (mutation pin)

**Interfaces:**
- Consumes: `pds_store_dir::store::{Store, StoreError, append, merge_data}`; `pds_store::data::{Data, DataError}`; `pds_suite::node_id::{NameTag, NodeId}`; `sk_schema::item::{Item, Kind, Totp…}`; Task 3 outputs.
- Produces (internal, for later tasks):
```rust
// vault.rs
pub const VAULT_TAG: &str = "vault";
pub fn vault_tags(folder: &str, uuid: &str) -> Vec<NameTag>;   // [vault, folder, uuid]
pub struct Vault { pub data: DeviceData, pub root: ContentKey, pub dag: Dag, pub store: Arc<Store> }
pub fn open(store: Arc<Store>) -> Result<Vault, StoreError>;   // lock → load → data → merge_data → root_base
pub fn commit(vault: &mut Vault) -> Result<(), StoreError>;    // store.save(&dag) — the ONLY save path
pub fn list_items(vault: &Vault, folder: &str) -> Result<Vec<Listed>, StoreError>; // walks log names, reads each leaf
pub struct Listed { pub uuid: String, pub folder: String, pub item: Item }
pub fn item_node(folder: &str, uuid: &str) -> NodeId;          // NodeId::child chain from root
pub fn read_item(vault: &Vault, folder: &str, uuid: &str) -> Result<Vec<(String /*content id*/, Item)>, StoreError>;
pub fn write_item(vault: &mut Vault, folder: &str, uuid: &str, item: &Item, rng: …) -> Result<(), StoreError>; // make_path if missing + Data::write
pub fn stamp_now() -> (u64, u64);                              // (created, updated) from SystemTime
```
- Command semantics: `init` = `Store::at(dir)`, `create(&mut SysRng)`, genesis `Action::Genesis { root: key_id, rights: Rights::officer(DataLevel::Write) }`, `create_root`, `data.init(&root)`, log record `AddNode vault`, `AddNode vault/main`, `save`; then print store path + key id. `new login|note` = rpassword hidden prompt for password (login), build `Item` (uuid = `uuid::Uuid::now_v7()`), `write_item`, print uuid. `get` = read_item; single content → print decoded fields (password only with `--show`; `--copy password|username|totp` pipes to wl-copy/xclip/pbcopy — first found on `$PATH`, else error listing all three); multiple contents (post-merge conflict) → list ids short-hex, require `--content <prefix>`, exit 2 with the count otherwise. `edit` = read (single), prompt fields with existing as default, bump `updated_at`, keep `created_at`, write. `rm` = no PDS delete exists → write an empty-content marker? **No**: PDS has no delete; v1 `rm` writes an item whose `title` is empty and `kind` stays, plus a `notes` prefix `[deleted <rfc3339>]`, and `sk ls`/`sk get` skip items whose title is empty and notes start with that marker (`read_item` keeps returning them for `history`). This is the spec's "history remains" made concrete. `history` = `read_item` returns all contents with ids; print each id + its `updated_at` + password field.

- [ ] **Step 1: Failing integration test** `cli.rs::init_then_new_get_edit_history_rm`: temp dir, run the library functions directly (not subprocess), assert: init creates log+root+0600 on key/kem/endpoint files (mode check via `PermissionsExt`); new returns uuid; get prints fields; edit changes title and preserves created_at (decode both versions, compare stamps); history lists ≥2 contents; rm hides it from list. One more test `locked_while_round_holds`: hold `store.lock()` in-thread, call `Vault::open`, expect `StoreError::Locked` (Review Focus #2's guard for commands; the full round race is Task 10's sync test).
- [ ] **Step 2: Run — FAIL** (commands missing).
- [ ] **Step 3: Implement** vault.rs + commands as specced. `list_items` enumerates via `pds_store_dir`'s log-name walk: reuse the `subtree_paths` algorithm (copy the 30-line BTreeMap-of-tags walk into vault.rs, citing main.rs's original in a comment — it stays pds-private), filter to depth-3 paths `[vault, *folder*, *uuid*]`, read each.
- [ ] **Step 4: PASS + gates.** Commit: `sk-cli: init/new/get/edit/rm/history over the store-dir layer`.
- [ ] **Step 5: Mutation pin (pin_plaintext.rs):** after a full new→get→edit sequence on a temp store, read every file under the store dir; assert the known password bytes appear in **no** file (stdout is explicitly allowed by spec §6). *Prove it fails:* temporarily change `write_item` to also `fs::write(dir.join("debug.bin"), &plaintext)` — the test must go red; revert; test green. Commit the pin: `sk-cli: pin — plaintext never on disk`.

### Task 5: `sk gen`, `sk totp`

**Files:**
- Modify: `sealkeeper/crates/sk-cli/src/main.rs` + `commands/` (two small files: `gen.rs`, `totp.rs`)
- Test: extend `sealkeeper/crates/sk-cli/tests/cli.rs`

**Interfaces:** Consumes `sk_schema::{generator, totp}` + Task 4's `read_item`. `sk totp <uuid|substring>` resolves like `get` (substring over titles/urls; multiple matches → exit 2 listing them), reads the login's totp tuple, prints the current code with seconds remaining; `--copy` supported.

- [ ] **Step 1: Failing test:** `gen_prints_length_and_charset` (run with `--len 24 --classes lower+digits`, assert stdout line matches `^[a-z0-9]{24}$`), `totp_of_seeded_item` (write an item with known secret `1234567890…` SHA1/6-digit, inject clock — `code()` takes `unix_now`, so the command wraps `SystemTime`; test asserts the printed code equals `code(…, fixed_t)` captured the same second, and handles second-boundary by comparing against both t and t+1), `totp_substring_ambiguity_errors`.
- [ ] **Step 2: FAIL. Step 3: implement. Step 4: PASS + gates.** Commit: `sk-cli: gen and totp commands`.

### Task 6: Bitwarden import + CSV export

**Files:**
- Create: `sealkeeper/crates/sk-cli/src/commands/import.rs`, `sealkeeper/crates/sk-cli/src/commands/export.rs`, `sealkeeper/crates/sk-cli/src/bw.rs` (BW plain-JSON model)
- Test: `sealkeeper/crates/sk-cli/tests/import_export.rs` + fixture `tests/fixtures/bitwarden.json`

**Interfaces:**
- Consumes Task 4 vault API. BW plain-JSON shape (2026 exports): top-level `{"encrypted": false, "folders": [{"id","name"}], "items": [{"type": 1|2, "name", "notes", "login": {"username","password","totp","uris":[{"uri"}]} | null, "favorite"}]}` — `type 1` login, `2` secure note; `totp` holds a raw secret or an `otpauth://totp/…?secret=…&period=…&digits=…&algorithm=…` URI.
- Produces: `pub fn parse_bw(json: &[u8]) -> Result<Parsed, ImportError>` where `Parsed { folders: Vec<(String, String)>, items: Vec<BwItem> }`; `pub fn import(vault, parsed, rng) -> ImportReport` (`imported: usize, skipped: Vec<(String /*name*/, String /*reason*/)>`); export writes CSV with header `folder,name,url,username,password,totp,notes`, quoting per RFC 4180.

- [ ] **Step 1: Failing tests:** fixture covers login with totp URI, login with raw base32 secret, note, folder mapping, and (Review Focus #1) one item with a 10 MB `notes` field and one whose `name` contains a lone surrogate escape `\uD800` — expect: both skipped, warnings on stderr, all others imported; import is idempotent-guarded: re-import prints the same item names and does NOT dedupe (v1 honesty: caller owns duplicates). Export test: write two items, read CSV back, parse (RFC 4180 quoting incl. embedded comma/newline in notes), fields round-trip; **pin (Review Focus): export without `--yes` refuses** (`sk export csv file` → exit 2 "plaintext export needs --yes"; test asserts refusal and that no file is created).
- [ ] **Step 2: FAIL. Step 3: implement** (`serde_json` for the BW side — it is an external format; the vault side stays dCBOR). otpauth parsing: query params `secret` (base32, RFC 4648 no-padding decode, implement 20 lines in bw.rs — no new dep), `period` default 30, `digits` default 6, `algorithm` default SHA1. Step 4: PASS + gates. Commit: `sk-cli: Bitwarden JSON import, CSV export behind --yes`.

### Task 7: `sk invite`, `sk join`, `sk up`, `sk status`, `sk pick`

Multi-device, all riding the extracted layer's moved code.

**Files:**
- Create: `sealkeeper/crates/sk-cli/src/commands/{invite.rs, join.rs, up.rs, status.rs, pick.rs}`
- Modify: `main.rs` (command arms)
- Test: `sealkeeper/crates/sk-cli/tests/sync.rs`, `tests/pick.rs`

**Interfaces:**
- Consumes: `pds_store_dir::{store, serve::serve_and_sync}`, `pds_net::{invite, peers}` (the exact flows moved in Task 0: `invite` = load → genesis fingerprint → `Invite::to_text`; `join` = `Store::join` → peers file with hub → `invite::expect` fingerprint file; `up` = `serve_and_sync(store, every, bind)` in a `tokio::runtime::Builder::new_multi_thread().enable_all()` runtime).
- `status`: print store path, my key id short, head count, peer count, door if present, and unmerged/conflict items (walk `list_items`; for each, `read_item` returning >1 content = conflict line `CONFLICT <folder>/<uuid> <short-id-1> <short-id-2> …`).
- `pick <uuid>`: under one lock — open vault, read_item; 0 contents → error; 1 content → "already resolved, nothing to do" (Review Focus #5), exit 0; ≥2 → print every version's fields (id short, title, url, username, updated_at, password), prompt `choose 1..N / m <idx>… (merge)`: choice k → `write_item` with that item (PDS write makes one version naming all heads — the tested `concurrent_edits…` semantics); `m` → open an `$EDITOR`/fallback stdin merge for title/username/password/notes (keep totp from the newest), then write.

- [ ] **Step 1: Failing sync test** (`sync.rs::two_devices_import_and_converge`): store A init + import fixture; store B join with A's printed invite line + `--at A's door` (A runs `serve_and_sync` in a background tokio task); wait until B's `list_items` shows the fixture items (poll ≤10 s); B edits an item's password; A pulls within `every=1`s rounds; assert A reads both contents for that node (conflict visible), `A.pick(uuid)` chooses B's, then both read identical single content. Also `status_reports_conflict` asserts the CONFLICT line before pick.
- [ ] **Step 2: FAIL. Step 3: implement** the five commands (invite/join are thin prints over moved code; up wraps the runtime; pick as specced — the re-check after lock is Step 1's `already_resolved` test: hold the lock, resolve the node manually, release, run pick → "already resolved"). Step 4: PASS + gates (this is the longest task; if flaky, poll loops like the connectome relayed-arm tests, never blind sleeps). Commit: `sk-cli: invite/join/up/status/pick — multi-device rides pds-net`.

### Task 8: README, smoke script, STATUS, ecosystem AGENTS.md touch-up

**Files:**
- Modify: `sealkeeper/README.md` (quick start: init → new → get --copy → totp → invite/join → up, non-goals list from spec §2), `sealkeeper/docs/superpowers/STATUS.md` (new: what landed, what's phase 2), connectome root `AGENTS.md` (current-state line: sealkeeper v1 landed, pointer to its STATUS)
- Create: `sealkeeper/scripts/smoke-v1.sh` (two temp stores over loopback: init/import/invite/join/up/edit/pick; asserts converge; `#!/usr/bin/env bash`, `set -euo pipefail`, cleans up its dirs)

- [ ] **Step 1:** smoke script written and run once (`cargo build --release -p sk-cli` first); it must pass. Step 2: README/STATUS/AGENTS.md. Step 3: full gates both workspaces (`pds`: unchanged 898+; `sealkeeper`: all green incl. clippy `-D warnings`). Step 4: commit both repos (`sealkeeper: v1 complete — docs, smoke, status` / connectome: `AGENTS.md: sealkeeper v1 landed`).

## Self-Review (done at write time)

- **Spec coverage:** §3 tree/schema → T2; §3 crypto-inherited (no new crypto) → held by T0/T4 (nothing cryptographic is written in sealkeeper; pins in T4/T6); §4 all 15 commands → T4/T5/T6/T7 (`init new ls get edit rm history gen totp import export invite join up status pick`); §5 conflicts/pick → T7; §6 test table → T2 (proptest), T3 (vectors), T4/T6 (mutations), T7 (e2e), threat rows accepted as spec text; §7 crates → T1, sequencing → T0.
- **Placeholders:** none — every step has code or exact signatures; `subtree_paths` is copied, not referenced-by-name-only.
- **Type consistency:** `read_item` returns `Vec<(String, Item)>` everywhere; `Vault::open/commit` names stable across T4/T6/T7; `code()` signature identical in T3 producer and T5 consumer.
- **Review Focus:** #1 → T6 Step 1; #2 → T4 Step 1 (`Locked`) + T7 e2e; #3 → T3 Step 1; #4 → T7 Step 1 (delete/edit race folded into convergence test — B edits while A deletes in a second test `delete_edit_race_converges`); #5 → T7 Step 3 (`already_resolved`).
