# Sealkeeper v1 — password manager over PDS (design)

**Date:** 2026-11-01
**Status:** draft for review
**Ecosystem:** fourth project in the connectome workspace family
(`connectome` transport ← `pds` storage+rights ← applications: `meshveil`,
`sealkeeper`). This spec lives under `connectome/docs/` until the
`sealkeeper` repository is created (first implementation step); it moves to
`sealkeeper/docs/superpowers/specs/` at repo birth.

## 1. What it is

Sealkeeper (binary `sk`) is a solo password manager: logins with TOTP,
secure notes, a password generator, Bitwarden import — synced across the
owner's devices over PDS. No vendor cloud, no coordination server: the
vault is a PDS store; sync is `pds-net` rounds over connectome transport.

Name: `sealkeeper` — "keeper of seals", after the cryptree model (a child
key is sealed inside its parent; a custodian holds the seal without reading
it). crates.io name verified free (2026-11-01).

Positioning one-liner: a password manager is a view; secrets live in PDS.

### Decisions already taken (owner, 2026-11-01)

| Question | Decision |
|---|---|
| Passkeys in v1 | Deferred to phase 2 (incl. the CTAP2-transport question) |
| Sharing in v1 | Deferred; v1 is solo (one owner, many devices) |
| Product form | CLI + daemon; no IPC in v1 |
| Vault key at rest | Seed file 0600 (FDE-trust level, same as the whole ecosystem); master passphrase = phase-2 upgrade path |
| v1 width | Narrow + import: logins + secure notes, generator, Bitwarden JSON import, CSV export |
| Name | Sealkeeper (`sk`) |
| Data model | Variant A: one item = one PDS node; collections = sub-trees |

### Design principles (one sentence each)

- Sealkeeper knows no cryptography — only the schema.
- The CLI works standalone; the daemon only adds background sync.
- An item conflict does not block other items.
- Backup is the store itself.
- A test lives where the code lives.

## 2. Scope

### v1

- Item kinds: `login` (url, username, password, optional TOTP, notes) and
  `note` (notes).
- Password generator (length, character classes).
- TOTP (RFC 6238; SHA-1/256/512; 6/8 digits; `otpauth://` parsing on
  import).
- Import: Bitwarden plain-JSON export. Export: CSV (plaintext, explicit
  warning).
- Multi-device: PDS invite (`pds-invite1:`) + background sync daemon.
- Conflict handling: per-item unmerged detection + interactive `sk pick`.

### Phase 2 (named, not designed here)

- Sharing: grants on folder sub-trees (cryptree + rights log already
  provide the machinery; v1's tree shape is chosen so this needs no data
  migration).
- Passkeys (storage first; CTAP2 transport as its own follow-up spec).
- Item kinds: card, ssh key, api token, attachments.
- Master passphrase unlock (Argon2id-wrapped seed) as a store-dir upgrade.
- Browser integration / autofill, TUI — only after dogfooding proves the
  core.

### Non-goals

- Bitwarden server-protocol compatibility (no Vaultwarden emulation).
- Vendor cloud as source of truth.
- Enterprise PAM features.
- Federation beyond one PDS's trust unit (tens of peers).

## 3. Data model

### Tree

One vault = the PDS store subtree under `vault/`:

```
root
└── vault/
    ├── main/                      # default folder, created at init
    │   ├── <uuid-v7>/             # item = leaf node
    │   └── <uuid-v7>/
    └── <folder>/                  # folder = intermediate node (v1: organization only)
```

- Item name = UUID v7 (time-ordered): stable under title/url edits, and
  listing comes out creation-ordered for free.
- Folders are plain intermediate nodes; in phase 2 a grant on a folder
  shares the whole sub-tree with no restructuring.
- Addressing uses the standard PDS `walk`/`write`/`read` from `root_base`
  with name tags `[vault, <folder>, <uuid>]`. Nothing new is required from
  PDS.

### Item schema (dCBOR, positional arrays)

```
[ schema_ver=1, kind, title, fields…, created_at, updated_at ]

kind=1 (login): [ url, username, password(UTF-8), totp?, notes ]
kind=2 (note):  [ notes ]

totp = [ secret(bytes), period, digits, algo ]   # algo: 1=SHA1 2=SHA256 3=SHA512
```

- `schema_ver` and `kind` are the first two fields: future kinds (or a
  schema v2) extend without a format break; decoders must fail loudly on
  unknown kinds/versions.
- Decode via `CBOR::try_from_data` (byte-string vs array misparse rule).

### Cryptography — inherited, not invented

Sealkeeper adds no crypto layer: the cryptree seals each node's key in its
parent, `Data::write` encrypts content, custodian semantics come with PDS,
and log signatures bind the store to its genesis fingerprint. Sealkeeper's
duty is memory hygiene: decrypted state in the CLI/daemon is zeroized on
drop; plaintext never touches disk (mutation-pinned test, §6).

## 4. Product form

**CLI (`sk`)** — opens the store directory directly through the
`pds-store-dir` lock (fs2). No IPC in v1 (YAGNI: a daemon cache without IPC
is unreachable from the CLI, and a several-thousand-item tree walk is
milliseconds). IPC arrives in phase 2 with the UI that actually needs it.

```
sk init                        # store dir + seed 0600 + genesis + vault/main
sk new login|note              # interactive entry (secrets via hidden prompt)
sk ls [<folder>]               # uuid, title, url, updated_at
sk get <uuid|substring>        # print item; --copy password|username|totp
sk edit <uuid>                 # field edits
sk rm <uuid>                   # remove node (history remains in PDS)
sk history <uuid>              # versions from content-addressed history
sk gen [--len N --classes …]   # generator; saves nothing
sk totp <uuid>                 # current code
sk import bitwarden <file>     # Bitwarden plain-JSON
sk export csv <file>           # plaintext, explicit warning
sk invite / sk join <line>     # second device (pds-invite1 + genesis fingerprint)
sk up                          # sync daemon: pds-net serve_and_sync over peers file
sk status                      # heads, peers, unmerged items
sk pick <uuid>                 # resolve unmerged item interactively
```

**`sk up`** — the sync daemon lives in the same binary (no separate `skd`
crate). It runs the `pds-net` serve/round loop over the vault directory.

**CLI ↔ daemon concurrency** is safe without IPC: a round is already
"lock → load → fetch/merge → save → unlock" and a CLI write takes the same
lock over the same critical section. The composition is proven by
`pds-store-dir` tests; sealkeeper adds nothing on top.

**Import** (Bitwarden plain-JSON): login → kind 1 (`otpauth://` URIs in the
totp field parsed into the totp tuple), secure note → kind 2, BW folders →
tree folders (name collisions get a suffix). The imported plaintext file is
the user's property — sealkeeper reads it and leaves it alone.

**Export:** CSV with an explicit plaintext warning. No separate
lossless backup format — the store itself is the backup (content-addressed,
replicated by sync).

**Clipboard:** `--copy` uses wl-copy/xclip/pbcopy (whichever is found).
Automatic clipboard clearing is a documented v1 gap, not a solved problem.

## 5. Multi-device

- `sk invite` prints `pds-invite1:<68hex>:<fingerprint>`; `sk join <line>`
  admits the new device (genesis-fingerprint anchor, pds semantics as-is).
- Solo means every device holds the Write right (officer in log terms) on
  the vault sub-tree.
- Sync: `sk up` runs `pds-net` serve + periodic rounds over the peers file.
  Transport is connectome (pds-net's transport since the migration).
  Discovery is manual: peer addresses are entered at invite time, as in
  `pds-cli` today.
- Offline-first: every command works without a network; sync is background.

### Conflicts — PDS semantics, nothing sealkeeper-specific

- Rights/log: the DAG merge is deterministic; two devices always converge;
  there is nothing to resolve.
- Data: with two heads of different content, `Data::read` returns both
  versions and `head()` reports `Unmerged` per node. `sk status` lists
  unmerged items; `sk pick <uuid>` shows both versions interactively:
  choosing one writes it on top of both heads (the PDS write-resolves
  rule), and "keep both" writes a manually merged item instead. An
  unmerged item never blocks the rest of the vault.
- A write that lands after another device's head overwrites the conflicting
  heads (PDS "write resolves conflict"); sealkeeper reports it honestly
  ("overwrote 2 heads — previous versions in `sk history`").

## 6. Testing and threat model

### Tests (mutation-pinned where marked)

| Layer | Tests |
|---|---|
| Item schema | proptest round-trip of encode/decode over random valid items (UTF-8 fields, empty notes, all TOTP algos); unknown-kind/version decode fails loudly |
| TOTP | RFC 6238 official vectors (SHA-1/256/512, 8 digits, reference times); ±1 period window case |
| Generator | statistical properties (class distribution, length), proptest |
| CLI over a temp store | end-to-end per command: init → new → ls → get → edit → history → rm; import against a real Bitwarden-JSON fixture (folders, totp fields) |
| **PIN: no plaintext on disk** | after operations, scan the store dir for known secret bytes — must fail when the guard is removed (stdout output is explicitly allowed) |
| **PIN: foreign node unreadable** | an item outside the vault sub-tree / different genesis is never served |
| **PIN: export needs the flag** | CSV export refuses without the explicit confirmation flag |

What is *not* tested here: lock/replay/seed hygiene lives in
`pds-store-dir` tests; merge determinism lives in pds-log proptests.

### Threat model (v1 boundaries, stated plainly)

| Threat | Answer |
|---|---|
| Stolen disk | seed 0600 is readable — **accepted** (FDE trust level, decided at scope time); master passphrase is the phase-2 upgrade, not a rework |
| Sync peer | custodian semantics: peers hold ciphertext, not keys (cryptree) |
| Data substitution in sync | log signatures + genesis fingerprint in the invite; a store with a different genesis is refused |
| Clipboard | `--copy` puts plaintext in the OS clipboard; auto-clear is a documented v1 gap |
| Import file | Bitwarden plaintext JSON is the user's file; sealkeeper neither deletes nor "secures" it; after import the vault is ciphertext-only |
| Daemon memory compromise | outside the v1 model (same-user processes can read the key anyway); zeroize is hygiene, not a boundary |
| Scope invariant | sealkeeper has no crypto to weaken (§3); every crypto invariant is tested in pds |

## 7. Crates and sequencing

### Crates (minimum)

| Crate | Contents |
|---|---|
| `sk-schema` | item dCBOR schema (§3), UUID v7, TOTP, generator — pure, no I/O |
| `sk-cli` | all `sk` commands (§4) over `pds-store-dir`; import/export; `pick`; `up` (sync daemon mode in the same binary) |

Dependency chain: `sk-*` → `pds-store-dir` (path) → `pds-store` /
`pds-log` / `pds-net` → connectome. The ecosystem `AGENTS.md` gains the
fourth project when the repository is created.

### Sequencing (topological, not priority)

1. **meshveil pds-backed ConfigStore** (in progress) — its work births
   **`pds-store-dir`**.
2. **This spec** — committed now; moves into the `sealkeeper` repo at
   creation.
3. **writing-plans** → Sealkeeper v1 implementation after `pds-store-dir`
   lands.

If `pds-store-dir` is wanted sooner, its extraction is a mechanical
pds-cli refactor and may run as the first step of the Sealkeeper plan
(decided at planning time). This spec does not block on it.
