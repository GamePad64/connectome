# mDNS local-plane announce → cache

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans.

**Goal:** Drain mDNS Resolved events into profile discovery caches as unsigned `Source::Mdns` announces (spec §4.1: no signature on the wire); TXT may carry cert-hash (`ch=`).

**Architecture:** Option A — placeholder pubkey; cache skips `is_self_consistent` only for unsigned+Mdns. `mdns::local_announce` builds the record; `record_from_event` returns it; daemon registers default profile and inserts into that profile's cache.

**Tech Stack:** existing discovery + mdns-sd; no new deps.

**Spec:** §4.1 mDNS row + cache ranking.

## Review Focus

1. Unsigned non-Mdns insert still Malformed.
2. Unsigned Mdns insert succeeds without real pubkey.
3. Signed still ranks above Mdns.
4. TXT `ch` roundtrips into `cert_hash`; missing `ch` → zero SHA-256 cite.
5. Daemon browse path no longer discards resolved peers.

---

### Task 1: Cache + local_announce builder

**Files:** `cache.rs`, `mdns.rs`, tests `cache.rs`, `mdns_encode.rs`

- [ ] Tests: `mdns_unsigned_inserts_without_pubkey`; `local_announce_shape`; `txt_cert_hash_roundtrip` (unit on encode/decode helpers)
- [ ] Implement skip self-consistent for unsigned+Mdns; `local_announce`; TXT helpers
- [ ] Green + commit

### Task 2: record_from_event + daemon wire

**Files:** `mdns.rs`, `connectomed/src/main.rs`

- [ ] `record_from_event` → `Option<Announce>` (id, addrs, ch from TXT, empty sig, placeholder pk, ttl 120)
- [ ] `register(id, port, cert_hash: Option<&HashCite>)`
- [ ] Daemon: register default profile; insert into `rt.profile.cache` as Source::Mdns
- [ ] Green workspace + commit
