//! The dsrv contract, pure: validation is a function of (path key, body,
//! now) and nothing else — no sockets, no sessions, no keys. Spec §7:
//! id-only keyspace (the key IS the record's crypto-ID), one record per
//! key, last write wins.

use connectome_crypto::cryptoid::to_hex;
use connectome_crypto::hashcite::HashCite;
use connectome_discovery::announce::Announce;
use connectome_discovery::cache::CACHE_MAX_TTL;
use std::collections::HashMap;

/// A record never exceeds this on the wire (spec §7).
pub const MAX_RECORD_BYTES: usize = 8 * 1024;

/// `Cache-Control: max-age=` is capped at five minutes on 200s so CDNs
/// re-poll fresher state sooner than a record's full TTL (spec §7).
pub const CACHE_CONTROL_CAP_SECS: u64 = 300;

/// Negative-cache TTL for 404s (spec §7).
pub const NEGATIVE_TTL_SECS: u64 = 30;

/// The fixture epoch the conformance table is built against.
pub const T0: u64 = 1_700_000_000;

/// The table's "now": the wall clock. Records carry absolute `signed_at`,
/// and origins judge freshness on their own clock — a frozen epoch would
/// make every live fixture stale on the wire. `T0` stays for core-only
/// tests that own their clock.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One stored record: the decoded announce, its exact wire bytes (GET
/// returns bytes, never re-encodings), and the derived expiry.
#[derive(Debug, Clone)]
pub struct Entry {
    pub announce: Announce,
    pub bytes: Vec<u8>,
    pub expires_at: u64,
}

impl Entry {
    pub fn from_announce(a: Announce) -> Self {
        let bytes = a.encode();
        Entry {
            expires_at: a.signed_at + u64::from(a.ttl_secs).min(CACHE_MAX_TTL),
            bytes,
            announce: a,
        }
    }

    /// Seconds left before the record dies; 0 once past it.
    pub fn remaining_ttl(&self, now: u64) -> u64 {
        self.expires_at.saturating_sub(now)
    }

    /// The 200's `Cache-Control` value: `max-age=min(remaining, 300)`.
    pub fn cache_control(&self, now: u64) -> String {
        format!(
            "max-age={}",
            self.remaining_ttl(now).min(CACHE_CONTROL_CAP_SECS)
        )
    }
}

/// Why a PUT was refused. Each variant maps to exactly one HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Undecodable bytes, or a path key that is not hex68.
    Malformed,
    /// Decoded but the signature does not verify (includes unsigned).
    Forged,
    /// The path key is not this record's crypto-ID.
    KeyMismatch,
    /// Body over `MAX_RECORD_BYTES`.
    Oversize,
    /// A newer record for this key is already stored (last-wins).
    Stale,
    /// The record is already dead on arrival.
    Expired,
    /// The store is at capacity and this is a brand-new key.
    Capacity,
}

impl Refusal {
    /// The HTTP status this refusal answers with.
    pub fn status(self) -> u16 {
        match self {
            Refusal::Malformed | Refusal::Forged | Refusal::KeyMismatch => 403,
            Refusal::Oversize => 413,
            Refusal::Stale | Refusal::Expired => 409,
            Refusal::Capacity => 503,
        }
    }
}

/// The whole origin state: `path key bytes → Entry`. The KV store is NOT
/// a trust domain — it holds whatever publishers PUT; the trust judgment
/// happens in `handle_put` before anything lands here.
pub struct Store {
    capacity: usize,
    entries: HashMap<Vec<u8>, Entry>,
}

/// A well-formed store key: lowercase hex of a table-listed cite
/// (families plan Task 6). Today's table yields 68 (34-byte cites) and
/// 132 (66-byte SHA-512 cites); the length set derives from the crypto
/// table, not a local constant.
fn parse_key(path_key: &str) -> Option<Vec<u8>> {
    if path_key.is_empty()
        || !path_key
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    // Key = the hex-string bytes (store keys are hex paths); validity
    // = the cite decodes through the table (from_hex) and re-encodes
    // byte-identical (no trailing junk, canonical lowercase).
    let cite = connectome_crypto::cryptoid::from_hex(path_key).ok()?;
    let canonical = connectome_crypto::cryptoid::to_hex(&cite);
    if canonical.as_bytes() != path_key.as_bytes() {
        return None;
    }
    Some(canonical.into_bytes())
}

impl Store {
    pub fn new(capacity: usize) -> Self {
        Store {
            capacity,
            entries: HashMap::new(),
        }
    }

    /// Validate and store. Order of checks is the contract: size → key
    /// shape → decode → verify → key match → liveness → capacity →
    /// last-wins. Every guard is one mutation-pin target (spec §11).
    pub fn handle_put(&mut self, path_key: &str, body: &[u8], now: u64) -> Result<Entry, Refusal> {
        if body.len() > MAX_RECORD_BYTES {
            return Err(Refusal::Oversize);
        }
        let key = parse_key(path_key).ok_or(Refusal::Malformed)?;
        let a = Announce::decode(body).map_err(|_| Refusal::Malformed)?;
        if !a.verify() {
            return Err(Refusal::Forged);
        }
        // 68 hex chars is a SHA-256 cite's display form; the record's
        // own id matches the path key iff they agree.
        let key_ok = to_hex(&a.crypto_id);
        if key_ok.as_bytes() != key.as_slice() {
            return Err(Refusal::KeyMismatch);
        }
        if a.expired(now) {
            return Err(Refusal::Expired);
        }
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            return Err(Refusal::Capacity);
        }
        match self.entries.get(&key) {
            Some(existing) if existing.announce.signed_at == a.signed_at => {
                return Ok(existing.clone()); // replay: 200 no-op, identical state
            }
            Some(existing) if existing.announce.signed_at > a.signed_at => {
                return Err(Refusal::Stale);
            }
            _ => {}
        }
        let entry = Entry::from_announce(a);
        self.entries.insert(key, entry.clone());
        Ok(entry)
    }

    /// Serve one GET. A dead record is never served (lazy expiry on
    /// read; the row is left for PUT-time cleanup). Boundary matches
    /// `Announce::expired`: dead only when `now > expires_at`.
    pub fn handle_get(&self, path_key: &str, now: u64) -> Option<Entry> {
        let key = parse_key(path_key)?;
        let e = self.entries.get(&key)?;
        if now > e.expires_at {
            return None;
        }
        Some(e.clone())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Always false for a real origin (capacity 0 is not a store).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of slots still open (the `.well-known/dsrv` capacity field).
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

/// The 404's `Cache-Control` value.
pub fn negative_cache_control() -> &'static str {
    "max-age=30"
}

/// The self-description document `GET /.well-known/dsrv` serves.
pub fn well_known_body(store: &Store) -> Vec<u8> {
    use dcbor::{CBOR, CBOREncodable};
    let mut m = dcbor::Map::new();
    m.insert(CBOR::from("version"), CBOR::from("dsrv1"));
    m.insert(CBOR::from("capacity"), CBOR::from(store.capacity() as u64));
    m.insert(CBOR::from("policy"), CBOR::from("id-only; last-wins"));
    m.insert(CBOR::from("contact"), CBOR::from(""));
    m.to_cbor_data()
}

/// Key display form for a record's crypto-ID (the path segment clients
/// build; shared with later transport tasks).
pub fn key_hex(id: &HashCite) -> String {
    to_hex(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_status_table() {
        assert_eq!(Refusal::Malformed.status(), 403);
        assert_eq!(Refusal::Forged.status(), 403);
        assert_eq!(Refusal::KeyMismatch.status(), 403);
        assert_eq!(Refusal::Oversize.status(), 413);
        assert_eq!(Refusal::Stale.status(), 409);
        assert_eq!(Refusal::Expired.status(), 409);
        assert_eq!(Refusal::Capacity.status(), 503);
    }
}
