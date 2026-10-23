//! The ranked discovery cache (spec §4.1): one merge point for all
//! backends. Untrusted input; expiry enforced at insert; ranking prefers
//! fresh signed records over unverified mDNS records; failed dials demote.

use crate::Source;
use crate::announce::{self, Announce};
use connectome_crypto::hashcite::HashCite;
use std::collections::HashMap;

/// Cache insert/lookup failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheError {
    Expired,
    Malformed,
    Full,
}

/// Max seconds any entry lives, regardless of its own ttl (spec §4.1).
pub const CACHE_MAX_TTL: u64 = 3600;
/// Default capacity; plan 5's config may raise it.
const DEFAULT_CAPACITY: usize = 4096;

#[derive(Debug, Clone)]
struct Entry {
    announce: Announce,
    source: Source,
    inserted_at: u64,
    /// Canonical bytes of the sig — the dedup key half (sig-hash).
    sig_hash: Vec<u8>,
}

/// The one merge point every backend feeds (spec §4.1 "cache and ranking").
pub struct DiscoveryCache {
    // keyed by crypto-ID triple bytes (cheap clone, stable key)
    entries: HashMap<Vec<u8>, Vec<Entry>>,
    capacity: usize,
}

impl Default for DiscoveryCache {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl DiscoveryCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
        }
    }

    /// Insert an announce from `source` at wall-clock `now`.
    ///
    /// Rules: expiry checked first (Review Focus 2); dedup on
    /// `(crypto_id, sig_hash)` — a re-published identical record refreshes
    /// nothing but its rank; unsigned records (empty sig — the mDNS shape)
    /// are accepted only from `Source::Mdns` and rank below signed ones.
    pub fn insert(&mut self, a: Announce, source: Source, now: u64) -> Result<(), CacheError> {
        if a.expired(now) {
            return Err(CacheError::Expired);
        }
        let unsigned = a.sig.entries().is_empty();
        if unsigned && source != Source::Mdns {
            // Unsigned records from a signed-records source are malformed.
            return Err(CacheError::Malformed);
        }
        // Option A (local plane): mDNS carries no composite pubkey, so
        // unsigned+Mdns skips is_self_consistent. Everything else must
        // have pubkey hashing to crypto_id (cache integrity).
        if !(unsigned && source == Source::Mdns) && !crate::announce::is_self_consistent(&a) {
            return Err(CacheError::Malformed);
        }

        let sig_hash = sig_hash_of(&a);
        let key: Vec<u8> = a.crypto_id.digest_bytes().to_vec();

        // Dedup: identical (crypto_id, sig) refreshes the entry.
        if let Some(existing) = self
            .entries
            .get_mut(&key)
            .and_then(|slot| slot.iter_mut().find(|e| e.sig_hash == sig_hash))
        {
            existing.inserted_at = now;
            existing.source = source;
            existing.announce = a;
            return Ok(());
        }

        if self.total_len() >= self.capacity {
            self.evict_one(now).ok_or(CacheError::Full)?;
        }

        let slot = self.entries.entry(key).or_default();
        slot.push(Entry {
            announce: a,
            source,
            inserted_at: now,
            sig_hash,
        });
        Ok(())
    }

    /// All live entries for `id`, best first: signed (fresher first) above
    /// unsigned mDNS records.
    pub fn lookup(&self, id: &HashCite) -> Vec<&Announce> {
        self.lookup_with_source(id)
            .into_iter()
            .map(|(a, _)| a)
            .collect()
    }

    /// Ranked lookup carrying the discovery `Source` of each hit (for dial
    /// demotion on failure — spec §4.1 / plan 7).
    pub fn lookup_with_source(&self, id: &HashCite) -> Vec<(&Announce, Source)> {
        let mut hits: Vec<&Entry> = self
            .entries
            .get(id.digest_bytes())
            .map(|v| v.iter().collect())
            .unwrap_or_default();
        hits.sort_by(|x, y| {
            let xs = x.announce.sig.entries().is_empty();
            let ys = y.announce.sig.entries().is_empty();
            // false (signed) sorts before true (unsigned) — signed first.
            xs.cmp(&ys)
                .then_with(|| y.announce.signed_at.cmp(&x.announce.signed_at))
        });
        hits.into_iter().map(|e| (&e.announce, e.source)).collect()
    }

    /// A dial to this source failed: drop its entries for `id` (spec §4.1
    /// "failed dials demote the source").
    pub fn demote(&mut self, id: &HashCite, source: Source) {
        if let Some(v) = self.entries.get_mut(id.digest_bytes()) {
            v.retain(|e| e.source != source);
            if v.is_empty() {
                self.entries.remove(id.digest_bytes());
            }
        }
    }

    pub fn size(&self) -> usize {
        self.total_len()
    }

    /// All live announce groups (per-ID), for PX serving. Expired entries
    /// are skipped; the order is unspecified.
    pub fn all(&self) -> impl Iterator<Item = Vec<&Announce>> {
        self.entries
            .values()
            .map(|v| v.iter().map(|e| &e.announce).collect::<Vec<_>>())
    }

    /// Owned copy of every cached announce (persistence). Expired entries
    /// are skipped.
    pub fn all_owned(&self) -> Vec<Announce> {
        self.entries
            .values()
            .flat_map(|v| v.iter().map(|e| e.announce.clone()))
            .collect()
    }

    fn total_len(&self) -> usize {
        self.entries.values().map(Vec::len).sum()
    }

    /// Eviction: the first expired entry (oldest inserted wins naturally by
    /// scan order), else the oldest inserted. `None` when empty.
    fn evict_one(&mut self, now: u64) -> Option<()> {
        let mut oldest: Option<(Vec<u8>, usize, u64)> = None;
        for (key, v) in self.entries.iter() {
            for (i, e) in v.iter().enumerate() {
                let expired = e.announce.expired(now);
                let score = if expired { 0 } else { e.inserted_at };
                let better = match &oldest {
                    None => true,
                    Some((_, _, s)) => score < *s,
                };
                if better {
                    oldest = Some((key.clone(), i, score));
                }
                if expired {
                    break;
                }
            }
            if oldest.as_ref().map(|(_, _, s)| *s == 0).unwrap_or(false) {
                break;
            }
        }
        let (key, i, _) = oldest?;
        let v = self.entries.get_mut(&key)?;
        v.remove(i);
        if v.is_empty() {
            self.entries.remove(&key);
        }
        Some(())
    }
}

/// The dedup half-key: SHA-256 over the sig's canonical bytes. (A full
/// collision-resistant identity of the signature, cheap to compare.)
fn sig_hash_of(a: &Announce) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut buf = vec![0u8; 16 * 1024];
    let n = a.sig.encode(&mut buf).expect("capacity");
    let mut h = Sha256::new();
    h.update(&buf[..n]);
    h.finalize().to_vec()
}

const _: fn(&Announce) -> bool = announce::is_self_consistent; // module wiring check
