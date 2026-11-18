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
    /// Realm index (plan 9, spec §5): realm cite's full wire encoding →
    /// member entry keys (`entries`' keys). Only signed records index
    /// their claims — an unsigned claim is unfalsifiable.
    realm_index: HashMap<Vec<u8>, Vec<Vec<u8>>>,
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
            realm_index: HashMap::new(),
            capacity,
        }
    }

    /// Insert an announce from `source` at wall-clock `now`.
    ///
    /// Rules: expiry checked first (Review Focus 2); dedup on
    /// `(crypto_id, sig_hash)` — a re-published identical record refreshes
    /// nothing but its rank; unsigned records (empty sig — the mDNS shape)
    /// are accepted only from `Source::Mdns` and rank below signed ones.
    pub fn insert(&mut self, mut a: Announce, source: Source, now: u64) -> Result<(), CacheError> {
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
        let existing_slot = self
            .entries
            .get_mut(&key)
            .and_then(|slot| slot.iter_mut().find(|e| e.sig_hash == sig_hash));
        // Unsigned records (the mDNS shape) claim nothing — a claim without
        // a signature is unfalsifiable (Review Focus 1). The strip lands on
        // the stored record too: a forged unsigned record naming a victim's
        // id must never surface with claims (Review fix I2).
        let realms = if a.sig.entries().is_empty() {
            Vec::new()
        } else {
            a.realms.clone()
        };
        if a.sig.entries().is_empty() && !a.realms.is_empty() {
            a.realms.clear();
        }
        if let Some(existing) = existing_slot {
            existing.inserted_at = now;
            existing.source = source;
            // The claims changed under the same sig? Impossible (the
            // preimage covers them) — but the realm index follows the
            // record, so re-index defensively.
            existing.announce = a;
            // Borrow released: the realm index follows the refreshed
            // record's claims.
            self.unindex_realms_all(&key);
            self.index_realms(&key, &realms);
            return Ok(());
        }

        if self.total_len() >= self.capacity {
            self.evict_one(now).ok_or(CacheError::Full)?;
        }

        self.index_realms(&key, &realms);
        let slot = self.entries.entry(key).or_default();
        slot.push(Entry {
            announce: a,
            source,
            inserted_at: now,
            sig_hash,
        });
        Ok(())
    }

    /// Drop a key's listings from every realm list (dedup refresh: the
    /// claims are re-derived from the refreshed record).
    fn unindex_realms_all(&mut self, key: &[u8]) {
        for list in self.realm_index.values_mut() {
            list.retain(|k| k != key);
        }
        self.realm_index.retain(|_, v| !v.is_empty());
    }

    /// Index a signed record's claims. Unsigned records claim nothing
    /// (Review Focus 1) — the caller strips the list for them; this is the
    /// belt the test pins. A key already listed under a realm is not
    /// re-pushed (duplicate listings would multiply `lookup_by_realm`
    /// hits when several entries of one node claim the same realm).
    fn index_realms(&mut self, key: &[u8], realms: &[HashCite]) {
        if realms.is_empty() {
            return;
        }
        for r in realms {
            let mut buf = [0u8; 66];
            let n = r.encode(&mut buf).expect("cite fits");
            let list = self.realm_index.entry(buf[..n].to_vec()).or_default();
            if !list.iter().any(|k| k == key) {
                list.push(key.to_vec());
            }
        }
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

    /// Every live entry claiming `realm` (plan 9, spec §5), best first:
    /// signed (fresher first) above unsigned mDNS records — the same
    /// ranking as `lookup`. Index keys carry the cite's full wire encoding,
    /// so mixed-algorithm keys never cross-match.
    pub fn lookup_by_realm(&self, realm: &HashCite) -> Vec<&Announce> {
        let mut buf = [0u8; 66];
        let Ok(n) = realm.encode(&mut buf) else {
            return Vec::new();
        };
        let mut hits: Vec<&Entry> = self
            .realm_index
            .get(&buf[..n])
            .map(|keys| {
                keys.iter()
                    .filter_map(|k| self.entries.get(k))
                    .flat_map(|slot| slot.iter())
                    .filter(|e| e.announce.realms.contains(realm))
                    .collect()
            })
            .unwrap_or_default();
        hits.sort_by(|x, y| {
            let xs = x.announce.sig.entries().is_empty();
            let ys = y.announce.sig.entries().is_empty();
            xs.cmp(&ys)
                .then_with(|| y.announce.signed_at.cmp(&x.announce.signed_at))
        });
        hits.into_iter().map(|e| &e.announce).collect()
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
        let removed = v.remove(i);
        if v.is_empty() {
            self.entries.remove(&key);
        }
        // Sibling entries of the same key may still claim the removed
        // record's realms — re-derive the listings from what survives
        // instead of blanket-unindexing (blanket drops the sibling's
        // listing too).
        self.unindex_realms_all(&key);
        let survivors = self
            .entries
            .get(&key)
            .map(|slot| {
                slot.iter()
                    .flat_map(|e| e.announce.realms.iter().cloned())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        self.index_realms(&key, &survivors);
        let _ = removed;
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
