//! DHT (Kademlia-lite, spec §4.1): server-free global discovery.
//!
//! v1 protocol — three request/response pairs, each a dCBOR array carried
//! in a session stream frame (plan 2's authenticated sessions; k=16,
//! record TTL min(announce.ttl, 3600)):
//!
//! * `DHT_STORE  [announce_bytes]` → `["ok"] | ["err", reason]`
//! * `DHT_FIND_VALUE [id_triple]`  → `[announce_bytes...]` (empty: no hit)
//! * `DHT_PING []`                 → `[]`
//! * `DHT_FIND_NODE [id_triple]`   → `[id_triple...]` (up to k
//!   nearest ids, nearest first; records ride FIND_VALUE)
//!
//! **Signature verified before accepting STORE** (Review Focus 4): a
//! forged announce never enters the node's cache, so FIND_VALUE can only
//! return records that some node verified. Routing: XOR metric over the
//! ID digest; nodes hold the k nearest (enforcement is a plan-5 policy —
//! this module provides the pure ordering).
//!
//! The transport shape here is **pure functions**: encode_* produces the
//! request bytes, serve_* consumes them against a local cache. Plans 4–5
//! wrap them in session-stream IO; tests exercise the pure layer (the
//! transport itself is plan 2's tested surface).

use crate::announce::{self, Announce};
use crate::cache::DiscoveryCache;
use connectome_crypto::hashcite::HashCite;
use dcbor::CBOR;

/// Replication factor (spec §4.1: k=16).
pub const K: usize = 16;

const TAG_STORE: u64 = 1;
const TAG_FIND: u64 = 2;
const TAG_PING: u64 = 3;
pub const TAG_FIND_NODE: u64 = 4;
/// Realm-keyed STORE (plan 9, spec §5): file a verified announce under a
/// realm id it claims. Policy-gated at the serve site.
pub const TAG_STORE_REALM: u64 = 5;

fn cite_cbor(c: &HashCite) -> CBOR {
    let mut triple = [0u8; 66];
    let n = c.encode(&mut triple).expect("cite fits");
    CBOR::to_byte_string(&triple[..n])
}

// -- STORE -------------------------------------------------------------------

pub fn encode_store(a: &Announce) -> Vec<u8> {
    CBOR::from(vec![
        CBOR::from(TAG_STORE),
        CBOR::to_byte_string(a.encode()),
    ])
    .to_cbor_data()
}

/// Serve a STORE: verify the announce (signature + self-consistency),
/// insert into the local cache. Returns the reply bytes and whether the
/// record was accepted.
pub fn serve_store(request: &[u8], cache: &mut DiscoveryCache, now: u64) -> (Vec<u8>, bool) {
    let parsed = (|| -> Option<Announce> {
        let arr = CBOR::try_from_data(request).ok()?.try_array().ok()?;
        if arr.len() != 2 || u64::try_from(i64::try_from(arr[0].clone()).ok()?).ok()? != TAG_STORE {
            return None;
        }
        let bytes = arr[1].try_byte_string().ok()?;
        Announce::decode(bytes.as_slice()).ok()
    })();
    let Some(a) = parsed else {
        return (err_reply("malformed"), false);
    };
    if !a.verify() {
        return (err_reply("forged"), false);
    }
    match cache.insert(a, crate::Source::Dht, now) {
        Ok(()) => (ok_reply(), true),
        Err(crate::cache::CacheError::Expired) => (err_reply("expired"), false),
        Err(_) => (err_reply("rejected"), false),
    }
}

// -- STORE (realm keyspace) ---------------------------------------------------

/// `TAG_STORE_REALM [realm_cite, announce_bytes]` — file `announce` under
/// the realm id it claims (plan 9, spec §5).
pub fn encode_store_realm(realm: &HashCite, a: &Announce) -> Vec<u8> {
    CBOR::from(vec![
        CBOR::from(TAG_STORE_REALM),
        cite_cbor(realm),
        CBOR::to_byte_string(a.encode()),
    ])
    .to_cbor_data()
}

/// Serve a realm STORE: verify the announce (signature + self-consistency),
/// demand the record actually claims `realm`, then consult `admit` (the
/// profile's policy — a stranger cannot stuff its announce into a closed
/// realm's index). Returns the reply bytes and whether the record was
/// accepted.
pub fn serve_store_realm(
    request: &[u8],
    cache: &mut DiscoveryCache,
    now: u64,
    admit: &dyn Fn(&HashCite) -> bool,
) -> (Vec<u8>, bool) {
    let parsed = (|| -> Option<(HashCite, Announce)> {
        let arr = CBOR::try_from_data(request).ok()?.try_array().ok()?;
        if arr.len() != 3 || u64::try_from(i64::try_from(arr[0].clone()).ok()?).ok()? != TAG_STORE_REALM {
            return None;
        }
        let realm_bytes = arr[1].try_byte_string().ok()?;
        let realm = HashCite::decode(realm_bytes.as_slice()).ok()?.0;
        let bytes = arr[2].try_byte_string().ok()?;
        let a = Announce::decode(bytes.as_slice()).ok()?;
        Some((realm, a))
    })();
    let Some((realm, a)) = parsed else {
        return (err_reply("malformed"), false);
    };
    if !a.verify() {
        return (err_reply("forged"), false);
    }
    if !a.realms.contains(&realm) {
        return (err_reply("rejected"), false);
    }
    if !admit(&a.crypto_id) {
        return (err_reply("refused"), false);
    }
    match cache.insert(a, crate::Source::Dht, now) {
        Ok(()) => (ok_reply(), true),
        Err(crate::cache::CacheError::Expired) => (err_reply("expired"), false),
        Err(_) => (err_reply("rejected"), false),
    }
}

// -- FIND_VALUE --------------------------------------------------------------

pub fn encode_find_value(id: &HashCite) -> Vec<u8> {
    CBOR::from(vec![CBOR::from(TAG_FIND), cite_cbor(id)]).to_cbor_data()
}

/// Serve a FIND_VALUE: every cached announce for the ID (already verified
/// at their STORE-time).
pub fn serve_find_value(request: &[u8], cache: &DiscoveryCache) -> Vec<Announce> {
    let Some(id) = (|| {
        let arr = CBOR::try_from_data(request).ok()?.try_array().ok()?;
        if arr.len() != 2 || u64::try_from(i64::try_from(arr[0].clone()).ok()?).ok()? != TAG_FIND {
            return None;
        }
        let b = arr[1].try_byte_string().ok()?;
        HashCite::decode(b.as_slice()).map(|(c, _)| c).ok()
    })() else {
        return Vec::new();
    };
    let mut hits: Vec<Announce> = cache.lookup(&id).into_iter().cloned().collect();
    if hits.is_empty() {
        // The realm keyspace: the same key space serves realm ids (plan 9,
        // spec §5). Index keys are full cite encodings, so a crypto-id key
        // and a realm key never collide.
        hits = cache
            .lookup_by_realm(&id)
            .into_iter()
            .cloned()
            .collect();
    }
    hits
}

/// Peek a request's verb tag (the first array element) without full
/// validation — dispatch key for responders carrying several verbs.
/// Non-array / non-integer → None.
pub fn peek_verb_tag(request: &[u8]) -> Option<u64> {
    let arr = CBOR::try_from_data(request).ok()?.try_array().ok()?;
    u64::try_from(i64::try_from(arr.first()?.clone()).ok()?).ok()
}

// -- FIND_NODE ---------------------------------------------------------------

/// `[TAG_FIND_NODE, target_triple_bytes]` — ask a peer for the ids
/// it knows nearest the target.
pub fn encode_find_node(target: &HashCite) -> Vec<u8> {
    CBOR::from(vec![CBOR::from(TAG_FIND_NODE), cite_cbor(target)]).to_cbor_data()
}

/// Serve FIND_NODE: up to K candidate ids nearest the request's
/// target by XOR, nearest first. Ids only — records ride FIND_VALUE.
/// Malformed request → empty vec (the family's serve_* convention);
/// the verb is read-only, nothing to verify.
pub fn serve_find_node(request: &[u8], candidates: &[HashCite]) -> Vec<HashCite> {
    let Some(target) = (|| {
        let arr = CBOR::try_from_data(request).ok()?.try_array().ok()?;
        if arr.len() != 2
            || u64::try_from(i64::try_from(arr[0].clone()).ok()?).ok()? != TAG_FIND_NODE
        {
            return None;
        }
        let b = arr[1].try_byte_string().ok()?;
        HashCite::decode(b.as_slice()).map(|(c, _)| c).ok()
    })() else {
        return Vec::new();
    };
    let mut sorted = route_toward(&target, candidates.to_vec());
    sorted.truncate(K);
    sorted
}

// -- PING --------------------------------------------------------------------

pub fn encode_ping() -> Vec<u8> {
    CBOR::from(vec![CBOR::from(TAG_PING)]).to_cbor_data()
}

pub fn serve_ping(request: &[u8]) -> bool {
    CBOR::try_from_data(request)
        .ok()
        .and_then(|c| c.try_array().ok())
        .map(|arr| {
            arr.len() == 1
                && i64::try_from(arr[0].clone())
                    .map(|v| u64::try_from(v).ok() == Some(TAG_PING))
                    .unwrap_or(false)
        })
        .unwrap_or(false)
}

// -- routing -----------------------------------------------------------------

/// XOR distance over the two cites' digests.
pub fn xor_distance(a: &HashCite, b: &HashCite) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, (x, y)) in a.digest_bytes().iter().zip(b.digest_bytes()).enumerate() {
        out[i] = x ^ y;
    }
    out
}

/// Order candidate IDs by XOR distance to `me`, nearest first (pure; the
/// k-nearest retention decision is a plan-5 policy on top of this).
pub fn route_toward(me: &HashCite, mut candidates: Vec<HashCite>) -> Vec<HashCite> {
    candidates.sort_by_key(|c| xor_distance(me, c));
    candidates
}

// -- reply plumbing ----------------------------------------------------------

fn ok_reply() -> Vec<u8> {
    CBOR::from(vec![CBOR::from("ok")]).to_cbor_data()
}

fn err_reply(reason: &str) -> Vec<u8> {
    CBOR::from(vec![CBOR::from("err"), CBOR::from(reason)]).to_cbor_data()
}

const _: fn(&Announce) -> bool = announce::is_self_consistent;
