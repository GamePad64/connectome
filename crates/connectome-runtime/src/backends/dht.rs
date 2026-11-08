//! DHT overlay backend (spec §6): k-bucket routing table, one
//! session-stream transport (`dht_exchange`, `DHT_REQ` tag demuxed
//! like PX), the responder task, and the iterative lookup with leaf
//! mode. Bootstrap law holds here too: join seeds from whatever the
//! cache already holds (PX/mDNS/dsrv crumbs); no contacts at all ⇒
//! leaf mode — responders only, the join retries each refresh tick,
//! so the first record naming a peer cures the coma.
//!
//! Verification stays where pin 8 put it: `serve_store` (the
//! discovery crate's verified STORE) is the only insert path on the
//! responder side; `iterative_lookup` inserts reply records through
//! the cache's own verify gates. Nothing here trusts bytes.

use connectome_crypto::hashcite::HashCite;
use connectome_discovery::Source;
use connectome_discovery::announce::Announce;
use connectome_discovery::dht;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::px_wire;
use connectome_session::cert::SessionError;
use connectome_session::session::SessionHandle;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::watch;

/// Tag byte demuxing DHT streams inside a session (PX is 0x50).
pub const DHT_REQ: u8 = 0x44;

/// α — parallel contacts probed per lookup round (spec §6).
const ALPHA: usize = 3;
/// Max FIND rounds before converging on the nearest known.
const MAX_ROUNDS: usize = 3;
/// Join/refresh cadence for the overlay task (and the leaf-coma
/// retry tick).
const JOIN_PERIOD_SECS: u64 = 30;

// -- routing table ------------------------------------------------------------

/// Kademlia-lite: 256 buckets keyed by the xor-prefix length between
/// `me` and the peer id, LRU within a bucket, K ids per bucket.
/// Pure — no IO, proptest-invariant tested (sorted nearest, never
/// `me`, LRU cap).
pub struct RoutingTable {
    me: HashCite,
    buckets: Vec<VecDeque<HashCite>>,
}

impl RoutingTable {
    pub fn new(me: HashCite) -> Self {
        RoutingTable {
            me,
            buckets: (0..256).map(|_| VecDeque::with_capacity(dht::K)).collect(),
        }
    }

    /// Bucket index: count of leading equal bits between me and id
    /// (identical ids → bucket 255 is unreachable; note refuses me).
    fn bucket_of(&self, id: &HashCite) -> Option<usize> {
        if id == &self.me {
            return None;
        }
        let a = self.me.digest_bytes();
        let b = id.digest_bytes();
        let first_diff_lz = a
            .iter()
            .zip(b.iter())
            .find(|(x, y)| x != y)
            .map_or(0, |(x, y)| (x ^ y).leading_zeros() as usize);
        let shared = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count() * 8 + first_diff_lz;
        Some(shared.min(255))
    }

    /// Insert/refresh: a known id moves to the back (LRU refresh);
    /// a new id enters its bucket, evicting the oldest beyond K.
    pub fn note(&mut self, id: &HashCite) {
        let Some(idx) = self.bucket_of(id) else {
            return;
        };
        let bucket = &mut self.buckets[idx];
        if let Some(pos) = bucket.iter().position(|c| c == id) {
            let known = bucket.remove(pos).expect("position checked");
            bucket.push_back(known);
            return;
        }
        if bucket.len() >= dht::K {
            bucket.pop_front();
        }
        bucket.push_back(id.clone());
    }

    /// Up to `k` known ids nearest `target` by XOR, nearest first,
    /// `me` never among them.
    pub fn nearest(&self, target: &HashCite, k: usize) -> Vec<HashCite> {
        let mut all: Vec<HashCite> = self
            .buckets
            .iter()
            .flat_map(|b| b.iter().cloned())
            .collect();
        all.retain(|c| c != &self.me);
        let mut sorted = dht::route_toward(target, all);
        sorted.truncate(k);
        sorted
    }

    pub fn len(&self) -> usize {
        self.buckets.iter().map(|b| b.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.iter().all(|b| b.is_empty())
    }
}

// -- transport ----------------------------------------------------------------

/// One request/response exchange over an existing session:
/// `[DHT_REQ][len-framed dCBOR body]` → framed reply. The body is a
/// dht verb request (STORE/FIND_VALUE/FIND_NODE/PING); framing is
/// px_wire's shared session-stream frame (u32-BE length prefix,
/// 256 KiB cap).
pub async fn dht_exchange(peer: &SessionHandle, request: &[u8]) -> Result<Vec<u8>, SessionError> {
    let mut req = Vec::with_capacity(1 + request.len());
    req.push(DHT_REQ);
    req.extend_from_slice(request);
    let (mut tx, mut rx) = peer
        .connection()
        .open_bi()
        .await
        .map_err(SessionError::Connect)?;
    px_wire::write_frame(&mut tx, &req).await?;
    px_wire::read_frame(&mut rx).await
}

/// Serve one demuxed DHT body: verb dispatch into the discovery
/// crate's pure `serve_*`. FIND_NODE candidates = routing table ∪
/// cache ids (own id excluded) — the responder's routing knowledge.
pub(crate) fn serve_dht_body(
    body: &[u8],
    cache: &mut connectome_discovery::cache::DiscoveryCache,
    contacts: &[HashCite],
    now: u64,
) -> Vec<u8> {
    // Which verb? Peek the first array element before dispatch —
    // the serve_* fns each re-validate their own shape (family law:
    // malformed → empty/err, never panic).
    let tag = connectome_discovery::dht::peek_verb_tag(body);
    match tag {
        Some(1) => {
            let (resp, _ok) = dht::serve_store(body, cache, now);
            resp
        }
        Some(2) => {
            let records = dht::serve_find_value(body, cache);
            let items: Vec<dcbor::CBOR> = records
                .iter()
                .map(|a| dcbor::CBOR::to_byte_string(a.encode()))
                .collect();
            dcbor::CBOR::from(items).to_cbor_data()
        }
        Some(4) => {
            let mut candidates: Vec<HashCite> = contacts.to_vec();
            candidates.extend(cache_ids(cache));
            let candidates = dedup_cites(candidates);
            let served = dht::serve_find_node(body, &candidates);
            let items: Vec<dcbor::CBOR> = served
                .iter()
                .map(|c| {
                    let mut triple = [0u8; 66];
                    let n = c.encode(&mut triple).expect("cite fits");
                    dcbor::CBOR::to_byte_string(&triple[..n])
                })
                .collect();
            dcbor::CBOR::from(items).to_cbor_data()
        }
        Some(3) => {
            let _ok = dht::serve_ping(body);
            dcbor::CBOR::from(Vec::<dcbor::CBOR>::new()).to_cbor_data()
        }
        _ => dcbor::CBOR::from(vec![
            dcbor::CBOR::from("err"),
            dcbor::CBOR::from("unknown verb"),
        ])
        .to_cbor_data(),
    }
}

/// Every distinct crypto_id the cache holds.
fn cache_ids(cache: &connectome_discovery::cache::DiscoveryCache) -> Vec<HashCite> {
    let ids: Vec<HashCite> = cache.all_owned().into_iter().map(|a| a.crypto_id).collect();
    dedup_cites(ids)
}

/// Distinct cites by wire encoding (HashCite is not Ord; the bytes
/// are the canonical key).
fn dedup_cites(cites: Vec<HashCite>) -> Vec<HashCite> {
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let mut out = Vec::new();
    for c in cites {
        let mut buf = [0u8; 66];
        let n = c.encode(&mut buf).expect("cite fits");
        if seen.insert(buf[..n].to_vec()) {
            out.push(c);
        }
    }
    out
}

// -- task ---------------------------------------------------------------------

/// The overlay task: responder half on every live peer (accept_bi,
/// demux DHT_REQ, serve via the pure layer) plus the join/refresh
/// loop. Empty contacts at join ⇒ leaf mode — responders keep
/// serving; the join retries each tick and the first PX/mDNS record
/// naming a peer cures it.
pub async fn dht_task(
    rt: Arc<ProfileRuntime>,
    mut store_rx: tokio::sync::mpsc::UnboundedReceiver<Announce>,
    mut stop_rx: watch::Receiver<bool>,
    alive: Arc<std::sync::atomic::AtomicUsize>,
) {
    let _guard = crate::runtime::TaskGuard::new(Arc::clone(&alive));

    let mut table = RoutingTable::new(rt.crypto_id());
    // Responder half: one accept loop per live peer — spawned as
    // peers appear (PX responder's 200ms scan pattern).
    let responder_rt = Arc::clone(&rt);
    let mut responder_stop = stop_rx.clone();
    let responder = tokio::spawn(async move {
        let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(200));
        loop {
            tokio::select! {
                _ = responder_stop.changed() => {
                    if *responder_stop.borrow() { break; }
                }
                _ = tick.tick() => {
                    for peer_id in responder_rt.peer_ids() {
                        let mut key = [0u8; 66];
                        let n = peer_id.encode(&mut key).expect("cite");
                        if !seen.insert(key[..n].to_vec()) {
                            continue;
                        }
                        let Some(handle) = responder_rt.session_get(&peer_id) else {
                            continue;
                        };
                        let rt = Arc::clone(&responder_rt);
                        tokio::spawn(async move {
                            serve_dht_on_peer(rt, handle).await;
                        });
                    }
                    seen.retain(|k| {
                        HashCite::decode(k)
                            .ok()
                            .map(|(c, _)| responder_rt.session_get(&c).is_some())
                            .unwrap_or(false)
                    });
                }
            }
        }
    });

    // Join/refresh loop: seed contacts from the cache (the crumbs
    // PX/mDNS/dsrv left), note every session peer, join. Leaf mode
    // is not an exit — the loop retries.
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(JOIN_PERIOD_SECS));
    let mut first = true;
    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() { break; }
            }
            Some(ann) = store_rx.recv() => {
                // Publisher fan-out: STORE this announce to the k
                // nearest contacts (the overlay's replication law).
                // Table refresh rides along: contacts are the view.
                // The cache guard is scoped — it must never span the
                // exchange awaits (a parked holder stalls every
                // Handle caller).
                for peer_id in rt.peer_ids() {
                    table.note(&peer_id);
                }
                {
                    let cache = rt.profile.cache.lock().expect("cache lock");
                    for id in cache_ids(&cache) {
                        table.note(&id);
                    }
                }
                let targets = table.nearest(&ann.crypto_id, dht::K);
                let body = dht::encode_store(&ann);
                for peer_id in targets {
                    if let Some(handle) = rt.session_get(&peer_id) {
                        let _ = dht_exchange(&handle, &body).await;
                    }
                }
            }
            _ = tick.tick() => {
                if first {
                    first = false;
                    // Interval fires immediately; keep it.
                }
                for peer_id in rt.peer_ids() {
                    table.note(&peer_id);
                }
                {
                    let cache = rt.profile.cache.lock().expect("cache lock");
                    for id in cache_ids(&cache) {
                        table.note(&id);
                    }
                }
                let contacts = table.nearest(&rt.crypto_id(), dht::K);
                if contacts.is_empty() {
                    // Leaf mode: respond-only; logged once per join
                    // tick (quiet link stays quiet at INFO level —
                    // this is the coma the next crumb cures).
                    continue;
                }
                dht_join(&rt, &mut table).await;
            }
        }
    }

    responder.abort();
}

/// Per-peer inbound responder loop: accept_bi, demux DHT_REQ, serve,
/// reply framed. Non-DHT tags are left for their demuxers.
async fn serve_dht_on_peer(rt: Arc<ProfileRuntime>, peer: SessionHandle) {
    let conn = peer.connection().clone();
    loop {
        let (mut tx, mut rx) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(_) => break,
        };
        let rt = Arc::clone(&rt);
        tokio::spawn(async move {
            let frame = match px_wire::read_frame(&mut rx).await {
                Ok(f) => f,
                Err(_) => return,
            };
            let Some((&tag, body)) = frame.split_first() else {
                return;
            };
            if tag != DHT_REQ {
                return; // not ours — other demuxers own other tags
            }
            let mut contacts = rt.peer_ids();
            {
                let cache = rt.profile.cache.lock().expect("cache lock");
                contacts.extend(cache_ids(&cache));
            }
            contacts.retain(|c| *c != rt.crypto_id());
            contacts = dedup_cites(contacts);
            let now = connectome_node::runtime::now_secs();
            let resp = {
                let mut cache = rt.profile.cache.lock().expect("cache lock");
                serve_dht_body(body, &mut cache, &contacts, now)
            };
            let _ = px_wire::write_frame(&mut tx, &resp).await;
        });
    }
}

// -- lookup + join ------------------------------------------------------------

/// Iterative lookup for `target` (spec §6): up to MAX_ROUNDS of α
/// parallel probes — FIND_VALUE to the α nearest known (record hit
/// ends it), FIND_NODE to widen the view; reply ids join the table,
/// reply records insert through the cache's verify gates
/// (Source::Dht). Converges on the nearest known.
pub async fn iterative_lookup(
    rt: &ProfileRuntime,
    table: &mut RoutingTable,
    target: &HashCite,
) -> Vec<Announce> {
    let mut found: Vec<Announce> = Vec::new();
    for _round in 0..MAX_ROUNDS {
        let probes = {
            let mut view: Vec<HashCite> = table.nearest(target, dht::K);
            view.extend(cache_ids(&rt.profile.cache.lock().expect("cache lock")));
            view.retain(|c| c != &rt.crypto_id() && rt.session_get(c).is_some());
            let view = dedup_cites(view);
            let mut sorted = dht::route_toward(target, view);
            sorted.truncate(ALPHA);
            sorted
        };
        if probes.is_empty() {
            break;
        }
        let mut advanced = false;
        for peer_id in &probes {
            let Some(handle) = rt.session_get(peer_id) else {
                continue;
            };
            // FIND_VALUE first: a record hit is the short path.
            if let Ok(resp) = dht_exchange(&handle, &dht::encode_find_value(target)).await {
                let records = decode_records(&resp);
                advanced |= !records.is_empty();
                insert_records(rt, records, &mut found);
            }
            // FIND_NODE: widen the view with the peer's nearest ids.
            if let Ok(resp) = dht_exchange(&handle, &dht::encode_find_node(target)).await {
                for id in decode_ids(&resp) {
                    table.note(&id);
                    advanced |= id != rt.crypto_id();
                }
            }
        }
        // Record found (or nothing new anywhere): converge.
        if !found.is_empty() || !advanced {
            break;
        }
    }
    found
}

/// Reply bytes → records (the FIND_VALUE reply shape: array of
/// announce byte strings).
fn decode_records(resp: &[u8]) -> Vec<Announce> {
    let Ok(c) = dcbor::CBOR::try_from_data(resp) else {
        return Vec::new();
    };
    let Ok(arr) = c.try_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let bytes = item.try_byte_string().ok()?;
            Announce::decode(bytes.as_slice()).ok()
        })
        .collect()
}

/// Reply bytes → ids (the FIND_NODE reply shape: array of triple
/// byte strings).
fn decode_ids(resp: &[u8]) -> Vec<HashCite> {
    let Ok(c) = dcbor::CBOR::try_from_data(resp) else {
        return Vec::new();
    };
    let Ok(arr) = c.try_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let bytes = item.try_byte_string().ok()?;
            HashCite::decode(bytes.as_slice()).ok().map(|(c, _)| c)
        })
        .collect()
}

/// Insert verified records into the cache and the found set. The
/// cache re-checks signature/self-consistency/expiry at insert (the
/// same gates STORE uses) — lookup-side trust equals STORE-side.
fn insert_records(rt: &ProfileRuntime, records: Vec<Announce>, found: &mut Vec<Announce>) {
    let now = connectome_node::runtime::now_secs();
    let mut cache = rt.profile.cache.lock().expect("cache lock");
    for a in records {
        if cache.insert(a.clone(), Source::Dht, now).is_ok() {
            found.push(a);
        }
    }
}

/// Join: iterative_lookup(own id) seeded from cache contacts —
/// refreshes the table and advertises presence along the way. Empty
/// contacts is leaf mode (the task's loop handles that; this fn is
/// only called with contacts at hand).
pub async fn dht_join(rt: &ProfileRuntime, table: &mut RoutingTable) {
    let me = rt.crypto_id();
    let _records = iterative_lookup(rt, table, &me).await;
}
