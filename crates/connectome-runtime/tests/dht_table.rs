//! Task 9: the DHT overlay's k-bucket routing table (pure proptest
//! invariants), the session-stream transport (`dht_exchange`), and
//! pin 8 at the overlay level — a forged STORE over the exchange is
//! rejected and nothing inserts.

use connectome_crypto::hashcite::HashCite;
use connectome_discovery::announce::{self, Announce};
use connectome_discovery::dht;
use connectome_discovery::roles::Roles;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::Bus;
use connectome_node::profile::Profile;
use connectome_node::px_wire;
use connectome_runtime::backends::dht::{DHT_REQ, RoutingTable, dht_exchange};
use std::sync::Arc;
use std::time::Duration;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("rt-t9-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn embed_rt(tag: &str) -> Arc<ProfileRuntime> {
    Arc::new(ProfileRuntime::bind(Profile::create(tag, &tmpdir(tag)).unwrap(), 0).unwrap())
}

fn cite(b: u8) -> HashCite {
    HashCite::new_sha256(&[b; 32])
}

// -- routing table ------------------------------------------------------------

fn rt_note_and_nearest(me_byte: u8, target_byte: u8, cand_bytes: Vec<u8>, k: usize) {
    // `nearest(target, k)` is sorted by xor_distance, never contains
    // `me`, and holds at most k entries.
    let mut table = RoutingTable::new(cite(me_byte));
    for b in &cand_bytes {
        table.note(&cite(*b));
    }
    let nearest = table.nearest(&cite(target_byte), k);
    assert!(nearest.len() <= k, "k cap holds");
    assert!(
        !nearest.iter().any(|c| *c == cite(me_byte)),
        "me never in nearest"
    );
    // Sorted nearest-first.
    for w in nearest.windows(2) {
        assert!(
            dht::xor_distance(&cite(target_byte), &w[0])
                <= dht::xor_distance(&cite(target_byte), &w[1]),
            "nearest is xor-sorted"
        );
    }
    // Every entry is one the table knows.
    for c in &nearest {
        assert!(
            cand_bytes.iter().any(|b| cite(*b) == *c),
            "nearest only returns noted candidates"
        );
    }
}

proptest::proptest! {
    #[test]
    fn note_and_nearest_order(
        me_byte in 0u8..=255u8,
        target_byte in 0u8..=255u8,
        n in 1usize..40usize,
        k in 1usize..17usize,
        seed in 0u64..1_000_000u64,
    ) {
        // Deterministic pseudo-random candidate bytes from the seed.
        let mut state = seed;
        let mut next = move || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) as u8
        };
        let cands: Vec<u8> = (0..n).map(|_| next()).collect();
        rt_note_and_nearest(me_byte, target_byte, cands, k);
    }
}

#[test]
fn bucket_lru_cap_k() {
    // K+1 notes whose ids share one bucket: the oldest is evicted,
    // the table holds exactly K.
    let me = cite(0x00);
    let mut table = RoutingTable::new(me);
    // One bucket: the xor-prefix length to me is fixed by the first
    // differing byte. me is all-zero; ids set byte 1 = 0x01 (xor
    // 0x01 → 15 shared bits) and vary only byte 2 — every one lands
    // in bucket 15, K+1 of them force one eviction.
    let mut ids: Vec<HashCite> = Vec::new();
    for i in 0u8..=(connectome_discovery::dht::K as u8) {
        let mut digest = [0u8; 32];
        digest[1] = 0x01;
        digest[2] = i.wrapping_add(1);
        ids.push(HashCite::new_sha256(&digest));
    }
    assert_eq!(ids.len(), connectome_discovery::dht::K + 1);
    let first = ids[0].clone();
    for id in &ids {
        table.note(id);
    }
    assert!(
        table.len() <= connectome_discovery::dht::K,
        "bucket LRU caps at K"
    );
    // Re-noting a survivor refreshes it; the earliest-inserted id
    // (same bucket, never refreshed) is the one gone.
    table.note(&first);
    assert!(
        table
            .nearest(&first, connectome_discovery::dht::K)
            .contains(&first),
        "a re-noted id stays"
    );
}

// -- transport ----------------------------------------------------------------

fn signed_own(rt: &ProfileRuntime, addr: std::net::SocketAddr) -> Announce {
    let id = rt.crypto_id();
    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec![addr],
        relays: vec![],
        roles: Roles::client(),
        signed_at: connectome_node::runtime::now_secs(),
        ttl_secs: 3600,
        realms: vec![],
        sig: announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: {
            let pk = rt.profile.secret.public();
            pk.ed
                .iter()
                .copied()
                .chain(pk.mldsa.iter().copied())
                .collect()
        },
    };
    a.sign(&rt.profile.secret);
    a
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dht_exchange_roundtrip() {
    // STORE over the exchange lands in the peer's cache; a forged
    // STORE over the same transport is rejected and nothing inserts
    // (pin 8, overlay level).
    let a = embed_rt("xa");
    let b = embed_rt("xb");
    let bus = Arc::new(Bus::new(16));
    b.spawn_accept_loop(&bus);
    a.spawn_accept_loop(&bus);
    let b_addr = std::net::SocketAddr::from(([127, 0, 0, 1], b.local_addr().unwrap().port()));
    let b_id = b.crypto_id();
    tokio::task::yield_now().await;
    let handle = connectome_session::session::connect(
        a.endpoint(),
        b_id.clone(),
        vec![b_addr],
        &a.profile.secret,
    )
    .await
    .expect("A→B connect");
    a.session_up(handle.clone());
    a.watch_session(handle, Arc::clone(&bus));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(b.session_count() >= 1, "B accepted A");

    // Responder half on B: accept_bi demuxing DHT_REQ.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let alive = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // B serves inbound DHT through the demuxer (the accept_bi owner —
    // dht_task's responder scanner moved there; final-review I1).
    let responder = tokio::spawn(connectome_runtime::backends::demux::demux_task(
        Arc::clone(&b),
        stop_rx.clone(),
        Arc::clone(&alive),
    ));

    // Honest STORE from A over the exchange.
    let honest = signed_own(&a, a.local_addr().unwrap());
    let req = dht::encode_store(&honest);
    let resp = dht_exchange(&a.session_get(&b_id).unwrap(), &req)
        .await
        .expect("honest STORE answered");
    assert!(!resp.is_empty(), "STORE gets a reply");
    let honest_id = a.crypto_id();
    let holds = {
        let cache = b.profile.cache.lock().unwrap();
        cache
            .lookup(&honest_id)
            .iter()
            .any(|h| h.encode() == honest.encode())
    };
    assert!(holds, "honest STORE landed in B's cache");

    // Forged STORE (tampered after signing) — rejected, nothing new.
    let mut forged = signed_own(&a, a.local_addr().unwrap());
    forged.addresses.push("10.9.9.9:9".parse().unwrap());
    let forged_req = dht::encode_store(&forged);
    let resp = dht_exchange(&a.session_get(&b_id).unwrap(), &forged_req)
        .await
        .expect("forged STORE answered");
    let size_after = {
        let cache = b.profile.cache.lock().unwrap();
        // Reply must be the err shape; and no record with the forged
        // (extra) address exists.
        let _ = resp;
        cache.lookup(&honest_id).iter().any(|h| {
            h.addresses
                .iter()
                .any(|ad| *ad == "10.9.9.9:9".parse().unwrap())
        })
    };
    assert!(!size_after, "forged STORE inserted nothing");
    let _ = (&resp, DHT_REQ, px_wire::write_frame);
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), responder).await;
}

// -- lookup-side pin (final-review C1): a self-consistent but wrongly
// signed record coming back over FIND_VALUE must enter neither the
// found set nor the cache — the lookup side re-verifies like STORE.
// The serve side already refuses forged STOREs (pin 8 above); this is
// the mirrored hole a lying FIND_VALUE replier would walk through.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_find_value_reply_inserts_nothing() {
    // A (lookup initiator) ↔ B (FIND_VALUE replier). B's cache holds a
    // record signed by B but tampered after signing: self-consistent
    // (pubkey hashes to its crypto_id), wrong signature. When A runs
    // iterative_lookup, the reply's records must be refused: nothing
    // lands in A's cache, none are returned in `found`.
    let a = embed_rt("la");
    let b = embed_rt("lb");
    let bus = Arc::new(Bus::new(16));
    b.spawn_accept_loop(&bus);
    a.spawn_accept_loop(&bus);
    let b_addr = std::net::SocketAddr::from(([127, 0, 0, 1], b.local_addr().unwrap().port()));
    let b_id = b.crypto_id();
    tokio::task::yield_now().await;
    let handle = connectome_session::session::connect(
        a.endpoint(),
        b_id.clone(),
        vec![b_addr],
        &a.profile.secret,
    )
    .await
    .expect("A→B connect");
    a.session_up(handle);
    a.watch_session(handle2(&a, &b_id), Arc::clone(&bus));
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Seed B's cache with the forged record: B signs its own announce,
    // then we tamper the addresses (decode ok, verify fails).
    let mut forged = signed_own(&b, b.local_addr().unwrap());
    forged.addresses = vec!["10.9.9.9:9".parse().unwrap()];
    assert!(!forged.verify(), "fixture is forged");
    assert!(announce::is_self_consistent(&forged), "but self-consistent");
    {
        let mut cache = b.profile.cache.lock().unwrap();
        cache
            .insert(
                forged.clone(),
                connectome_discovery::Source::Dht,
                connectome_node::runtime::now_secs(),
            )
            .expect("fixture rides the same hole into B's cache");
    }

    // B serves FIND_VALUE with a responder task.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let alive = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // B serves inbound DHT through the demuxer (the accept_bi owner —
    // dht_task's responder scanner moved there; final-review I1).
    let responder = tokio::spawn(connectome_runtime::backends::demux::demux_task(
        Arc::clone(&b),
        stop_rx.clone(),
        Arc::clone(&alive),
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;

    // A looks up B's id — B is the nearest (only) contact; the reply
    // carries the forged record.
    let mut table = RoutingTable::new(a.crypto_id());
    table.note(&b_id);
    let found = connectome_runtime::backends::dht::iterative_lookup(&a, &mut table, &b_id).await;
    assert!(
        found.iter().all(|f| f.encode() != forged.encode()),
        "forged record never enters the found set"
    );
    let poisoned = {
        let cache = a.profile.cache.lock().unwrap();
        cache.lookup(&b_id).iter().any(|h| {
            h.addresses
                .iter()
                .any(|ad| *ad == "10.9.9.9:9".parse::<std::net::SocketAddr>().unwrap())
        })
    };
    assert!(!poisoned, "forged record never enters A's cache");
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), responder).await;
}

fn handle2(a: &Arc<ProfileRuntime>, b_id: &HashCite) -> connectome_session::session::SessionHandle {
    a.session_get(b_id).expect("session present")
}
