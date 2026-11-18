//! Task 6: publisher — refresh cycle math, signed_at monotonicity
//! (pin 4), address-change republish, dsrv fan-out end to end.

use connectome_discovery::roles::Roles;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::profile::Profile;
use connectome_runtime::config::{DsrvOriginCfg, DsrvTransport, Mode, RuntimeConfig};
use connectome_runtime::publisher::{
    PublishSinks, own_announce, publish_round, refresh_period_secs,
};
use connectome_runtime::runtime::Runtime;
use proptest::prelude::*;
use std::sync::Arc;
use std::time::Duration;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("rt-t6-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn embed_rt(tag: &str) -> Arc<ProfileRuntime> {
    Arc::new(ProfileRuntime::bind(Profile::create(tag, &tmpdir(tag)).unwrap(), 0).unwrap())
}

#[test]
fn refresh_period_is_ttl_over_2_1() {
    // Exact integer math: 3600 * 10 / 21 = 1714 (36000/21 = 1714.28…);
    // 60 * 10 / 21 = 28 (600/21 = 28.57…).
    assert_eq!(refresh_period_secs(3600), 1714);
    assert_eq!(refresh_period_secs(60), 28);
}

proptest! {
    // Spec §9: a node refreshes at ttl/2.1, so two periods always fit
    // inside one ttl — a lost publish still gets a second attempt
    // before the record dies. Integer math must never break this.
    #[test]
    fn refresh_guarantees_second_attempt(ttl in 60u32..=86_400) {
        let period = refresh_period_secs(ttl);
        prop_assert!(2 * period <= u64::from(ttl), "2*{period} exceeds ttl {ttl}");
        prop_assert!(period > 0, "period must be positive for ttl {ttl}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_publisher_signed_at_monotonic() {
    // Pin 4: the clock jumped backwards (NTP correction, VM restore).
    // The cached record says signed_at = 1_700_000_000; a round at
    // now = 1_699_999_900 must still produce a NEWER record
    // (last+1), or origins' last-wins rule would keep the old one
    // forever. The round is driven directly (no Runtime, no publisher
    // task) — the pin is about publish_round's own math. The seed's
    // ttl must outlive the real wall clock for the cache to admit it,
    // so it is maximal (u32) — the pin is signed_at, not liveness.
    let rt = embed_rt("t6mono");
    let now = connectome_node::runtime::now_secs();

    let seed_signed_at = 1_700_000_000u64;
    let mut seed = own_announce(
        &rt,
        vec![rt.local_addr().unwrap()],
        Roles::client(),
        u32::MAX,
        seed_signed_at,
        vec![],
    );
    seed.sign(&rt.profile.secret);
    rt.profile
        .cache
        .lock()
        .unwrap()
        .insert(seed.clone(), connectome_discovery::Source::Dht, now)
        .expect("seed record admitted");

    let sinks = PublishSinks::default();
    let back_then = 1_699_999_900u64;
    let produced = publish_round(
        &rt,
        &sinks,
        vec![rt.local_addr().unwrap()],
        Roles::client(),
        3600,
        back_then,
        vec![],
    )
    .await;
    assert_eq!(
        produced.signed_at,
        seed_signed_at + 1,
        "signed_at must be max(now, last+1): clock jumped back, record must still advance"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_change_triggers_republish() {
    // Tracker semantics checked on the runtime's own tracker (the
    // instance the publisher task watches): true on a changed set,
    // false on identical. Then drive the task by an address change
    // and observe a newer signed_at than the first round's.
    let rt = embed_rt("t6addr");
    let (runtime, handle) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt),
    )
    .unwrap();
    let tracker = runtime.tracker();
    tracker.update(vec!["10.0.0.1:1".parse().unwrap()]);
    assert!(
        !tracker.update(vec!["10.0.0.1:1".parse().unwrap()]),
        "identical set must not report a change"
    );
    assert!(
        tracker.update(vec!["10.0.0.2:1".parse().unwrap()]),
        "changed set must report a change"
    );

    // Wait for the publisher's immediate first round (it runs on the
    // spawned task, not inline in build).
    let id = rt.crypto_id();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let first_signed_at = loop {
        let hits = handle
            .lookup(&id, connectome_node::runtime::now_secs())
            .await
            .unwrap();
        if let Some(h) = hits.first() {
            break h.0.signed_at;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "publisher never ran its first round"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    // A new address arrives → an immediate round with a newer
    // signed_at. The local cache keeps multiple own records (one per
    // distinct signature — the last-wins rule is the origin's
    // contract, not the cache's); newest-first ordering means the
    // head of the list is the freshest round.
    tracker.update(vec!["10.0.0.9:1".parse().unwrap()]);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let hits = handle
            .lookup(&id, connectome_node::runtime::now_secs())
            .await
            .unwrap();
        let newest = hits.iter().map(|(a, _)| a.signed_at).max();
        if newest.is_some_and(|s| s > first_signed_at) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "address change never triggered a republish"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    runtime.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsrv_sink_puts_record() {
    // The publisher PUTs to every configured dsrv URL: spin a real
    // HTTP/1.1 origin (Task 3), let a round fire, and read the record
    // back from the origin's store.
    let rt = embed_rt("t6dsrv");
    let (runtime, handle) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            origin: Some(DsrvOriginCfg {
                bind: "127.0.0.1:0".parse().unwrap(),
                transport: DsrvTransport::Http1,
            }),
            cache_path: Some(tmpdir("t6dsrv-cache").join("cache.cbor")),
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt),
    )
    .unwrap();

    // The origin's URL comes from the runtime's own bind (a :0 bind's
    // port surfaces via origin_addr — Task 5 ruling). The sink client
    // is composed here: an insecure loopback hclient over plain
    // HTTP (the origin is the plain-HTTP/1.1 arm; no TLS involved).
    let port = runtime.origin_addr().expect("origin bound").port();
    let base = format!("http://127.0.0.1:{port}");
    let client = connectome_dsrv::client::DsrvClient::new(test_client());
    let read_client = connectome_dsrv::client::DsrvClient::new(test_client());
    let sinks = PublishSinks {
        dsrv: vec![(base.clone(), client)],
        ..PublishSinks::default()
    };
    let now = connectome_node::runtime::now_secs();
    let a = publish_round(
        &rt,
        &sinks,
        vec![rt.local_addr().unwrap()],
        Roles::client(),
        3600,
        now,
        vec![],
    )
    .await;

    // The origin holds the record.
    let got = read_client
        .get(&base, &a.crypto_id, connectome_node::runtime::now_secs())
        .await
        .expect("origin GET")
        .expect("record stored at the origin");
    assert_eq!(got.encode(), a.encode());

    handle.status().await.unwrap();
    runtime.stop().await;
}

/// Plain-TCP hclient for the loopback HTTP/1.1 origin: no TLS config
/// anywhere in the graph is fine — the URL scheme selects the TCP arm
/// and nothing upgrades it.
fn test_client() -> Arc<hclient::Client> {
    Arc::new(
        hclient::Client::builder(hclient_native::Native::new(
            hclient_rt_tokio::Tokio,
            hclient_tls_rustls::Rustls::danger_accept_invalid_certs(),
            hclient_dns::Overrides::new(hclient_dns_system::SystemDns::new(
                hclient_rt_tokio::Tokio,
            )),
        ))
        .build()
        .expect("client builds"),
    )
}

// -- realm claims (plan 9, spec §2) ----------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_announce_carries_claims_and_signs_them() {
    let rt = embed_rt("t6realm");
    let realm = {
        let mut d = [0u8; 32];
        d[0] = 7;
        connectome_crypto::hashcite::HashCite::new_sha256(&d)
    };
    let realms = vec![realm.clone()];
    let a = own_announce(
        &rt,
        vec![rt.local_addr().unwrap()],
        Roles::client(),
        3600,
        1_700_000_000,
        realms.clone(),
    );
    assert_eq!(a.realms, realms, "own announce carries the claims");
    let mut signed = a.clone();
    signed.sign(&rt.profile.secret);
    assert!(signed.verify(), "signature covers the claims");
    // Mutation pin (preimage coverage end to end).
    let mut back =
        connectome_discovery::announce::Announce::decode(&signed.encode()).unwrap();
    back.realms[0] = {
        let mut d = [0u8; 32];
        d[0] = 8;
        connectome_crypto::hashcite::HashCite::new_sha256(&d)
    };
    assert!(!back.verify(), "mutated claim must die at verify");

    // publish_round threads the claims into the produced record.
    let sinks = PublishSinks::default();
    let produced = publish_round(
        &rt,
        &sinks,
        vec![rt.local_addr().unwrap()],
        Roles::client(),
        3600,
        1_700_000_000,
        realms,
    )
    .await;
    assert_eq!(
        produced.realms,
        vec![{
            let mut d = [0u8; 32];
            d[0] = 7;
            connectome_crypto::hashcite::HashCite::new_sha256(&d)
        }],
        "publish_round carries the claims"
    );
}
