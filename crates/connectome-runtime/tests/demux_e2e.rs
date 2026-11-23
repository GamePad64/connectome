//! Final-review I1: the shipped default combination (dht: true,
//! px_secs: 5) previously raced TWO accept_bi loops per peer — QUIC
//! delivers each inbound bi-stream to exactly one acceptor, so a
//! DHT request landing in the PX loop (or vice versa) was dropped
//! and the requester hung to timeout. One demuxer owns accept_bi now;
//! this test proves both verbs answer on the default config.

use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::Bus;
use connectome_node::profile::Profile;
use connectome_runtime::config::{Mode, RuntimeConfig};
use connectome_runtime::runtime::Runtime;
use std::sync::Arc;
use std::time::Duration;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("rt-demux-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn embed_rt(tag: &str) -> Arc<ProfileRuntime> {
    Arc::new(ProfileRuntime::bind(Profile::create(tag, &tmpdir(tag)).unwrap(), 0).unwrap())
}

fn signed_seed(
    rt: &ProfileRuntime,
    addr: std::net::SocketAddr,
) -> connectome_discovery::announce::Announce {
    use connectome_discovery::announce::{self};
    use connectome_discovery::roles::Roles;
    let id = rt.crypto_id();
    let mut a = connectome_discovery::announce::Announce {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_config_answers_both_px_and_dht() {
    let rt_a = embed_rt("a");
    let rt_b = embed_rt("b");
    let a_id = rt_a.crypto_id();
    let b_id = rt_b.crypto_id();
    let bus = Arc::new(Bus::new(32));
    rt_a.spawn_accept_loop(&bus);
    rt_b.spawn_accept_loop(&bus);

    // FULL production defaults: dht on AND px on (the combination no
    // earlier test exercised together — e2e_dht sets px_secs: 0,
    // e2e_px sets dht: false).
    let (runtime_a, _ha) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            mdns: false,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt_a),
    )
    .expect("build A");
    let (runtime_b, _hb) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            mdns: false,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt_b),
    )
    .expect("build B");

    let la = std::net::SocketAddr::from(([127, 0, 0, 1], rt_a.local_addr().unwrap().port()));
    let lb = std::net::SocketAddr::from(([127, 0, 0, 1], rt_b.local_addr().unwrap().port()));
    let now = connectome_node::runtime::now_secs();
    // The one crumb each way; dial both.
    let _ = rt_a.profile.cache.lock().unwrap().insert(
        signed_seed(&rt_b, lb),
        connectome_discovery::Source::Dht,
        now,
    );
    let _ = rt_b.profile.cache.lock().unwrap().insert(
        signed_seed(&rt_a, la),
        connectome_discovery::Source::Dht,
        now,
    );
    // B's own record in B's own cache (deterministic — the
    // publisher's first round races the exchange otherwise).
    let _ = rt_b.profile.cache.lock().unwrap().insert(
        signed_seed(&rt_b, lb),
        connectome_discovery::Source::Dht,
        now,
    );
    let out_ab = rt_a.dial(&b_id, &bus).await.expect("dial A→B");
    drop(out_ab);
    let out_ba = rt_b.dial(&a_id, &bus).await.expect("dial B→A");
    drop(out_ba);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(rt_a.session_count() >= 1, "A↔B up");

    runtime_a.tracker().update(vec![la]);
    runtime_b.tracker().update(vec![lb]);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // B's own record is in B's cache (publisher); A asks B over BOTH
    // verbs. Under the old double-scanner shape one of these two
    // exchanges raced a foreign accept loop and hung to timeout —
    // the outer 15 s guard turns that hang into a failure.
    // A seeded B's record already, so the digest filter legitimately
    // answers "nothing new" — the liveness claim is the ANSWER itself
    // (under the old double-scanner shape the request was dropped and
    // this read hung to timeout).
    let _px = {
        let sess = rt_a.session_get(&b_id).expect("A↔B session");
        let exchange = connectome_runtime::backends::px::px_exchange(&rt_a, &sess, 16);
        tokio::time::timeout(Duration::from_secs(15), exchange)
            .await
            .expect("px answered (not raced away)")
            .expect("px ok")
    };

    let dht = {
        use connectome_discovery::dht;
        use connectome_runtime::backends::dht::dht_exchange;
        let sess = rt_a.session_get(&b_id).expect("A↔B session");
        let resp = tokio::time::timeout(
            Duration::from_secs(15),
            dht_exchange(&sess, &dht::encode_find_node(&a_id)),
        )
        .await
        .expect("dht answered (not raced away)")
        .expect("dht exchange ok");
        !resp.is_empty()
    };
    assert!(dht, "dht answered");
}
