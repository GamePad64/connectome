//! Task 5: Runtime/Handle skeleton — build/stop roundtrip, stop word
//! (pin 7, both halves), persistence, embed/attach/auto modes.
//!
//! All tests run on a multi-thread runtime: `Runtime::build` resolves
//! the origin bind via `block_in_place`, which requires it.

use connectome_discovery::announce::{self, Announce};
use connectome_discovery::cache::DiscoveryCache;
use connectome_discovery::roles::Roles;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::profile::Profile;
use connectome_runtime::config::{DsrvOriginCfg, DsrvTransport, Mode, RuntimeConfig};
use connectome_runtime::runtime::{BuildError, Runtime};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rt-t5-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The node's own record: signed by the profile key, pubkey consistent
/// with its crypto-ID — exactly what `Handle::publish` must accept.
fn own_record(rt: &ProfileRuntime) -> Announce {
    let id = rt.crypto_id();
    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec![rt.local_addr().unwrap()],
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
async fn embed_build_and_stop_roundtrip() {
    let rt =
        Arc::new(ProfileRuntime::bind(Profile::create("t5a", &tmpdir("a")).unwrap(), 0).unwrap());
    let cache_path = tmpdir("cache-a").join("cache.cbor");

    let (runtime, handle) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            cache_path: Some(cache_path.clone()),
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt),
    )
    .expect("build");

    let a = own_record(&rt);
    handle.publish(&a).await.expect("publish");
    let hits = handle
        .lookup(&rt.crypto_id(), connectome_node::runtime::now_secs())
        .await
        .expect("lookup");
    // The publisher task (Task 6) races its own first round, so the
    // cache may already hold the profile's published record too.
    assert!(
        hits.iter().any(|(h, _)| h.encode() == a.encode()),
        "the published record is in the cache"
    );

    runtime.stop().await;

    // The cache persisted to disk and reloads through node's loader:
    // the published record (the test's or the publisher's own —
    // either survives) is present after the reload.
    assert!(cache_path.exists(), "cache file written on stop");
    let reloaded = connectome_node::runtime::load_cache(DiscoveryCache::default(), &cache_path)
        .expect("reload");
    assert!(reloaded.size() >= 1, "record survived the roundtrip");
    let own = rt.crypto_id();
    assert!(
        reloaded
            .lookup(&own)
            .iter()
            .any(|h| h.encode() == a.encode()),
        "the exact published record survived the roundtrip"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_stop_word_blocks_publishes() {
    // Pin 7 (Handle half): after stop(), publish is refused by name
    // and the refused record never lands in the cache.
    let rt =
        Arc::new(ProfileRuntime::bind(Profile::create("t5b", &tmpdir("b")).unwrap(), 0).unwrap());
    let (runtime, handle) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt),
    )
    .expect("build");

    let a = own_record(&rt);
    runtime.stop().await;

    assert_eq!(
        handle.publish(&a).await.expect_err("stopped"),
        "stopped",
        "publish after stop must be refused by name"
    );
    let hits = handle
        .lookup(&rt.crypto_id(), connectome_node::runtime::now_secs())
        .await
        .expect("lookup still answers from cache");
    // The refused record never landed: every hit that IS in the cache
    // is the publisher task's own earlier round, not `a` (distinct
    // signature — the publisher signed with the current address set).
    assert!(
        hits.iter().all(|(h, _)| h.encode() != a.encode()),
        "the refused record never landed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_joins_origin_task() {
    // Pin 7 (task half): the origin answers before the stop word and
    // refuses after; `stop()` completes inside the timeout — the word
    // demonstrably reached the task.
    let rt =
        Arc::new(ProfileRuntime::bind(Profile::create("t5c", &tmpdir("c")).unwrap(), 0).unwrap());
    let (runtime, handle) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            // Pin 7's unit is the origin: other backends off so the
            // counter isolates it (publish still fires — sources
            // below is a >= assert).
            mdns: false,
            px_secs: 0,
            origin: Some(DsrvOriginCfg {
                bind: "127.0.0.1:0".parse().unwrap(),
                transport: DsrvTransport::Http1,
            }),
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt),
    )
    .expect("build");

    // The task counter sees the origin task (plus the publisher, which
    // races its first round); the cache starts empty.
    let status = handle.status().await.expect("status");
    assert_eq!(status.mode, "embed");
    assert!(status.sources >= 1, "origin task alive");
    assert_eq!(status.entries, 0);

    let addr = runtime.origin_addr().expect("origin bound");
    let answered = raw_get(addr, "/.well-known/dsrv").await;
    assert!(
        answered
            .as_deref()
            .is_some_and(|t| t.starts_with("HTTP/1.1 200")),
        "origin answers well-known before stop, got {answered:?}"
    );

    tokio::time::timeout(Duration::from_secs(5), runtime.stop())
        .await
        .expect("stop joins origin task inside 5s");

    // After stop the port must refuse: connect either fails outright
    // (listener dropped) or the test fails — a live origin here means
    // the word never reached the task.
    match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
        Err(_) => panic!("port neither accepts nor refuses — task may still hold it"),
        Ok(Ok(_)) => panic!("origin still serving after stop"),
        Ok(Err(_)) => {} // connection refused — the listener is gone
    }
}

/// One plain HTTP/1.1 exchange against the origin, response as text.
async fn raw_get(addr: SocketAddr, path: &str) -> Option<String> {
    let mut s = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .ok()?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lookup_filters_expired() {
    let rt =
        Arc::new(ProfileRuntime::bind(Profile::create("t5d", &tmpdir("d")).unwrap(), 0).unwrap());
    let (runtime, handle) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt),
    )
    .expect("build");

    let a = own_record(&rt);
    handle.publish(&a).await.expect("publish");

    // Record ttl is 3600; one second past it the record is dead and
    // never surfaces.
    let far = connectome_node::runtime::now_secs() + 3601;
    let hits = handle.lookup(&rt.crypto_id(), far).await.expect("lookup");
    assert!(hits.is_empty(), "expired records never surface");

    runtime.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_mode_refuses_when_no_daemon() {
    let rt =
        Arc::new(ProfileRuntime::bind(Profile::create("t5e", &tmpdir("e")).unwrap(), 0).unwrap());
    let res = Runtime::build(
        RuntimeConfig {
            mode: Mode::Attach,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt),
    );
    match res {
        Err(BuildError::Attach(msg)) => {
            assert!(!msg.is_empty(), "the refusal names itself");
        }
        Err(e) => panic!("attach with no daemon must refuse as Attach, refused as {e} instead"),
        Ok(_) => panic!("attach with no daemon must not build"),
    };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_falls_back_to_embed() {
    // No daemon anywhere to attach to: Auto resolves to embed.
    let rt =
        Arc::new(ProfileRuntime::bind(Profile::create("t5f", &tmpdir("f")).unwrap(), 0).unwrap());
    let (runtime, handle) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Auto,
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt),
    )
    .expect("auto falls back");
    let status = handle.status().await.expect("status");
    assert_eq!(status.mode, "embed");
    runtime.stop().await;
}

// -- final-review I5: the daemon config validates `transport = "h3"`,
// README documents it, STATUS claims dsrv server mode landed — the
// runtime must actually BUILD an h3 origin, not refuse by name (the
// h3 server exists and passes conformance as a library).

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_origin_builds_and_stops() {
    let rt =
        Arc::new(ProfileRuntime::bind(Profile::create("t-h3", &tmpdir("h3")).unwrap(), 0).unwrap());
    let (runtime, _handle) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            mdns: false,
            dht: false,
            px_secs: 0,
            origin: Some(connectome_runtime::config::DsrvOriginCfg {
                bind: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
                transport: connectome_runtime::config::DsrvTransport::H3,
            }),
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt),
    )
    .expect("h3 origin builds (no named refusal)");
    runtime.stop().await;
}

// -- final-review I6 inverted (meshveil consumption design §3.3): a
// set admission policy is now live law, not a named refusal — the
// install must actually gate admission (a refused id's record lands
// nowhere), never silently mean open admission.

#[tokio::test]
async fn set_policy_gates_admission() {
    let rt = Arc::new(
        ProfileRuntime::bind(Profile::create("t-pol", &tmpdir("pol")).unwrap(), 0).unwrap(),
    );
    // An empty static policy: admits nobody (not even self — the
    // self-admission law is the policy's business, the gate only
    // asks it).
    let (runtime, handle) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Embed,
            mdns: false,
            dht: false,
            px_secs: 0,
            policy: Some(Arc::new(connectome_discovery::policy::StaticPolicy::new(
                vec![],
            ))),
            ..RuntimeConfig::default()
        },
        Arc::clone(&rt),
    )
    .expect("policy installs at build");
    // A foreign signed record refused at the Handle door.
    let foreign_sk =
        connectome_crypto::signature::CompositeSecretKey::from_parts(&[21; 32], &[22; 32]).unwrap();
    let fid = connectome_crypto::cryptoid::crypto_id(&foreign_sk.public());
    let mut a = connectome_discovery::announce::Announce {
        crypto_id: fid.clone(),
        cert_hash: fid.clone(),
        addresses: vec!["127.0.0.1:45000".parse().unwrap()],
        relays: vec![],
        roles: connectome_discovery::roles::Roles::client(),
        signed_at: connectome_node::runtime::now_secs(),
        ttl_secs: 600,
        realms: vec![],
        sig: connectome_discovery::announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: {
            let pk = foreign_sk.public();
            pk.ed
                .iter()
                .copied()
                .chain(pk.mldsa.iter().copied())
                .collect()
        },
    };
    a.sign(&foreign_sk);
    let err = handle
        .publish(&a)
        .await
        .expect_err("the empty policy refuses every id");
    assert!(err.contains("policy"), "names the law: {err}");
    let poisoned = rt
        .profile
        .cache
        .lock()
        .unwrap()
        .lookup(&fid)
        .iter()
        .any(|x| x.crypto_id == fid);
    assert!(!poisoned, "refused record lands nothing");
    runtime.stop().await;
}
