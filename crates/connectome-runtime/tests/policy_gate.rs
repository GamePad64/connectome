//! The policy gate: five entry points, one law — a refused id's
//! record lands nowhere. Spec §3.3 (meshveil consumption design):
//! cache admission is members-only when a policy is set.
use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::CompositeSecretKey;
use connectome_discovery::announce::Announce;
use connectome_discovery::policy::SubnetPolicy;
use connectome_discovery::roles::Roles;
use connectome_node::endpoint::ProfileRuntime;
use connectome_node::profile::Profile;
use connectome_runtime::config::{Mode, NatMode, RuntimeConfig};
use std::sync::Arc;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("policy-gate-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Admit-list policy over 34-byte cite triples.
struct Allow(Vec<[u8; 34]>);
impl SubnetPolicy for Allow {
    fn admit(&self, id: &HashCite) -> bool {
        let mut t = [0u8; 34];
        id.encode(&mut t).is_ok() && self.0.contains(&t)
    }
    fn tier(&self) -> &'static str {
        "test-allow"
    }
}

fn composite(triple_seed: u8) -> CompositeSecretKey {
    CompositeSecretKey::from_parts(&[triple_seed; 32], &[triple_seed.wrapping_add(1); 32]).unwrap()
}

fn signed_announce(secret: &CompositeSecretKey) -> Announce {
    let id = crypto_id(&secret.public());
    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["127.0.0.1:44000".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: connectome_node::runtime::now_secs(),
        ttl_secs: 600,
        realms: vec![],
        sig: connectome_discovery::announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: {
            let pk = secret.public();
            pk.ed
                .iter()
                .copied()
                .chain(pk.mldsa.iter().copied())
                .collect()
        },
    };
    a.sign(secret);
    a
}

/// Foreign member of nobody: a synthetic key whose id no policy names.
fn foreign() -> (CompositeSecretKey, Announce, HashCite) {
    let sk = composite(11);
    let a = signed_announce(&sk);
    let id = crypto_id(&sk.public());
    (sk, a, id)
}

/// Just the foreign id (presence asserts use it).
fn foreign_id() -> (CompositeSecretKey, HashCite) {
    let sk = composite(11);
    let id = crypto_id(&sk.public());
    (sk, id)
}

fn embed_rt(tag: &str) -> Arc<ProfileRuntime> {
    Arc::new(ProfileRuntime::bind(Profile::create(tag, &tmpdir(tag)).unwrap(), 0).unwrap())
}

/// Build an embed runtime over `rt` with `policy` installed (all
/// backends off — the gates under test are called directly).
fn build_with(rt: Arc<ProfileRuntime>, policy: Option<Arc<dyn SubnetPolicy>>) {
    let cfg = RuntimeConfig {
        mode: Mode::Embed,
        mdns: false,
        px_secs: 0,
        dht: false,
        nat: NatMode::Off,
        policy,
        ..RuntimeConfig::with_defaults()
    };
    let (_runtime, _handle) = connectome_runtime::runtime::Runtime::build(cfg, Arc::clone(&rt))
        .expect("policy now installs, not refuses");
}

fn self_only_policy(rt: &ProfileRuntime) -> Arc<dyn SubnetPolicy> {
    let mut t = [0u8; 34];
    rt.crypto_id().encode(&mut t).expect("cite fits");
    Arc::new(Allow(vec![t]))
}

// -- 1. DHT STORE ------------------------------------------------------------

/// The DHT STORE answer path (`serve_store` routed through
/// `serve_dht_body`) must refuse a record the policy refuses: the
/// cache stays empty even though the record verifies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_store_lands_nothing() {
    let b = embed_rt("pg-store");
    build_with(Arc::clone(&b), Some(self_only_policy(&b)));
    let (_sk, ann, fid) = foreign();

    let body = connectome_discovery::dht::encode_store(&ann);
    let mut cache = b.profile.cache.lock().unwrap();
    let contacts = Vec::new();
    let admit = |id: &HashCite| b.policy_allows(id);
    let resp = connectome_runtime::backends::dht::serve_dht_body(
        &body,
        &mut cache,
        &admit,
        &contacts,
        connectome_node::runtime::now_secs(),
    );
    drop(cache);
    assert!(
        String::from_utf8_lossy(&resp).contains("err") || resp.windows(3).any(|w| w == b"err"),
        "STORE answered with the err shape"
    );
    let poisoned = b
        .profile
        .cache
        .lock()
        .unwrap()
        .lookup(&fid)
        .iter()
        .any(|a| a.crypto_id == fid);
    assert!(!poisoned, "refused id's STORE lands nothing");
}

// -- 2. PX reply ---------------------------------------------------------------

/// A's PX exchange inserts reply records as Source::Px; a record the
/// policy refuses must be dropped at that insert.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_px_reply_lands_nothing() {
    let a = embed_rt("pg-px-a");
    let b = embed_rt("pg-px-b");
    build_with(Arc::clone(&a), Some(self_only_policy(&a)));

    let bus = Arc::new(connectome_node::events::Bus::new(16));
    b.spawn_accept_loop(&bus);
    a.spawn_accept_loop(&bus);
    let b_addr = std::net::SocketAddr::from(([127, 0, 0, 1], b.local_addr().unwrap().port()));
    let b_id = b.crypto_id();
    tokio::task::yield_now().await;
    let sess = connectome_session::session::connect(
        a.endpoint(),
        b_id.clone(),
        vec![b_addr],
        &a.profile.secret,
    )
    .await
    .expect("A→B connect");
    a.session_up(sess);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    // B's cache pre-seeded with the foreign record (B has no policy —
    // it holds and serves whatever; the law bites at A's insert).
    let (_sk, ann, _fid) = foreign();
    b.profile
        .cache
        .lock()
        .unwrap()
        .insert(
            ann.clone(),
            connectome_discovery::Source::Dht,
            connectome_node::runtime::now_secs(),
        )
        .expect("B's open cache holds the fixture");

    let (b_stop_tx, b_stop_rx) = tokio::sync::watch::channel(false);
    let alive = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let b_task = tokio::spawn(connectome_runtime::backends::demux::demux_task(
        Arc::clone(&b),
        b_stop_rx,
        Arc::clone(&alive),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let inserted = connectome_node::px_wire::px_exchange(&a, &a.session_get(&b_id).unwrap(), 16)
        .await
        .expect("exchange answered");
    let _ = b_stop_tx.send(true);
    b_task.abort();
    assert_eq!(inserted, 0, "foreign reply inserts nothing");
    let (_, afid) = foreign_id();
    let poisoned = a
        .profile
        .cache
        .lock()
        .unwrap()
        .lookup(&afid)
        .iter()
        .any(|x| x.crypto_id == afid);
    assert!(
        !poisoned,
        "A's cache holds no foreign record under the policy"
    );
}

// -- 3. dsrv PUT ---------------------------------------------------------------

/// The origin's PUT arm gates before `handle_put` when a policy rides
/// the origin config: refused record → 403-shaped refusal, nothing in
/// the origin's store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_dsrv_put_lands_nothing() {
    // The gate rides OriginConfig; here the gate mirrors what the
    // runtime's origin spawn injects from the profile's policy: the
    // owner's id is the only admitted one.
    let owner = embed_rt("pg-dsrv");
    let owner_id = owner.crypto_id();

    let gate = {
        let mut t = [0u8; 34];
        owner_id.encode(&mut t).expect("cite fits");
        let allow: std::collections::HashSet<[u8; 34]> = [t].into_iter().collect();
        Arc::new(move |wire: &[u8; 34]| allow.contains(wire))
    };

    let (_sk, ann, fid) = foreign();
    let bytes = ann.encode();
    let key = connectome_crypto::cryptoid::to_hex(&fid);

    let h = connectome_dsrv::origin::serve_http1(connectome_dsrv::origin::OriginConfig {
        bind: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        store_capacity: 64,
        policy: Some(gate),
    })
    .await
    .expect("origin binds");

    // PUT the foreign record (hclient insecure-TLS stack not needed —
    // http1 is plain). Drive it with a raw TCP exchange.
    let req = format!(
        "PUT /v1/kv/{key} HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let mut stream = tokio::net::TcpStream::connect(h.local_addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut buf),
    )
    .await
    .expect("reply arrives");
    let head = String::from_utf8_lossy(&buf);
    assert!(
        head.starts_with("HTTP/1.1 403"),
        "refused PUT answers 403 (Refusal::Forged's shape), got: {head}"
    );

    // GET it back → 404, the store holds nothing.
    let req = format!("GET /v1/kv/{key} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    let mut stream = tokio::net::TcpStream::connect(h.local_addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut buf),
    )
    .await
    .expect("reply arrives");
    let head = String::from_utf8_lossy(&buf);
    assert!(
        head.starts_with("HTTP/1.1 404"),
        "refused record is not stored, got: {head}"
    );
    h.stop();
}

// -- 4. Handle::publish ----------------------------------------------------------

/// `Handle::publish` (the attach clients' core path) refuses a record
/// the policy refuses — named error, cache empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_ipc_publish_refused() {
    let rt = embed_rt("pg-pub");
    let (_sk, ann, _fid) = foreign();

    // Embed mode with the policy in config: the install and the
    // Handle come from one build (the shape attach clients ride).
    let cfg = RuntimeConfig {
        mode: Mode::Embed,
        mdns: false,
        px_secs: 0,
        dht: false,
        nat: NatMode::Off,
        policy: Some(self_only_policy(&rt)),
        ..RuntimeConfig::with_defaults()
    };
    let (_r, h) = connectome_runtime::runtime::Runtime::build(cfg, Arc::clone(&rt))
        .expect("policy installs, build answers");
    let err = h
        .publish(&ann)
        .await
        .expect_err("policy refuses the foreign record");
    assert!(err.contains("policy"), "names the law: {err}");
    assert_eq!(
        rt.profile.cache.lock().unwrap().size(),
        0,
        "refused publish lands nothing"
    );
}

// -- 5. mDNS ----------------------------------------------------------------------

/// An inbound mDNS record for a foreign id is dropped at the insert
/// (the driver's event channel, as the existing rig feeds it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_mdns_record_lands_nothing() {
    let rt = embed_rt("pg-mdns");
    build_with(Arc::clone(&rt), Some(self_only_policy(&rt)));
    let (_sk, ann, _fid) = foreign();

    // The backend's insert is the mdns_task body's cache insert; drive
    // the same decision the task makes: build a resolved event-shaped
    // announce and feed the backend's insert path via the exported
    // helper (the task's inline block is the code under test — the
    // helper carries it so both the task and this test call ONE site).
    connectome_runtime::backends::mdns::insert_resolved(
        &rt,
        ann,
        connectome_node::runtime::now_secs(),
    );
    let (_, fid) = foreign_id();
    let poisoned = rt
        .profile
        .cache
        .lock()
        .unwrap()
        .lookup(&fid)
        .iter()
        .any(|a| a.crypto_id == fid);
    assert!(!poisoned, "foreign mDNS record lands nothing");
}

// -- self-admission ---------------------------------------------------------------

/// The node's own id passes the gate: publish lands (cache size 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_record_always_admitted() {
    let rt = embed_rt("pg-self");
    let own = signed_announce(&rt.profile.secret);
    let cfg = RuntimeConfig {
        mode: Mode::Embed,
        mdns: false,
        px_secs: 0,
        dht: false,
        nat: NatMode::Off,
        policy: Some(self_only_policy(&rt)),
        ..RuntimeConfig::with_defaults()
    };
    let (_r, h) =
        connectome_runtime::runtime::Runtime::build(cfg, Arc::clone(&rt)).expect("embed builds");
    h.publish(&own).await.expect("own record admitted");
    let holds = rt
        .profile
        .cache
        .lock()
        .unwrap()
        .lookup(&rt.crypto_id())
        .iter()
        .any(|a| a.encode() == own.encode());
    assert!(holds, "own record sits in the cache under the policy");
}

/// The policy is readable/settable on the ProfileRuntime directly
/// (hosts that rebuild the policy on a new document version use this;
/// the meshveil status prints the tier).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_is_readable_from_the_profile_runtime() {
    let rt = embed_rt("pg-tier");
    assert!(rt.policy_allows(&rt.crypto_id()), "open by default");
    let (_sk, ann, fid) = foreign();
    assert!(rt.policy_allows(&fid), "no policy: everything admits");
    let _ = ann;
    rt.set_policy(Some(self_only_policy(&rt)));
    assert!(rt.policy_allows(&rt.crypto_id()));
    assert!(!rt.policy_allows(&fid));
}

// -- realm STORE gate (plan 9, spec §5) ------------------------------------------

#[test]
fn serve_dht_body_gates_realm_store() {
    // Mutation-pinned: the TAG_STORE_REALM verb through the responder's
    // dispatch — refused id's record lands nowhere; admitted id's lands
    // and the realm index fills.
    use connectome_crypto::hashcite::HashCite;
    use connectome_discovery::cache::DiscoveryCache;
    use connectome_discovery::dht;

    let realm = {
        let mut d = [0u8; 32];
        d[0] = 42;
        HashCite::new_sha256(&d)
    };
    let (member_sk, mut member, _) = foreign();
    member.realms = vec![realm.clone()];
    member.sign(&member_sk);

    let cache = DiscoveryCache::new(64);
    let mut cache = cache;

    // Stranger (id nobody allows) files itself into the realm.
    let (stranger_sk, mut stranger, _) = foreign_id_call();
    stranger.realms = vec![realm.clone()];
    stranger.sign(&stranger_sk);
    let allowed: std::collections::HashSet<[u8; 34]> = {
        let mut t = [0u8; 34];
        member.crypto_id.encode(&mut t).unwrap();
        [t].into_iter().collect()
    };
    let admit = |id: &HashCite| {
        let mut t = [0u8; 34];
        id.encode(&mut t).is_ok() && allowed.contains(&t)
    };
    let req = dht::encode_store_realm(&realm, &stranger);
    let resp = connectome_runtime::backends::dht::serve_dht_body(
        &req,
        &mut cache,
        &admit,
        &[],
        1_700_000_000,
    );
    assert!(
        !resp.is_empty(),
        "stranger's realm STORE must be refused (named reply)"
    );
    assert!(cache.lookup_by_realm(&realm).is_empty());

    // The member's own realm STORE passes.
    let req = dht::encode_store_realm(&realm, &member);
    let _ = connectome_runtime::backends::dht::serve_dht_body(
        &req,
        &mut cache,
        &admit,
        &[],
        1_700_000_000,
    );
    assert_eq!(cache.lookup_by_realm(&realm).len(), 1);
}

/// Local helper mirroring `foreign()` but returning the secret key too
/// (the realm test needs to re-sign after claiming).
fn foreign_id_call() -> (CompositeSecretKey, Announce, HashCite) {
    let sk = composite(12);
    let a = signed_announce(&sk);
    let id = crypto_id(&sk.public());
    (sk, a, id)
}
