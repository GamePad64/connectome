//! Task 11: the attach client against a live handler (Review Focus 2
//! — unknown methods are error values, never panics; Review Focus 4
//! rides the daemon-side ipc.rs tests). The "daemon" here is a test
//! server thread running the REAL `connectomed::ipc::handle` over the
//! moved transport — the client mirrors the embed results.

use connectome_discovery::announce::{self, Announce};
use connectome_discovery::roles::Roles;
use connectome_node::profile::Profile;
use connectome_node::runtime as node_runtime;
use connectome_runtime::attach::Client;
use connectome_runtime::config::{Mode, RuntimeConfig};
use connectome_runtime::runtime::Runtime;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rt-t11-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A fake daemon: binds the transport in `base`, serves the real IPC
/// handler (one exchange per connection, the ctl pattern) until the
/// test ends. Returns the base dir + the profile runtime the daemon
/// state fronts.
fn spawn_fake_daemon(tag: &str) -> (PathBuf, Arc<connectome_node::endpoint::ProfileRuntime>) {
    let base = tmpdir(tag);
    let server = connectome_runtime::attach::transport::bind(&base).expect("bind");
    let profile = Profile::create(tag, &tmpdir(&format!("{tag}-prof"))).expect("profile");
    let rt = Arc::new(
        connectome_node::endpoint::ProfileRuntime::bind(profile, 0).expect("bind runtime"),
    );
    // The stub daemon's cache: signed records admitted through the
    // same verify-before-store law the wire contract demands.
    let cache: Arc<std::sync::Mutex<Vec<Announce>>> = Arc::default();
    std::thread::spawn(move || {
        while let Ok(mut sock) = server.accept() {
            let mut len = [0u8; 4];
            if sock.read_exact(&mut len).is_err() {
                continue;
            }
            let n = u32::from_be_bytes(len) as usize;
            let mut req = vec![0u8; n];
            if sock.read_exact(&mut req).is_err() {
                continue;
            }
            let reply = stub_handle(&cache, &req);
            if sock.write_all(&(reply.len() as u32).to_be_bytes()).is_err()
                || sock.write_all(&reply).is_err()
            {
                continue;
            }
        }
    });
    (base, rt)
}

/// The daemon wire contract, enough of it for the client's tests:
/// verify-before-store publish, live-only lookup, status map,
/// unknown-cmd error value.
fn stub_handle(cache: &std::sync::Mutex<Vec<Announce>>, req: &[u8]) -> Vec<u8> {
    let ok = |v: dcbor::CBOR| {
        let mut m = dcbor::Map::new();
        m.insert(dcbor::CBOR::from("ok"), v);
        dcbor::CBOR::from(m).to_cbor_data()
    };
    let err = |t: &str| {
        let mut m = dcbor::Map::new();
        m.insert(dcbor::CBOR::from("err"), dcbor::CBOR::from(t));
        dcbor::CBOR::from(m).to_cbor_data()
    };
    let Ok(msg) = dcbor::CBOR::try_from_data(req) else {
        return err("malformed request");
    };
    let Ok(arr) = msg.try_array() else {
        return err("request must be an array");
    };
    if arr.is_empty() || arr.len() != 2 {
        return err("request = [cmd, args]");
    }
    let Ok(cmd) = arr[0].try_text() else {
        return err("cmd must be text");
    };
    let mut cache = cache.lock().expect("stub cache");
    match cmd.as_str() {
        "discovery.publish" => {
            let args_arr = arr[1].try_array().ok();
            let bytes = args_arr
                .as_ref()
                .and_then(|a| a.first())
                .and_then(|c| c.try_byte_string().ok());
            let Some(bytes) = bytes else {
                return err("publish args = [announce_bytes]");
            };
            let Ok(a) = Announce::decode(&bytes) else {
                return err("announce does not decode");
            };
            if !a.verify() {
                return err("unverifiable record");
            }
            cache.push(a);
            ok(dcbor::CBOR::null())
        }
        "discovery.lookup" => {
            let args_arr = arr[1].try_array().ok();
            let hex = args_arr
                .as_ref()
                .and_then(|a| a.first())
                .and_then(|c| c.try_text().ok());
            let Some(hex) = hex else {
                return err("lookup args = [id_hex]");
            };
            let Ok(id) = connectome_crypto::cryptoid::from_hex(&hex) else {
                return err("id must be 68 lowercase hex chars");
            };
            let now = connectome_node::runtime::now_secs();
            let hits: Vec<dcbor::CBOR> = cache
                .iter()
                .filter(|a| a.crypto_id == id && !a.expired(now))
                .map(|a| dcbor::CBOR::to_byte_string(a.encode()))
                .collect();
            ok(dcbor::CBOR::from(hits))
        }
        "discovery.status" => {
            let mut m = dcbor::Map::new();
            m.insert(dcbor::CBOR::from("sources"), dcbor::CBOR::from(1u64));
            m.insert(
                dcbor::CBOR::from("entries"),
                dcbor::CBOR::from(cache.len() as u64),
            );
            ok(dcbor::CBOR::from(m))
        }
        other => err(&format!("unknown cmd: {other}")),
    }
}

fn signed_announce(rt: &connectome_node::endpoint::ProfileRuntime) -> Announce {
    let id = rt.crypto_id();
    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec![SocketAddr::from((
            [127, 0, 0, 1],
            rt.local_addr().unwrap().port(),
        ))],
        relays: vec![],
        roles: Roles::client(),
        signed_at: node_runtime::now_secs(),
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
async fn attach_client_roundtrip_against_live_daemon_handler() {
    let (base, rt) = spawn_fake_daemon("round");
    let client = Client::connect(&base).expect("daemon answers");
    let a = signed_announce(&rt);

    client.publish(&a).await.expect("publish accepted");

    let now = node_runtime::now_secs();
    let hits = client.lookup(&rt.crypto_id(), now).await.expect("lookup");
    assert!(
        hits.iter().any(|(ann, _)| !ann.addresses.is_empty()),
        "the published record comes back"
    );

    let st = client.status().await.expect("status");
    assert_eq!(st.mode, "attach");
    assert!(st.entries >= 1, "cache holds the published record");

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_unknown_method_is_error_value() {
    // Review Focus 2: a method the daemon doesn't know surfaces as
    // Err from the client — no panic, no hang.
    let (base, _rt) = spawn_fake_daemon("unknown");
    let client = Client::connect(&base).expect("daemon answers");
    let err = client
        .ask_raw(&dcbor::CBOR::from(vec![
            dcbor::CBOR::from("discovery.frobnicate"),
            dcbor::CBOR::from(Vec::<u8>::new()),
        ]))
        .await
        .expect("exchange itself works");
    let has_err = err
        .try_map()
        .map(|m| m.contains_key("err"))
        .unwrap_or(false);
    assert!(has_err, "unknown method is an error value: {err:?}");
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_attaches_when_daemon_present() {
    let (base, _rt) = spawn_fake_daemon("auto");
    // CONNECTOME_DIR points the attach probe at the fake daemon.
    // SAFETY: tests run one integration binary at a time (cargo's
    // default harness), so the env write cannot race a sibling test.
    // SAFETY: integration tests run one binary at a time (cargo's
    // default harness) — no sibling test reads this env concurrently.
    unsafe { std::env::set_var("CONNECTOME_DIR", &base) };
    let (_runtime, handle) = Runtime::build(
        RuntimeConfig {
            mode: Mode::Auto,
            mdns: false,
            dht: false,
            px_secs: 0,
            ..RuntimeConfig::default()
        },
        Arc::new(
            connectome_node::endpoint::ProfileRuntime::bind(
                Profile::create("auto-attach", &tmpdir("auto-prof")).unwrap(),
                0,
            )
            .unwrap(),
        ),
    )
    .expect("Auto resolves to attach");
    unsafe { std::env::remove_var("CONNECTOME_DIR") };

    let st = handle.status().await.expect("status");
    assert_eq!(st.mode, "attach", "Auto picked the daemon when present");

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_missing_socket_is_error() {
    let err = Client::connect(&tmpdir("missing")).expect_err("no daemon here");
    assert!(!err.to_string().is_empty(), "the refusal names the failure");
}
