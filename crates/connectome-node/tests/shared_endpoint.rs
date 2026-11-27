//! SharedEndpoint (shared-endpoint spec §6): one socket, one accept
//! loop, per-profile session tables. The bind-proof's claimed id
//! names the profile (ownership law); cross-table pollution is
//! mutation-pinned.

use std::net::SocketAddr;
use std::sync::Arc;

use connectome_node::endpoint::SharedEndpoint;
use connectome_node::events::Bus;

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "ctm-sh-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn profile(name: &str, dir: &std::path::Path) -> connectome_node::profile::Profile {
    connectome_node::profile::Profile::create(name, dir).unwrap()
}

fn client_keys(
    seed: u8,
) -> (
    connectome_crypto::hashcite::HashCite,
    connectome_crypto::signature::CompositeSecretKey,
) {
    let secret =
        connectome_crypto::signature::CompositeSecretKey::from_parts(&[seed; 32], &[seed; 32])
            .unwrap();
    let id = connectome_crypto::cryptoid::crypto_id(&secret.public());
    (id, secret)
}

/// Review Focus 3: a connection dialed to profile X lands in X's
/// table only, never Y's.
#[tokio::test]
async fn dial_x_lands_in_x_table_only() {
    let dir = tmpdir("dial-x");
    let px = profile("x", &dir);
    let py = profile("y", &dir);
    let x_id = connectome_crypto::cryptoid::crypto_id(&px.secret.public());
    let shared = SharedEndpoint::bind(vec![px, py], 0).unwrap();
    // local_addr reports the wildcard 0.0.0.0 — not a dial target
    // (production dials discovery-supplied addrs). Dial the loopback.
    let addr = SocketAddr::from(([127, 0, 0, 1], shared.local_addr().unwrap().port()));
    let bus = Arc::new(Bus::new(64));
    shared.spawn_accept_loop(&bus);
    let (x_rt, y_rt) = {
        let rts = shared.runtimes();
        (rts[0].clone(), rts[1].clone())
    };
    // Dial profile X from a separate client endpoint.
    let (c_id, c_sk) = client_keys(9);
    let mut client =
        quinn::Endpoint::client(std::net::SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    client.set_default_client_config(connectome_session::tls::alpn_client_config());
    let _h = connectome_session::session::connect(&client, x_id, vec![addr], &c_sk)
        .await
        .expect("dial to X completes");
    // Tables key sessions by PEER id: the server's entry for this
    // session is keyed on the DIALER's id (c_id), not the profile's.
    assert!(
        x_rt.session_get(&c_id).is_some(),
        "X's table holds the session (keyed on the peer's id)"
    );
    assert!(y_rt.session_get(&c_id).is_none(), "Y's table does not");
    std::fs::remove_dir_all(&dir).ok();
}

/// Claimed id outside the profile set: refused, neither table gains.
#[tokio::test]
async fn accept_refuses_claimed_id_outside_profiles() {
    let dir = tmpdir("ghost");
    let px = profile("x", &dir);
    let py = profile("y", &dir);
    let shared = SharedEndpoint::bind(vec![px, py], 0).unwrap();
    // local_addr reports the wildcard 0.0.0.0 — not a dial target
    // (production dials discovery-supplied addrs). Dial the loopback.
    let addr = SocketAddr::from(([127, 0, 0, 1], shared.local_addr().unwrap().port()));
    let bus = Arc::new(Bus::new(64));
    shared.spawn_accept_loop(&bus);
    let (x_rt, y_rt) = {
        let rts = shared.runtimes();
        (rts[0].clone(), rts[1].clone())
    };
    let (_c_id, c_sk) = client_keys(9);
    let mut client =
        quinn::Endpoint::client(std::net::SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    client.set_default_client_config(connectome_session::tls::alpn_client_config());
    let ghost = connectome_crypto::hashcite::HashCite::new_sha256(&[99u8; 32]);
    let r = connectome_session::session::connect(&client, ghost, vec![addr], &c_sk).await;
    assert!(r.is_err(), "ghost id refused");
    assert_eq!(
        x_rt.session_count() + y_rt.session_count(),
        0,
        "no table gains a session"
    );
    std::fs::remove_dir_all(&dir).ok();
}
