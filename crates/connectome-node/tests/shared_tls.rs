//! SharedCertResolver pins (shared-endpoint spec §5): the map holds
//! each profile's own certificate; unknown ids have none
//! (fail-closed). Handshake-level law is pinned in Task 3's tests
//! (real QUIC); this is the map-level half.

use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::CompositeSecretKey;
use connectome_node::shared_tls::{SharedCertResolver, shared_server_config};

fn sk(seed: u8) -> (HashCite, CompositeSecretKey) {
    let secret = CompositeSecretKey::from_parts(&[seed; 32], &[seed; 32]).unwrap();
    let id = connectome_crypto::cryptoid::crypto_id(&secret.public());
    (id, secret)
}

#[test]
fn resolver_picks_the_named_profile_cert() {
    let (x_id, x_sk) = sk(1);
    let (y_id, y_sk) = sk(2);
    let _cfg = shared_server_config(&[(x_id.clone(), x_sk), (y_id.clone(), y_sk)]);

    // Resolver law, direct: resolve()'s choice keyed by ClientHello SNI.
    // rustls ClientHello is not constructible outside rustls; pin the
    // map through the public accessor (fail-closed: unknown → None).
    let resolver = SharedCertResolver::new(&[(x_id.clone(), sk(1).1), (y_id, sk(2).1)]);
    let key = resolver.key_for(&x_id).expect("profile X's CertifiedKey");
    let cert = key.end_entity_cert().unwrap();
    let id_back = connectome_session::cert::cert_crypto_id(cert.as_ref()).unwrap();
    assert_eq!(id_back, x_id, "the map holds the right profile's cert");
    assert!(
        resolver
            .key_for(&HashCite::new_sha256(&[99u8; 32]))
            .is_none(),
        "unknown id has no cert (fail-closed)"
    );
}

// ── Task 3: real handshakes through the resolver (spec §5/§6) ─────

use quinn::Endpoint;
use std::net::SocketAddr;

async fn shared_world() -> (
    Endpoint,
    (HashCite, CompositeSecretKey),
    (HashCite, CompositeSecretKey),
    SocketAddr,
) {
    connectome_session::tls::provider_ready();
    let x = sk(1);
    let y = sk(2);
    let server = Endpoint::server(
        shared_server_config(&[x.clone(), y.clone()]),
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    (server, x, y, addr)
}

fn client_ep() -> Endpoint {
    let mut client = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    client.set_default_client_config(connectome_session::tls::alpn_client_config());
    client
}

/// Review Focus 1: unknown SNI at a shared server fails the handshake —
/// never a wrong profile's certificate.
#[tokio::test]
async fn unknown_sni_handshake_fails() {
    let (server, x, _y, addr) = shared_world().await;
    let (_c_id, c_sk) = sk(9);
    let client = client_ep();
    let x_secret = x.1.clone();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let _ = connectome_session::session::accept(incoming, None, &x_secret).await;
        }
    });
    // Dial an id that is NOT a served profile: resolver → None →
    // handshake aborts; session::connect errors.
    let ghost = HashCite::new_sha256(&[99u8; 32]);
    let r = connectome_session::session::connect(&client, ghost, vec![addr], &c_sk).await;
    assert!(r.is_err(), "unknown SNI must fail the handshake");
}

/// Pinned dial to a named profile completes (the happy path the
/// ownership law rides on).
#[tokio::test]
async fn pinned_dial_completes_for_the_named_profile() {
    let (server, x, _y, addr) = shared_world().await;
    let (_c_id, c_sk) = sk(9);
    let client = client_ep();
    let x_secret = x.1.clone();
    // Keep accepted handles alive for the test's life (a dropped
    // SessionHandle closes the QUIC connection — the production
    // accept loop seats them in a table).
    let keep = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let keep2 = keep.clone();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            match connectome_session::session::accept(incoming, None, &x_secret).await {
                Ok(h) => keep2.lock().await.push(h),
                Err(e) => eprintln!("accept err: {e:?}"),
            }
        }
    });
    let h = connectome_session::session::connect(&client, x.0.clone(), vec![addr], &c_sk)
        .await
        .expect("dial to profile X completes");
    let _ = keep;
    assert_eq!(h.peer, x.0, "peer id is the dialed profile");
}

/// Review Focus 2: unpinned client (SNI "connectome") fails closed.
#[tokio::test]
async fn unpinned_client_refused() {
    let (server, x, _y, addr) = shared_world().await;
    let client = client_ep();
    let x_secret = x.1.clone();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let _ = connectome_session::session::accept(incoming, None, &x_secret).await;
        }
    });
    // Raw QUIC connect with the unpinned default config and the
    // literal name — bypasses session::connect's sni_for.
    let r = client.connect(addr, "connectome").unwrap().await;
    assert!(
        r.is_err(),
        "unpinned SNI must fail closed at the shared server"
    );
}

/// MUTATION PIN (spec §6 law): answering with the WRONG profile's
/// secret cannot complete the handshake — the client's verifier-pin
/// aborts first. No accept-side mis-wiring can route a session to the
/// wrong profile.
#[tokio::test]
async fn wrong_profile_secret_cannot_complete_handshake() {
    let (server, x, y, addr) = shared_world().await;
    let (_c_id, c_sk) = sk(9);
    let client = client_ep();
    let y_secret = y.1.clone(); // WRONG profile on purpose
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let _ = connectome_session::session::accept(incoming, None, &y_secret).await;
        }
    });
    let r = connectome_session::session::connect(&client, x.0.clone(), vec![addr], &c_sk).await;
    assert!(
        r.is_err(),
        "dial to X must fail when the server answers as Y"
    );
}
