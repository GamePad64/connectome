//! Session-level tests: connect/accept over a pinned pair, bind-proof
//! exchange with the exporter-derived transcript, stream over the handle.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_session::session;
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

#[tokio::test]
async fn connect_accept_exchanges_bind_proof_and_stream() {
    let (a, _) = generate_keypair(&mut rng());
    let (b, _) = generate_keypair(&mut rng());
    let a_id = crypto_id(&a.public());
    let b_id = crypto_id(&b.public());

    // B's side: endpoint serving B's composite certificate.
    let server_ep = quinn::Endpoint::server(
        connectome_session::tls::server_config_for(&b),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_addr = server_ep.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let incoming = server_ep.accept().await.expect("incoming");
        session::accept(incoming, None, &b).await.expect("accept")
    });

    // A's side: plain endpoint, pin B at dial time (mode i + ii together).
    let (client_ep, _) = connectome_session::tls::loopback_pair();
    let client = session::connect(&client_ep, b_id.clone(), vec![server_addr], &a)
        .await
        .expect("connect+bind");
    let server_handle = server.await.unwrap();

    assert_eq!(client.peer, b_id, "client knows it talked to B");
    assert_eq!(
        server_handle.peer, a_id,
        "server sees A's presented identity"
    );

    // Bidirectional stream over the authenticated session.
    let (mut tx, _rx) = client.open_stream().await;
    use tokio::io::AsyncWriteExt;
    tx.write_all(b"ping").await.unwrap();
    drop(tx);
    let mut server_rx = server_handle.accept_stream().await;
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 4];
    server_rx.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
}

#[tokio::test]
async fn transcript_differs_across_connections() {
    // Anti-replay base: each TLS connection exports its own transcript
    // bytes; both peers of ONE connection derive the SAME bytes (that is
    // what the proof binds to). Pinned here without the bind exchange.
    let (ep1, ep2) = connectome_session::tls::loopback_pair();
    let addr = ep2.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let inc = ep2.accept().await.unwrap();
        inc.accept().unwrap().await.unwrap()
    });
    let c = ep1
        .connect_with(
            connectome_session::tls::alpn_client_config(),
            addr,
            "connectome",
        )
        .unwrap()
        .await
        .unwrap();
    let s = srv.await.unwrap();
    let mut t1b = [0u8; 32];
    c.export_keying_material(&mut t1b, connectome_session::bind::EXPORTER_LABEL, &[])
        .unwrap();
    let mut t2b = [0u8; 32];
    s.export_keying_material(&mut t2b, connectome_session::bind::EXPORTER_LABEL, &[])
        .unwrap();
    let t1 = t1b.to_vec();
    let t2 = t2b.to_vec();
    assert_eq!(t1, t2, "one connection, one transcript");

    let (ep3, ep4) = connectome_session::tls::loopback_pair();
    let addr = ep4.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let inc = ep4.accept().await.unwrap();
        inc.accept().unwrap().await.unwrap()
    });
    let c2 = ep3
        .connect_with(
            connectome_session::tls::alpn_client_config(),
            addr,
            "connectome",
        )
        .unwrap()
        .await
        .unwrap();
    let _s2 = srv.await.unwrap();
    let mut t3b = [0u8; 32];
    c2.export_keying_material(&mut t3b, connectome_session::bind::EXPORTER_LABEL, &[])
        .unwrap();
    let t3 = t3b.to_vec();
    assert_ne!(
        t1.as_slice(),
        t3.as_slice(),
        "transcripts differ across connections"
    );
}
