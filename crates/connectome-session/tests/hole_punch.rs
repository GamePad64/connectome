//! Hole-punch mechanism tests: candidates exchanged through a closure,
//! QUIC handshake completes over the punched path — the caller never dials
//! a pre-known address; the punch output address is what connects.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_session::punch;
use rand_core::UnwrapErr;

#[tokio::test]
async fn punch_completes_over_exchanged_candidates() {
    let rng = || UnwrapErr(getrandom::SysRng);
    let (a, _) = generate_keypair(&mut rng());
    let (b, _) = generate_keypair(&mut rng());
    let b_id = crypto_id(&b.public());

    // B serves with its certificate; its LISTEN address is never given to
    // A directly — only through the candidate closure (standing in for
    // discovery, plan 3). The punch races sends to candidates and hands
    // back the address that actually answered; A then dials THAT.
    let server = quinn::Endpoint::server(
        connectome_session::tls::server_config_for(&b),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let b_listen = server.local_addr().unwrap();

    // Candidate provider: what discovery would return for B.
    let candidates_b = vec![b_listen];

    // B's side: wait for the punched incoming and accept it into a session.
    let b_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("punched incoming");
        connectome_session::session::accept(incoming, None, &b)
            .await
            .expect("accept over punched path")
    });

    // A's endpoint: its own socket, no default route to B.
    let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();

    let (answered, handle) = punch::holes(
        move |_local: std::net::SocketAddr| {
            let c = candidates_b.clone();
            async move { c }
        },
        &client,
        b_id.clone(),
        &a,
    )
    .await
    .expect("punch completes on loopback");

    assert_eq!(answered, b_listen, "the candidate that answered");
    let b_handle = b_task.await.unwrap();

    // The punched session carries authenticated streams.
    let (mut tx, _rx) = handle.open_stream().await;
    use tokio::io::AsyncWriteExt;
    tx.write_all(b"punched").await.unwrap();
    drop(tx);
    let mut rx = b_handle.accept_stream().await;
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 7];
    rx.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"punched");
}
