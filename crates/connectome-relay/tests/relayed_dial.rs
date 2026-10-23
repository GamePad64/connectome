//! dial_via composition (plan 7 Task 2): control + e2e + AEAD over a
//! loopback splice. Honest chunks roundtrip both directions.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_relay::control::ControlMsg;
use connectome_relay::relayed::{self, RelayedPipe};
use connectome_session::session::SessionHandle;
use rand_core::UnwrapErr;
use std::time::Duration;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

/// Minimal relay: accept A, answer Accepted, accept B's stream, drain one
/// dummy frame from B, then splice both stream halves. No identity matching
/// — Task 3 owns real policy.
async fn spawn_splice_relay(
    r_secret: connectome_crypto::signature::CompositeSecretKey,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let ep = quinn::Endpoint::server(
        connectome_session::tls::server_config_for(&r_secret),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = ep.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let inc_a = ep.accept().await.expect("A");
        let a_conn = connectome_session::session::accept(inc_a, None, &r_secret)
            .await
            .expect("accept A");
        let (mut ra_tx, mut ra_rx) = a_conn.connection().accept_bi().await.expect("A bi");
        // Control Connect → Accepted.
        let mut len = [0u8; 4];
        ra_rx.read_exact(&mut len).await.unwrap();
        let n = u32::from_be_bytes(len) as usize;
        let mut control = vec![0u8; n];
        ra_rx.read_exact(&mut control).await.unwrap();
        assert!(matches!(
            ControlMsg::decode(&control).unwrap(),
            ControlMsg::Connect { .. }
        ));
        let reply = ControlMsg::Accepted { session_id: 7 }.encode();
        ra_tx
            .write_all(&(reply.len() as u32).to_be_bytes())
            .await
            .unwrap();
        ra_tx.write_all(&reply).await.unwrap();

        let inc_b = ep.accept().await.expect("B");
        let b_conn = connectome_session::session::accept(inc_b, None, &r_secret)
            .await
            .expect("accept B");
        let (mut rb_tx, mut rb_rx) = b_conn.connection().accept_bi().await.expect("B bi");
        // Drain B's dummy opener so splice starts at e2e bytes.
        let mut lenb = [0u8; 4];
        rb_rx.read_exact(&mut lenb).await.unwrap();
        let nb = u32::from_be_bytes(lenb) as usize;
        let mut dummy = vec![0u8; nb];
        rb_rx.read_exact(&mut dummy).await.unwrap();

        let _ = tokio::join!(
            connectome_relay::bridge::splice_one(&mut ra_rx, &mut rb_tx),
            connectome_relay::bridge::splice_one(&mut rb_rx, &mut ra_tx),
        );
    });
    (addr, handle)
}

async fn dial_relay(
    secret: &connectome_crypto::signature::CompositeSecretKey,
    relay_id: connectome_crypto::hashcite::HashCite,
    addr: std::net::SocketAddr,
) -> SessionHandle {
    let (ep, _) = connectome_session::tls::loopback_pair();
    connectome_session::session::connect(&ep, relay_id, vec![addr], secret)
        .await
        .expect("dial relay")
}

#[tokio::test]
async fn dial_via_e2e_aead_roundtrip() {
    let (a, _) = generate_keypair(&mut rng());
    let (b, _) = generate_keypair(&mut rng());
    let (r, _) = generate_keypair(&mut rng());
    let r_id = crypto_id(&r.public());
    let a_id = crypto_id(&a.public());
    let b_id = crypto_id(&b.public());

    let (relay_addr, _relay_task) = spawn_splice_relay(r.clone()).await;

    // A dials relay first so R accepts A before B.
    let a_to_r = dial_relay(&a, r_id.clone(), relay_addr).await;
    let dial_task = tokio::spawn({
        let a = a.clone();
        let b_id = b_id.clone();
        async move { relayed::dial_via(&a_to_r, &b_id, &a, None).await }
    });

    // B connects after a short delay so R is waiting on B.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let b_to_r = dial_relay(&b, r_id.clone(), relay_addr).await;
    let (mut b_tx, b_rx) = b_to_r.connection().open_bi().await.expect("B bi");
    let dummy = ControlMsg::Connect {
        target: r_id.clone(),
    }
    .encode();
    b_tx.write_all(&(dummy.len() as u32).to_be_bytes())
        .await
        .unwrap();
    b_tx.write_all(&dummy).await.unwrap();

    let mut b_pipe: RelayedPipe = relayed::finish_responder(b_tx, b_rx, a_id, 7, &b, None)
        .await
        .expect("B finish");

    let mut a_pipe = dial_task.await.expect("join").expect("dial_via");
    assert_eq!(a_pipe.target, b_id);
    assert_eq!(a_pipe.session_id, 7);
    assert_eq!(a_pipe.keys.send, b_pipe.keys.recv);
    assert_eq!(a_pipe.keys.recv, b_pipe.keys.send);
    assert!(!a_pipe.keys.pq && !b_pipe.keys.pq);

    let payload = b"hello-over-relay-pipe";
    a_pipe.send_chunk(payload).await.expect("A send");
    let got = b_pipe.recv_chunk(1024).await.expect("B recv");
    assert_eq!(got, payload);

    b_pipe.send_chunk(b"ack").await.expect("B send");
    let back = a_pipe.recv_chunk(1024).await.expect("A recv");
    assert_eq!(back, b"ack");
}
