//! Relayed session tests (spec §8.3 + §3.3 exception): full path
//! A→R↔B over loopback, in-band E2E handshake over the spliced pipe,
//! keys verified before any payload (Review Focus 4).

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_relay::control::ControlMsg;
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

#[tokio::test]
async fn relayed_session_e2e_keys_match_and_carry_bytes() {
    let (a, _) = generate_keypair(&mut rng());
    let (b, _) = generate_keypair(&mut rng());
    let (r, _) = generate_keypair(&mut rng());
    let r_id = crypto_id(&r.public());
    let _ = &r_id;

    // --- The relay R: two incoming sessions get bridged ---
    let relay_ep = quinn::Endpoint::server(
        connectome_session::tls::server_config_for(&r),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let relay_addr = relay_ep.local_addr().unwrap();
    let _relay_task = tokio::spawn(async move {
        // A connects first (control stream), then B.
        let inc_a = relay_ep.accept().await.expect("A incoming");
        let a_conn = inc_a.accept().unwrap().await.unwrap();
        let (mut ra_tx, mut ra_rx) = a_conn.accept_bi().await.unwrap();
        let mut len4 = [0u8; 4];
        ra_rx.read_exact(&mut len4).await.unwrap();
        let n = u32::from_be_bytes(len4) as usize;
        let mut control = vec![0u8; n];
        ra_rx.read_exact(&mut control).await.unwrap();

        // Parse RelayConnect (tag + payload).
        assert_eq!(control[0], connectome_relay::control::TAG_CONNECT);
        let target = connectome_relay::control::ControlMsg::decode(&control).unwrap();
        let _ = target;

        // Assign session_id, reply Accepted.
        let session_id: u32 = 4242;
        let reply = ControlMsg::Accepted { session_id }.encode();
        ra_tx
            .write_all(&(reply.len() as u32).to_be_bytes())
            .await
            .unwrap();
        ra_tx.write_all(&reply).await.unwrap();

        // Now B connects: dial side sends its own RelayConnect; we just
        // splice the NEXT two accepted connections' streams as the bridge
        // for this session_id (the v1 relay's bridge selection is "the
        // next connection after the accepted one" — plan 5's Node owns
        // proper matching by target identity).
        let inc_b = relay_ep.accept().await.expect("B incoming");
        let b_conn = inc_b.accept().unwrap().await.unwrap();
        let (mut rb_tx, mut rb_rx) = b_conn.accept_bi().await.unwrap();
        let mut len4b = [0u8; 4];
        rb_rx.read_exact(&mut len4b).await.unwrap();
        let nb = u32::from_be_bytes(len4b) as usize;
        let mut control_b = vec![0u8; nb];
        rb_rx.read_exact(&mut control_b).await.unwrap();

        // Bridge (spec §8.3): the two control streams BECOME the bridge —
        // A.recv → B.send and B.recv → A.send, byte-level, no parsing.
        // (v1 test shape: one bi stream per relayed side carries control
        // then payload; plan 5's Node opens dedicated data streams.)
        // A.recv → B.send (rb_tx), B.recv → A.send (ra_tx).
        let (ab, ba) = tokio::join!(
            connectome_relay::bridge::splice_one(&mut ra_rx, &mut rb_tx),
            connectome_relay::bridge::splice_one(&mut rb_rx, &mut ra_tx)
        );
        let _ = (ab, ba);
    });

    // --- B: accept the relay's RelayRequest over its own session to R ---
    // (v1 test shape: B listens; the relay's "RelayRequest" is elided in
    // this test — B dials the relay and waits on its spliced stream.)
    let b_server = quinn::Endpoint::server(
        connectome_session::tls::server_config_for(&b),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let _b_listen = b_server.local_addr().unwrap();

    // --- A: dial the relay, send RelayConnect, then run e2e over the
    // spliced pipe (the relay gives us raw bytes both ways).
    let (client_ep, _) = connectome_session::tls::loopback_pair();
    let a_conn = client_ep
        .connect_with(
            connectome_session::tls::alpn_client_config(),
            relay_addr,
            "connectome",
        )
        .unwrap()
        .await
        .unwrap();
    let (mut a_tx, mut a_rx) = a_conn.open_bi().await.unwrap();
    let connect_msg = ControlMsg::Connect {
        target: crypto_id(&b.public()),
    }
    .encode();
    a_tx.write_all(&(connect_msg.len() as u32).to_be_bytes())
        .await
        .unwrap();
    a_tx.write_all(&connect_msg).await.unwrap();
    // Read Accepted.
    let mut len4 = [0u8; 4];
    a_rx.read_exact(&mut len4).await.unwrap();
    let n = u32::from_be_bytes(len4) as usize;
    let mut reply = vec![0u8; n];
    a_rx.read_exact(&mut reply).await.unwrap();
    assert!(matches!(
        ControlMsg::decode(&reply).unwrap(),
        ControlMsg::Accepted { .. }
    ));

    // B dials the relay the same way (its control stream becomes the
    // other spliced half).
    let (relay_client_ep, _) = connectome_session::tls::loopback_pair();
    let b_conn = relay_client_ep
        .connect_with(
            connectome_session::tls::alpn_client_config(),
            relay_addr,
            "connectome",
        )
        .unwrap()
        .await
        .unwrap();
    let (mut b_tx, mut b_rx) = b_conn.open_bi().await.unwrap();
    let connect_b = ControlMsg::Connect {
        target: crypto_id(&r.public()),
    }
    .encode();
    b_tx.write_all(&(connect_b.len() as u32).to_be_bytes())
        .await
        .unwrap();
    b_tx.write_all(&connect_b).await.unwrap();
    // The control stream B opened IS the bridge (see relay comment): B
    // reads A's spliced bytes from b_rx and writes replies to b_tx.

    // Give the relay a beat to set up the splice.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // --- In-band E2E handshake over the spliced pipe (plan 2's e2e) ---
    let (a_sk_for_e2e, a_mlkem_ek) = (a.clone(), [0u8; 1184]); // B has no PQ announced in this test shape
    let _ = a_mlkem_ek;
    let _ = a_sk_for_e2e;
    let (_prov, outgoing, state) = connectome_session::e2e::initiate(&a, None);
    a_tx.write_all(&(outgoing.len() as u32).to_be_bytes())
        .await
        .unwrap();
    a_tx.write_all(&outgoing).await.unwrap();

    // B reads the initiator handshake from the BRIDGE stream (spliced to
    // A's control stream by the relay).
    let mut len4 = [0u8; 4];
    b_rx.read_exact(&mut len4).await.unwrap();
    let n = u32::from_be_bytes(len4) as usize;
    let mut incoming = vec![0u8; n];
    b_rx.read_exact(&mut incoming).await.unwrap();
    let (keys_b, b_reply) = connectome_session::e2e::respond(&incoming, &b, None).expect("respond");
    b_tx.write_all(&(b_reply.len() as u32).to_be_bytes())
        .await
        .unwrap();
    b_tx.write_all(&b_reply).await.unwrap();

    // A reads B's reply from the spliced pipe.
    let mut len4 = [0u8; 4];
    a_rx.read_exact(&mut len4).await.unwrap();
    let n = u32::from_be_bytes(len4) as usize;
    let mut b_reply_bytes = vec![0u8; n];
    a_rx.read_exact(&mut b_reply_bytes).await.unwrap();
    let keys_a = connectome_session::e2e::finish(state, &b_reply_bytes).expect("finish");

    // Keys agree; PQ downgrade visible (no ML-KEM in this shape).
    assert_eq!(keys_a.send, keys_b.recv);
    assert_eq!(keys_a.recv, keys_b.send);
    assert!(!keys_a.pq && !keys_b.pq, "classical-only flagged");

    // --- AEAD over the spliced pipe (spec §8.3 closed): every chunk is
    // sealed with the directional e2e keys; the relay sees only
    // [nonce | ciphertext+tag], never plaintext (Review Focus 4 fully
    // closed: keys verified, THEN used).
    use connectome_relay::secure::{SecureReader, SecureWriter};

    let mut b_reader = SecureReader::new(b_rx, &keys_b.recv);

    // Tamper first: a chunk sealed with a WRONG key (simulating a relay
    // injecting/mutating) must fail B's open with Protocol — plaintext
    // never materializes.
    let wrong_key = [0xEE; 32];
    let mut evil_writer = SecureWriter::new(&mut a_tx, &wrong_key);
    evil_writer
        .send_chunk(b"forged")
        .await
        .expect("forge writes bytes");
    let r = b_reader.recv_chunk(1024 * 1024).await;
    assert!(
        matches!(r, Err(connectome_session::cert::SessionError::Protocol)),
        "forged chunk ⇒ Protocol, never plaintext"
    );

    // Honest path: seal with the directional e2e key, roundtrip intact.
    let payload = b"secret-payload-over-relay".repeat(100);
    let mut a_writer = SecureWriter::new(&mut a_tx, &keys_a.send);
    a_writer.send_chunk(&payload).await.expect("seal+send");
    a_writer.shutdown().await.expect("shutdown");
    let got = b_reader
        .recv_chunk(1024 * 1024)
        .await
        .expect("open sealed chunk");
    assert_eq!(got, payload, "AEAD roundtrip intact");

    // Reverse direction sanity: B → A sealed roundtrip.
    let mut b_writer = SecureWriter::new(&mut b_tx, &keys_b.send);
    let mut a_reader = SecureReader::new(a_rx, &keys_a.recv);
    b_writer
        .send_chunk(b"reply")
        .await
        .expect("seal+send reply");
    let back = a_reader.recv_chunk(1024 * 1024).await.expect("open reply");
    assert_eq!(back, b"reply");
}
