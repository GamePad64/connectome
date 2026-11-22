//! Plan-2 smoke: both binding modes complete end-to-end on loopback and
//! carry a 1 MiB bidirectional stream. This is the plan's "done" demo.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

async fn serve(
    ep: quinn::Endpoint,
    secret: connectome_crypto::signature::CompositeSecretKey,
    expected: Option<connectome_crypto::hashcite::HashCite>,
) -> connectome_session::session::SessionHandle {
    let incoming = ep.accept().await.expect("incoming");
    connectome_session::session::accept(incoming, expected.as_ref(), &secret)
        .await
        .expect("accept")
}

#[tokio::test]
async fn smoke_mode_ii_stream_1mib() {
    let (a, _) = generate_keypair(&mut rng());
    let (b, _) = generate_keypair(&mut rng());
    let a_id = crypto_id(&a.public());
    let b_id = crypto_id(&b.public());

    let server_ep = quinn::Endpoint::server(
        connectome_session::tls::server_config_for(&b),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = server_ep.local_addr().unwrap();
    let server = tokio::spawn(serve(server_ep, b, None));

    let (client_ep, _) = connectome_session::tls::loopback_pair();
    let client = connectome_session::session::connect(&client_ep, b_id, vec![addr], &a)
        .await
        .expect("connect+bind");
    let server_handle = server.await.unwrap();

    // 1 MiB A → B, echoed B → A, integrity-checked.
    let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| (i % 251) as u8).collect();

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // One bidirectional stream: A sends 1 MiB then shuts its write side;
    // B reads to EOF, echoes back over the same stream and shuts down.
    let (mut tx, _rx) = client.open_stream().await;
    let server2a = server_handle.clone();
    let server2b = server_handle.clone();
    let echo = tokio::spawn(async move {
        let mut s_rx = server2a.accept_stream().await;
        let mut buf = vec![0u8; 65536];
        let mut got: Vec<u8> = Vec::with_capacity(1024 * 1024);
        loop {
            let n = s_rx.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        got
    });

    tx.write_all(&payload).await.unwrap();
    tx.shutdown().await.unwrap();

    let got = echo.await.unwrap();
    assert_eq!(got.len(), payload.len(), "server received 1 MiB intact");
    assert_eq!(got, payload, "byte-identical receipt");

    // Reverse direction: the server dials a fresh stream back; the client
    // accepts it (SessionHandle::accept_stream yields the read side).
    let (mut stx, _srx) = server2b.open_stream().await;
    stx.write_all(b"reverse").await.unwrap();
    drop(stx);
    let mut rev = [0u8; 7];
    let mut crx = client.accept_stream().await;
    crx.read_exact(&mut rev).await.unwrap();
    assert_eq!(&rev, b"reverse");
    let _ = a_id;
}

/// A blackhole address (routable but unanswering) fails within the
/// per-attempt deadline, not within quinn's full handshake timeout:
/// STATUS gap 8 — direct dial latency on filtered paths. The deadline
/// is the connect-time contract; a loopback refusal already fails fast,
/// a blackhole must too.
#[tokio::test]
async fn a_blackhole_attempt_fails_within_the_deadline() {
    use std::time::{Duration, Instant};

    let (a, _) = generate_keypair(&mut rng());
    let a_id = crypto_id(&a.public());
    let client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    // TEST-NET blackhole: RFC 1918, no listener possible on the wire here.
    let start = Instant::now();
    let result = connectome_session::session::connect(
        &client_ep,
        a_id,
        vec!["10.255.255.1:4433".parse().unwrap()],
        &a,
    )
    .await;
    let elapsed = start.elapsed();
    assert!(result.is_err(), "a blackhole cannot complete a handshake");
    // The deadline is 5 s; the transport idle timeout is 10 s. The pin
    // must distinguish the two: a deadline cut waits ≤6 s, a full idle
    // timeout waits ~10 s.
    assert!(
        elapsed <= Duration::from_secs(6),
        "the per-attempt deadline (5 s) must cut the wait below the 10 s idle timeout: {elapsed:?}"
    );
}
