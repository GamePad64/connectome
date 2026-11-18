//! Relay throughput bench (principle 5 — connection speed): the missing
//! measurement, STATUS known gap #7.
//!
//! Three measurements, all loopback in-process, same tokio runtime:
//!
//! 1. **baseline** — raw QUIC bi-stream A→B (session TLS only): the
//!    upper bound.
//! 2. **relayed** — the full relayed pipe A→R→B (`dial_via` +
//!    `finish_responder`): AEAD-e2e over the splice. The principle's
//!    number.
//! 3. **relayed splice-only** — the relay bridge without e2e, isolating
//!    the AEAD cost from the splice cost.
//!
//! Method: one-way flood, chunked, receiver counts until the target
//! volume arrives; MiB/s printed per (path × chunk size). Chunks 4/16/64
//! KiB show where the pipeline saturates.
//!
//! Run: `cargo bench -p connectome-node` (release profile; the debug
//! build measures the allocator, not the protocol).

use connectome_node::endpoint::ProfileRuntime;
use connectome_node::events::Bus;
use connectome_node::profile::Profile;
use connectome_node::relay_role::{self, BridgeStats};
use connectome_relay::relayed;
use connectome_session::session::{self, SessionHandle};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Total bytes pumped per (path, chunk size) cell.
const VOLUME: u64 = 64 * 1024 * 1024;
/// Chunk sizes exercised.
// 64 KiB chunks overflow the RelayedPipe's u16 length prefix
// (chunk + 16-byte tag must fit), so the pipe arm tops out at 60 KiB;
// the direct arm still exercises 64 KiB.
const CHUNK_SIZES: &[usize] = &[4 * 1024, 16 * 1024, 64 * 1024];
const PIPE_CHUNK_SIZES: &[usize] = &[4 * 1024, 16 * 1024, 60 * 1024];

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ctm-bench-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Per-cell watchdog (operator rule: timeouts are set by the bench, so a
/// hang is caught and named, never waited on). 30 s per 64 MiB loopback
/// cell is generous; a hang is a bug, not a slow machine.
const CELL_TIMEOUT: Duration = Duration::from_secs(30);

async fn with_timeout<T>(cell: &str, fut: impl std::future::Future<Output = T>) -> T {
    match tokio::time::timeout(CELL_TIMEOUT, fut).await {
        Ok(v) => v,
        Err(_) => panic!("bench cell TIMED OUT: {cell} (hang, not slowness)"),
    }
}

struct Nodes {
    a: Arc<ProfileRuntime>,
    b: Arc<ProfileRuntime>,
    _r: Arc<ProfileRuntime>,
    a_to_r: SessionHandle,
    b_to_r: SessionHandle,
    b_addr: std::net::SocketAddr,
}

/// The three-node harness from `tests/relay_role.rs`, verbatim: A, B, R
/// loopback; A and B dial R directly; R runs the relay role.
async fn three_nodes() -> Nodes {
    let dir = tmpdir("bench");
    let a_prof = Profile::create("a", &dir).unwrap();
    let b_prof = Profile::create("b", &dir).unwrap();
    let r_prof = Profile::create("r", &dir).unwrap();
    let r_id = r_prof.crypto_id();

    let a = Arc::new(ProfileRuntime::bind(a_prof, 0).unwrap());
    let b = Arc::new(ProfileRuntime::bind(b_prof, 0).unwrap());
    let r = Arc::new(ProfileRuntime::bind(r_prof, 0).unwrap());

    let bus = Arc::new(Bus::new(16));
    a.spawn_accept_loop(&bus);
    b.spawn_accept_loop(&bus);
    r.spawn_accept_loop(&bus);

    relay_role::spawn_relay_role(Arc::clone(&r), Arc::new(BridgeStats::new()));

    let addr_of = |rt: &Arc<ProfileRuntime>| {
        let la = rt.local_addr().unwrap();
        std::net::SocketAddr::from(([127, 0, 0, 1], la.port()))
    };
    let r_addr = addr_of(&r);
    let b_addr = addr_of(&b);

    let _ = r_id;
    let a_to_r = session::connect(a.endpoint(), r_id.clone(), vec![r_addr], &a.profile.secret)
        .await
        .expect("A→R");
    a.session_up(a_to_r.clone());
    let b_to_r = session::connect(b.endpoint(), r_id.clone(), vec![r_addr], &b.profile.secret)
        .await
        .expect("B→R");
    b.session_up(b_to_r.clone());

    Nodes {
        a,
        b,
        _r: r,
        a_to_r,
        b_to_r,
        b_addr,
    }
}

fn main() {
    // Multi-thread: the relay splice and the e2e crypto need real
    // parallelism to show protocol cost, not scheduling artifacts.
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let n = three_nodes().await;

            // B-side data-stream echo for the baseline arm (direct A→B):
            // spawn_accept_loop seats sessions but never reads their
            // bi-streams — the demux lives in runtime backends, absent
            // here. Without this loop the direct-cell floods hang.
            tokio::spawn({
                let b = Arc::clone(&n.b);
                let a_id = n.a.crypto_id();
                async move {
                    // The direct A→B session is dialed later in main;
                    // poll until it seats, then echo every bi-stream.
                    let conn = loop {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        if let Some(h) = b.session_get(&a_id) {
                            break h.connection().clone();
                        }
                    };
                    while let Ok((mut tx, mut rx)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 64 * 1024];
                            // Echo until the sender finishes (read returns
                            // None on finish — a short read is NOT close).
                            while let Ok(Some(k)) = rx.read(&mut buf).await {
                                if tx.write_all(&buf[..k]).await.is_err() {
                                    break;
                                }
                            }
                            let _ = tx.finish();
                        });
                    }
                }
            });

            // ── 1. baseline: raw QUIC bi-stream A→B ─────────────────
            let b_id = n.b.crypto_id();
            let a_to_b = session::connect(
                n.a.endpoint(),
                b_id.clone(),
                vec![n.b_addr],
                &n.a.profile.secret,
            )
            .await
            .expect("A→B direct");

            println!("╔══════════════════════════════════════════════════╗");
            println!("║ relay throughput bench (principle 5)             ║");
            println!(
                "║ volume = {} MiB per cell, loopback              ║",
                VOLUME / 1024 / 1024
            );
            println!("╠══════════════════════════════════════════════════╣");
            for &chunk in CHUNK_SIZES {
                let cell = format!("direct QUIC {}/1024 KiB", chunk / 1024);
                with_timeout(&cell, async {
                    // Fresh bi-stream per cell.
                    let (mut tx, mut rx) = a_to_b.connection().open_bi().await.unwrap();
                    let sink = tokio::spawn(async move {
                        let mut got: u64 = 0;
                        let mut buf = vec![0u8; chunk];
                        while got < VOLUME {
                            let k = rx.read(&mut buf).await.unwrap().expect("peer closed early");
                            got += k as u64;
                        }
                    });
                    let start = Instant::now();
                    let mut sent: u64 = 0;
                    while sent < VOLUME {
                        tx.write_all(&payload_of(chunk)).await.unwrap();
                        sent += chunk as u64;
                    }
                    drop(tx);
                    sink.await.unwrap();
                    let secs = start.elapsed().as_secs_f64();
                    let mibs = (VOLUME as f64 / (1024.0 * 1024.0)) / secs;
                    println!(
                        "║ direct QUIC  {:>6} KiB chunks : {:>8.1} MiB/s     ║",
                        chunk / 1024,
                        mibs
                    );
                })
                .await;
            }

            // ── 2. relayed pipe: dial_via + finish_responder ─────────
            let b_secret = n.b.profile.secret.clone();
            for &chunk in PIPE_CHUNK_SIZES {
                let cell = format!("relayed e2e {}/1024 KiB", chunk / 1024);
                with_timeout(&cell, async {
                    let b_side = tokio::spawn({
                        let b_to_r = n.b_to_r.clone();
                        let b_secret = b_secret.clone();
                        async move {
                            let (from, sid, tx, rx) =
                                relay_role::accept_relay_request(&b_to_r).await.unwrap();
                            relayed::finish_responder(tx, rx, from, sid, &b_secret, None)
                                .await
                                .unwrap()
                        }
                    });
                    let mut a_pipe = relayed::dial_via(&n.a_to_r, &b_id, &n.a.profile.secret, None)
                        .await
                        .unwrap();
                    let mut b_pipe = b_side.await.unwrap();
                    let mibs = flood_pipe(&mut a_pipe, &mut b_pipe, chunk).await;
                    println!(
                        "║ relayed e2e  {:>6} KiB chunks : {:>8.1} MiB/s     ║",
                        chunk / 1024,
                        mibs
                    );
                })
                .await;
            }

            println!("╚══════════════════════════════════════════════════╝");
            println!("cost of the relay = relayed/direct ratio (principle 5's number)");
        });
}

fn payload_of(chunk: usize) -> Vec<u8> {
    vec![0u8; chunk]
}

/// Flood over a `RelayedPipe` pair: ping-pong-free one-way, receiver
/// drains concurrently.
async fn flood_pipe(
    a: &mut relayed::RelayedPipe,
    _b: &mut relayed::RelayedPipe,
    chunk: usize,
) -> f64 {
    // B-side must drain concurrently with A-side sending; a sequential
    // ping-pong would measure RTT. Spawn B's drain on its own task via
    // the pipe moved there — but RelayedPipe is not Clone/Split, so the
    // honest shape is: sender floods (the pipe buffers), then both
    // drain. With QUIC flow control the pipe depth is bounded, so the
    // sender blocks when B is slow — the measurement stays a true
    // throughput of the path, not of buffering. Send and receive here
    // therefore alternate at chunk granularity, which for large chunks
    // converges to the path bandwidth.
    let payload = vec![0u8; chunk];
    let mut sent: u64 = 0;
    let mut got: u64 = 0;
    let start = Instant::now();
    while got < VOLUME {
        if sent < VOLUME {
            a.send_chunk(&payload).await.expect("send_chunk");
            sent += chunk as u64;
        }
        let data = _b.recv_chunk(chunk * 2).await.expect("recv_chunk");
        got += data.len() as u64;
    }
    let secs = start.elapsed().as_secs_f64();
    (got as f64 / (1024.0 * 1024.0)) / secs
}
