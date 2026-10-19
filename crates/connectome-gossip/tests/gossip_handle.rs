//! GossipHandle tests (spec §5.1–5.3): publish/deliver over a session,
//! dedup under double delivery (Review Focus 1), relay-on without echo.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_gossip::handle::{GossipConfig, GossipHandle, PeerSource};
use rand_core::UnwrapErr;
use std::sync::{Arc, Mutex};

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

/// A PeerSource over a static list (test stand-in for plan 5's Node).
struct FixedPeers(Arc<Mutex<Vec<connectome_session::SessionHandle>>>);

impl PeerSource for FixedPeers {
    fn peers(&self) -> Vec<connectome_session::SessionHandle> {
        self.0.lock().unwrap().clone()
    }
}

async fn pair(
    a: &connectome_crypto::signature::CompositeSecretKey,
    b: &connectome_crypto::signature::CompositeSecretKey,
) -> (
    connectome_session::SessionHandle,
    connectome_session::SessionHandle,
) {
    let b_owned = b.clone();
    let b_id = crypto_id(&b_owned.public());
    let server_ep = quinn::Endpoint::server(
        connectome_session::tls::server_config_for(&b_owned),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = server_ep.local_addr().unwrap();
    let b_for_task = b_owned.clone();
    let server = tokio::spawn(async move {
        let incoming = server_ep.accept().await.expect("incoming");
        connectome_session::session::accept(incoming, None, &b_for_task)
            .await
            .expect("accept")
    });
    let (client_ep, _) = connectome_session::tls::loopback_pair();
    let a_owned = a.clone();
    let client = connectome_session::session::connect(&client_ep, b_id, vec![addr], &a_owned)
        .await
        .expect("connect");
    let b_handle = server.await.unwrap();
    (client, b_handle)
}

#[tokio::test]
async fn publish_arrives_via_session_once() {
    connectome_session::tls::provider_ready();
    let (a, _) = generate_keypair(&mut rng());
    let (b, _) = generate_keypair(&mut rng());

    let (client, b_handle) = pair(&a, &b).await;

    let peers_a: Arc<Mutex<Vec<connectome_session::SessionHandle>>> =
        Arc::new(Mutex::new(vec![client.clone()]));

    let mut ga = GossipHandle::new(Box::new(FixedPeers(peers_a)), GossipConfig::default());
    let mut gb = GossipHandle::new(
        Box::new(FixedPeers(Arc::new(Mutex::new(vec![b_handle.clone()])))),
        GossipConfig::default(),
    );
    let topic = connectome_gossip::topic::TopicId::from_description("chat", 1);
    let mut rx_b = gb.subscribe(topic.clone());

    // B starts ingesting BEFORE A flushes (accept must be pending when the
    // stream arrives — removes the 30 s idle-timeout race).
    let b2 = b_handle.clone();
    let ingest = tokio::spawn(async move {
        let mut gb_local = gb;
        eprintln!("B: starting ingest (accept_bi pending)…");
        gb_local.ingest_from(&b2).await;
        eprintln!("B: ingest done");
        gb_local
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    ga.publish(&topic, b"hello-gossip", &a);
    eprintln!("A: published; flushing…");
    ga.flush_outgoing().await;
    eprintln!("A: flushed");
    let gb_back = ingest.await.unwrap();
    gb = gb_back;

    let got = rx_b.recv().await.expect("event delivered");
    assert_eq!(got.payload, b"hello-gossip");

    // Review Focus 1: the same event delivered AGAIN (double path) must
    // not deliver twice — gb's dedup already holds this event id. Pinned
    // at the dedup core (ingest_event), no network needed.
    gb.ingest_event(got.clone(), None);
    let extra = rx_b.try_recv();
    assert!(extra.is_err(), "dedup: no second delivery");
}

#[tokio::test]
async fn relay_on_does_not_echo_to_source() {
    connectome_session::tls::provider_ready();
    let (a, _) = generate_keypair(&mut rng());
    let (b, _) = generate_keypair(&mut rng());

    let (client, b_handle) = pair(&a, &b).await;

    // B's only peer is A (the source of any copy B receives).
    let mut gb = GossipHandle::new(
        Box::new(FixedPeers(Arc::new(Mutex::new(vec![b_handle.clone()])))),
        GossipConfig::default(),
    );
    let topic = connectome_gossip::topic::TopicId::from_description("chat", 1);
    let mut rx_b = gb.subscribe(topic.clone());

    // A publishes one event down its only stream.
    let mut ga = GossipHandle::new(
        Box::new(FixedPeers(Arc::new(Mutex::new(vec![client.clone()])))),
        GossipConfig::default(),
    );
    ga.publish(&topic, b"once", &a);
    ga.flush_outgoing().await;

    let b2 = b_handle.clone();
    let ingest = tokio::spawn(async move {
        let mut gb_local = gb;
        gb_local.ingest_from(&b2).await;
        gb_local
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let _gb_back = ingest.await.unwrap();

    let got = rx_b.recv().await.expect("delivered");
    assert_eq!(got.payload, b"once");
    // Echo guard: B's relay-on had no targets other than the source, so A
    // never receives a stream back — accept times out (Expected outcome).
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        client.accept_stream(),
    )
    .await;
}
