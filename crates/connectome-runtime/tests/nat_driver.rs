//! Task 10: the NAT driver against stub gateways (the codec crates'
//! stub pattern: real UDP on loopback, TEST-NET-3 addresses —
//! 203.0.113.0/24, never routable). Pin 5: the external address may
//! only come from a gateway protocol reply's fields. Pin 6: a reply
//! from any other IP is ignored — the driver reports the real
//! gateway's answer or nothing.
//!
//! The UPnP arm rides the codec crates' own tests (device-description
//! stub is the plan's named non-goal); the driver exercises PCP and
//! NAT-PMP paths end-to-end here.

use connectome_runtime::backends::nat::{NatOutcome, discover_gateway, map_port};
use connectome_runtime::config::NatOverrides;
use std::net::{IpAddr, SocketAddr};
use tokio::net::UdpSocket;

/// A NAT-PMP stub gateway bound on an arbitrary loopback port (the
/// driver's injectable probe address makes port 5351 unnecessary in
/// tests; in production the well-known port is used).
async fn natpmp_stub(external: [u8; 4], map_port_out: u16, lifetime: u32) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    // The stub's recv loops run inside map_port's awaits — the task
    // owns the socket outright.
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        // First exchange: public-address request (op 0) → success.
        let (_, from) = sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(buf[1], 0, "public-address op rides byte 1");
        let mut reply = Vec::new();
        reply.push(0); // vers
        reply.push(128); // 128 + op 0
        reply.extend_from_slice(&0u16.to_le_bytes()); // result success
        reply.extend_from_slice(&7u32.to_le_bytes()); // seconds since start
        reply.extend_from_slice(&external);
        sock.send_to(&reply, from).await.unwrap();
        // Second exchange: map request (op 1) → success.
        let (_, from2) = sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(buf[1], 1, "map op rides byte 1");
        let mut reply = Vec::new();
        reply.push(0);
        reply.push(128 + 1);
        reply.extend_from_slice(&0u16.to_le_bytes()); // result success
        reply.extend_from_slice(&99u32.to_le_bytes()); // seconds
        let internal = u16::from_le_bytes([buf[4], buf[5]]);
        reply.extend_from_slice(&internal.to_le_bytes());
        reply.extend_from_slice(&map_port_out.to_le_bytes());
        reply.extend_from_slice(&lifetime.to_le_bytes());
        sock.send_to(&reply, from2).await.unwrap();
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nat_pmp_path_maps_quic_port() {
    let gw = natpmp_stub([203, 0, 113, 7], 5555, 1200).await;
    let ov = NatOverrides {
        probe_addr: Some(gw),
        pcp_disabled: true, // the stub speaks NAT-PMP only
        ..NatOverrides::default()
    };
    let out = map_port(4242, &ov).await;
    assert_eq!(out.via, Some("natpmp"), "NAT-PMP path names itself");
    assert_eq!(
        out.external,
        Some(SocketAddr::from(([203, 0, 113, 7], 5555))),
        "external door is exactly the gateway's assigned values"
    );
    assert_eq!(out.lifetime_secs, 1200);
    assert_eq!(out.gateway, Some(IpAddr::from([127, 0, 0, 1])));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_gateway_replies_ignored() {
    // Pin 6 end-to-end: an impostor on a different loopback IP
    // (127.0.0.2) fires a lying public-address reply at the CLIENT
    // (its port relayed by the real stub once the request lands);
    // the from-IP check must drop the lie and the honest reply must
    // still win. 127.0.0.2 is loopback — TEST-NET-2's address is the
    // lie's content, never routable either way.
    let gw_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let gw = gw_sock.local_addr().unwrap();
    let impostor = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let imp_addr = impostor.local_addr().unwrap();
    assert_ne!(imp_addr.ip(), gw.ip(), "test rig: impostor on another IP");

    // Channel: the stub hands the impostor the client's address the
    // moment a real request lands.
    let (tell_tx, mut tell_rx) = tokio::sync::mpsc::unbounded_channel::<SocketAddr>();
    let gw_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        // First exchange: public-address op — retransmit-tolerant
        // (the impostor's 50ms lie eats the client's first try, so
        // the same op may land twice). Relay the client's port to
        // the impostor ONCE (the lie fires while the client waits),
        // then answer honestly. Address the reply to the LAST
        // requester (same socket either way).
        let (_, from) = gw_sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(buf[1], 0, "public-address op rides byte 1");
        // Relay the client's port to the impostor, then give its lie
        // a 50ms head start before the honest reply — the pin needs
        // the lie to LOSE, visibly. (The client resends PA after
        // consuming the off-target lie; the MAP phase below skips
        // those queued retransmits.)
        let _ = tell_tx.send(from);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut reply = Vec::new();
        reply.push(0);
        reply.push(128);
        reply.extend_from_slice(&0u16.to_le_bytes());
        reply.extend_from_slice(&7u32.to_le_bytes());
        reply.extend_from_slice(&[203, 0, 113, 7]);
        gw_sock.send_to(&reply, from).await.unwrap();
        // Second exchange: map request → success (the next datagram
        // after the public-address phase; whatever op it carries,
        // the client asked MAP by now).
        let (_, from2) = loop {
            let (n2, from2) = gw_sock.recv_from(&mut buf).await.unwrap();
            if buf[1] == 1 && n2 == 12 {
                break (n2, from2); // the real map request
            }
            // A queued public-address retransmit (the client resends
            // after consuming an off-target datagram) — skip it; a
            // real gateway would re-answer, the test just moves on.
        };
        let internal = u16::from_le_bytes([buf[4], buf[5]]);
        let mut reply = Vec::new();
        reply.push(0);
        reply.push(128 + 1);
        reply.extend_from_slice(&0u16.to_le_bytes());
        reply.extend_from_slice(&99u32.to_le_bytes());
        reply.extend_from_slice(&internal.to_le_bytes());
        reply.extend_from_slice(&5555u16.to_le_bytes());
        reply.extend_from_slice(&1200u32.to_le_bytes());
        gw_sock.send_to(&reply, from2).await.unwrap();
    });

    // The impostor: on every relayed client address, fire the lie
    // from 127.0.0.2 — a well-formed public-address SUCCESS naming
    // TEST-NET-2.
    let imp_task = tokio::spawn(async move {
        while let Some(client) = tell_rx.recv().await {
            let mut reply = Vec::new();
            reply.push(0);
            reply.push(128);
            reply.extend_from_slice(&0u16.to_le_bytes());
            reply.extend_from_slice(&7u32.to_le_bytes());
            reply.extend_from_slice(&[198, 51, 100, 66]); // TEST-NET-2 lie
            let _ = impostor.send_to(&reply, client).await;
        }
    });

    let ov = NatOverrides {
        probe_addr: Some(gw),
        pcp_disabled: true, // the stub speaks NAT-PMP only
        ..NatOverrides::default()
    };
    let out = map_port(4242, &ov).await;
    assert_ne!(
        out.external,
        Some(SocketAddr::from(([198, 51, 100, 66], 5555))),
        "the impostor's address never surfaces"
    );
    assert_eq!(
        out.external,
        Some(SocketAddr::from(([203, 0, 113, 7], 5555))),
        "the real gateway's reply wins"
    );
    imp_task.abort();
    let _ = gw_task.await;
    let _ = imp_addr;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn map_only_no_address_is_none() {
    // Pin 5's quiet side: a gateway that maps the port but assigns no
    // usable address (NAT-PMP public-address failure packet, map
    // success) must yield external == None — the port alone is not
    // an address, and nothing else may stand in.
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let (_, from) = sock.recv_from(&mut buf).await.unwrap();
        // Public-address FAILURE (8 bytes, no address field).
        let mut reply = Vec::new();
        reply.push(0);
        reply.push(128);
        reply.extend_from_slice(&5u16.to_le_bytes()); // result 5 = network failure
        reply.extend_from_slice(&7u32.to_le_bytes());
        sock.send_to(&reply, from).await.unwrap();
        // Map success — port assigned, but no address came with it.
        let (_, from2) = sock.recv_from(&mut buf).await.unwrap();
        let mut reply = Vec::new();
        reply.push(0);
        reply.push(128 + 1);
        reply.extend_from_slice(&0u16.to_le_bytes());
        reply.extend_from_slice(&99u32.to_le_bytes());
        let internal = u16::from_le_bytes([buf[4], buf[5]]);
        reply.extend_from_slice(&internal.to_le_bytes());
        reply.extend_from_slice(&5555u16.to_le_bytes());
        reply.extend_from_slice(&1200u32.to_le_bytes());
        sock.send_to(&reply, from2).await.unwrap();
    });
    let ov = NatOverrides {
        probe_addr: Some(addr),
        ..NatOverrides::default()
    };
    let out = map_port(4242, &ov).await;
    assert_eq!(
        out.external, None,
        "a mapped port without an assigned address is not an external door"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pcp_path_maps_when_natpmp_dead() {
    // PCP stub on the probe address, NAT-PMP unreachable (no stub
    // answers the well-known path — the driver's injectable probe
    // points at the PCP stub and the NAT-PMP attempt times out
    // fast). PCP's answer wins.
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 128];
        let (_, from) = sock.recv_from(&mut buf).await.unwrap();
        // PCP MAP request (version 2, opcode 1) → build success.
        let mut reply = vec![2, 0x80 | 1, 0, 0]; // vers, MAP resp, reserved, success
        reply.extend_from_slice(&1800u32.to_be_bytes()); // lifetime
        reply.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // epoch
        reply.extend_from_slice(&[0u8; 12]); // reserved 96 bits
        reply.extend_from_slice(&buf[24..36]); // echo nonce
        reply.push(17); // protocol
        let internal = u16::from_be_bytes([buf[40], buf[41]]);
        reply.extend_from_slice(&[0u8; 3]); // reserved
        reply.extend_from_slice(&internal.to_be_bytes()); // internal port
        reply.extend_from_slice(&5555u16.to_be_bytes()); // assigned external port
        // Assigned external IP: ::ffff:203.0.113.7.
        reply.extend_from_slice(&[0u8; 10]);
        reply.extend_from_slice(&[0xff, 0xff]);
        reply.extend_from_slice(&[203, 0, 113, 7]);
        assert_eq!(reply.len(), 60);
        sock.send_to(&reply, from).await.unwrap();
    });
    // The stub task stays alive (detached) until the test ends.
    let ov = NatOverrides {
        probe_addr: Some(addr),
        natpmp_disabled: true, // the dead arm: driver skips it
        ..NatOverrides::default()
    };
    let out = map_port(4242, &ov).await;
    assert_eq!(out.via, Some("pcp"), "PCP path names itself");
    assert_eq!(
        out.external,
        Some(SocketAddr::from(([203, 0, 113, 7], 5555))),
        "PCP's assigned values surface verbatim"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_gateway_is_quiet() {
    // Nothing answers anywhere: NatOutcome { external: None, .. },
    // no error, no panic — the quiet path the spec's degradation
    // law demands.
    let ov = NatOverrides::default();
    let out = map_port(4242, &ov).await;
    assert_eq!(
        out,
        NatOutcome {
            external: None,
            gateway: None,
            via: None,
            lifetime_secs: 0,
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discover_gateway_names_the_reply_source() {
    // A stub SSDP responder: the M-SEARCH burst's first reply's
    // source IP is the gateway candidate; LOCATION rides along.
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (n, from) = sock.recv_from(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(text.starts_with("M-SEARCH"), "an M-SEARCH burst arrived");
        let mut reply = String::new();
        reply.push_str("HTTP/1.1 200 OK\r\n");
        reply.push_str("CACHE-CONTROL: max-age=1800\r\n");
        reply.push_str("ST: urn:schemas-upnp-org:service:WANIPConnection:1\r\n");
        reply.push_str(&format!("LOCATION: http://{addr}:49152/desc.xml\r\n"));
        reply.push_str("USN: uuid:stub\r\n\r\n");
        sock.send_to(reply.as_bytes(), from).await.unwrap();
    });
    // discover_gateway with a probe override: in production it
    // broadcasts on the real interface; the injectable seam points
    // the burst at the stub's port.
    let found = discover_gateway(&NatOverrides {
        ssdp_probe: Some(addr),
        ..NatOverrides::default()
    })
    .await;
    let (ip, location) = found.expect("the stub's reply names the gateway");
    assert_eq!(ip, IpAddr::from([127, 0, 0, 1]));
    assert!(location.is_some(), "LOCATION feeds the UPnP arm");
}

// -- final-review I3: with production-default overrides (no gateway,
// no probe injection), discover_gateway must still probe — an SSDP
// M-SEARCH goes to the well-known multicast group. The old shape
// early-returned None before sending anything, making the whole NAT
// driver inert outside tests.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_overrides_still_send_msearch() {
    use std::net::{Ipv4Addr, SocketAddr};
    use tokio::net::UdpSocket;

    // A listener on the SSDP port (reuse so concurrent tests/routers
    // coexist), joined to the multicast group.
    let listener = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 1900)))
        .await
        .expect("bind 1900");
    listener
        .join_multicast_v4(Ipv4Addr::new(239, 255, 255, 250), Ipv4Addr::UNSPECIFIED)
        .expect("join group");

    // No overrides at all — the production shape.
    let probe = tokio::spawn(async move {
        let ov = connectome_runtime::config::NatOverrides::default();
        let _ = connectome_runtime::backends::nat::discover_gateway(&ov).await;
    });

    let mut buf = vec![0u8; 8 * 1024];
    let (n, _from) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        listener.recv_from(&mut buf),
    )
    .await
    .expect("M-SEARCH arrives on the multicast group within 5 s")
    .expect("recv");
    let text = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(text.contains("M-SEARCH"), "an M-SEARCH was sent: {text:?}");
    probe.abort();
}

// -- final-review I4: the NAT mapping JOINS the tracker's address
// set (external + local doors together), never replaces it — and the
// refresh maps the LOCAL port again, not the external one the last
// mapping installed.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nat_join_keeps_local_doors_and_remaps_local_port() {
    use connectome_runtime::address::AddressTracker;
    use std::sync::Arc;
    use tokio::net::UdpSocket;
    use tokio::sync::{Mutex, watch};

    let seen_ports: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();

    // Stub: serve PA + MAP twice (the working natpmp_stub shape,
    // looped), recording each MAP's internal port.
    let seen = Arc::clone(&seen_ports);
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        for _round in 0..2 {
            // Public-address request → success.
            let (_, from) = sock.recv_from(&mut buf).await.unwrap();
            let mut reply = Vec::new();
            reply.push(0); // vers
            reply.push(128); // 128 + op 0
            reply.extend_from_slice(&0u16.to_le_bytes()); // result success
            reply.extend_from_slice(&99u32.to_le_bytes()); // seconds
            reply.extend_from_slice(&[203, 0, 113, 7]);
            sock.send_to(&reply, from).await.unwrap();
            // Map request → record the internal port, assign 5555
            // outside, lifetime 3 s (remap ~1 s).
            let (_, from2) = sock.recv_from(&mut buf).await.unwrap();
            let internal = u16::from_le_bytes([buf[4], buf[5]]);
            seen.lock().await.push(internal);
            let mut reply = Vec::new();
            reply.push(0);
            reply.push(128 + 1);
            reply.extend_from_slice(&0u16.to_le_bytes()); // result success
            reply.extend_from_slice(&100u32.to_le_bytes()); // seconds
            reply.extend_from_slice(&internal.to_le_bytes());
            reply.extend_from_slice(&5555u16.to_le_bytes());
            reply.extend_from_slice(&3u32.to_le_bytes()); // lifetime
            sock.send_to(&reply, from2).await.unwrap();
        }
    });

    let tracker = AddressTracker::new();
    // Two local doors (the shape a real node has: the QUIC bind plus
    // whatever else the publisher learned).
    tracker.update(vec![
        "127.0.0.1:4242".parse().unwrap(),
        "192.168.1.10:4242".parse().unwrap(),
    ]);

    let ov = NatOverrides {
        probe_addr: Some(addr),
        pcp_disabled: true,
        lifetime_secs: 3, // remap = max(1, 3*10/21) = 1 s
        ..NatOverrides::default()
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let alive = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let task = tokio::spawn(connectome_runtime::backends::nat::nat_task(
        ov,
        tracker.clone(),
        stop_rx,
        Arc::clone(&alive),
    ));

    // Wait for two refresh rounds.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let ports = loop {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let n = seen_ports.lock().await.len();
        if n >= 2 || std::time::Instant::now() > deadline {
            break seen_ports.lock().await.clone();
        }
    };
    let _ = stop_tx.send(true);
    task.abort();

    assert_eq!(ports.len(), 2, "two refresh rounds mapped: {ports:?}");
    assert!(
        ports.iter().all(|p| *p == 4242),
        "every refresh maps the LOCAL port 4242, not the external 5555: {ports:?}"
    );
    let cur = tracker.current();
    assert!(
        cur.contains(&"203.0.113.7:5555".parse().unwrap()),
        "external door joined the set: {cur:?}"
    );
    assert!(
        cur.contains(&"127.0.0.1:4242".parse().unwrap()),
        "local door kept: {cur:?}"
    );
    assert!(
        cur.contains(&"192.168.1.10:4242".parse().unwrap()),
        "second local door kept: {cur:?}"
    );
}
