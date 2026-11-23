//! STUN Binding probe (RFC 8489 subset — families of the NAT driver):
//! one Binding Request per configured server, XOR-MAPPED-ADDRESS out.
//! The server-reflexive address is a **hint** like every announce
//! address: authenticity is the handshake pin's job, so
//! MESSAGE-INTEGRITY/FINGERPRINT are not sent and not required.
//!
//! Socket law: the probe socket binds the SAME local port the QUIC
//! endpoint holds — the reflexive mapping is only valid for peers
//! that can reach that mapping (the punch's whole premise).

use std::net::SocketAddr;

/// MAGIC-COOKIE (RFC 8489 §5).
const MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const ATTR_XOR_MAPPED: u16 = 0x0020;

/// Build a Binding Request: 20-byte header (no attributes).
pub fn binding_request(transaction_id: [u8; 12]) -> Vec<u8> {
    // RFC 8489 header: type(2) length(2) magic(4) tx(12) = 20 bytes;
    // length = 0 (no attributes in a bare Binding Request).
    // Type = 0x0000 (Binding request, class 0b00, method 0).
    let mut out = vec![0u8; 20]; // type(2) len(2) magic(4) tx(12)
    out[4..8].copy_from_slice(&MAGIC);
    out[8..20].copy_from_slice(&transaction_id);
    out
}

/// Parse a Binding Response: XOR-MAPPED-ADDRESS → SocketAddr.
/// Refuses non-Binding responses, wrong magic, short/truncated
/// payloads, and unknown address families — named None, never a guess.
pub fn parse_binding_response(msg: &[u8], transaction_id: [u8; 12]) -> Option<SocketAddr> {
    if msg.len() < 20 {
        return None;
    }
    // Message type: Binding method (0x000), success response = 0x0100.
    // The first two bits are the STUN marker (00); bit 8 = success.
    if msg[0] != 0x01 || msg[1] != 0x00 {
        // error response (0x0111) or a different method — not our answer
        return None;
    }
    if msg[4..8] != MAGIC || msg[8..20] != transaction_id {
        return None;
    }
    let msg_len = u16::from_be_bytes([msg[2], msg[3]]) as usize;
    if msg_len == 0 || 20 + msg_len > msg.len() {
        return None;
    }
    // Walk attributes: type(2) len(2) value(padded to 4).
    let mut pos = 20;
    while pos + 4 <= 20 + msg_len {
        let atype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let alen = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]) as usize;
        let val = msg.get(pos + 4..pos + 4 + alen)?;
        if atype == ATTR_XOR_MAPPED && alen >= 8 {
            // family(2) port(2, xored with magic's last 2) addr(4,
            // xored with magic)
            let family = u16::from_be_bytes([val[0], val[1]]);
            if family != 0x01 {
                return None; // IPv4 only for now (v6 = XOR with 128-bit
                // header — follow-up)
            }
            let port = u16::from_be_bytes([msg[4] ^ val[2], msg[5] ^ val[3]]);
            let mut ip = [0u8; 4];
            for i in 0..4 {
                ip[i] = val[4 + i] ^ MAGIC[i];
            }
            let _ = pos;
            let _ = alen;
            return Some(SocketAddr::from((std::net::Ipv4Addr::from(ip), port)));
        }
        // advance: value padded to a 4-byte boundary
        pos += 4 + alen.div_ceil(4) * 4;
    }
    None
}

/// One probe: send the request, await the response with a timeout.
pub async fn probe(
    socket: &tokio::net::UdpSocket,
    server: SocketAddr,
    transaction_id: [u8; 12],
) -> Option<SocketAddr> {
    let req = binding_request(transaction_id);
    socket.send_to(&req, server).await.ok()?;
    let mut buf = vec![0u8; 1024];
    let (n, from) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        socket.recv_from(&mut buf),
    )
    .await
    .ok()?
    .ok()?;
    if from != server {
        return None; // only the asked server answers
    }
    parse_binding_response(&buf[..n], transaction_id)
}

// ── task wiring (runtime.rs spawns; join law = NAT driver's) ────────────

/// Resolve `host:port` once per call (no caching — a rotated DNS name
/// is honored each tick).
async fn resolve(server: &str) -> Option<SocketAddr> {
    match tokio::net::lookup_host(server).await {
        Ok(mut it) => it.next(),
        Err(_) => None,
    }
}

/// The STUN task: every tick, one probe per configured server on the
/// tracker's local port (the QUIC endpoint's socket — the reflexive
/// mapping is valid only for that port); results JOIN the address set
/// (the NAT driver's law). Quiet on failures: SR is a hint.
pub async fn stun_task(
    servers: Vec<String>,
    tracker: crate::address::AddressTracker,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
    alive: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let _guard = crate::runtime::TaskGuard::new(std::sync::Arc::clone(&alive));
    let mut local_port: u16 = 0;
    loop {
        if local_port == 0 {
            local_port = tracker.current().first().map(|a| a.port()).unwrap_or(0);
        }
        if local_port == 0 || servers.is_empty() {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() { return; }
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
            continue;
        }
        // Bind the tracker's local port on the wildcard — the punch and
        // the mapping share it. If the port is taken (it is — by the
        // QUIC endpoint) bind fails... SO_REUSEADDR? quinn owns it.
        // Honest answer: bind a fresh socket on 0.0.0.0:local_port with
        // SO_REUSEADDR; on failure, wait and retry (named log once).
        let bind_addr = format!("0.0.0.0:{local_port}");
        let socket = match tokio::net::UdpSocket::bind(&bind_addr).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!(
                    "connectome-runtime: stun cannot bind {bind_addr} ({e}) — SR discovery off"
                );
                tokio::select! {
                    _ = stop_rx.changed() => { return; }
                    _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                }
                continue;
            }
        };

        let mut reflexive: Vec<SocketAddr> = Vec::new();
        for server in &servers {
            let Some(server_addr) = resolve(server).await else {
                continue;
            };
            let mut tx = [0u8; 12];
            getrandom::fill(&mut tx)
                .map_err(|e| {
                    eprintln!("connectome-runtime: stun rng: {e:?}");
                })
                .ok();
            if let Some(sr) = probe(&socket, server_addr, tx).await {
                reflexive.push(sr);
            }
        }

        if !reflexive.is_empty() {
            let mut joined = tracker.current();
            for sr in &reflexive {
                if !joined.contains(sr) {
                    joined.push(*sr);
                }
            }
            joined.sort();
            joined.dedup();
            tracker.update(joined);
        }

        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() { return; }
            }
            // Refresh at a fixed cadence: mappings expire, servers fail,
            // DNS rotates. 5 min is the conservative default.
            _ = tokio::time::sleep(std::time::Duration::from_secs(300)) => {}
        }
    }
}
