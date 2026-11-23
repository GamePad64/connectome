//! STUN Binding probe (RFC 8489 subset): codec roundtrip, XOR masking,
//! refusal pins, and an in-test server for the async probe.

use connectome_runtime::stun::{parse_binding_response, probe};

const MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

fn xor_mapped_response(tx: [u8; 12], ip: [u8; 4], port: u16) -> Vec<u8> {
    // attribute: type 0x0020, len 8, family 0x01, xored port+ip
    let mut attr = vec![0x00, 0x20, 0x00, 0x08, 0x00, 0x01];
    attr.extend_from_slice(&(port ^ u16::from_be_bytes([MAGIC[0], MAGIC[1]])).to_be_bytes());
    for i in 0..4 {
        attr.push(ip[i] ^ MAGIC[i]);
    }
    // RFC 8489 header: type(2) len(2) magic(4) tx(12) — 20 bytes.
    let mut msg = vec![0x01, 0x00];
    msg.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    msg.extend_from_slice(&MAGIC);
    msg.extend_from_slice(&tx);
    msg.extend_from_slice(&attr);
    msg
}

#[test]
fn xor_masking_roundtrip() {
    let tx = [1u8; 12];
    let ip = [203u8, 0, 113, 7];
    let port = 3478;
    let resp = xor_mapped_response(tx, ip, port);
    let got = parse_binding_response(&resp, tx).expect("parses");
    assert_eq!(got.ip().to_string(), "203.0.113.7");
    assert_eq!(got.port(), 3478);
}

#[test]
fn wrong_transaction_refuses() {
    let resp = xor_mapped_response([1u8; 12], [1, 2, 3, 4], 1);
    assert!(parse_binding_response(&resp, [9u8; 12]).is_none());
}

#[test]
fn truncated_refuses() {
    let resp = xor_mapped_response([1u8; 12], [1, 2, 3, 4], 1);
    assert!(parse_binding_response(&resp[..10], [1u8; 12]).is_none());
}

#[test]
fn ipv4_only_v6_family_refuses() {
    // family byte = 0x02 (v6) — refused (follow-up).
    let mut msg = vec![0x01, 0x00];
    msg.extend_from_slice(&MAGIC);
    msg.extend_from_slice(&[1u8; 12]);
    msg.extend_from_slice(&[0x00, 0x20, 0x00, 0x14, 0x00, 0x02]);
    msg.extend_from_slice(&[0u8; 16]);
    assert!(parse_binding_response(&msg, [1u8; 12]).is_none());
}

#[tokio::test]
async fn probe_against_a_mini_server() {
    // The in-test server: recv a request, build the response with the
    // server-seen address echoed.
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let (n, from) = server.recv_from(&mut buf).await.unwrap();
        // echo the transaction, map the CLIENT's address
        let tx: [u8; 12] = buf[8..20].try_into().unwrap();
        let ip = match from.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => unreachable!("loopback v4"),
        };
        let resp = xor_mapped_response(tx, ip, from.port());
        println!(
            "srv: req {} bytes, resp {} bytes, parse = {:?}",
            n,
            resp.len(),
            connectome_runtime::stun::parse_binding_response(&resp, tx)
        );
        server.send_to(&resp, from).await.unwrap();
        (n, client_addr)
    });

    let tx = [7u8; 12];
    let got = probe(&client, server_addr, tx).await.expect("probe");
    assert_eq!(got, client_addr, "server-reflexive = client's own addr");
}
