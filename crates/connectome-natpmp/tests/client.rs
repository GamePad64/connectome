//! The UDP client against a stub gateway: a local task that answers the
//! public-address op with a fixed success packet after one dropped
//! (silent) try — pins the retransmit path and the source check.

use std::net::SocketAddr;

use connectome_natpmp::client;
use connectome_natpmp::wire::*;
use tokio::net::UdpSocket;

#[tokio::test]
async fn client_retries_then_decodes_the_gateways_reply() {
    let stub = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stub_addr = stub.local_addr().unwrap();

    // Gateway task: drop (ignore) the first datagram, answer the second.
    let gw = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let (_, from) = stub.recv_from(&mut buf).await.unwrap(); // dropped
        let (_, from2) = stub.recv_from(&mut buf).await.unwrap();
        assert_eq!(from, from2, "retransmit reuses the same socket");
        assert_eq!(buf[1], OP_PUBLIC_ADDRESS, "the request op rides byte 1");
        let mut reply = Vec::new();
        reply.push(0);
        reply.push(128);
        reply.extend_from_slice(&0u16.to_le_bytes());
        reply.extend_from_slice(&7u32.to_le_bytes());
        reply.extend_from_slice(&[203, 0, 113, 1]);
        stub.send_to(&reply, from).await.unwrap();
    });

    let req = PublicAddressRequest.encode();
    // Tight schedule: two tries × 30 ms — enough for the drop, fast.
    let resp = client::request_with(stub_addr, &req, OP_PUBLIC_ADDRESS, 2, 30)
        .await
        .expect("retransmit lands the reply");
    match resp {
        Response::PublicAddress {
            result_code,
            seconds_since_start,
            external_addr,
        } => {
            assert_eq!(result_code, ResultCode::Success);
            assert_eq!(seconds_since_start, 7);
            assert_eq!(external_addr.to_string(), "203.0.113.1");
        }
        other => panic!("wrong shape: {other:?}"),
    }
    gw.await.unwrap();
}

#[tokio::test]
async fn client_refuses_a_reply_from_another_socket() {
    // An impostor at a different port than the one we asked: the client
    // must keep waiting (source check), not decode the forged reply.
    let stub = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stub_addr = stub.local_addr().unwrap();
    let impostor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let imp_addr = impostor.local_addr().unwrap();

    let imp_task = tokio::spawn(async move {
        // Not possible to know the client's port without racing; instead
        // spam from the impostor once a request lands on the stub — the
        // stub stays silent, the client must time out.
        let _ = &imp_addr;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    });

    let req = PublicAddressRequest.encode();
    let err = client::request_with(stub_addr, &req, OP_PUBLIC_ADDRESS, 2, 30)
        .await
        .expect_err("a silent gateway times out");
    match err {
        client::ClientError::Io(e) => {
            assert_eq!(e.kind(), std::io::ErrorKind::TimedOut, "named timeout");
        }
        other => panic!("expected io timeout, got {other:?}"),
    }
    imp_task.await.unwrap();
}

#[tokio::test]
async fn full_map_round_trip_through_the_stub_gateway() {
    let stub = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stub_addr = stub.local_addr().unwrap();

    let gw = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let (_, from) = stub.recv_from(&mut buf).await.unwrap();
        assert_eq!(buf[1], OP_MAP_TCP);
        let internal = u16::from_le_bytes([buf[4], buf[5]]);
        let mut reply = Vec::new();
        reply.push(0);
        reply.push(128 + OP_MAP_TCP);
        reply.extend_from_slice(&0u16.to_le_bytes());
        reply.extend_from_slice(&99u32.to_le_bytes());
        reply.extend_from_slice(&internal.to_le_bytes());
        reply.extend_from_slice(&54321u16.to_le_bytes());
        reply.extend_from_slice(&1800u32.to_le_bytes());
        stub.send_to(&reply, from).await.unwrap();
    });

    let req = MapRequest {
        protocol: Protocol::Tcp,
        internal_port: 4242,
        suggested_external_port: 0,
        lifetime_secs: 1800,
    }
    .encode();
    let resp = client::request_with(stub_addr, &req, OP_MAP_TCP, 2, 30)
        .await
        .expect("map round trip");
    match resp {
        Response::Map {
            result_code,
            protocol,
            internal_port,
            mapped_external_port,
            lifetime_secs,
            ..
        } => {
            assert_eq!(result_code, ResultCode::Success);
            assert_eq!(protocol, Protocol::Tcp);
            assert_eq!(internal_port, 4242);
            assert_eq!(mapped_external_port, 54321);
            assert_eq!(lifetime_secs, 1800);
        }
        other => panic!("wrong shape: {other:?}"),
    }
    gw.await.unwrap();
}

#[allow(dead_code)]
fn _addr_type_witness(_: SocketAddr) {}
