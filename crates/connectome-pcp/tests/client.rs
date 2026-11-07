//! The UDP client against a stub PCP server: answers a MAP request with
//! a fixed success response after one silent try — pins retransmit and
//! the source-IP check. Same shape as the natpmp transport tests.

use connectome_pcp::client;
use connectome_pcp::wire::*;
use std::net::Ipv6Addr;
use tokio::net::UdpSocket;

fn success_response(nonce: [u8; 12]) -> Vec<u8> {
    let mut p = vec![2];
    p.push(0x80 | OPCODE_MAP);
    p.push(0); // reserved (1 octet)
    p.push(0); // result SUCCESS
    p.extend_from_slice(&1800u32.to_be_bytes());
    p.extend_from_slice(&1_700_000_000u32.to_be_bytes());
    p.extend_from_slice(&[0u8; 12]); // reserved (96 bits)
    p.extend_from_slice(&nonce);
    p.push(17); // protocol
    p.extend_from_slice(&[0, 0, 0]);
    p.extend_from_slice(&4242u16.to_be_bytes());
    p.extend_from_slice(&62000u16.to_be_bytes());
    let mut ext = [0u8; 16];
    ext[10] = 0xff;
    ext[11] = 0xff;
    ext[12..16].copy_from_slice(&[203, 0, 113, 1]);
    p.extend_from_slice(&ext);
    p
}

#[tokio::test]
async fn client_retransmits_then_decodes_the_map_response() {
    let nonce = [7u8; 12];
    let stub = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stub_addr = stub.local_addr().unwrap();

    let gw = tokio::spawn(async move {
        let mut buf = [0u8; 128];
        let (_, from) = stub.recv_from(&mut buf).await.unwrap(); // dropped
        let (_, from2) = stub.recv_from(&mut buf).await.unwrap();
        assert_eq!(from, from2, "retransmit reuses the socket");
        assert_eq!(buf[1], OPCODE_MAP, "the MAP opcode rides byte 1");
        stub.send_to(&success_response(nonce), from).await.unwrap();
    });

    let req = MapRequest {
        nonce,
        protocol: 17,
        internal_port: 4242,
        suggested_external_port: 0,
        lifetime_secs: 1800,
        client_ip: Ipv6Addr::UNSPECIFIED,
    };
    let resp = client::map_with(stub_addr, &req, 2, 30)
        .await
        .expect("retransmit lands the reply");
    assert_eq!(resp.result_code, ResultCode::Success);
    assert_eq!(resp.assigned_external_port, 62000);
    assert_eq!(resp.nonce, nonce);
    gw.await.unwrap();
}

#[tokio::test]
async fn client_times_out_named_when_the_server_is_silent() {
    let stub = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stub_addr = stub.local_addr().unwrap();
    let req = MapRequest {
        nonce: [1u8; 12],
        protocol: 6,
        internal_port: 80,
        suggested_external_port: 0,
        lifetime_secs: 60,
        client_ip: Ipv6Addr::UNSPECIFIED,
    };
    let err = client::map_with(stub_addr, &req, 2, 30)
        .await
        .expect_err("a silent server times out");
    match err {
        client::ClientError::Io(e) => {
            assert_eq!(e.kind(), std::io::ErrorKind::TimedOut, "named timeout");
        }
        other => panic!("expected io timeout, got {other:?}"),
    }
}
