//! NAT-PMP wire codecs (RFC 6886): byte layouts are the contract.
//! Pins: little-endian field order, op echo with the high bit, the
//! suggested-port-0 = server-picks convention, result-code tables.

use connectome_natpmp::wire::*;
use std::net::Ipv4Addr;

#[test]
fn public_address_request_is_two_zero_bytes() {
    let b = PublicAddressRequest.encode();
    assert_eq!(b, [0, 0]);
}

#[test]
fn map_request_udp_layout() {
    let b = MapRequest {
        protocol: Protocol::Udp,
        internal_port: 4242,
        suggested_external_port: 0, // server picks
        lifetime_secs: 7200,
    }
    .encode();
    assert_eq!(b.len(), 12);
    assert_eq!(b[0], 0); // vers
    assert_eq!(b[1], 1); // op UDP
    assert_eq!(&b[2..4], &[0, 0]); // reserved
    assert_eq!(u16::from_le_bytes([b[4], b[5]]), 4242);
    assert_eq!(u16::from_le_bytes([b[6], b[7]]), 0);
    assert_eq!(u32::from_le_bytes([b[8], b[9], b[10], b[11]]), 7200);
}

#[test]
fn map_request_tcp_uses_op_two() {
    let b = MapRequest {
        protocol: Protocol::Tcp,
        internal_port: 80,
        suggested_external_port: 8080,
        lifetime_secs: 60,
    }
    .encode();
    assert_eq!(b[1], 2);
    assert_eq!(u16::from_le_bytes([b[6], b[7]]), 8080);
}

#[test]
fn public_address_success_decodes() {
    let mut p = Vec::new();
    p.push(0); // vers
    p.push(128); // 128 + op 0
    p.extend_from_slice(&0u16.to_le_bytes()); // result success
    p.extend_from_slice(&12345u32.to_le_bytes()); // seconds since start
    p.extend_from_slice(&[203, 0, 113, 7]); // 203.0.113.7
    let r = Response::decode(&p, OP_PUBLIC_ADDRESS).unwrap();
    match r {
        Response::PublicAddress {
            result_code,
            seconds_since_start,
            external_addr,
        } => {
            assert_eq!(result_code, ResultCode::Success);
            assert_eq!(seconds_since_start, 12345);
            assert_eq!(external_addr, Ipv4Addr::new(203, 0, 113, 7));
        }
        other => panic!("wrong shape: {other:?}"),
    }
}

#[test]
fn map_success_decodes_ports_and_lifetime() {
    let mut p = Vec::new();
    p.push(0);
    p.push(129); // 128 + op 1 (UDP)
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(&999u32.to_le_bytes());
    p.extend_from_slice(&4242u16.to_le_bytes()); // internal echoed
    p.extend_from_slice(&62000u16.to_le_bytes()); // mapped external
    p.extend_from_slice(&3600u32.to_le_bytes());
    let r = Response::decode(&p, OP_MAP_UDP).unwrap();
    match r {
        Response::Map {
            result_code,
            protocol,
            internal_port,
            mapped_external_port,
            lifetime_secs,
            ..
        } => {
            assert_eq!(result_code, ResultCode::Success);
            assert_eq!(protocol, Protocol::Udp);
            assert_eq!(internal_port, 4242);
            assert_eq!(mapped_external_port, 62000);
            assert_eq!(lifetime_secs, 3600);
        }
        other => panic!("wrong shape: {other:?}"),
    }
}

#[test]
fn failure_response_decodes_named_result_code() {
    // NotAuthorized (2), 8-byte address-response shape.
    let mut p = Vec::new();
    p.push(0);
    p.push(128);
    p.extend_from_slice(&2u16.to_le_bytes());
    p.extend_from_slice(&42u32.to_le_bytes());
    let r = Response::decode(&p, OP_PUBLIC_ADDRESS).unwrap();
    assert_eq!(
        r,
        Response::PublicAddress {
            result_code: ResultCode::NotAuthorizedRefused,
            seconds_since_start: 42,
            external_addr: Ipv4Addr::UNSPECIFIED,
        }
    );
}

#[test]
fn unknown_result_code_round_trips_verbatim() {
    assert_eq!(ResultCode::from_u16(77).to_u16(), 77);
    assert_eq!(ResultCode::from_u16(3), ResultCode::NetworkFailure);
}

#[test]
fn reply_to_a_different_op_is_refused() {
    // A map response while we asked the public address: op byte mismatch.
    let mut p = vec![0u8, 129];
    p.extend_from_slice(&[0u8; 14]);
    assert!(Response::decode(&p, OP_PUBLIC_ADDRESS).is_err());
}

#[test]
fn response_without_response_bit_is_refused() {
    // Request op byte echoed without the 0x80 bit is not a response.
    let mut p = vec![0u8, 0];
    p.extend_from_slice(&[0u8; 6]);
    assert!(Response::decode(&p, OP_PUBLIC_ADDRESS).is_err());
}

#[test]
fn truncated_response_is_refused() {
    let p = [0u8, 128, 0, 0, 1]; // < 8 bytes
    assert!(Response::decode(&p, OP_PUBLIC_ADDRESS).is_err());
}

#[test]
fn map_response_wrong_length_is_refused() {
    let mut p = vec![0u8, 129];
    p.extend_from_slice(&[0u8; 10]); // needs 16
    assert!(Response::decode(&p, OP_MAP_UDP).is_err());
}
