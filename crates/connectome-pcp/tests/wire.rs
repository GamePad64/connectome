//! PCP (RFC 6887) wire codecs: byte layouts are the contract. Pins:
//! big-endian fields, the common request header shape (24 B) and MAP
//! payload (24 B), the nonce echo, response-header shape (12 B), result
//! codes by name, and refusal of malformed packets.

use std::net::Ipv6Addr;

use connectome_pcp::wire::*;

fn nonce() -> [u8; 12] {
    [0xA0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
}

/// The v4-mapped form of 192.0.2.10 (`::ffff:192.0.2.10`).
fn mapped_client_ip() -> [u8; 16] {
    "192.0.2.10"
        .parse::<std::net::Ipv4Addr>()
        .unwrap()
        .to_ipv6_mapped()
        .octets()
}

fn sample_map_request() -> MapRequest {
    MapRequest {
        nonce: nonce(),
        protocol: 17, // UDP
        internal_port: 4242,
        suggested_external_port: 0, // server picks
        lifetime_secs: 3600,
        client_ip: "192.0.2.10"
            .parse::<std::net::Ipv4Addr>()
            .unwrap()
            .to_ipv6_mapped(),
    }
}

#[test]
fn map_request_layout_is_60_bytes_and_big_endian() {
    let b = sample_map_request().encode();
    assert_eq!(b.len(), 60); // 24 common + 36 MAP payload
    assert_eq!(b[0], 2); // version
    assert_eq!(b[1] & 0x80, 0, "request: R bit clear");
    assert_eq!(b[1] & 0x7f, OPCODE_MAP);
    assert_eq!(&b[2..4], &[0, 0]); // reserved
    assert_eq!(u32::from_be_bytes([b[4], b[5], b[6], b[7]]), 3600);
    // Client IP: 16 bytes of the v4-mapped address.
    assert_eq!(&b[8..24], &mapped_client_ip()[..]);
    assert_eq!(&b[20..24], &[192, 0, 2, 10]);
    // MAP payload: 12-byte nonce at 24, protocol at 36.
    assert_eq!(&b[24..36], &nonce());
    assert_eq!(b[36], 17);
    assert_eq!(&b[37..40], &[0, 0, 0]); // reserved
    assert_eq!(u16::from_be_bytes([b[40], b[41]]), 4242);
    assert_eq!(u16::from_be_bytes([b[42], b[43]]), 0);
    assert_eq!(&b[44..60], &[0u8; 16]); // suggested external IP: unspecified
}

#[test]
fn result_codes_decode_by_name() {
    assert_eq!(ResultCode::from_u8(0), ResultCode::Success);
    assert_eq!(ResultCode::from_u8(2), ResultCode::NotAuthorized);
    assert_eq!(ResultCode::from_u8(7), ResultCode::NetworkFailure);
    assert_eq!(ResultCode::from_u8(12), ResultCode::AddressMismatch);
    assert_eq!(ResultCode::from_u8(200), ResultCode::Other(200));
    assert_eq!(ResultCode::from_u8(9).to_u8(), 9);
}

#[test]
fn map_success_response_decodes_with_nonce_echo() {
    let mut p = vec![2]; // version
    p.push(0x80 | OPCODE_MAP); // response, MAP
    p.push(0); // reserved (1 octet)
    p.push(0); // result SUCCESS
    p.extend_from_slice(&1800u32.to_be_bytes()); // lifetime
    p.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // epoch
    p.extend_from_slice(&[0u8; 12]); // reserved (96 bits)
    // MAP payload (36 bytes)
    p.extend_from_slice(&nonce());
    p.push(17); // protocol
    p.extend_from_slice(&[0, 0, 0]);
    p.extend_from_slice(&4242u16.to_be_bytes());
    p.extend_from_slice(&62000u16.to_be_bytes());
    // Assigned external IP: ::ffff:203.0.113.1 (v4-mapped, 16 bytes).
    let mut ext = [0u8; 16];
    ext[10] = 0xff;
    ext[11] = 0xff;
    ext[12..16].copy_from_slice(&[203, 0, 113, 1]);
    p.extend_from_slice(&ext);
    assert_eq!(p.len(), 60); // 24 header + 36 payload

    let r = MapResponse::decode(&p, nonce()).unwrap();
    assert_eq!(r.result_code, ResultCode::Success);
    assert_eq!(r.lifetime_secs, 1800);
    assert_eq!(r.epoch_time, 1_700_000_000);
    assert_eq!(r.nonce, nonce());
    assert_eq!(r.protocol, 17);
    assert_eq!(r.internal_port, 4242);
    assert_eq!(r.assigned_external_port, 62000);
    let v4 = r.assigned_external_ip.to_ipv4_mapped();
    assert_eq!(
        v4,
        Some("203.0.113.1".parse::<std::net::Ipv4Addr>().unwrap())
    );
}

#[test]
fn failure_response_carries_named_code_without_map_payload_check() {
    // MALFORMED_REQUEST (3) may arrive with a zeroed payload.
    let mut p = vec![2, 0x80 | OPCODE_MAP, 0, 3];
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&77u32.to_be_bytes());
    p.extend_from_slice(&[0u8; 12]); // reserved (96 bits)
    p.extend_from_slice(&[0u8; 36]); // MAP payload
    let r = MapResponse::decode(&p, nonce()).unwrap();
    assert_eq!(r.result_code, ResultCode::MalformedRequest);
    assert_eq!(r.epoch_time, 77);
}

#[test]
fn nonce_mismatch_is_refused() {
    let mut p = vec![2, 0x80 | OPCODE_MAP, 0, 0]; // hdr: ver, R|op, rsv, result
    p.extend_from_slice(&0u32.to_be_bytes()); // lifetime
    p.extend_from_slice(&0u32.to_be_bytes()); // epoch
    p.extend_from_slice(&[0u8; 12]); // reserved (96 bits)
    p.extend_from_slice(&[9u8; 12]); // wrong nonce
    p.extend_from_slice(&[0u8; 24]); // rest of the MAP payload
    let err = MapResponse::decode(&p, nonce()).unwrap_err();
    assert_eq!(err, DecodeError::NonceMismatch);
}

#[test]
fn request_packet_is_refused() {
    // R bit clear → not a response.
    let mut p = vec![2u8, OPCODE_MAP];
    p.extend_from_slice(&[0u8; 58]);
    let err = MapResponse::decode(&p, nonce()).unwrap_err();
    assert_eq!(err, DecodeError::NotResponse);
}

#[test]
fn wrong_opcode_is_refused() {
    let mut p = vec![2u8, 0x80 | 2]; // PEER opcode, we asked MAP
    p.extend_from_slice(&[0u8; 58]);
    let err = MapResponse::decode(&p, nonce()).unwrap_err();
    assert_eq!(err, DecodeError::OpcodeMismatch);
}

#[test]
fn short_packet_is_refused() {
    let p = [2u8, 0x80, 0, 0, 0]; // < 12
    assert_eq!(
        MapResponse::decode(&p, nonce()).unwrap_err(),
        DecodeError::Short
    );
}

#[test]
fn bad_version_is_refused() {
    let mut p = vec![1u8, 0x80 | OPCODE_MAP]; // PCP v1, we speak v2
    p.extend_from_slice(&[0u8; 58]);
    assert_eq!(
        MapResponse::decode(&p, nonce()).unwrap_err(),
        DecodeError::Version
    );
}

#[test]
fn truncated_map_payload_is_refused() {
    let mut p = vec![2, 0x80 | OPCODE_MAP, 0, 0]; // hdr: ver, R|op, rsv, result
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&[0u8; 12]); // reserved (96 bits)
    p.extend_from_slice(&[0u8; 10]); // MAP payload cut short
    assert_eq!(
        MapResponse::decode(&p, nonce()).unwrap_err(),
        DecodeError::Length
    );
}

#[test]
fn unknown_result_code_in_response_keeps_its_number() {
    let mut p = vec![2, 0x80 | OPCODE_MAP, 0, 150]; // hdr: ver, R|op, rsv, result
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&[0u8; 12]); // reserved (96 bits)
    p.extend_from_slice(&[0u8; 36]); // MAP payload
    let r = MapResponse::decode(&p, nonce()).unwrap();
    assert_eq!(r.result_code, ResultCode::Other(150));
}

#[test]
fn ipv6_client_ip_round_trips() {
    let req = MapRequest {
        client_ip: "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
        ..sample_map_request()
    };
    let b = req.encode();
    assert_eq!(
        &b[8..24],
        &"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets()[..]
    );
}
