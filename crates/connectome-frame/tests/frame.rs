use connectome_frame::header::{FRAME_HEADER_BYTES, FrameHeader};
use connectome_frame::relay::RelayDatagram;
use connectome_frame::{ALPN, PROTOCOL_VERSION, error, frame_type};

#[test]
fn constants_match_spec() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(ALPN, b"connectome/1");
    assert_eq!(FRAME_HEADER_BYTES, 3);
}

#[test]
fn header_layout_is_type_then_u16be_length() {
    let mut buf = [0u8; 8];
    let n = FrameHeader {
        frame_type: frame_type::DATA,
        length: 0x0102,
    }
    .encode(&mut buf)
    .unwrap();
    assert_eq!(n, 3);
    assert_eq!(&buf[..3], &[0x01, 0x01, 0x02]);
    let (h, used) = FrameHeader::decode(&buf).unwrap();
    assert_eq!(used, 3);
    assert_eq!(h.frame_type, frame_type::DATA);
    assert_eq!(h.length, 0x0102);
}

#[test]
fn relay_datagram_layout_is_u32be_u16be_payload() {
    let mut buf = [0u8; 64];
    let n = RelayDatagram::encode(0xDEADBEEF, &[9u8; 5], &mut buf).unwrap();
    assert_eq!(n, 4 + 2 + 5);
    assert_eq!(&buf[..6], &[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x05]);
    assert_eq!(RelayDatagram::session_id(&buf).unwrap(), 0xDEADBEEF);
    assert_eq!(RelayDatagram::payload(&buf).unwrap(), &[9u8; 5]);
}

#[test]
fn relay_datagram_rejects_oversize_and_short() {
    let mut buf = [0u8; 8];
    assert!(RelayDatagram::encode(1, &[0u8; 70_000], &mut buf).is_err()); // len > u16
    assert_eq!(
        RelayDatagram::session_id(&[1u8, 2, 3]),
        Err(connectome_frame::WireError::Truncated)
    );
}

#[test]
fn error_classes_cover_spec_taxonomy() {
    // spec §9: transport, auth, discovery, policy, protocol — codes are
    // wire-stable; renumbering breaks peers.
    assert_eq!(error::TRANSPORT, 1);
    assert_eq!(error::AUTH, 2);
    assert_eq!(error::DISCOVERY, 3);
    assert_eq!(error::POLICY, 4);
    assert_eq!(error::PROTOCOL, 5);
}
