use connectome_frame::relay::RelayDatagram;
use proptest::prelude::*;

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic_in_relay_parsers(b in prop::collection::vec(any::<u8>(), 0..80)) {
        let _ = RelayDatagram::session_id(&b);
        let _ = RelayDatagram::payload(&b);
    }

    #[test]
    fn relay_roundtrip(sid in any::<u32>(), payload in prop::collection::vec(any::<u8>(), 0..1200)) {
        let mut buf = vec![0u8; 6 + payload.len()];
        let n = RelayDatagram::encode(sid, &payload, &mut buf).unwrap();
        prop_assert_eq!(n, buf.len());
        prop_assert_eq!(RelayDatagram::session_id(&buf).unwrap(), sid);
        prop_assert_eq!(RelayDatagram::payload(&buf).unwrap(), payload.as_slice());
    }
}
