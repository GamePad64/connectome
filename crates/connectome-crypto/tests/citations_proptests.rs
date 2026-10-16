use connectome_crypto::hashcite::HashCite;
use proptest::prelude::*;

proptest! {
    /// Bytes → structure → bytes identity; random junk → Err, never panic.
    #[test]
    fn sha256_decode_encode_is_identity(digest in prop::array::uniform32(any::<u8>())) {
        let cite = HashCite::new_sha256(&digest);
        let mut buf = [0u8; 128];
        let n = cite.encode(&mut buf).unwrap();
        let (back, used) = HashCite::decode(&buf).unwrap();
        prop_assert_eq!(used, n);
        prop_assert_eq!(back, cite);
    }

    #[test]
    fn arbitrary_bytes_never_panic(b in prop::collection::vec(any::<u8>(), 0..140)) {
        let _ = HashCite::decode(&b);
    }
}
