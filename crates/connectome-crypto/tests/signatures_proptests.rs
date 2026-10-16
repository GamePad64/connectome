use connectome_crypto::signature::SignatureList;
use proptest::prelude::*;

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(b in prop::collection::vec(any::<u8>(), 0..9000)) {
        let _ = SignatureList::decode(&b);
    }
}
