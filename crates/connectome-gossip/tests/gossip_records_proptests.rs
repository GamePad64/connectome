//! Proptest: event encode/decode roundtrip over random payloads.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::SignatureList;
use connectome_gossip::event::{self, Event};
use connectome_gossip::topic::TopicId;
use proptest::prelude::*;


fn fixed_key() -> connectome_crypto::signature::CompositeSecretKey {
    let ed_seed = [0x42u8; 32];
    let mldsa_seed: [u8; 32] =
        std::fs::read("../../crates/connectome-crypto/tests/vectors/mldsa_sk.bin")
            .unwrap()
            .try_into()
            .unwrap();
    connectome_crypto::signature::CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed).unwrap()
}

proptest! {
    #[test]
    fn event_roundtrip_any_payload(payload in prop::collection::vec(any::<u8>(), 0..4096), at in any::<u64>()) {
        let sk = fixed_key();
        let publisher = crypto_id(&sk.public());
        let mut e = Event {
            topic: TopicId::from_description("prop", 1),
            payload,
            published_at: at,
            publisher,
            sig: SignatureList::decode(&[0u8]).unwrap().0,
            pubkey: sk.public(),
        };
        e.sign(&sk);
        let bytes = e.encode();
        let back = event::decode(&bytes).unwrap();
        prop_assert_eq!(back.clone(), e);
        prop_assert!(back.verify());
    }
}
