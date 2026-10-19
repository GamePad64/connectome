//! Gossip record tests (spec §5.1): topic self-naming, signed events,
//! seen-ids dedup, and the pull/push schema split.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_gossip::{dedup, event, topic};
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

#[test]
fn topic_id_is_deterministic_per_description() {
    let t1 = topic::TopicId::from_description("chat", 1);
    let t2 = topic::TopicId::from_description("chat", 1);
    let t3 = topic::TopicId::from_description("chat", 2);
    assert_eq!(t1, t2, "same description = same topic");
    assert_ne!(t1, t3, "schema bump = new topic");
}

#[test]
fn event_roundtrip_verify_tamper() {
    let (sk, _) = generate_keypair(&mut rng());
    let publisher = crypto_id(&sk.public());
    let t = topic::TopicId::from_description("chat", 1);
    let mut e = event::Event {
        topic: t.clone(),
        payload: vec![1, 2, 3],
        published_at: 1_700_000_000,
        publisher: publisher.clone(),
        sig: connectome_crypto::signature::SignatureList::decode(&[0u8])
            .unwrap()
            .0,
        pubkey: sk.public(),
    };
    e.sign(&sk);

    let bytes = e.encode();
    let back = event::decode(&bytes).unwrap();
    assert_eq!(back, e);
    assert!(back.verify(), "self signature verifies");

    let mut evil = e.clone();
    evil.payload.push(4);
    let evil_bytes = evil.encode();
    let evil_back = event::decode(&evil_bytes).unwrap();
    assert!(!evil_back.verify(), "tampered payload fails signature");
}

#[test]
fn dedup_first_sight_true_second_false() {
    let mut seen = dedup::SeenIds::new(4);
    let id = [7u8; 32];
    assert!(seen.insert(&id), "first sight");
    assert!(!seen.insert(&id), "duplicate");
}

#[test]
fn dedup_lru_evicts_oldest() {
    let mut seen = dedup::SeenIds::new(2);
    seen.insert(&[1; 32]);
    seen.insert(&[2; 32]);
    // [1,2] full; touching 1 makes it newest, so 2 is evicted by inserting 3.
    assert!(!seen.insert(&[1; 32]));
    seen.insert(&[3; 32]);
    assert!(seen.insert(&[2; 32]), "2 was evicted by LRU");
    assert!(!seen.insert(&[3; 32]));
}

#[test]
fn announce_shaped_record_is_rejected() {
    // Review Focus 5: the pull/push split pinned. An announce is a
    // 9-element array; a gossip event is 6 — decode must refuse it.
    let (sk, _) = generate_keypair(&mut rng());
    let publisher = crypto_id(&sk.public());
    let t = topic::TopicId::from_description("chat", 1);
    let e = event::Event {
        topic: t,
        payload: vec![],
        published_at: 1,
        publisher: publisher.clone(),
        sig: connectome_crypto::signature::SignatureList::decode(&[0u8])
            .unwrap()
            .0,
        pubkey: sk.public(),
    };
    // Build an announce-like 9-element array from the event's fields.
    use dcbor::CBOR;
    let announce_shaped: Vec<CBOR> = vec![
        CBOR::from(1u64),
        CBOR::from(2u64),
        CBOR::from(3u64),
        CBOR::from(4u64),
        CBOR::from(5u64),
        CBOR::from(6u64),
        CBOR::from(7u64),
        CBOR::from(8u64),
        CBOR::from(9u64),
    ];
    let _ = publisher;
    let bytes = CBOR::from(announce_shaped).to_cbor_data();
    assert!(
        event::decode(&bytes).is_err(),
        "9-element record is not an event"
    );
    let _ = e;
}

#[test]
fn golden_event_stability() {
    // Fixed identity: random keys would make the golden test meaningless.
    let ed_seed = [0x42u8; 32];
    let mldsa_seed: [u8; 32] =
        std::fs::read("../../crates/connectome-crypto/tests/vectors/mldsa_sk.bin")
            .unwrap()
            .try_into()
            .unwrap();
    let sk = connectome_crypto::signature::CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed)
        .unwrap();
    let publisher = crypto_id(&sk.public());
    let t = topic::TopicId::from_description("golden", 1);
    let mut e = event::Event {
        topic: t,
        payload: b"golden-payload".to_vec(),
        published_at: 1_700_000_000,
        publisher,
        sig: connectome_crypto::signature::SignatureList::decode(&[0u8])
            .unwrap()
            .0,
        pubkey: sk.public(),
    };
    e.sign(&sk);
    let hex = data_encoding::HEXLOWER.encode(&e.encode());
    let path = "tests/vectors/gossip-event.hex";
    match std::fs::read_to_string(path) {
        Ok(expected) => assert_eq!(hex, expected.trim(), "event wire form changed"),
        Err(_) => {
            std::fs::create_dir_all("tests/vectors").unwrap();
            std::fs::write(path, format!("{hex}\n")).unwrap();
        }
    }
}
