use connectome_crypto::signature::{CompositeSecretKey, SignatureList, verify_list};

fn key_from_fixed_seed() -> CompositeSecretKey {
    // Deterministic for the Ed25519 half; ML-DSA half is its 32-byte seed
    // captured in the regression vector file (Step 6; seed-form ruling).
    let mut ed_seed = [0u8; 32];
    ed_seed[..].copy_from_slice(&[0x42; 32]);
    let mldsa_seed: [u8; 32] = std::fs::read("tests/vectors/mldsa_sk.bin")
        .expect("run capture step first (see tests/vectors/README)")
        .try_into()
        .expect("captured ML-DSA-65 seed is 32 bytes");
    CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed).unwrap()
}

#[test]
fn sign_then_verify_roundtrip() {
    let sk = key_from_fixed_seed();
    let list = sk.sign(b"connectome-bind-v1 hello");
    assert!(verify_list(
        b"connectome-bind-v1 hello",
        &list,
        &sk.public()
    ));
}

#[test]
fn composite_is_both_not_either() {
    // A list where the Ed25519 half is replaced by garbage must fail even
    // though the ML-DSA half verifies — and vice versa (spec §3.2).
    let sk = key_from_fixed_seed();
    let pk = sk.public();
    let msg = b"msg";
    let good = sk.sign(msg);

    let mut ed_broken = clone_list(&good);
    zero_entry(&mut ed_broken, 0);
    assert!(
        !verify_list(msg, &ed_broken, &pk),
        "valid ML-DSA must not save broken Ed25519"
    );

    let mut ml_broken = clone_list(&good);
    zero_entry(&mut ml_broken, 1);
    assert!(
        !verify_list(msg, &ml_broken, &pk),
        "valid Ed25519 must not save broken ML-DSA"
    );
}

#[test]
fn wrong_message_fails() {
    let sk = key_from_fixed_seed();
    let list = sk.sign(b"a");
    assert!(!verify_list(b"b", &list, &sk.public()));
}

#[test]
fn decode_rejects_unknown_algorithm_and_oversize() {
    // count=1, registry=1, alg zigzag(-7) (deprecated polymorphic ES256 —
    // deliberately never in profile), len=0 → UnknownAlgorithm.
    let buf = [1u8, 0x01, 0x0D, 0x00, 0x00];
    assert!(matches!(
        SignatureList::decode(&buf),
        Err(connectome_crypto::registry::CodecError::UnknownAlgorithm(
            1, -7
        ))
    ));
    // count=5 exceeds the profile's max list length of 4.
    let buf5 = [
        5u8, 0x01, 0x25, 0x00, 0x00, 0x01, 0x63, 0x00, 0x00, 0x01, 0x63, 0x00, 0x00, 0x01, 0x63,
        0x00, 0x00, 0x01, 0x63, 0x00, 0x00,
    ];
    assert!(SignatureList::decode(&buf5).is_err());
}

#[test]
fn decode_rejects_wrong_length_per_algorithm() {
    // Ed entry whose u16 len is not 64: InvalidInput at decode, never
    // forwarded (Review Focus 4 — the profile pins one length per alg).
    let mut buf = vec![1u8, 0x01, 0x25];
    buf.extend_from_slice(&63u16.to_be_bytes()); // len 63 ≠ ED_SIG
    buf.extend_from_slice(&[0u8; 63]);
    assert!(matches!(
        SignatureList::decode(&buf),
        Err(connectome_crypto::registry::CodecError::InvalidInput)
    ));
    // Same for the ML-DSA half: len 3308 ≠ 3309.
    let mut buf_ml = vec![1u8, 0x01, 0x61];
    buf_ml.extend_from_slice(&3308u16.to_be_bytes());
    buf_ml.extend_from_slice(&[0u8; 3308]);
    assert!(matches!(
        SignatureList::decode(&buf_ml),
        Err(connectome_crypto::registry::CodecError::InvalidInput)
    ));
}

#[test]
fn verify_accepts_entries_in_either_order() {
    // Binding constraint: the profile is a SET {Ed25519, ML-DSA-65} — a
    // list encoded [ML-DSA, Ed25519] must verify like the canonical order.
    let sk = key_from_fixed_seed();
    let pk = sk.public();
    let msg = b"order test";
    let good = sk.sign(msg);

    let mut swapped = clone_list(&good);
    swapped.entries_mut().swap(0, 1);
    assert!(
        verify_list(msg, &swapped, &pk),
        "swapped halves must still verify"
    );

    // Hand-encoded [ml, ed] list (the wire never canonicalizes order).
    let mut buf = [0u8; 16384];
    let n = good.encode(&mut buf).unwrap();
    let mut reordered = buf[..n].to_vec();
    let ed_len = u16::from_be_bytes([reordered[3], reordered[4]]) as usize;
    let ml_off = 5 + ed_len;
    let ml_len = u16::from_be_bytes([reordered[ml_off + 2], reordered[ml_off + 3]]) as usize;
    let mut hand = Vec::with_capacity(n);
    hand.push(2u8);
    hand.extend_from_slice(&reordered[ml_off..ml_off + 4 + ml_len]); // ML entry first
    hand.extend_from_slice(&reordered[1..5 + ed_len]); // Ed entry second
    let (list, used) = SignatureList::decode(&hand).unwrap();
    assert_eq!(used, hand.len());
    assert!(
        verify_list(msg, &list, &pk),
        "hand-encoded [ml, ed] wire order must verify"
    );
}

// helpers the tests need; implemented in this file
fn clone_list(list: &SignatureList) -> SignatureList {
    let mut buf = [0u8; 16384];
    let n = list.encode(&mut buf).unwrap();
    SignatureList::decode(&buf[..n]).unwrap().0
}

fn zero_entry(list: &mut SignatureList, idx: usize) {
    let entries = list.entries_mut();
    entries[idx].2 = 64;
    entries[idx].1[..64].fill(0);
}

#[test]
fn golden_vector_stability() {
    // Cross-implementation contract (spec §10): the captured key and
    // signature must keep verifying bit-for-bit. If this fails after a
    // dependency bump, the wire changed — treat it as a spec event.
    let sk = key_from_fixed_seed();
    let pk = sk.public();
    assert_eq!(
        data_encoding::HEXLOWER.encode(&pk.ed),
        std::fs::read_to_string("tests/vectors/ed_pk_hex.txt")
            .unwrap()
            .trim()
    );
    let list = sk.sign(b"connectome vector 1");
    let mut buf = [0u8; 16384];
    let n = list.encode(&mut buf).unwrap();
    assert_eq!(
        data_encoding::HEXLOWER.encode(&buf[..n]),
        std::fs::read_to_string("tests/vectors/sig_list_hex.txt")
            .unwrap()
            .trim()
    );
    assert!(verify_list(b"connectome vector 1", &list, &pk));
}
