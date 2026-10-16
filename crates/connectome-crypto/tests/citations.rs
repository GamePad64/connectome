use connectome_crypto::hashcite::HashCite;
use connectome_crypto::registry::CodecError;

#[test]
fn wire_form_of_sha256_cite_is_34_bytes() {
    // registry byte 0x01, zigzag(-16) = 31 = 0x1F, then 32 zero digest bytes.
    let mut buf = [0u8; 128];
    let n = HashCite::new_sha256(&[0u8; 32]).encode(&mut buf).unwrap();
    assert_eq!(n, 34);
    assert_eq!(&buf[..2], &[0x01, 0x1F]);
}

#[test]
fn sha512_cite_roundtrips_66_bytes() {
    let original = HashCite::new_sha512(&[7u8; 64]);
    let mut buf = [0u8; 128];
    let n = original.encode(&mut buf).unwrap();
    assert_eq!(n, 66);
    assert_eq!(&buf[..2], &[0x01, 0x57]); // zigzag(-44) = 87
    let (back, used) = HashCite::decode(&buf).unwrap();
    assert_eq!(used, 66);
    assert_eq!(back, original);
}

#[test]
fn unknown_registry_is_hard_error() {
    // 0xFF is not a registry tag; decode must not skip, must not guess.
    let mut buf = [0xFF, 0x1F];
    assert_eq!(
        HashCite::decode(&buf),
        Err(CodecError::UnknownRegistry(0xFF))
    );
    let _ = &mut buf; // silence unused-assign lint on some toolchains
}

#[test]
fn unknown_hash_algorithm_is_hard_error() {
    // BLAKE2b-256 exists in Named Information as a name string only — it is
    // not in the v1 profile, so citing it must fail loudly (spec §3.0).
    let buf = [0x01, 0x05]; // COSE alg value 5-ish: not in profile table
    assert!(matches!(
        HashCite::decode(&buf),
        Err(CodecError::UnknownAlgorithm(1, _))
    ));
}

#[test]
fn truncated_input_is_error_not_panic() {
    let original = HashCite::new_sha256(&[9u8; 32]);
    let mut buf = [0u8; 128];
    let n = original.encode(&mut buf).unwrap();
    for cut in 0..n {
        assert!(
            HashCite::decode(&buf[..cut]).is_err(),
            "cut at {cut} accepted"
        );
    }
}
