//! Family table (families plan Task 1): the table is the only length
//! authority; SHA-512 path round-trips end to end.

use connectome_crypto::cryptoid;
use connectome_crypto::hashcite::{FamilyTag, HashCite, encoded_len};
use connectome_crypto::registry::CodecError;

#[test]
fn sha512_cite_encodes_66_and_decodes() {
    let cite = HashCite::new_sha512(&[9u8; 64]);
    let mut buf = [0u8; 128];
    let n = cite.encode(&mut buf).unwrap();
    assert_eq!(n, 66, "SHA-512 cite = 1 + leb(-44) + 64");
    let (back, consumed) = HashCite::decode(&buf[..n]).unwrap();
    assert_eq!(consumed, 66);
    assert_eq!(back, cite);
    assert_eq!(back.family(), FamilyTag::CiteOnly);
}

#[test]
fn from_hex_accepts_132_char_sha512_cite() {
    let cite = HashCite::new_sha512(&[1u8; 64]);
    let hex = cryptoid::to_hex(&cite);
    assert_eq!(hex.len(), 132);
    let back = cryptoid::from_hex(&hex).expect("table-driven from_hex");
    assert_eq!(back, cite);
    // 68-char check on a 132-cite still refuses (truncated cite).
    assert!(cryptoid::from_hex(&hex[..68]).is_err());
}

#[test]
fn unknown_cite_is_hard_error() {
    // registry 1 (CoseAlg), zigzag(777)=1554 → LEB128 0x92 0x0C, 32 zero digest.
    let bytes = {
        let mut b = vec![1u8, 0x92, 0x0C];
        b.extend_from_slice(&[0u8; 32]);
        b
    };
    match HashCite::decode(&bytes) {
        Err(CodecError::UnknownAlgorithm(reg, v)) => {
            assert_eq!(reg, 1, "registry echo");
            assert_eq!(v, 777, "value echo");
        }
        other => panic!("expected UnknownAlgorithm, got {other:?}"),
    }
}

#[test]
fn family_of_pqv1_id_is_pqv1() {
    let cite = HashCite::new_sha256(&[2u8; 32]);
    assert_eq!(cite.family(), FamilyTag::PqV1);
}

#[test]
fn encoded_len_lookup_matches_encode() {
    let cite = HashCite::new_sha512(&[3u8; 64]);
    let mut buf = [0u8; 128];
    let n = cite.encode(&mut buf).unwrap();
    let alg = cite.alg();
    let connectome_crypto::registry::CiteValue::Int(v) = alg.value;
    assert_eq!(encoded_len(&(alg.registry, v)), Some(n));
}
