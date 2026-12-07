//! PKCS#8 identity file: round-trip, OID pin, PEM form, legacy refusal.
//! Mutation pins noted inline.

use connectome_crypto::pkcs8;
use connectome_crypto::signature::{generate_keypair, CompositeSecretKey};

fn test_key() -> CompositeSecretKey {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    generate_keypair(&mut rng).0
}

#[test]
fn pkcs8_round_trip_preserves_identity_and_signing() {
    let sk = test_key();
    let id_before = connectome_crypto::cryptoid::crypto_id(&sk.public());
    let der = pkcs8::to_pkcs8_der(&sk);
    let back = pkcs8::from_pkcs8_der(&der).expect("round trip");
    assert_eq!(
        id_before,
        connectome_crypto::cryptoid::crypto_id(&back.public())
    );
    let sig = connectome_crypto::rfc10073::sign_rfc10073(&back, b"t", b"msg");
    assert!(connectome_crypto::rfc10073::verify_rfc10073(
        &sk.public(),
        b"t",
        b"msg",
        &sig
    ));
}

#[test]
fn pkcs8_wire_order_is_mldsa_seed_first() {
    // Mutation pin: RFC 10073 §4.2 — privateKey = mldsaSeed || edSeed.
    // Swap the halves in the buffer and the load must fail the
    // publicKey cross-check (derived identity would differ).
    let sk = test_key();
    let der = pkcs8::to_pkcs8_der(&sk);
    // privateKey starts right after `02 01 00 30 0A 06 08 … 30 04 40`
    // (version 3 + alg 12 + header 2 = offset 17).
    let off = 3 + 12 + 2;
    let mut swapped = der.clone();
    swapped.swap(off, off + 32);
    assert!(pkcs8::from_pkcs8_der(&swapped).is_err());
}

#[test]
fn pkcs8_wrong_oid_rejected() {
    // Mutation pin: OID must be exactly 1.3.6.1.5.5.7.6.48.
    let sk = test_key();
    let der = pkcs8::to_pkcs8_der(&sk);
    let pos = der
        .windows(10)
        .position(|w| w == [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30])
        .expect("oid present");
    let mut bad = der.clone();
    bad[pos + 9] ^= 0x01;
    assert!(matches!(
        pkcs8::from_pkcs8_der(&bad),
        Err(connectome_crypto::pkcs8::Pkcs8Error::WrongOid)
    ));
}

#[test]
fn pem_round_trip() {
    let sk = test_key();
    let pem = pkcs8::to_pem(&sk);
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert!(pem.ends_with("-----END PRIVATE KEY-----\n"));
    let back = pkcs8::from_pem(&pem).expect("pem parse");
    assert_eq!(
        connectome_crypto::cryptoid::crypto_id(&sk.public()),
        connectome_crypto::cryptoid::crypto_id(&back.public())
    );
}

#[test]
fn seed_file_pkcs8_round_trip_and_protection() {
    let dir = std::env::temp_dir().join(format!("ctm-pkcs8-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("identity.pem");
    let (sk, prot) = connectome_crypto::seedfile::generate_at_tier(&path).expect("write");
    let id = connectome_crypto::cryptoid::crypto_id(&sk.public());
    let (back, prot2) = connectome_crypto::seedfile::load_from_tier(&path).expect("load");
    assert_eq!(id, connectome_crypto::cryptoid::crypto_id(&back.public()));
    assert_eq!(prot, prot2);
    assert_eq!(prot, connectome_crypto::seedfile::Protection::Unix0600);
    // Old CTMSEED1 format must NOT load (standards cut-over ruling).
    let legacy = dir.join("legacy.seed");
    std::fs::write(&legacy, [0u8; 72]).unwrap();
    assert!(connectome_crypto::seedfile::load_from(&legacy).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
