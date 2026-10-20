#![cfg(feature = "gost")]
//! GOST profile tests — only with `--features gost`.

//! GOST profile tests (spec §11.1): citations point at the real registry
//! values, streebog matches the RFC test vector, kuznyechik block roundtrips.

use connectome_crypto::gost;
use connectome_crypto::registry::{CiteValue, RegistryTag};

#[test]
fn suite_cites_point_at_tls_registry() {
    let c = gost::suite_cite(gost::SUITE_KUZNYECHIK_MGM_L);
    assert_eq!(
        c.registry,
        RegistryTag::Tls,
        "GOST suites live in the TLS registry"
    );
    assert_eq!(c.value, CiteValue::Int(0xC103));

    let magma = gost::suite_cite(gost::SUITE_MAGMA_MGM_L);
    assert_eq!(magma.value, CiteValue::Int(0xC104));

    let sig = gost::sig_scheme_cite(gost::SIG_GOST2012_256_SET_A);
    assert_eq!(sig.value, CiteValue::Int(0x0709));
}

#[test]
fn streebog256_matches_rfc7876_vector() {
    // RFC 7876 test vector A.1: Streebog-256 of the ASCII message
    // "012345678901234567890123456789012345678901234567890123456789012"
    // (62 bytes: 0–9 repeated) → known digest.
    let msg: &[u8] = b"012345678901234567890123456789012345678901234567890123456789012";
    let d = gost::streebog256(msg);
    let hex = data_encoding::HEXLOWER.encode(&d);
    assert_eq!(
        hex, "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500",
        "RFC 7876 A.1 vector must match"
    );
}

#[test]
fn kuznyechik_block_roundtrip() {
    // cipher-trait API (KeyInit/BlockEncrypt/BlockDecrypt), re-exported
    // from the crate root as `kuznyechik::cipher`.
    use kuznyechik::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
    // GOST R 34.12-2015 test key and plaintext (A.2.1).
    let key: [u8; 32] = [
        0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        0x00, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
        0xfe, 0xff,
    ];
    let pt: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99,
        0x88,
    ];
    let cipher = gost::KuznyechikBlock::new((&key).into());
    let mut block = pt.into();
    cipher.encrypt_block(&mut block);
    assert_ne!(block, pt, "encryption changed the block");
    cipher.decrypt_block(&mut block);
    assert_eq!(block, pt, "block decrypt(encrypt(pt)) == pt");
    let _ = cipher;
}
