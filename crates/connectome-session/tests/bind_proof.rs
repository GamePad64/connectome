//! Bind proof tests (binding mode ii, spec §3.4): app-level proof as the
//! first frame, anti-replay via transcript binding.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::{CompositeSecretKey, generate_keypair};
use connectome_session::bind;
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn key() -> CompositeSecretKey {
    generate_keypair(&mut rng()).0
}

#[test]
fn prove_verify_roundtrip() {
    let sk = key();
    let id = crypto_id(&sk.public());
    let th = [7u8; 32];
    let proof = bind::prove(&sk, &th);
    assert!(bind::verify(&proof, &id, &th).is_ok());
}

#[test]
fn tampered_transcript_fails() {
    let sk = key();
    let id = crypto_id(&sk.public());
    let proof = bind::prove(&sk, &[1u8; 32]);
    assert!(bind::verify(&proof, &id, &[2u8; 32]).is_err());
}

#[test]
fn wrong_signer_fails() {
    let sk = key();
    let other = key();
    let proof = bind::prove(&sk, &[3u8; 32]);
    // verify against a DIFFERENT crypto-ID: the proof names its own key,
    // which doesn't match expected — signature check over foreign key
    // material must fail, not pass vacuously.
    let other_id = crypto_id(&other.public());
    assert!(bind::verify(&proof, &other_id, &[3u8; 32]).is_err());
}

#[test]
fn unknown_element_is_hard_error() {
    // Review Focus 4: spec §7.2 — unknown = error, never silence. The
    // array form is strict on length: a sixth element must be rejected,
    // not truncated away.
    let sk = key();
    let id = crypto_id(&sk.public());
    let th = [9u8; 32];
    let proof = bind::prove(&sk, &th);
    use dcbor::CBOR;
    let mut arr = CBOR::try_from_data(proof.as_slice())
        .unwrap()
        .try_array()
        .unwrap();
    arr.push(CBOR::from(1u32));
    let evil = CBOR::from(arr).to_cbor_data();
    assert!(
        bind::verify(&evil, &id, &th).is_err(),
        "extra element must not be ignored"
    );
}

#[test]
fn golden_vector_stability() {
    // Review Focus 5: wire bytes of a fixed-identity proof are stable.
    let ed_seed = [0x42u8; 32];
    let mldsa_seed: [u8; 32] =
        std::fs::read("../../crates/connectome-crypto/tests/vectors/mldsa_sk.bin")
            .unwrap()
            .try_into()
            .unwrap();
    let sk = CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed).unwrap();
    let th = [0u8; 32];
    let proof = bind::prove(&sk, &th);
    let hex = data_encoding::HEXLOWER.encode(&proof);
    let path = "tests/vectors/bind-proof.hex";
    match std::fs::read_to_string(path) {
        Ok(expected) => assert_eq!(hex, expected.trim(), "bind proof wire form changed"),
        Err(_) => {
            std::fs::create_dir_all("tests/vectors").unwrap();
            std::fs::write(path, format!("{hex}\n")).unwrap();
        }
    }
    // sanity: the golden proof still verifies
    let id = crypto_id(&sk.public());
    assert!(bind::verify(&proof, &id, &th).is_ok());
    // and the signature inside really is RFC 10073 over our transcript
    // (mutation pin: half-tamper must fail verify)
    let mut tampered = proof.clone();
    let sig_start = tampered.len() - connectome_crypto::rfc10073::COMPOSITE_SIG;
    tampered[sig_start] ^= 0xFF; // first ML-DSA sig byte
    assert!(bind::verify(&tampered, &id, &th).is_err());
}
