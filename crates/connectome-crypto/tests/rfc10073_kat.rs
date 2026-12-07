//! RFC 10073 Appendix E KATs for id-MLDSA65-Ed25519-SHA512.
//! Mutation pins: each test fails if the guard it names is removed
//! (wrong ctx handling, single-half verify, key-reuse).

use base64::Engine as _;
use connectome_crypto::rfc10073::{sign_rfc10073, split_composite_pk, verify_rfc10073};
use connectome_crypto::signature::generate_keypair;
use connectome_crypto::signature::CompositeSecretKey;
use std::fs;

fn vector() -> serde_json::Value {
    let raw = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/rfc10073_mldsa65_ed25519.json"
    ))
    .expect("vendored KAT vector");
    serde_json::from_slice(&raw).expect("valid JSON")
}

fn b64(v: &serde_json::Value, key: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(v[key].as_str().unwrap_or_else(|| panic!("key {key}")))
        .expect("base64")
}

#[test]
fn kat_verify_s_and_s_with_context() {
    let v = vector();
    let t = &v["tests"][0];
    assert_eq!(t["tcId"].as_str(), Some("id-MLDSA65-Ed25519-SHA512"));
    let m = b64(&v, "m");
    let pk = b64(t, "pk");
    let pk = split_composite_pk(&pk).expect("1984-byte composite pk");
    assert!(verify_rfc10073(&pk, &[], &m, &b64(t, "s")));
    let ctx = b64(&v, "ctx");
    assert!(verify_rfc10073(&pk, &ctx, &m, &b64(t, "sWithContext")));
}

#[test]
fn kat_pkcs8_sk_signs_verifiable_sig() {
    let v = vector();
    let t = &v["tests"][0];
    let sk = connectome_crypto::seedfile::composite_sk_from_pkcs8_der(&b64(t, "sk_pkcs8"))
        .expect("KAT pkcs8 loads");
    let m = b64(&v, "m");
    let sig = sign_rfc10073(&sk, &[], &m);
    assert!(verify_rfc10073(&sk.public(), &[], &m, &sig));
}

#[test]
fn wrong_ctx_breaks_verify() {
    // Mutation pin: M' binds ctx — a signature over ctx=[] must NOT
    // verify under a different ctx.
    let sk = test_key();
    let msg = b"any";
    let sig = sign_rfc10073(&sk, &[], msg);
    assert!(verify_rfc10073(&sk.public(), &[], msg, &sig));
    assert!(!verify_rfc10073(&sk.public(), &[0x00], msg, &sig));
}

#[test]
fn both_halves_required() {
    // Mutation pin: dropping either half must fail verify — composite
    // is "both", never "either".
    let sk = test_key();
    let msg = b"half";
    let sig = sign_rfc10073(&sk, &[], msg);
    let mut ed_only = sig.to_vec();
    ed_only[..connectome_crypto::rfc10073::MLDSA_SIG].fill(0);
    assert!(!verify_rfc10073(&sk.public(), &[], msg, &ed_only));
    let mut ml_only = sig.to_vec();
    ml_only[connectome_crypto::rfc10073::MLDSA_SIG..].fill(0);
    assert!(!verify_rfc10073(&sk.public(), &[], msg, &ml_only));
}

#[test]
fn wrong_length_signature_rejected() {
    let sk = test_key();
    let msg = b"len";
    let sig = sign_rfc10073(&sk, &[], msg);
    assert!(!verify_rfc10073(&sk.public(), &[], msg, &sig[..sig.len() - 1]));
    assert!(!verify_rfc10073(&sk.public(), &[], msg, &sig[..3309])); // ml half only
}

fn test_key() -> CompositeSecretKey {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    generate_keypair(&mut rng).0
}
