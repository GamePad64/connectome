//! Verifier-pin tests (binding mode i, spec §3.4): the pin is on the key
//! embedded in the certificate — its crypto-ID must equal the dialed one.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_session::cert;
use connectome_session::composite_signer::{CompositeSigningKey, TLS_SIGN_CTX};
use connectome_session::verifier::{verify_composite_certverify, ConnectomeClientCertVerifier};
use rand_core::UnwrapErr;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn cert_of(key: &connectome_crypto::signature::CompositeSecretKey) -> CertificateDer<'static> {
    cert::self_signed(key)
}

#[test]
fn embedded_key_roundtrips_through_certificate() {
    let (sk, _) = generate_keypair(&mut rng());
    let der = cert::self_signed(&sk);
    let pk = cert::embedded_key(der.as_ref()).expect("both halves extract");
    assert_eq!(pk, sk.public());
}

#[test]
fn cert_self_signature_is_composite_over_tbs() {
    // Mutation pin: the cert's own signature must verify as RFC 10073
    // over the exact TBS bytes; tamper breaks it.
    let (sk, _) = generate_keypair(&mut rng());
    let der = cert::self_signed(&sk).to_vec();
    assert!(cert::verify_self_signature(&der));
    let mut bad = der.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 0x01;
    assert!(!cert::verify_self_signature(&bad));
}

#[test]
fn verifier_rejects_key_hashing_to_different_crypto_id() {
    // Review Focus 1: pin A's ID, present B's cert — impersonation fails.
    let (a, _) = generate_keypair(&mut rng());
    let (b, _) = generate_keypair(&mut rng());
    let a_id = crypto_id(&a.public());
    let b_cert = cert_of(&b);

    let verifier = ConnectomeClientCertVerifier::new(a_id.clone());
    let res = verifier.verify_server_cert(
        &b_cert,
        &[],
        &ServerName::try_from("localhost".to_string()).unwrap(),
        &[],
        UnixTime::now(),
    );
    assert!(res.is_err(), "B's cert must not satisfy A's pin");
}

#[test]
fn verifier_accepts_matching_cert() {
    let (a, _) = generate_keypair(&mut rng());
    let a_id = crypto_id(&a.public());
    let a_cert = cert_of(&a);
    let verifier = ConnectomeClientCertVerifier::new(a_id);
    let res = verifier.verify_server_cert(
        &a_cert,
        &[],
        &ServerName::try_from("localhost".to_string()).unwrap(),
        &[],
        UnixTime::now(),
    );
    assert!(res.is_ok(), "own cert satisfies own pin");
}

#[test]
fn composite_certverify_verified_by_content_scheme_ignored() {
    // Mutation pin (Review Focus 4): the verifier checks the RFC 10073
    // signature content and NEVER matches the scheme octets for meaning.
    // A DigitallySignedStruct whose scheme field is a different
    // private-use value must verify identically.
    let (sk, _) = generate_keypair(&mut rng());
    let der = cert::self_signed(&sk);
    let key = CompositeSigningKey(sk);
    let msg = b"constructed-certificate-verify-message";
    let signer = rustls::sign::SigningKey::choose_scheme(
        &key,
        &[rustls::SignatureScheme::ECDSA_NISTP256_SHA256],
    )
    .expect("signer");
    let sig = rustls::sign::Signer::sign(signer.as_ref(), msg).expect("sign");
    let scheme = rustls::sign::Signer::scheme(signer.as_ref());
    // Scheme octets carry no meaning: pass two different values, same
    // verdict — only the signature content decides.
    assert!(verify_composite_certverify(der.as_ref(), msg, scheme, &sig).is_ok());
    assert!(
        verify_composite_certverify(der.as_ref(), msg, rustls::SignatureScheme::Unknown(0xDE03), &sig)
            .is_ok(),
        "scheme octets are not matched for meaning"
    );
    let mut tampered = sig.clone();
    tampered[0] ^= 0xFF;
    assert!(verify_composite_certverify(der.as_ref(), msg, scheme, &tampered).is_err());
    let _ = TLS_SIGN_CTX;
}
