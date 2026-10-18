//! Verifier-pin tests (binding mode i, spec §3.4): the pin is on the key
//! embedded in the certificate — its crypto-ID must equal the dialed one.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_session::cert;
use connectome_session::verifier::ConnectomeClientCertVerifier;
use rand_core::UnwrapErr;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn cert_of(key: &connectome_crypto::signature::CompositeSecretKey) -> CertificateDer<'static> {
    let ck = cert::self_signed(key, 24);
    ck.end_entity_cert().expect("one cert").clone().into_owned()
}

#[test]
fn embedded_key_roundtrips_through_certificate() {
    let (sk, _) = generate_keypair(&mut rng());
    let ck = cert::self_signed(&sk, 24);
    let der = ck.end_entity_cert().expect("one cert");
    let pk = cert::embedded_key(der.as_ref()).expect("both halves extract");
    assert_eq!(pk, sk.public());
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
fn zero_hour_cert_parses_and_pin_is_window_independent() {
    // The cert's validity window is coarse by documented trade (announce
    // freshness, plan 3, is the real liveness signal). This pins that a
    // 0-hour cert still parses back to the same key and that the pin is
    // window-independent — the two properties the verifier guarantees.
    let (a, _) = generate_keypair(&mut rng());
    let a_id = crypto_id(&a.public());
    let ck = cert::self_signed(&a, 0);
    let der = ck.end_entity_cert().unwrap().clone().into_owned();
    assert_eq!(cert::embedded_key(&der).unwrap(), a.public());
    let verifier = ConnectomeClientCertVerifier::new(a_id);
    let res = verifier.verify_server_cert(
        &der,
        &[],
        &ServerName::try_from("localhost".to_string()).unwrap(),
        &[],
        UnixTime::now(),
    );
    assert!(res.is_ok(), "pin is window-independent by documented trade");
}
