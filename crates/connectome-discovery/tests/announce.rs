//! Announce record tests (spec §4.0): signing preimage stability, strict
//! decode, role-bit enforcement, self-consistency, expiry.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::announce::Announce;
use connectome_discovery::roles::Roles;
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn fresh() -> Announce {
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let mut a = Announce {
        crypto_id: id,
        cert_hash: crypto_id(&sk.public()), // placeholder cert hash (same cite shape)
        addresses: vec!["127.0.0.1:7000".parse().unwrap()],
        relays: vec![],
        roles: Roles::client() | Roles::relay(),
        signed_at: 1_700_000_000,
        ttl_secs: 3600,
        realms: vec![],
        sig: connectome_discovery::announce::empty_sig(),
        pubkey: sk.public(),
    };
    a.sign(&sk);
    a
}

#[test]
fn roundtrip_preserves_all_fields() {
    let a = fresh();
    let bytes = a.encode();
    let back = Announce::decode(&bytes).unwrap();
    assert_eq!(back, a);
}

#[test]
fn verify_accepts_own_signature_and_rejects_tamper() {
    let a = fresh();
    assert!(a.verify(), "self signature verifies");
    let mut evil = a.clone();
    evil.addresses.push("10.0.0.1:1".parse().unwrap());
    assert!(!evil.verify(), "tampered field breaks signature");
}

#[test]
fn unknown_role_bits_are_hard_error() {
    let a = fresh();
    let bytes = a.encode();
    // flip in an undefined role bit (0b1000) in the decoded record
    let mut back = Announce::decode(&bytes).unwrap();
    back.roles = Roles(0b1000 | back.roles.0);
    let evil = back.encode();
    assert!(
        Announce::decode(&evil).is_err(),
        "undefined role bits = error"
    );
}

#[test]
fn wrong_element_count_is_hard_error() {
    let a = fresh();
    let bytes = a.encode();
    use dcbor::CBOR;
    let mut arr = CBOR::try_from_data(bytes.as_slice())
        .unwrap()
        .try_array()
        .unwrap();
    arr.pop();
    let evil = CBOR::from(arr).to_cbor_data();
    assert!(Announce::decode(&evil).is_err());
}

#[test]
fn self_consistency_checks_pubkey_hash() {
    let a = fresh();
    assert!(connectome_discovery::announce::is_self_consistent(&a));
    let mut evil = a.clone();
    use connectome_crypto::signature::generate_keypair;
    let (other, _) = generate_keypair(&mut rng());
    evil.pubkey = other.public();
    assert!(!connectome_discovery::announce::is_self_consistent(&evil));
}

#[test]
fn expiry_math() {
    let mut a = fresh(); // signed_at 1_700_000_000, ttl 3600
    assert!(!a.expired(1_700_000_000 + 3599));
    assert!(!a.expired(1_700_000_000 + 3600));
    assert!(a.expired(1_700_000_000 + 3601));
    a.ttl_secs = 0;
    assert!(a.expired(1_700_000_000 + 1));
}

#[test]
fn preimage_is_deterministic() {
    let mut a = fresh();
    let p1 = a.signing_preimage();
    let p2 = a.signing_preimage();
    assert_eq!(p1, p2);
    // Changing an address changes the preimage.
    a.addresses.clear();
    assert_ne!(a.signing_preimage(), p1);
}

// -- realms (plan 9, spec §2) --------------------------------------------------

mod realms {
    use super::*;
    use connectome_crypto::hashcite::HashCite;

    fn realm_cite(n: u8) -> HashCite {
        let mut d = [0u8; 32];
        d[0] = n;
        HashCite::new_sha256(&d)
    }

    /// A signed record claiming `realms`.
    fn claimed(_seed: u8, realms: Vec<HashCite>) -> Announce {
        let (sk, _) = generate_keypair(&mut rng());
        let id = crypto_id(&sk.public());
        let mut a = Announce {
            crypto_id: id.clone(),
            cert_hash: id,
            addresses: vec!["127.0.0.1:7000".parse().unwrap()],
            relays: vec![],
            roles: Roles::client(),
            signed_at: 1_700_000_000,
            ttl_secs: 3600,
            realms,
            sig: connectome_discovery::announce::empty_sig(),
            pubkey: sk.public(),
        };
        a.sign(&sk);
        a
    }

    #[test]
    fn claims_roundtrip_and_sign() {
        let a = claimed(1, vec![realm_cite(1), realm_cite(2)]);
        let back = Announce::decode(&a.encode()).expect("10-element decodes");
        assert_eq!(back.realms, vec![realm_cite(1), realm_cite(2)]);
        assert!(back.verify(), "signature covers realms");
    }

    #[test]
    fn claim_mutation_dies_at_verify() {
        // Mutation-pinned: exercise preimage coverage without byte-offset
        // arithmetic — encode does NOT re-sign.
        let a = claimed(7, vec![realm_cite(7)]);
        let mut back = Announce::decode(&a.encode()).unwrap();
        back.realms[0] = realm_cite(8);
        let evil = back.encode();
        let re = Announce::decode(&evil).expect("mutated record still decodes");
        assert!(!re.verify(), "mutated claim must die at verify");
    }

    #[test]
    fn nine_element_record_is_decode_refused() {
        // Deliberate wire break: the old 9-element shape must not decode.
        let a = claimed(1, vec![]);
        let cbor = dcbor::CBOR::try_from_data(a.encode().as_slice()).unwrap();
        let arr = cbor.try_array().unwrap();
        assert_eq!(arr.len(), 10);
        let mut old = arr.clone();
        old.remove(7); // drop realms
        let bytes = dcbor::CBOR::from(old).to_cbor_data();
        assert!(
            Announce::decode(&bytes).is_err(),
            "9-element record must be decode-refused"
        );
    }

    #[test]
    fn over_limit_realms_refused_by_name() {
        let realms: Vec<_> = (0..9).map(|n| realm_cite(n as u8)).collect();
        let a = claimed(1, realms);
        match Announce::decode(&a.encode()) {
            Err(connectome_discovery::announce::DecodeError::TooManyRealms) => {}
            other => panic!("expected TooManyRealms, got {other:?}"),
        }
    }
}
