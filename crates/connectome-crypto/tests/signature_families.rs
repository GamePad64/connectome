//! Signature policy table (families plan Task 2): required_entries(family)
//! replaces the hardcoded {COSE -19, COSE -49} pair.

use connectome_crypto::hashcite::FamilyTag;
use connectome_crypto::registry::{AlgCite, CiteValue, RegistryTag};
use connectome_crypto::signature::required_entries;
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

#[test]
fn pqv1_requires_both_halves_in_order() {
    let req = required_entries(FamilyTag::PqV1);
    assert_eq!(req.len(), 2);
    assert_eq!(
        req[0],
        AlgCite {
            registry: RegistryTag::CoseAlg,
            value: CiteValue::Int(-19),
        }
    );
    assert_eq!(
        req[1],
        AlgCite {
            registry: RegistryTag::CoseAlg,
            value: CiteValue::Int(-49),
        }
    );
}

#[test]
fn a_composite_signature_satisfies_the_pqv1_policy() {
    let (sk, _) = connectome_crypto::signature::generate_keypair(&mut rng());
    let msg = b"families task 2";
    let list = sk.sign(msg);
    let req = required_entries(FamilyTag::PqV1);
    for (entry, cite) in list.entries().iter().zip(req) {
        assert_eq!(entry.0, cite.clone(), "entries follow the required order");
    }
    assert!(connectome_crypto::signature::verify_list(
        msg,
        &list,
        &sk.public()
    ));
    // Mutated msg must fail through the same policy path.
    assert!(!connectome_crypto::signature::verify_list(
        b"other",
        &list,
        &sk.public()
    ));
}
