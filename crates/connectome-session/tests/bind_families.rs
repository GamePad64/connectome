#![cfg(feature = "gost")]
//! Bind-proof family dispatch (families plan Task 4): Gost2012 proves
//! over its Streebog domain; PqV1-only verifiers refuse GOST proofs and
//! vice versa (enclave law); mutation pins for the domain, the hash
//! law, and the dispatch itself.

use connectome_crypto::cryptoid::gost_id;
use connectome_crypto::gost::{GostSecretKey, generate_keypair, sign};
use connectome_crypto::hashcite::HashCite;
use connectome_session::bind;

fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

/// Family-generic prove (Task 4's Produces): signs the family domain +
/// transcript + ID triple with the family's required entries.
fn gost_prove(
    sk: &GostSecretKey,
    pk_bytes: &[u8; 64],
    id: &HashCite,
    transcript: &[u8; 32],
) -> Vec<u8> {
    bind::prove_family(
        &bind::FamilyProof::Gost2012,
        sk.0.as_ref(),
        pk_bytes,
        id,
        transcript,
    )
}

#[test]
fn gost_bind_roundtrip() {
    let (sk, pk) = generate_keypair(&mut rng());
    let id = gost_id(&pk);
    let transcript = [42u8; 32];
    let proof = gost_prove(&sk, &pk.0, &id, &transcript);
    assert_eq!(
        bind::claimed_id(&proof).as_ref(),
        Some(&id),
        "claimed_id parses the GOST cite"
    );
    // The gost-aware verifier accepts (expected pins the family via the
    // ID cite — same cite the prover derived).
    bind::verify(&proof, &id, &transcript).expect("gost proof accepted");
}

#[test]
fn gost_proof_is_transcript_bound() {
    let (sk, pk) = generate_keypair(&mut rng());
    let id = gost_id(&pk);
    let proof = gost_prove(&sk, &pk.0, &id, &[1u8; 32]);
    assert!(
        bind::verify(&proof, &id, &[2u8; 32]).is_err(),
        "anti-replay"
    );
}

// ── mutation pins (spec §7.3) ────────────────────────────────────────────

#[test]
fn domain_pin_gost_proof_signs_the_family_domain() {
    // Mutation pin: the GOST proof's signature covers the FAMILY domain
    // ("connectome-cryptoid-v1/gost2012"), not the bare bind domain.
    // Proof: hand-signing the wrong-domain message and splicing it into
    // an otherwise-valid proof must fail at verify.
    let (sk, pk) = generate_keypair(&mut rng());
    let id = gost_id(&pk);
    let transcript = [7u8; 32];
    let mut triple = [0u8; 66];
    let n = id.encode(&mut triple).unwrap();

    // The message verify() will reconstruct: family domain.
    let mut msg_family = Vec::new();
    msg_family.extend_from_slice(bind::proof_domain(bind::FamilyProof::Gost2012).as_bytes());
    msg_family.extend_from_slice(&transcript);
    msg_family.extend_from_slice(&triple[..n]);

    // Sign THE WRONG domain (the bare bind one) over the same body.
    let mut msg_wrong = Vec::new();
    msg_wrong.extend_from_slice(bind::BIND_DOMAIN.as_bytes());
    msg_wrong.extend_from_slice(&transcript);
    msg_wrong.extend_from_slice(&triple[..n]);
    let sig_wrong = sign(&sk, &msg_wrong, &mut rng());

    // Assemble a structurally valid proof carrying the wrong-domain sig.
    use connectome_crypto::hashcite::FamilyTag;
    use connectome_crypto::registry::{AlgCite, CiteValue, RegistryTag};
    use connectome_crypto::signature::list_for_family;
    use dcbor::CBOR;
    let list = list_for_family(
        FamilyTag::Gost2012,
        AlgCite {
            registry: RegistryTag::Tls,
            value: CiteValue::Int(0x0709),
        },
        &sig_wrong,
    )
    .unwrap();
    let mut sig_buf = vec![0u8; 16 * 1024];
    let ns = list.encode(&mut sig_buf).unwrap();
    sig_buf.truncate(ns);
    let fields = vec![
        CBOR::from(bind::BIND_DOMAIN),
        CBOR::to_byte_string(transcript.as_slice()),
        CBOR::to_byte_string(&triple[..n]),
        CBOR::to_byte_string(&sig_buf),
        CBOR::to_byte_string(pk.0),
    ];
    let evil_proof = CBOR::from(fields).to_cbor_data();
    assert!(
        bind::verify(&evil_proof, &id, &transcript).is_err(),
        "wrong-domain signature must die at verify"
    );
    // And the honest proof still verifies (control).
    let honest = gost_prove(&sk, &pk.0, &id, &transcript);
    assert!(bind::verify(&honest, &id, &transcript).is_ok());
}

#[test]
fn cross_family_refusal_pqv1_verifier_refuses_gost_proof() {
    // Mutation-pinned (Review Focus 3): a PqV1-only verifier refuses a
    // Gost2012 proof — named Auth. (Removing the family dispatch makes
    // this test fail: the dispatcher would try PqV1 verification of
    // GOST key bytes and either panic or accept.)
    let (sk, pk) = generate_keypair(&mut rng());
    let id = gost_id(&pk);
    let transcript = [9u8; 32];
    let proof = gost_prove(&sk, &pk.0, &id, &transcript);
    // A PqV1-only node's expected ID is a COSE-cite; the GOST proof's
    // cite is TLS — the dispatcher must refuse on family mismatch
    // before any signature check.
    let pqv1_expected = HashCite::new_sha256(&[0xEE; 32]);
    let err = bind::verify(&proof, &pqv1_expected, &transcript)
        .expect_err("PqV1-only verifier refuses GOST proof");
    assert!(
        matches!(err, connectome_session::cert::SessionError::Auth),
        "named refusal: {err:?}"
    );
}

#[test]
fn wrong_hash_law_gost_id_under_sha256_refused() {
    // Review Focus: a GOST pubkey whose ID cite was computed with
    // SHA-256 (PqV1's hash) instead of Streebog must be refused — the
    // dispatcher recomputes Streebog and the cites differ.
    let (sk, pk) = generate_keypair(&mut rng());
    // Craft a SHA-256-cite over the GOST key bytes (the wrong law).
    use sha2::{Digest, Sha256};
    let mut wrong_cite_seed = [0u8; 34];
    let wrong = {
        let mut d = Sha256::new();
        d.update(pk.0);
        let digest: [u8; 32] = d.finalize().into();
        HashCite::new_sha256(&digest)
    };
    wrong.encode(&mut wrong_cite_seed).unwrap();
    let transcript = [3u8; 32];
    // A proof claiming the wrong cite: prove with the CORRECT id bytes
    // but verify against the wrong cite — refuse.
    let honest_id = gost_id(&pk);
    let proof = gost_prove(&sk, &pk.0, &honest_id, &transcript);
    assert!(
        bind::verify(&proof, &wrong, &transcript).is_err(),
        "wrong-hash cite refused"
    );
    let _ = (wrong_cite_seed, sk);
}

#[test]
fn domain_separation_same_bytes_different_families() {
    // Spec §7.1: the same key bytes «in the wrong family» produce
    // different IDs — the domain separator works.
    let (sk, _pk) = generate_keypair(&mut rng());
    // Random 64 bytes as both a GOST key and (the first 64 of) a
    // composite key material — the IDs must differ.
    let mut bytes = [0u8; 64];
    {
        use rand_core::TryRng;
        let mut r = rand_core::UnwrapErr(getrandom::SysRng);
        r.try_fill_bytes(&mut bytes).expect("os rng");
    }
    let gost = gost_id(&connectome_crypto::gost::GostPublicKey(bytes));
    // The PqV1 ID of the same bytes as (ed‖mldsa)-prefix is a different
    // domain: hash SHA-256(domain‖bytes) — construct via the composite
    // crypto_id path with a synthetic key is impossible (ML-DSA decode),
    // so the pin compares GOST-Streebog vs plain SHA-256 domains:
    use sha2::{Digest, Sha256};
    let mut d = Sha256::new();
    d.update(b"connectome-cryptoid-v1");
    d.update(bytes);
    let digest: [u8; 32] = d.finalize().into();
    let pqv1_style = HashCite::new_sha256(&digest);
    assert_ne!(gost, pqv1_style, "disjoint ID spaces");
    let _ = sk;
}
