//! The app-level bind proof (binding mode ii, spec §3.4).
//!
//! First frame after session open. The proof signs
//! `domain ‖ transcript_hash ‖ crypto-id-triple` with BOTH halves; the
//! transcript hash (TLS exporter, `session.rs`) binds the proof to this
//! exact TLS session — replaying it in another session is impossible, so
//! no timestamps and no replay windows (anti-replay for free).
//!
//! Wire form: a fixed-length CBOR **array** of five positional fields —
//! the pds convention (deterministic, positional, no map-key machinery):
//! `[domain, transcript, crypto-id-triple, signature-list, public-key]`.
//! Strict decode: exactly five elements, exact types (spec §7.2).
//!
//! The proof is self-contained (the browser path has no discovery cache):
//! the full composite public key rides in field 4; it is authenticated by
//! field 2 — the crypto-ID triple is the hash of that key, and the
//! signature covers the triple. A swapped key fails the ID check; a
//! swapped triple fails the signature.

use crate::cert::SessionError;
use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::hashcite::{FamilyTag, HashCite};
use connectome_crypto::signature::{
    CompositePublicKey, CompositeSecretKey, ED_PK, MLDSA_PK, verify_list,
};
use dcbor::CBOR;

pub const BIND_DOMAIN: &str = "connectome-bind-v1";
/// The TLS exporter label the transcript hash derives from (session.rs).
pub const EXPORTER_LABEL: &[u8] = b"connectome-bind-v1";

/// Build the proof: canonical dCBOR array, signed both-halves over
/// `domain ‖ transcript ‖ crypto-id-triple`.
pub fn prove(secret: &CompositeSecretKey, transcript_hash: &[u8; 32]) -> Vec<u8> {
    let pk = secret.public();
    let id = crypto_id(&pk);
    let mut id_triple = [0u8; 34]; // SHA-256 cite: registry(1) + zigzag(1) + 32
    id.encode(&mut id_triple).expect("34 bytes suffice");

    let mut msg = Vec::with_capacity(BIND_DOMAIN.len() + 32 + 34);
    msg.extend_from_slice(BIND_DOMAIN.as_bytes());
    msg.extend_from_slice(transcript_hash);
    msg.extend_from_slice(&id_triple);
    let sig = secret.sign(&msg);

    let mut sig_buf = vec![0u8; 16 * 1024];
    let n = sig.encode(&mut sig_buf).expect("capacity is generous");
    sig_buf.truncate(n);

    let fields: Vec<CBOR> = vec![
        CBOR::from(BIND_DOMAIN),
        CBOR::to_byte_string(transcript_hash.as_slice()),
        CBOR::to_byte_string(id_triple.as_slice()),
        CBOR::to_byte_string(sig_buf),
        pk_cbor(&pk),
    ];
    CBOR::from(fields).to_cbor_data()
}

/// Verify a self-contained proof against the expected peer identity and
/// THIS session's transcript. Exactly five typed elements; the embedded
/// key must hash to the expected ID; both signature halves must verify
/// over `domain ‖ transcript ‖ triple`.
pub fn verify(
    proof: &[u8],
    expected_id: &HashCite,
    transcript_hash: &[u8; 32],
) -> Result<(), SessionError> {
    let cbor = CBOR::try_from_data(proof).map_err(|_| SessionError::Bind)?;
    let arr = cbor.try_array().map_err(|e| {
        eprintln!("bv: not arr: {e}");
        SessionError::Bind
    })?;
    if arr.len() != 5 {
        return Err(SessionError::Bind);
    }

    let domain = arr[0].try_text().map_err(|_| SessionError::Bind)?;
    if domain != BIND_DOMAIN {
        return Err(SessionError::Bind);
    }
    let transcript = arr[1].try_byte_string().map_err(|_| SessionError::Bind)?;
    if transcript.as_slice() != transcript_hash {
        // Anti-replay: bound to a different session's transcript.
        return Err(SessionError::Bind);
    }
    let id_triple = arr[2].try_byte_string().map_err(|_| SessionError::Bind)?;
    // Family dispatch (families plan Task 4): the claimed cite names the
    // family via the profile table; unknown cite dies at decode
    // (UnknownAlgorithm). Cite length is table-driven (the GOST cite is
    // 36 bytes — TLS 0xC103 zigzag is a 3-byte varint).
    let (claimed, consumed) =
        HashCite::decode(id_triple.as_slice()).map_err(|_| SessionError::Bind)?;
    if consumed != id_triple.len() {
        return Err(SessionError::Bind);
    }

    let family = claimed.family();
    let sig = arr[3].try_byte_string().map_err(|_| SessionError::Bind)?;
    let key_bytes = arr[4].try_byte_string().map_err(|_| SessionError::Bind)?;

    match family {
        FamilyTag::PqV1 => pqv1_verify_tail(
            id_triple.as_slice(),
            expected_id,
            transcript_hash,
            sig.as_slice(),
            key_bytes.as_slice(),
        ),
        #[cfg(feature = "gost")]
        FamilyTag::Gost2012 => gost_verify_tail(
            family,
            claimed,
            expected_id,
            transcript_hash,
            sig.as_slice(),
            key_bytes.as_slice(),
        ),
        // Cite-only rows never construct proofs (families spec §3);
        // without the gost feature a Gost2012 cite dies at decode
        // (UnknownAlgorithm), so this arm covers every remaining family.
        _ => Err(SessionError::Bind),
    }
}

/// The PqV1 tail (the historical verify body, unchanged).
fn pqv1_verify_tail(
    id_triple: &[u8],
    expected_id: &HashCite,
    transcript_hash: &[u8; 32],
    sig: &[u8],
    key_bytes: &[u8],
) -> Result<(), SessionError> {
    let pk = parse_composite_pk(key_bytes)?;
    let got = crypto_id(&pk);
    if got != *expected_id {
        return Err(SessionError::Auth);
    }

    let mut msg = Vec::with_capacity(BIND_DOMAIN.len() + 32 + 34);
    msg.extend_from_slice(BIND_DOMAIN.as_bytes());
    msg.extend_from_slice(transcript_hash);
    msg.extend_from_slice(id_triple);

    let list = connectome_crypto::signature::SignatureList::decode(sig)
        .map_err(|_| SessionError::Bind)?
        .0;
    if verify_list(&msg, &list, &pk) {
        Ok(())
    } else {
        Err(SessionError::Bind)
    }
}

/// The Gost2012 tail (cfg `gost`): recompute the name hash per family
/// law (Streebog-256 over the 64 key bytes), check the required
/// entries, verify over the family's proof domain.
#[cfg(feature = "gost")]
fn gost_verify_tail(
    family: FamilyTag,
    claimed: HashCite,
    expected_id: &HashCite,
    transcript_hash: &[u8; 32],
    sig: &[u8],
    key_bytes: &[u8],
) -> Result<(), SessionError> {
    // Enclave law (spec §4): cross-family sessions never built — the
    // verifier checks family wherever it checks identity.
    if expected_id.family() != FamilyTag::Gost2012 {
        return Err(SessionError::Auth);
    }
    if claimed != *expected_id {
        return Err(SessionError::Auth);
    }
    // Key length: two 32-byte coordinates.
    if key_bytes.len() != 64 {
        return Err(SessionError::Bind);
    }
    // Name-hash law: Streebog-256 over the key bytes must equal the cite.
    let recomputed = connectome_crypto::cryptoid::gost_id(&connectome_crypto::gost::GostPublicKey(
        key_bytes.try_into().expect("64 bytes pinned"),
    ));
    if recomputed != claimed {
        return Err(SessionError::Bind);
    }

    // Required entries (Task 2's table): exactly {0x0709}.
    let req = connectome_crypto::signature::required_entries(family);
    let list = connectome_crypto::signature::SignatureList::decode(sig)
        .map_err(|_| SessionError::Bind)?
        .0;
    let entries = list.entries();
    if entries.len() != req.len() {
        return Err(SessionError::Bind);
    }
    for (entry, cite) in entries.iter().zip(req.iter()) {
        if entry.0 != *cite {
            return Err(SessionError::Bind);
        }
    }

    // Verify over the family's proof domain (signature-covered).
    let domain = proof_domain(FamilyProof::Gost2012);
    let triple = id_triple_of(&claimed);
    let mut msg = Vec::with_capacity(domain.len() + 32 + triple.len());
    msg.extend_from_slice(domain.as_bytes());
    msg.extend_from_slice(transcript_hash);
    msg.extend_from_slice(&triple);

    let ok = connectome_crypto::gost::verify(
        &connectome_crypto::gost::GostPublicKey(key_bytes.try_into().expect("64 bytes pinned")),
        &msg,
        &sig_of(entries),
    );
    if ok { Ok(()) } else { Err(SessionError::Bind) }
}

#[cfg(feature = "gost")]
fn id_triple_of(id: &HashCite) -> Vec<u8> {
    let mut out = vec![0u8; 66];
    let n = id.encode(&mut out).expect("max cite fits");
    out.truncate(n);
    out
}

#[cfg(feature = "gost")]
fn sig_of(entries: &[connectome_crypto::signature::SigEntry]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&entries[0].1[..64]);
    out
}

fn parse_composite_pk(bytes: &[u8]) -> Result<CompositePublicKey, SessionError> {
    if bytes.len() != ED_PK + MLDSA_PK {
        return Err(SessionError::Bind);
    }
    let mut ed = [0u8; ED_PK];
    ed.copy_from_slice(&bytes[..ED_PK]);
    let mut mldsa = [0u8; MLDSA_PK];
    mldsa.copy_from_slice(&bytes[ED_PK..]);
    Ok(CompositePublicKey { ed, mldsa })
}

fn pk_cbor(pk: &CompositePublicKey) -> CBOR {
    let mut bytes = Vec::with_capacity(ED_PK + MLDSA_PK);
    bytes.extend_from_slice(&pk.ed);
    bytes.extend_from_slice(&pk.mldsa);
    CBOR::to_byte_string(bytes)
}

/// The crypto-ID a proof claims (field 2's triple), without verifying.
pub fn claimed_id(proof: &[u8]) -> Option<HashCite> {
    let arr = CBOR::try_from_data(proof).ok()?;
    let arr = arr.try_array().ok()?;
    if arr.len() != 5 {
        return None;
    }
    let triple = arr[2].try_byte_string().ok()?;
    // Length is table-driven (families plan T4): the GOST cite is 36
    // bytes (TLS 0xC103 zigzag = 3-byte varint) — no fixed-size check.
    HashCite::decode(triple.as_slice()).map(|(id, _)| id).ok()
}

// ── Family dispatch: prove side (families plan Task 4) ──────────────────
//
// The five-field proof envelope is family-shared; the Gost2012 prove
// signs the family domain (proof_domain) with its single 0x0709 entry.
// PqV1 keeps the concrete prove() above.

/// The proof's family selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyProof {
    PqV1,
    #[cfg(feature = "gost")]
    Gost2012,
}

/// The per-family signature-message domain (families spec §2): PqV1
/// keeps the un-versioned BIND_DOMAIN; new families derive
/// `connectome-cryptoid-v1/<name>`. The envelope domain stays
/// BIND_DOMAIN for all families (the five-field shape is shared).
#[cfg(feature = "gost")]
pub fn proof_domain(family: FamilyProof) -> &'static str {
    match family {
        FamilyProof::PqV1 => BIND_DOMAIN,
        FamilyProof::Gost2012 => "connectome-cryptoid-v1/gost2012",
    }
}

/// Family-generic prove core (cfg `gost`): secret_bytes/pk_bytes are
/// family-raw scalars; the signature carries required_entries(family).
#[cfg(feature = "gost")]
pub fn prove_family(
    family: &FamilyProof,
    secret_bytes: &[u8],
    pk_bytes: &[u8],
    id: &HashCite,
    transcript_hash: &[u8; 32],
) -> Vec<u8> {
    #[cfg(feature = "gost")]
    match family {
        FamilyProof::PqV1 => {
            unreachable!("PqV1 goes through prove() — concrete keys required")
        }
        FamilyProof::Gost2012 => {
            use connectome_crypto::gost::{
                self, GostSecretKey, SIG_GOST2012_256_SET_A, sig_scheme_cite,
            };
            use connectome_crypto::hashcite::FamilyTag;
            use connectome_crypto::signature::list_for_family;

            let sk = GostSecretKey(
                secret_bytes
                    .to_vec()
                    .try_into()
                    .expect("gost secret is 32 bytes"),
            );
            let triple = id_triple_of(id);
            let domain = proof_domain(*family);

            let mut msg = Vec::with_capacity(domain.len() + 32 + triple.len());
            msg.extend_from_slice(domain.as_bytes());
            msg.extend_from_slice(transcript_hash);
            msg.extend_from_slice(&triple);
            let sig = gost::sign_os(&sk, &msg);

            let list = list_for_family(
                FamilyTag::Gost2012,
                sig_scheme_cite(SIG_GOST2012_256_SET_A),
                &sig,
            )
            .expect("64-byte GOST signature fits");
            let mut sig_buf = vec![0u8; 16 * 1024];
            let n_sig = list.encode(&mut sig_buf).expect("capacity");
            sig_buf.truncate(n_sig);

            let fields: Vec<CBOR> = vec![
                CBOR::from(BIND_DOMAIN),
                CBOR::to_byte_string(transcript_hash.as_slice()),
                CBOR::to_byte_string(triple.as_slice()),
                CBOR::to_byte_string(&sig_buf),
                CBOR::to_byte_string(pk_bytes),
            ];
            CBOR::from(fields).to_cbor_data()
        }
    }
}
