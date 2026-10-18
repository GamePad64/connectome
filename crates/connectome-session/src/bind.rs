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
use connectome_crypto::hashcite::HashCite;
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
    if id_triple.len() != 34 {
        return Err(SessionError::Bind);
    }
    let sig = arr[3].try_byte_string().map_err(|_| SessionError::Bind)?;
    let key_bytes = arr[4].try_byte_string().map_err(|_| SessionError::Bind)?;

    let pk = parse_composite_pk(key_bytes.as_slice())?;
    let got = crypto_id(&pk);
    if got != *expected_id {
        return Err(SessionError::Auth);
    }

    let mut msg = Vec::with_capacity(BIND_DOMAIN.len() + 32 + 34);
    msg.extend_from_slice(BIND_DOMAIN.as_bytes());
    msg.extend_from_slice(transcript_hash);
    msg.extend_from_slice(id_triple.as_slice());

    let list = connectome_crypto::signature::SignatureList::decode(sig.as_slice())
        .map_err(|_| SessionError::Bind)?
        .0;
    if verify_list(&msg, &list, &pk) {
        Ok(())
    } else {
        Err(SessionError::Bind)
    }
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
    if triple.len() != 34 {
        return None;
    }
    HashCite::decode(triple.as_slice()).map(|(id, _)| id).ok()
}
