//! Gossip events (spec §5.1): signed records whose validity is
//! independent of the path they arrived by.
//!
//! Wire form: 6-element dCBOR array `[topic, payload, published_at,
//! publisher_triple, sig, pubkey]`; the signature covers fields 0..=3 ‖
//! pubkey (the preimage rule, as announce). `event_id` = SHA-256 over the
//! wire bytes — the dedup key. Strict decode: exactly 6 elements (an
//! announce-shaped 9-element record is not an event — the pull/push split
//! pinned by test).

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::{
    CompositePublicKey, CompositeSecretKey, SignatureList, verify_list,
};
use dcbor::CBOR;

use crate::topic::TopicId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub topic: TopicId,
    pub payload: Vec<u8>,
    pub published_at: u64,
    pub publisher: HashCite,
    pub sig: SignatureList,
    pub pubkey: CompositePublicKey,
}

/// The exact bytes the signature covers.
pub fn signing_preimage(e: &Event) -> Vec<u8> {
    let fields: Vec<CBOR> = vec![
        cite_cbor(&e.topic.0),
        CBOR::to_byte_string(e.payload.as_slice()),
        CBOR::from(e.published_at),
        cite_cbor(&e.publisher),
        pubkey_cbor(&e.pubkey),
    ];
    CBOR::from(fields).to_cbor_data()
}

fn cite_cbor(c: &HashCite) -> CBOR {
    let mut triple = [0u8; 66];
    let n = c.encode(&mut triple).expect("cite fits");
    CBOR::to_byte_string(&triple[..n])
}

fn pubkey_cbor(pk: &CompositePublicKey) -> CBOR {
    let mut bytes = Vec::with_capacity(
        connectome_crypto::signature::ED_PK + connectome_crypto::signature::MLDSA_PK,
    );
    bytes.extend_from_slice(&pk.ed);
    bytes.extend_from_slice(&pk.mldsa);
    CBOR::to_byte_string(bytes)
}

impl Event {
    pub fn sign(&mut self, secret: &CompositeSecretKey) {
        let msg = signing_preimage(self);
        self.sig = secret.sign(&msg);
    }

    pub fn verify(&self) -> bool {
        if crypto_id(&self.pubkey) != self.publisher {
            return false;
        }
        verify_list(&signing_preimage(self), &self.sig, &self.pubkey)
    }

    /// Canonical wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut sig_buf = vec![0u8; 16 * 1024];
        let n = self.sig.encode(&mut sig_buf).expect("capacity");
        sig_buf.truncate(n);
        let fields: Vec<CBOR> = vec![
            cite_cbor(&self.topic.0),
            CBOR::to_byte_string(self.payload.as_slice()),
            CBOR::from(self.published_at),
            cite_cbor(&self.publisher),
            CBOR::to_byte_string(sig_buf),
            pubkey_cbor(&self.pubkey),
        ];
        CBOR::from(fields).to_cbor_data()
    }

    /// SHA-256 over the wire bytes — the dedup key (spec §5.1).
    pub fn event_id(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"connectome-event-id-v1");
        h.update(self.encode());
        h.finalize().into()
    }
}

/// Strict decode: exactly 6 typed elements (spec §7.2).
pub fn decode(bytes: &[u8]) -> Result<Event, DecodeError> {
    let cbor = CBOR::try_from_data(bytes).map_err(|_| DecodeError::Malformed)?;
    let arr = cbor.try_array().map_err(|_| DecodeError::Malformed)?;
    if arr.len() != 6 {
        return Err(DecodeError::Malformed);
    }
    let topic_bytes = arr[0]
        .try_byte_string()
        .map_err(|_| DecodeError::Malformed)?;
    let topic_id = HashCite::decode(topic_bytes.as_slice())
        .map_err(|_| DecodeError::Malformed)?
        .0;
    let payload = arr[1]
        .try_byte_string()
        .map_err(|_| DecodeError::Malformed)?;
    let published_at: u64 = arr[2]
        .clone()
        .try_into()
        .map_err(|_| DecodeError::Malformed)?;
    let pub_triple = arr[3]
        .try_byte_string()
        .map_err(|_| DecodeError::Malformed)?;
    let publisher = HashCite::decode(pub_triple.as_slice())
        .map_err(|_| DecodeError::Malformed)?
        .0;
    let sig_bytes = arr[4]
        .try_byte_string()
        .map_err(|_| DecodeError::Malformed)?;
    let sig = SignatureList::decode(sig_bytes.as_slice())
        .map_err(|_| DecodeError::Malformed)?
        .0;
    let pk_bytes = arr[5]
        .try_byte_string()
        .map_err(|_| DecodeError::Malformed)?;
    let pubkey = parse_pubkey(pk_bytes.as_slice()).ok_or(DecodeError::Malformed)?;

    Ok(Event {
        topic: TopicId(topic_id),
        payload,
        published_at,
        publisher,
        sig,
        pubkey,
    })
}

/// Event-layer failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Malformed,
}

fn parse_pubkey(bytes: &[u8]) -> Option<CompositePublicKey> {
    use connectome_crypto::signature::{ED_PK, MLDSA_PK};
    if bytes.len() != ED_PK + MLDSA_PK {
        return None;
    }
    let mut ed = [0u8; ED_PK];
    ed.copy_from_slice(&bytes[..ED_PK]);
    let mut mldsa = [0u8; MLDSA_PK];
    mldsa.copy_from_slice(&bytes[ED_PK..]);
    Some(CompositePublicKey { ed, mldsa })
}

/// An empty signature list (placeholder before signing).
pub fn empty_sig() -> SignatureList {
    SignatureList::decode(&[0u8]).expect("empty list").0
}
