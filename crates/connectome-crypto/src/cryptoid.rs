//! The crypto-ID: SHA-256 over the domain-separated composite public key.
//! The one name a node has — dial address, gossip subject, relay name.

use crate::hashcite::HashCite;
#[cfg(feature = "alloc")]
use crate::registry::CodecError;
use crate::signature::{CompositePublicKey, ED_PK, MLDSA_PK};
use sha2::{Digest, Sha256};

pub const CRYPTOID_DOMAIN: &[u8] = b"connectome-cryptoid-v1";

pub fn crypto_id(pk: &CompositePublicKey) -> HashCite {
    let mut msg = Sha256::new();
    msg.update(CRYPTOID_DOMAIN);
    msg.update((ED_PK as u16).to_be_bytes());
    msg.update(pk.ed);
    msg.update((MLDSA_PK as u16).to_be_bytes());
    msg.update(pk.mldsa);
    let digest: [u8; 32] = msg.finalize().into();
    HashCite::new_sha256(&digest)
}

#[cfg(feature = "alloc")]
fn wire_triple(id: &HashCite) -> [u8; 34] {
    let mut out = [0u8; 34];
    id.encode(&mut out)
        .expect("34 bytes suffice for a SHA-256 cite");
    out
}

#[cfg(feature = "alloc")]
pub fn to_hex(id: &HashCite) -> alloc::string::String {
    data_encoding::HEXLOWER.encode(&wire_triple(id))
}

/// Exactly 68 hex chars — the wire triple is 34 bytes (spec §3.1); a
/// longer valid hex string (e.g. a 66-byte SHA-512 cite) must not parse.
#[cfg(feature = "alloc")]
pub fn from_hex(s: &str) -> Result<HashCite, CodecError> {
    if s.len() != 68 {
        return Err(CodecError::InvalidInput);
    }
    let bytes = data_encoding::HEXLOWER
        .decode(s.as_bytes())
        .map_err(|_| CodecError::InvalidInput)?;
    HashCite::decode(&bytes).map(|(id, _)| id)
}

#[cfg(feature = "alloc")]
pub fn to_base32_mdns(id: &HashCite) -> alloc::string::String {
    data_encoding::BASE32_NOPAD.encode(&wire_triple(id))
}

/// Exactly 55 base32 chars — ceil(34 * 8 / 5) for the 34-byte wire triple
/// (spec §3.1); anything else is a different object, not our mDNS name.
#[cfg(feature = "alloc")]
pub fn from_base32_mdns(s: &str) -> Result<HashCite, CodecError> {
    if s.len() != 55 {
        return Err(CodecError::InvalidInput);
    }
    let bytes = data_encoding::BASE32_NOPAD
        .decode(s.as_bytes())
        .map_err(|_| CodecError::InvalidInput)?;
    HashCite::decode(&bytes).map(|(id, _)| id)
}
