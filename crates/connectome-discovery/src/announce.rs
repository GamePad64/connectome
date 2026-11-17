//! The Announce record (spec §4.0): a signed, cacheable statement of
//! "this crypto-ID is reachable this way, until then".
//!
//! Wire form: a 10-element dCBOR array (positional, the plan-2 convention):
//! `[crypto_id_triple, cert_hash_cite, addresses, relays, roles, signed_at,
//!   ttl_secs, realms, sig, pubkey]` — `realms` is the plan-9 wire break
//! (spec §2): self-claimed realm memberships, max 8, signature-covered.
//! The signature covers the **preimage** —
//! fields 0..=5 plus the pubkey, canonically re-encoded (pinned by golden
//! test, plan Task 2). The pubkey rides in the record: caches verify
//! without discovery (the bind-proof precedent).
//!
//! Discovery is untrusted (spec §4.0): the signature exists for cache
//! integrity, never for authentication — that is the handshake pin's job.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::registry::CodecError;
use connectome_crypto::signature::{
    CompositePublicKey, CompositeSecretKey, SignatureList, verify_list,
};
use dcbor::CBOR;
use std::net::SocketAddr;

/// The 9-element positional record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announce {
    pub crypto_id: HashCite,
    pub cert_hash: HashCite,
    pub addresses: Vec<SocketAddr>,
    pub relays: Vec<HashCite>,
    pub roles: crate::roles::Roles,
    pub signed_at: u64,
    pub ttl_secs: u32,
    /// Self-claimed realm memberships (spec §2): a hint for search, never
    /// verified by admission — the handshake pin decides. Claims ride the
    /// signature.
    pub realms: Vec<HashCite>,
    pub sig: SignatureList,
    pub pubkey: CompositePublicKey,
}

/// The exact bytes the composite signature covers: fields 0..=5 plus the
/// pubkey, canonically encoded as an array.
pub fn signing_preimage(a: &Announce) -> Vec<u8> {
    let fields: Vec<CBOR> = vec![
        cite_cbor(&a.crypto_id),
        cite_cbor(&a.cert_hash),
        CBOR::from(
            a.addresses
                .iter()
                .map(|sa| CBOR::to_byte_string(sa.to_string().into_bytes()))
                .collect::<Vec<_>>(),
        ),
        CBOR::from(a.relays.iter().map(cite_cbor).collect::<Vec<_>>()),
        CBOR::from(u64::from(a.roles.0)),
        CBOR::from(a.signed_at),
        CBOR::from(a.ttl_secs),
        CBOR::from(a.realms.iter().map(cite_cbor).collect::<Vec<_>>()),
        pubkey_cbor(&a.pubkey),
    ];
    CBOR::from(fields).to_cbor_data()
}

fn cite_cbor(c: &HashCite) -> CBOR {
    let mut triple = [0u8; 66]; // max cite size (SHA-512)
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

impl Announce {
    /// The exact bytes this record's signature covers.
    pub fn signing_preimage(&self) -> Vec<u8> {
        signing_preimage(self)
    }

    /// Fill `sig` over the signing preimage. Idempotent for identical
    /// fields (deterministic Ed25519 + deterministic ML-DSA).
    pub fn sign(&mut self, secret: &CompositeSecretKey) {
        let msg = signing_preimage(self);
        self.sig = secret.sign(&msg);
    }

    /// Both halves verify over the preimage, and the pubkey hashes to the
    /// claimed crypto-ID. Cheap rejection of forged cache entries.
    pub fn verify(&self) -> bool {
        if !crate::announce::is_self_consistent(self) {
            return false;
        }
        verify_list(&signing_preimage(self), &self.sig, &self.pubkey)
    }

    /// Cache-side liveness (Review Focus 2): `now > signed_at + ttl`.
    pub fn expired(&self, now: u64) -> bool {
        now > self.signed_at + u64::from(self.ttl_secs)
    }

    /// Canonical wire bytes (9-element array, signature included).
    pub fn encode(&self) -> Vec<u8> {
        let mut sig_buf = vec![0u8; 16 * 1024];
        let n = self.sig.encode(&mut sig_buf).expect("capacity");
        sig_buf.truncate(n);
        let fields: Vec<CBOR> = vec![
            cite_cbor(&self.crypto_id),
            cite_cbor(&self.cert_hash),
            CBOR::from(
                self.addresses
                    .iter()
                    .map(|sa| CBOR::to_byte_string(sa.to_string().into_bytes()))
                    .collect::<Vec<_>>(),
            ),
            CBOR::from(self.relays.iter().map(cite_cbor).collect::<Vec<_>>()),
            CBOR::from(u64::from(self.roles.0)),
            CBOR::from(self.signed_at),
            CBOR::from(self.ttl_secs),
            CBOR::from(self.realms.iter().map(cite_cbor).collect::<Vec<_>>()),
            CBOR::to_byte_string(sig_buf),
            pubkey_cbor(&self.pubkey),
        ];
        CBOR::from(fields).to_cbor_data()
    }

    /// Strict decode: exactly 10 elements (plan-9 wire break — the old
    /// 9-element form is decode-refused), defined role bits, well-formed
    /// cites, claims (max [`MAX_REALMS`]) and signature list. Never silent
    /// about extras (spec §7.2).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        use connectome_crypto::registry::CodecError;
        let cbor = CBOR::try_from_data(bytes).map_err(|_| DecodeError::Malformed)?;
        let arr = cbor.try_array().map_err(|_| DecodeError::Malformed)?;
        if arr.len() != 10 {
            return Err(DecodeError::Malformed);
        }
        let cite_at = |i: usize| -> Result<HashCite, DecodeError> {
            let b = arr[i]
                .try_byte_string()
                .map_err(|_| DecodeError::Malformed)?;
            HashCite::decode(b.as_slice())
                .map(|(c, _)| c)
                .map_err(|e: CodecError| DecodeError::Codec(e))
        };
        let crypto_id = cite_at(0)?;
        let cert_hash = cite_at(1)?;
        let addr_arr = arr[2].try_array().map_err(|_| DecodeError::Malformed)?;
        let mut addresses = Vec::with_capacity(addr_arr.len());
        for el in &addr_arr {
            let s = el.try_byte_string().map_err(|_| DecodeError::Malformed)?;
            let text: String = String::from_utf8(s).map_err(|_| DecodeError::Malformed)?;
            addresses.push(text.parse().map_err(|_| DecodeError::Malformed)?);
        }
        let relay_arr = arr[3].try_array().map_err(|_| DecodeError::Malformed)?;
        let mut relays = Vec::with_capacity(relay_arr.len());
        for el in &relay_arr {
            let b = el.try_byte_string().map_err(|_| DecodeError::Malformed)?;
            relays.push(
                HashCite::decode(b.as_slice())
                    .map_err(DecodeError::Codec)?
                    .0,
            );
        }
        let roles_bits: u64 = arr[4]
            .clone()
            .try_into()
            .map_err(|_| DecodeError::Malformed)?;
        let roles_bits = u8::try_from(roles_bits).map_err(|_| DecodeError::Malformed)?;
        let roles = crate::roles::Roles::from_bits(roles_bits).ok_or(DecodeError::Malformed)?;
        let signed_at = arr[5]
            .clone()
            .try_into()
            .map_err(|_| DecodeError::Malformed)?;
        let ttl_secs = arr[6]
            .clone()
            .try_into()
            .map_err(|_| DecodeError::Malformed)?;
        let realm_arr = arr[7].try_array().map_err(|_| DecodeError::Malformed)?;
        if realm_arr.len() > MAX_REALMS {
            return Err(DecodeError::TooManyRealms);
        }
        let mut realms = Vec::with_capacity(realm_arr.len());
        for el in &realm_arr {
            let b = el.try_byte_string().map_err(|_| DecodeError::Malformed)?;
            realms.push(
                HashCite::decode(b.as_slice())
                    .map_err(DecodeError::Codec)?
                    .0,
            );
        }
        let sig_bytes = arr[8]
            .try_byte_string()
            .map_err(|_| DecodeError::Malformed)?;
        let sig = SignatureList::decode(sig_bytes.as_slice())
            .map_err(|_| DecodeError::Malformed)?
            .0;
        let pk_bytes = arr[9]
            .try_byte_string()
            .map_err(|_| DecodeError::Malformed)?;
        let pubkey = parse_pubkey(pk_bytes.as_slice()).ok_or(DecodeError::Malformed)?;

        Ok(Self {
            crypto_id,
            cert_hash,
            addresses,
            relays,
            roles,
            signed_at,
            ttl_secs,
            realms,
            sig,
            pubkey,
        })
    }
}

/// Announce-layer failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Malformed,
    Codec(CodecError),
    /// More than [`MAX_REALMS`] realm claims in one record (spec §2).
    TooManyRealms,
}

/// Max realm claims per announce (spec §2): the announce stays small and
/// the claim list is not a spam vector.
pub const MAX_REALMS: usize = 8;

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

/// Cheap first check: the embedded pubkey must hash to the claimed ID.
pub fn is_self_consistent(a: &Announce) -> bool {
    crypto_id(&a.pubkey) == a.crypto_id
}

/// An empty signature list (count 0) — a placeholder before signing.
pub fn empty_sig() -> SignatureList {
    SignatureList::decode(&[0u8]).expect("empty list").0
}
