//! PKCS#8 OneAsymmetricKey wrapping of the composite secret key
//! (RFC 5958; RFC 10073 §4.2/§5.1).
//!
//! `algorithm` = OID id-MLDSA65-Ed25519-SHA512 (1.3.6.1.5.5.7.6.48),
//! parameters absent. `privateKey` OCTET STRING = SerializePrivateKey
//! (RFC §4.2): mldsaSeed(32) || edSeed(32) — ML-DSA first, the reverse
//! of the internal `CompositeSecretKey` halves order. `publicKey`
//! attribute [1] carries mldsaPK(1952) || edPK(32) and is cross-checked
//! at load (seed/pk inconsistency never loads).
//!
//! On-disk form is PEM `PRIVATE KEY` — one file, one backup, one
//! machine transfer. The DER buffer holds seeds and is zeroized.

use crate::rfc10073::{join_composite_pk, COMPOSITE_OID_DER};
use crate::signature::{CompositeSecretKey, MLDSA_PK, MLDSA_SEED};
use zeroize::Zeroize;

/// Failures surfaced by PKCS#8 decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pkcs8Error {
    /// DER malformed, lengths wrong, or publicKey mismatch.
    BadDer,
    /// AlgorithmIdentifier is not OID 48 (mutation-pinned: a foreign
    /// PKCS#8 must never load as a connectome identity).
    WrongOid,
}

// OneAsymmetricKey DER, version 0, params ABSENT (the spelling the RFC
// 10073 Appendix E vectors use — `30 0A 06 08 <OID>`), with the [1]
// publicKey attribute:
//
//   30 LL                          SEQUENCE
//     02 01 00                     INTEGER 0
//     30 0A 06 08 <OID48>          AlgorithmIdentifier (no params)
//     04 40 <64B>                  OCTET STRING privateKey (seeds)
//     A1 82 07 C4                  [1] (context, length 1988)
//       03 82 07 C0 00 <1984B>     BIT STRING (0 unused bits, 1984 bytes)
const VERSION: [u8; 3] = [0x02, 0x01, 0x00];
const ALG_ID: [u8; 12] = [
    0x30, 0x0A, // SEQUENCE, 10 bytes
    0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30, // OID 48
];
const PRIV_LEN: usize = MLDSA_SEED + 32; // 64
const PRIV_HEADER: [u8; 2] = [0x04, PRIV_LEN as u8];
const PK_HEADER: [u8; 7] = [
    0xA1, 0x82, 0x07, 0xC4, // [1] explicit, 1988 bytes
    0x03, 0x82, 0x07, // BIT STRING header starts; length next
];

fn inner_len() -> usize {
    VERSION.len() + ALG_ID.len() + PRIV_HEADER.len() + PRIV_LEN + PK_HEADER.len() + 2 + 1984
}

/// Encode `secret` as OneAsymmetricKey DER.
pub fn to_pkcs8_der(secret: &CompositeSecretKey) -> alloc::vec::Vec<u8> {
    let pk = join_composite_pk(&secret.public());
    let inner = inner_len();
    let mut out = alloc::vec::Vec::with_capacity(inner + 4);
    // SEQUENCE header: 0x30, long form (inner > 127).
    out.push(0x30);
    out.push(0x82);
    out.push((inner >> 8) as u8);
    out.push((inner & 0xFF) as u8);
    out.extend_from_slice(&VERSION);
    out.extend_from_slice(&ALG_ID);
    out.extend_from_slice(&PRIV_HEADER);
    let mut mldsa_seed = secret.mldsa_seed();
    let mut ed_seed = secret.ed_seed();
    out.extend_from_slice(&mldsa_seed); // RFC §4.2: mldsaSeed first
    out.extend_from_slice(&ed_seed);
    mldsa_seed.zeroize();
    ed_seed.zeroize();
    out.extend_from_slice(&PK_HEADER);
    out.push(0xC0); // BIT STRING second length byte (1988 = 0x07C4)
    out.push(0x00); // zero unused bits
    out.extend_from_slice(&pk);
    out
}

/// Decode OneAsymmetricKey DER into the composite secret key. Accepts
/// AlgorithmIdentifier params ABSENT (10-byte alg) or NULL (12-byte);
/// rejects everything else.
pub fn from_pkcs8_der(der: &[u8]) -> Result<CompositeSecretKey, Pkcs8Error> {
    // Outer SEQUENCE.
    let long_len = match (der.first(), der.get(1)) {
        (Some(0x30), Some(&l)) if l < 0x80 => l as usize + 2,
        (Some(0x30), Some(0x82)) => ((der[2] as usize) << 8 | der[3] as usize) + 4,
        _ => return Err(Pkcs8Error::BadDer),
    };
    if der.len() != long_len {
        return Err(Pkcs8Error::BadDer);
    }
    let mut pos = if der[1] < 0x80 { 2 } else { 4 };
    // Version 0.
    if der.get(pos..pos + VERSION.len()) != Some(&VERSION[..]) {
        return Err(Pkcs8Error::BadDer);
    }
    pos += VERSION.len();
    // AlgorithmIdentifier: 30 0A/0B … OID 48 … (NULL params optional).
    if der.get(pos) != Some(&0x30) {
        return Err(Pkcs8Error::BadDer);
    }
    let alg_len = *der.get(pos + 1).ok_or(Pkcs8Error::BadDer)? as usize;
    let alg = der.get(pos + 2..pos + 2 + alg_len).ok_or(Pkcs8Error::BadDer)?;
    if !alg.starts_with(&COMPOSITE_OID_DER) {
        return Err(Pkcs8Error::WrongOid);
    }
    if alg.len() != COMPOSITE_OID_DER.len() && alg[10..] != [0x05, 0x00] {
        return Err(Pkcs8Error::BadDer);
    }
    pos += 2 + alg_len;
    // privateKey OCTET STRING (64 bytes: mldsaSeed || edSeed).
    if der.get(pos) != Some(&0x04) || der.get(pos + 1) != Some(&(PRIV_LEN as u8)) {
        return Err(Pkcs8Error::BadDer);
    }
    pos += PRIV_HEADER.len();
    let seeds = der
        .get(pos..pos + PRIV_LEN)
        .ok_or(Pkcs8Error::BadDer)?;
    let mut mldsa_seed = [0u8; MLDSA_SEED];
    mldsa_seed.copy_from_slice(&seeds[..MLDSA_SEED]);
    let mut ed_seed = [0u8; 32];
    ed_seed.copy_from_slice(&seeds[MLDSA_SEED..]);
    pos += PRIV_LEN;
    // [1] publicKey, if present: cross-check against the derived keys.
    if let Some(&0xA1) = der.get(pos) {
        if der.get(pos..pos + PK_HEADER.len()) != Some(&PK_HEADER[..]) {
            return Err(Pkcs8Error::BadDer);
        }
        pos += PK_HEADER.len();
        if der.get(pos) != Some(&0xC0) || der.get(pos + 1) != Some(&0x00) {
            return Err(Pkcs8Error::BadDer);
        }
        pos += 2;
        let pk_bytes = der.get(pos..pos + MLDSA_PK + 32).ok_or(Pkcs8Error::BadDer)?;
        let sk = CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed)
            .map_err(|_| Pkcs8Error::BadDer)?;
        mldsa_seed.zeroize();
        ed_seed.zeroize();
        if join_composite_pk(&sk.public()) != pk_bytes {
            return Err(Pkcs8Error::BadDer);
        }
        return Ok(sk);
    }
    CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed).map_err(|_| Pkcs8Error::BadDer)
}

/// PEM (`-----BEGIN PRIVATE KEY-----`): the one-file backup form.
pub fn to_pem(secret: &CompositeSecretKey) -> alloc::string::String {
    let der = to_pkcs8_der(secret);
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(&der);
    let mut out = alloc::string::String::from("-----BEGIN PRIVATE KEY-----\n");
    // RFC 7468 line-wrap at 64 chars.
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(core::str::from_utf8(chunk).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str("-----END PRIVATE KEY-----\n");
    out
}

/// Parse the PEM form produced by [`to_pem`].
pub fn from_pem(s: &str) -> Result<CompositeSecretKey, Pkcs8Error> {
    use base64::Engine as _;
    let mut b64buf = alloc::string::String::new();
    let mut in_block = false;
    for line in s.lines() {
        let line = line.trim();
        if line == "-----BEGIN PRIVATE KEY-----" {
            in_block = true;
            continue;
        }
        if line == "-----END PRIVATE KEY-----" {
            break;
        }
        if in_block {
            b64buf.push_str(line);
        }
    }
    if !in_block || b64buf.is_empty() {
        return Err(Pkcs8Error::BadDer);
    }
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64buf.as_bytes())
        .map_err(|_| Pkcs8Error::BadDer)?;
    from_pkcs8_der(&der)
}
