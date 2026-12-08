//! RFC 10073 Composite ML-DSA Sign/Verify (id-MLDSA65-Ed25519-SHA512).
//!
//! All parameters cited from the RFC — the project assigns nothing:
//! OID `1.3.6.1.5.5.7.6.48`, Prefix `CompositeAlgorithmSignatures2025`,
//! Label `COMPSIG-MLDSA65-Ed25519-SHA512` (§6). Message representative
//! (§2.2): `M' := Prefix || Label || len(ctx) || ctx || SHA512(M)`; the
//! ML-DSA half signs M' with ML-DSA context = Label, the Ed25519 half
//! signs the same M'. Signature wire order (§3.2): ML-DSA first.
//! Key reuse is forbidden by RFC §9.3 — component keys never leave the
//! composite.

pub use crate::signature::{ED_SIG, MLDSA_SIG};
use crate::signature::{CompositePublicKey, CompositeSecretKey};

#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};
use ed25519_dalek::{Signer as EdSigner, Verifier as EdVerifier};
use ml_dsa::{MlDsa65, Signature as MlSignature, VerifyingKey as MlVerifyingKey};
use sha2::{Digest, Sha512};

/// id-MLDSA65-Ed25519-SHA512 (RFC 10073 §6).
pub const COMPOSITE_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 6, 48];
/// DER of the AlgorithmIdentifier OID (06 08 + arcs), arc 48 = 0x30.
pub const COMPOSITE_OID_DER: [u8; 10] = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30];
/// §2.2: fixed ASCII prefix, hex 436F…3235.
pub const RFC10073_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// §6: per-algorithm label; doubles as the ML-DSA ctx.
pub const RFC10073_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Length bound for caller-supplied ctx constants (typed arrays).
pub const CERT_SIGN_CTX_SIZE: usize = 18;
/// mldsaSig(3309) || edSig(64).
pub const COMPOSITE_SIG: usize = MLDSA_SIG + ED_SIG; // 3373
/// mldsaPK(1952) || edPK(32) — the wire order is ML-DSA first (§4.1).
pub const COMPOSITE_PK: usize = 1952 + 32; // 1984
/// Largest M' this module builds: prefix+label+len+255 ctx+SHA512.
pub const MAX_M_PRIME: usize = RFC10073_PREFIX.len() + RFC10073_LABEL.len() + 1 + 255 + 64;

/// `M' := Prefix || Label || len(ctx) || ctx || SHA512(M)` (RFC §2.2),
/// written into a caller buffer (no_std: no heap). Returns the filled
/// prefix of `out`. Panics if `ctx` exceeds one length byte or `out`
/// is smaller than M'.
pub fn message_representative_into<'a>(ctx: &[u8], msg: &[u8], out: &'a mut [u8]) -> &'a [u8] {
    assert!(ctx.len() <= 255, "RFC 10073 ctx is one length byte");
    let m_prime_len = RFC10073_PREFIX.len() + RFC10073_LABEL.len() + 1 + ctx.len() + 64;
    let out = out
        .get_mut(..m_prime_len)
        .expect("M' buffer too small for ctx");
    let mut pos = 0usize;
    out[..RFC10073_PREFIX.len()].copy_from_slice(RFC10073_PREFIX);
    pos += RFC10073_PREFIX.len();
    out[pos..pos + RFC10073_LABEL.len()].copy_from_slice(RFC10073_LABEL);
    pos += RFC10073_LABEL.len();
    out[pos] = ctx.len() as u8;
    pos += 1;
    out[pos..pos + ctx.len()].copy_from_slice(ctx);
    pos += ctx.len();
    let mut h = Sha512::new();
    h.update(msg);
    out[pos..].copy_from_slice(&h.finalize());
    out
}

/// Alloc form of [`message_representative_into`].
#[cfg(feature = "alloc")]
pub fn message_representative(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut buf =
        vec![0u8; RFC10073_PREFIX.len() + RFC10073_LABEL.len() + 1 + ctx.len() + 64];
    let filled = message_representative_into(ctx, msg, &mut buf);
    filled.to_vec()
}

/// Composite-ML-DSA.Sign (RFC §3.2): deterministic variant.
pub fn sign_rfc10073(secret: &CompositeSecretKey, ctx: &[u8], msg: &[u8]) -> [u8; COMPOSITE_SIG] {
    let mut buf = [0u8; MAX_M_PRIME];
    let mp = message_representative_into(ctx, msg, &mut buf);
    // ML-DSA half: ctx = Label (§3.2). ml-dsa 0.1.1 exposes
    // sign_deterministic(msg, ctx) on the expanded key only; deriving
    // the expanded key is in-memory (never serialized).
    let ml_sig = secret
        .mldsa()
        .expanded_key()
        .sign_deterministic(mp, RFC10073_LABEL)
        .expect("ctx fits one length byte")
        .encode();
    let ed_sig = secret.ed().sign(mp).to_bytes();
    let mut out = [0u8; COMPOSITE_SIG];
    out[..MLDSA_SIG].copy_from_slice(ml_sig.as_slice());
    out[MLDSA_SIG..].copy_from_slice(&ed_sig);
    out
}

/// Composite-ML-DSA.Verify (RFC §3.3): both halves, never either.
pub fn verify_rfc10073(pk: &CompositePublicKey, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != COMPOSITE_SIG {
        return false;
    }
    let mut buf = [0u8; MAX_M_PRIME];
    let mp = message_representative_into(ctx, msg, &mut buf);
    let ml_vk = MlVerifyingKey::<MlDsa65>::decode(&pk.mldsa.into());
    let ml_ok = MlSignature::try_from(&sig[..MLDSA_SIG])
        .ok()
        .is_some_and(|s| ml_vk.verify_with_context(mp, RFC10073_LABEL, &s));
    let ed_vk = match ed25519_dalek::VerifyingKey::from_bytes(&pk.ed) {
        Ok(vk) => vk,
        Err(_) => return false,
    };
    let ed_bytes: [u8; ED_SIG] = sig[MLDSA_SIG..].try_into().expect("3373-3309 = 64");
    let ed_ok = ed_vk
        .verify(mp, &ed25519_dalek::Signature::from_bytes(&ed_bytes))
        .is_ok();
    ml_ok && ed_ok
}

/// Wire order (§4.1): mldsaPK(1952) || edPK(32) — the reverse of the
/// `CompositePublicKey` struct field order; never "fix" this.
pub fn split_composite_pk(bytes: &[u8]) -> Option<CompositePublicKey> {
    if bytes.len() != COMPOSITE_PK {
        return None;
    }
    let mut mldsa = [0u8; 1952];
    mldsa.copy_from_slice(&bytes[..1952]);
    let mut ed = [0u8; 32];
    ed.copy_from_slice(&bytes[1952..]);
    Some(CompositePublicKey { ed, mldsa })
}

/// §4.1 SerializePublicKey: mldsaPK(1952) || edPK(32).
pub fn join_composite_pk(pk: &CompositePublicKey) -> [u8; COMPOSITE_PK] {
    let mut out = [0u8; COMPOSITE_PK];
    out[..1952].copy_from_slice(&pk.mldsa);
    out[1952..].copy_from_slice(&pk.ed);
    out
}
