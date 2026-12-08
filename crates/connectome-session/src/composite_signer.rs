//! The rustls signing key for composite certificates.
//!
//! rustls has no IANA SignatureScheme codepoint for composite
//! signatures, and connectome assigns none (algorithm neutrality).
//! The scheme field carries the RFC 8446 §E.8 *private-use* marker
//! `0xFE00` (0xFE00..=0xFFFF) — a citation of the RFC's own reserved
//! range, never a global value. The custom verifiers (`verifier.rs`)
//! verify the RFC 10073 signature content directly and never match the
//! scheme for meaning.

use connectome_crypto::rfc10073::{sign_rfc10073, COMPOSITE_SIG};
use connectome_crypto::signature::CompositeSecretKey;
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

/// TLS CertificateVerify ctx (connectome domain via the RFC's ctx param).
pub const TLS_SIGN_CTX: &[u8] = b"connectome-tls13";
/// RFC 8446 §E.8 private-use marker; never matched for meaning.
///
/// Migration path (checked against the live IANA registry 2026-12-08):
/// draft-ietf-tls-composite-ml-dsa (TLS WG, active) will assign a real
/// codepoint for `mldsa65_ed25519` once it becomes an RFC — the
/// 0x0907–0x0910 range is still "Unassigned" and draft values are not
/// yet pinned. When that lands: swap this constant for the registry
/// value and start matching it; verification is scheme-agnostic by
/// construction (pinned by `composite_certverify_verified_by_content_
/// scheme_ignored`), so the swap is wire-compatible for senders
/// immediately and for receivers once both sides update.
pub const COMPOSITE_SCHEME: SignatureScheme = SignatureScheme::Unknown(0xFE00);

/// A [`SigningKey`] over a [`CompositeSecretKey`].
#[derive(Debug)]
pub struct CompositeSigningKey(pub CompositeSecretKey);

impl SigningKey for CompositeSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        // The composite scheme octets we emit are the private-use marker;
        // the peer's verifier ignores them. Accept any non-empty offer —
        // TLS 1.3 always offers its classical set alongside.
        if offered.is_empty() {
            return None;
        }
        Some(Box::new(CompositeSigner {
            secret: self.0.clone(),
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

#[derive(Debug)]
struct CompositeSigner {
    secret: CompositeSecretKey,
}

impl Signer for CompositeSigner {
    /// `message` is exactly what rustls constructed for CertificateVerify
    /// (context string ‖ 0x00 ‖ transcript hash) — we sign those bytes as
    /// M' = Prefix‖Label‖len(ctx)‖ctx‖SHA512(message).
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let sig = sign_rfc10073(&self.secret, TLS_SIGN_CTX, message);
        Ok(sig.to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        COMPOSITE_SCHEME
    }
}

const _: () = assert!(COMPOSITE_SIG == 3373);

/// Assemble the rustls [`rustls::sign::CertifiedKey`] for a profile:
/// our composite certificate + the composite signer.
pub fn certified_key(secret: &CompositeSecretKey) -> rustls::sign::CertifiedKey {
    let cert = crate::cert::self_signed(secret);
    rustls::sign::CertifiedKey::new(
        vec![cert],
        std::sync::Arc::new(CompositeSigningKey(secret.clone())),
    )
}
