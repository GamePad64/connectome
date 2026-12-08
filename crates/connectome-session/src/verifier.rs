//! Certificate verifiers enforcing the crypto-ID pin (binding mode i).
//!
//! The pin: `crypto_id(embedded_key(cert)) == expected`. The certificate
//! is an RFC 10073 composite self-signed X.509 (see `cert.rs`); its
//! CertificateVerify is an RFC 10073 composite signature whose content
//! we verify here directly — rustls has no IANA SignatureScheme code-
//! point for composite signatures and we assign none: the scheme octets
//! (the RFC 8446 §E.8 private-use marker) are format-checked, never
//! matched for meaning.

use crate::cert::{embedded_key, SessionError};
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::rfc10073::verify_rfc10073;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};

/// Validity window check: identity certs are long-lived by design;
/// liveness is the ANNOUNCE's `signed_at` (plan 3), so expiry is not
/// re-derived here (documented trade from the previous design, kept).
fn validity_ok(cert_der: &[u8], now: UnixTime) -> Result<(), RustlsError> {
    let _ = (cert_der, now);
    Ok(())
}

/// Shared pin check: extract, hash, compare.
fn pin_matches(cert_der: &[u8], pinned: &HashCite) -> Result<(), RustlsError> {
    let got = crate::cert::cert_crypto_id(cert_der).map_err(|e| match e {
        SessionError::Protocol => {
            RustlsError::InvalidCertificate(rustls::CertificateError::BadEncoding)
        }
        other => RustlsError::General(format!("pin check: {other}")),
    })?;
    if got != *pinned {
        return Err(RustlsError::InvalidCertificate(
            rustls::CertificateError::NotValidForName, // pin mismatch; closest RFC code
        ));
    }
    Ok(())
}

/// Verify a composite CertificateVerify: RFC 10073 over `msg` with the
/// certificate's own composite public key and ctx
/// `composite_signer::TLS_SIGN_CTX`. The `scheme` octets are NOT
/// matched for meaning (no IANA codepoint exists; we assign none) —
/// only the signature content decides. Takes the raw signature bytes
/// so tests and policy layers can replay the check without a DSS.
pub fn verify_composite_certverify(
    cert_der: &[u8],
    msg: &[u8],
    _scheme: SignatureScheme,
    sig: &[u8],
) -> Result<HandshakeSignatureValid, RustlsError> {
    let pk = embedded_key(cert_der).map_err(|_| {
        RustlsError::InvalidCertificate(rustls::CertificateError::BadEncoding)
    })?;
    if verify_rfc10073(&pk, crate::composite_signer::TLS_SIGN_CTX, msg, sig) {
        Ok(HandshakeSignatureValid::assertion())
    } else {
        Err(RustlsError::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ))
    }
}

/// True when the end-entity cert is a connectome composite cert (its
/// SPKI parses as the composite key). Routes CertificateVerify
/// handling between our verifier and rustls' classical one.
fn is_composite_cert(cert: &CertificateDer<'_>) -> bool {
    embedded_key(cert.as_ref()).is_ok()
}

fn tls13_sig(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    algs: &rustls::crypto::WebPkiSupportedAlgorithms,
) -> Result<HandshakeSignatureValid, RustlsError> {
    if is_composite_cert(cert) {
        return verify_composite_certverify(cert.as_ref(), message, dss.scheme, dss.signature());
    }
    rustls::crypto::verify_tls13_signature(message, cert, dss, algs)
}

/// Client-side verifier: pins the DIALED crypto-ID (spec §3.4 mode (i)).
#[derive(Debug)]
pub struct ConnectomeClientCertVerifier {
    pinned: HashCite,
    algs: Arc<rustls::crypto::WebPkiSupportedAlgorithms>,
    schemes: Vec<SignatureScheme>,
}

impl ConnectomeClientCertVerifier {
    pub fn new(pinned: HashCite) -> Self {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        Self {
            pinned,
            algs: Arc::new(provider.signature_verification_algorithms),
            schemes,
        }
    }
}

impl ServerCertVerifier for ConnectomeClientCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        validity_ok(end_entity.as_ref(), now)?;
        pin_matches(end_entity.as_ref(), &self.pinned)?;
        // The TLS 1.3 CertificateVerify signature over the transcript was
        // already checked by rustls via verify_tls13_signature below; the
        // pin (this function) is the connectome-specific part.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        tls13_sig(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        tls13_sig(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // Classical schemes plus the RFC 8446 §E.8 private-use marker our
        // composite signer emits (never matched for meaning — the
        // composite CertificateVerify is verified by content).
        let mut v = self.schemes.clone();
        v.push(crate::composite_signer::COMPOSITE_SCHEME);
        v
    }
}

/// Server-side verifier: structural acceptance of client certs (mutual
/// direction); the session accept path (Task 3) checks the presented
/// identity against its expected peer set — one pin decision per direction.
#[derive(Debug)]
pub struct ConnectomeServerCertVerifier {
    algs: Arc<rustls::crypto::WebPkiSupportedAlgorithms>,
    schemes: Vec<SignatureScheme>,
}

impl ConnectomeServerCertVerifier {
    pub fn new() -> Self {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        Self {
            algs: Arc::new(provider.signature_verification_algorithms),
            schemes,
        }
    }

    /// The crypto-ID the client presented.
    pub fn presented_id(cert: &CertificateDer<'_>) -> Result<HashCite, SessionError> {
        crate::cert::cert_crypto_id(cert.as_ref())
    }
}

impl Default for ConnectomeServerCertVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerCertVerifier for ConnectomeServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // Structural: a connectome cert must yield both key halves.
        embedded_key(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        tls13_sig(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        tls13_sig(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // Classical schemes plus the RFC 8446 §E.8 private-use marker our
        // composite signer emits (never matched for meaning — the
        // composite CertificateVerify is verified by content).
        let mut v = self.schemes.clone();
        v.push(crate::composite_signer::COMPOSITE_SCHEME);
        v
    }
}
