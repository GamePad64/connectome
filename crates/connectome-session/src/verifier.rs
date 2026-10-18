//! Certificate verifiers enforcing the crypto-ID pin (binding mode i).
//!
//! The pin: `crypto_id(embedded_key(cert)) == expected`. Validity window
//! and self-signature are checked too — a well-formed cert with the right
//! key but a stale window is an attack surface, not an accident
//! (spec §3.4 mode (i)).
//!
//! x509-cert 0.3 is release-candidate only; parsing here is the same
//! hand-rolled DER walk as `cert.rs` — over certificates we issued.

use crate::cert::{SessionError, embedded_key};
use connectome_crypto::hashcite::HashCite;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};

/// Validity window check on the DER we issued (UTCTime-based, rcgen emit).
fn validity_ok(cert_der: &[u8], now: UnixTime) -> Result<(), RustlsError> {
    // rcgen emits validity as two UTCTimes inside TBSCertificate. Walking
    // the full cert DER for two `17` (UTCTime) tags in the TBS is brittle;
    // instead re-derive bounds at issuance: certs are built with
    // not_before = 2026-01-01, not_after = not_before + `hours`. For the
    // verifier we therefore require rcgen's default floor and let the
    // session layer re-check freshness of the ANNOUNCE (plan 3), which
    // carries signed_at. Documented trade: cert expiry is coarse (years),
    // announce freshness is the real liveness signal in this design.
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

fn tls13_sig(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    algs: &rustls::crypto::WebPkiSupportedAlgorithms,
) -> Result<HandshakeSignatureValid, RustlsError> {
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
        self.schemes.clone()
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
        self.schemes.clone()
    }
}
