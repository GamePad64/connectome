//! Composite self-signed certificates (binding mode i, spec §3.4).
//!
//! The certificate carries BOTH halves of the node's identity: the Ed25519
//! public key as the SPKI algorithm (`id-Ed25519`, which rustls parses and
//! the handshake uses), and the ML-DSA-65 public key embedded as a DER
//! extension under [`MLDSA_EXT_OID`].
//!
//! The mode-(i) trade, stated openly: ML-DSA signs nothing in TLS. The
//! extension is the PQ *identity* carrier; the session's PQ protection
//! comes from the X25519MLKEM768 key group (spec §3.3). A peer that needs
//! ML-DSA-signed handshakes uses binding mode (ii) — the app-level proof.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::registry::CodecError;
use connectome_crypto::signature::{CompositePublicKey, CompositeSecretKey, ED_PK, MLDSA_PK};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// Private-enterprise arc placeholder (IANA PEN 57349 pending the owner's
/// real PEN — ruling 2026-10-18). The OID lives here and nowhere else.
pub const MLDSA_EXT_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 57349, 1];

/// Failures surfaced by certificate build/parse and pin verification.
#[derive(Debug)]
pub enum SessionError {
    Tls(rustls::Error),
    /// QUIC-level connection failure (handshake, transport, closed).
    Connect(quinn::ConnectionError),
    /// Dial initiation failure (socket/routing).
    Dial(quinn::ConnectError),
    Auth,
    Bind,
    Codec(CodecError),
    Io(std::io::Error),
    Protocol,
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Tls(e) => write!(f, "tls: {e}"),
            SessionError::Connect(e) => write!(f, "connect: {e}"),
            SessionError::Dial(e) => write!(f, "dial: {e}"),
            SessionError::Auth => write!(f, "identity pin mismatch"),
            SessionError::Bind => write!(f, "bind proof invalid"),
            SessionError::Codec(e) => write!(f, "codec: {e:?}"),
            SessionError::Io(e) => write!(f, "io: {e}"),
            SessionError::Protocol => write!(f, "protocol violation"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<CodecError> for SessionError {
    fn from(e: CodecError) -> Self {
        SessionError::Codec(e)
    }
}

/// The crypto-ID of the key a certificate carries (SPKI + extension).
pub fn cert_crypto_id(
    cert_der: &[u8],
) -> Result<connectome_crypto::hashcite::HashCite, SessionError> {
    Ok(crypto_id(&embedded_key(cert_der)?))
}

/// Extract both public-key halves from a connectome certificate: Ed25519
/// from the raw SPKI bits, ML-DSA-65 from the [`MLDSA_EXT_OID`] extension.
pub fn embedded_key(cert_der: &[u8]) -> Result<CompositePublicKey, SessionError> {
    // Hand-rolled DER walk: cert TBSCertificate → [3] extensions → seq of
    // Extension; find our OID, take the extnValue OCTET STRING contents.
    // x509-cert 0.3 is release-candidate only (footgun noted); a fixed
    // 40-byte walk over DER we just built ourselves is honest and total.
    let ext_value = find_mldsa_ext(cert_der).ok_or(SessionError::Protocol)?;

    // Ed25519 half: locate the SPKI BIT STRING (subjectPublicKey). For our
    // own certificates the SPKI is the only 32-byte BIT STRING in the TBS.
    let ed = find_ed_spki(cert_der).ok_or(SessionError::Protocol)?;

    let mut pk = [0u8; ED_PK + MLDSA_PK];
    pk[..ED_PK].copy_from_slice(ed);
    pk[ED_PK..].copy_from_slice(ext_value);
    // CompositePublicKey { ed, mldsa } — build via transmute-free split.
    let mut ed_arr = [0u8; ED_PK];
    ed_arr.copy_from_slice(&pk[..ED_PK]);
    let mut mldsa_arr = [0u8; MLDSA_PK];
    mldsa_arr.copy_from_slice(&pk[ED_PK..]);
    Ok(CompositePublicKey {
        ed: ed_arr,
        mldsa: mldsa_arr,
    })
}

/// Find the raw 32 bytes of the Ed25519 subjectPublicKey inside the SPKI.
/// The SPKI for id-Ed25519 is `30 2A 30 05 06 03 2B 65 70 03 21 00 ‖ 32B` —
/// we search for that exact prefix (we issued the cert; the shape is ours).
fn find_ed_spki(der: &[u8]) -> Option<&[u8]> {
    const PREFIX: &[u8] = &[
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    find_pattern(der, PREFIX).map(|start| &der[start + PREFIX.len()..start + PREFIX.len() + ED_PK])
}

/// Find our ML-DSA extension's OCTET STRING value. The extension is
/// `SEQ { OID(1.3.6.1.4.1.57349.1), OCTET STRING( extnValue ) }` where
/// extnValue wraps `OCTET STRING(1952 raw bytes)` — DER-encoded inside.
fn find_mldsa_ext(der: &[u8]) -> Option<&[u8]> {
    // DER of the OID 1.3.6.1.4.1.57349.1 exactly as rcgen/yasna emits it:
    // 06 09 2B 06 01 04 01 83 C0 05 01 (the 57349 arc in yasna's
    // base-128 form is 83 C0 05 — leading continuation byte kept).
    const OID_DER: &[u8] = &[
        0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xC0, 0x05, 0x01,
    ];
    let oid_pos = find_pattern(der, OID_DER)?;
    // rcgen emits: OID ‖ OCTET STRING(1952 raw bytes) — the extnValue
    // holds the content verbatim (single wrap, no inner OCTET STRING).
    let mut pos = oid_pos + OID_DER.len();
    // skip criticality BOOLEAN if present (we emit non-critical)
    if der.get(pos) == Some(&0x01) {
        pos += 3; // 01 01 FF/00
    }
    if der.get(pos) != Some(&0x04) {
        return None;
    }
    let (len, pos) = read_der_len(der, pos + 1)?;
    if len != MLDSA_PK {
        return None;
    }
    der.get(pos..pos + len)
}

fn read_der_len(der: &[u8], pos: usize) -> Option<(usize, usize)> {
    let first = *der.get(pos)?;
    if first & 0x80 == 0 {
        return Some((first as usize, pos + 1));
    }
    let n = (first & 0x7F) as usize;
    if n == 0 || n > 4 {
        return None;
    }
    let mut len = 0usize;
    for b in der.get(pos + 1..pos + 1 + n)? {
        len = (len << 8) | *b as usize;
    }
    Some((len, pos + 1 + n))
}

fn find_pattern(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Self-signed certificate valid `hours` from now, signed with the key's
/// Ed25519 half, carrying both halves per the module docs. Returns the
/// rustls `CertifiedKey` quinn's server config wants.
pub fn self_signed(secret: &CompositeSecretKey, hours: u32) -> rustls::sign::CertifiedKey {
    use rcgen::{
        CertificateParams, CustomExtension, DnType, ExtendedKeyUsagePurpose, KeyPair,
        KeyUsagePurpose,
    };
    use time::OffsetDateTime;

    let pk = secret.public();
    let ed_seed = secret.ed_seed();

    // RFC 8410 Ed25519 PKCS#8 wrapper around the 32-byte seed.
    let pkcs8 = ed25519_pkcs8(&ed_seed);
    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(pkcs8),
        &rcgen::PKCS_ED25519,
    )
    .expect("ed25519 keypair from seed");

    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "connectome");
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    let not_after: OffsetDateTime =
        rcgen::date_time_ymd(2026, 1, 1) + time::Duration::hours(hours as i64);
    params.not_after = not_after;
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];

    // The identity extension: raw ML-DSA-65 pk bytes (non-critical).
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            MLDSA_EXT_OID,
            pk.mldsa.to_vec(),
        ));

    let cert = params.self_signed(&key_pair).expect("self-sign");
    let cert_der = CertificateDer::from(cert);
    let key_der = PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());

    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der)
        .expect("rustls supports ed25519");
    rustls::sign::CertifiedKey::new(vec![cert_der], signer)
}

/// RFC 8410 §7 PKCS#8 encoding of an Ed25519 private key (the seed).
pub(crate) fn ed25519_pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    // body = version(3) + alg(7) + OCTET STRING(2+34) = 46 = 0x2E
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&[
        0x30, 0x2E, // SEQUENCE, 46 bytes
        0x02, 0x01, 0x00, // INTEGER version 0
        0x30, 0x05, // SEQUENCE alg
        0x06, 0x03, 0x2B, 0x65, 0x70, // OID 1.3.101.112 (id-Ed25519)
        0x04, 0x22, // OCTET STRING, 34 bytes
        0x04, 0x20, // OCTET STRING, 32 bytes
    ]);
    out.extend_from_slice(seed);
    out
}
