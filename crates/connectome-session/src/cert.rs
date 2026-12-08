//! RFC 10073 composite self-signed certificates (binding mode i, spec §3.4).
//!
//! The certificate carries the node's full identity in one standard
//! structure: the SubjectPublicKeyInfo is the composite key
//! (`id-MLDSA65-Ed25519-SHA512`, SPKI bytes from
//! [`connectome_crypto::cryptoid::spki_der`] — the exact bytes the
//! crypto-ID hashes), and the signature over the TBSCertificate is an
//! RFC 10073 composite signature with ctx = [`CERT_SIGN_CTX`].
//!
//! The mode-(i) trade, stated openly: rustls has no IANA SignatureScheme
//! codepoint for composite signatures (and we assign none), so the
//! CertificateVerify exchange is handled by the custom verifiers
//! (`verifier.rs`) — they verify the composite signature directly and
//! ignore the scheme field's meaning. PQ protection of the session key
//! itself comes from the X25519MLKEM768 key group (spec §3.3).
//!
//! Certificates are built and parsed with plain DER assembly over
//! structures we issued ourselves (total walk, no ASN.1 dependency).

use connectome_crypto::cryptoid::{crypto_id, spki_der};
use connectome_crypto::registry::CodecError;
use connectome_crypto::rfc10073::{sign_rfc10073, CERT_SIGN_CTX_SIZE};
use connectome_crypto::signature::{CompositePublicKey, CompositeSecretKey};
use rustls::pki_types::CertificateDer;

/// Validity: fixed 10 years from build time. Identity is long-lived;
/// liveness is the announce's `signed_at` (plan 3), not cert expiry.
const VALIDITY_SECS: u64 = 10 * 365 * 24 * 3600;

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

/// DER helpers over structures we issued: exact-shape reads, total.
mod der {
    pub fn len_at(der: &[u8], pos: usize) -> Option<(usize, usize)> {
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

    /// Expect a tag at `pos`, return (content range start, content len).
    pub fn expect_tag(der: &[u8], pos: usize, tag: u8) -> Option<(usize, usize)> {
        if der.get(pos) != Some(&tag) {
            return None;
        }
        let (len, start) = len_at(der, pos + 1)?;
        der.get(start..start + len)?;
        Some((start, len))
    }
}

use der::{expect_tag, len_at};

/// The crypto-ID of the key a certificate carries (SHA-256 of its SPKI).
pub fn cert_crypto_id(
    cert_der: &[u8],
) -> Result<connectome_crypto::hashcite::HashCite, SessionError> {
    Ok(crypto_id(&embedded_key(cert_der)?))
}

/// Extract the composite public key from a connectome certificate:
/// walk Certificate → tbsCertificate → subjectPublicKeyInfo and split
/// the 1984-byte BIT STRING (mldsaPK ‖ edPK, RFC 10073 §4.1).
pub fn embedded_key(cert_der: &[u8]) -> Result<CompositePublicKey, SessionError> {
    embedded_key_and_tbs(cert_der).map(|(pk, _)| pk)
}

/// The parse walk above, also returning the TBS content range — the
/// self-signature check re-verifies over exactly those bytes.
fn embedded_key_and_tbs(cert_der: &[u8]) -> Result<(CompositePublicKey, (usize, usize)), SessionError> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
    // signatureValue }.
    let (cert_start, _) = expect_tag(cert_der, 0, 0x30).ok_or(SessionError::Protocol)?;
    let (tbs_start, tbs_len) =
        expect_tag(cert_der, cert_start, 0x30).ok_or(SessionError::Protocol)?;
    let tbs = cert_der
        .get(tbs_start..tbs_start + tbs_len)
        .ok_or(SessionError::Protocol)?;
    // TBSCertificate ::= SEQUENCE { version [0] EXPLICIT, serialNumber,
    // signature, issuer, validity, subject, subjectPublicKeyInfo, … }.
    let mut pos = 0usize;
    // version [0] EXPLICIT (a0 wrapper).
    if matches!(tbs.first(), Some(&0xA0) | Some(&0xA9)) {
        let (l, _) = len_at(tbs, pos + 1).ok_or(SessionError::Protocol)?;
        pos += 2 + l;
    }
    // serialNumber INTEGER.
    let (s_start, s_len) = expect_tag(tbs, pos, 0x02).ok_or(SessionError::Protocol)?;
    pos = s_start + s_len;
    // signature AlgorithmIdentifier SEQUENCE.
    let (a_start, a_len) = expect_tag(tbs, pos, 0x30).ok_or(SessionError::Protocol)?;
    pos = a_start + a_len;
    // issuer Name SEQUENCE (RDNSet).
    let (i_start, i_len) = expect_tag(tbs, pos, 0x30).ok_or(SessionError::Protocol)?;
    pos = i_start + i_len;
    // validity SEQUENCE (two times).
    let (v_start, v_len) = expect_tag(tbs, pos, 0x30).ok_or(SessionError::Protocol)?;
    pos = v_start + v_len;
    // subject Name SEQUENCE.
    let (sub_start, sub_len) = expect_tag(tbs, pos, 0x30).ok_or(SessionError::Protocol)?;
    pos = sub_start + sub_len;
    // subjectPublicKeyInfo SEQUENCE { algorithm SEQ, subjectPublicKey BIT }.
    let (spki_start, spki_len) =
        expect_tag(tbs, pos, 0x30).ok_or(SessionError::Protocol)?;
    let spki = tbs
        .get(spki_start..spki_start + spki_len)
        .ok_or(SessionError::Protocol)?;
    let (_, alg_len) = expect_tag(spki, 0, 0x30).ok_or(SessionError::Protocol)?;
    let (bit_start, bit_len) =
        expect_tag(spki, 2 + alg_len, 0x03).ok_or(SessionError::Protocol)?;
    let bits = spki.get(bit_start..bit_start + bit_len).ok_or(SessionError::Protocol)?;
    // First content byte = unused-bit count; we emit 0.
    if bits.first() != Some(&0) {
        return Err(SessionError::Protocol);
    }
    let key = bits.get(1..).ok_or(SessionError::Protocol)?;
    let pk = connectome_crypto::rfc10073::split_composite_pk(key).ok_or(SessionError::Protocol)?;
    Ok((pk, (cert_start, tbs_start + tbs_len - cert_start)))
}

/// Random 16-octet positive serial (RFC 5280: at most 20 octets,
/// positive — top bit cleared).
fn serial() -> [u8; 16] {
    let mut s = [0u8; 16];
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    use rand_core::Rng as _;
    rng.fill_bytes(&mut s);
    s[0] &= 0x7F; // positive
    if s == [0u8; 16] {
        s[15] = 1;
    }
    s
}

/// UTCTime (yyMMddHHmmssZ) for `unix_secs`, clipped to RFC 5280's
/// 2049 ceiling (or bumped to GeneralizedTime — we simply stop issuing
/// these certs near 2049).
fn utc_time(unix_secs: u64) -> [u8; 13] {
    // Civil-from-days (Howard Hinnant's algorithm) — small, total.
    let days = (unix_secs / 86400) as i64;
    let secs_of_day = unix_secs % 86400;
    let (h, m, s) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    [
        b'0' + ((y / 10) % 10) as u8,
        b'0' + (y % 10) as u8,
        b'0' + (mo / 10) as u8,
        b'0' + (mo % 10) as u8,
        b'0' + (d / 10) as u8,
        b'0' + (d % 10) as u8,
        b'0' + (h / 10) as u8,
        b'0' + (h % 10) as u8,
        b'0' + (m / 10) as u8,
        b'0' + (m % 10) as u8,
        b'0' + (s / 10) as u8,
        b'0' + (s % 10) as u8,
        b'Z',
    ]
}

/// SEQUENCE header for a content length (DER long form when > 127).
fn push_seq_header(out: &mut Vec<u8>, content_len: usize) {
    out.push(0x30);
    if content_len < 0x80 {
        out.push(content_len as u8);
    } else if content_len < 0x100 {
        out.push(0x81);
        out.push(content_len as u8);
    } else {
        out.push(0x82);
        out.push((content_len >> 8) as u8);
        out.push((content_len & 0xFF) as u8);
    }
}

/// Self-signed composite certificate (DER). The SPKI is byte-identical
/// to `cryptoid::spki_der` — the crypto-ID hashes exactly what the
/// certificate carries.
pub fn self_signed(secret: &CompositeSecretKey) -> CertificateDer<'static> {
    const OID_DER: [u8; 10] = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    let spki = spki_der(&secret.public());
    // Extensions: [3] { keyUsage digitalSignature, critical } — RFC 10073
    // §5.2 requires digitalSignature. keyUsage value: BIT STRING (9 bits,
    // 7 unused), bit 0 = digitalSignature → 03 02 07 80.
    let extensions = {
        let ku: &[u8] = &[0x03, 0x02, 0x07, 0x80];
        // Extension ::= SEQUENCE { extnID, critical BOOLEAN, extnValue
        // OCTET STRING }; extnID 2.5.29.15 (keyUsage): 06 03 55 1D 0F.
        let ext_oid: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x0F];
        let mut one_ext = Vec::new();
        one_ext.extend_from_slice(ext_oid);
        one_ext.extend_from_slice(&[0x01, 0x01, 0xFF]); // critical TRUE
        one_ext.extend_from_slice(&[0x04, ku.len() as u8]);
        one_ext.extend_from_slice(ku);
        let mut exts = Vec::new();
        push_seq_header(&mut exts, one_ext.len());
        exts.extend_from_slice(&one_ext);
        let mut wrapper = Vec::new();
        push_seq_header(&mut wrapper, exts.len());
        wrapper.extend_from_slice(&exts);
        let mut ctx3 = Vec::new();
        push_seq_header(&mut ctx3, wrapper.len());
        ctx3[0] = 0xA3;
        ctx3.extend_from_slice(&wrapper);
        ctx3
    };

    // Name: SEQUENCE { SET { SEQUENCE { OID 2.5.4.3 (CN), UTF8String
    // "connectome" } } } — fixed bytes.
    const NAME: &[u8] = &[
        0x30, 0x18, // RDNSequence, 24 bytes
        0x31, 0x16, // SET, 22 bytes
        0x30, 0x14, // AttributeTypeAndValue, 20 bytes
        0x06, 0x03, 0x55, 0x04, 0x03, // OID 2.5.4.3 commonName
        0x0C, 0x0D, // UTF8String, 13 bytes
        b'c', b'o', b'n', b'n', b'e', b'c', b't', b'o', b'm', b'e', b'-', b'n', b'o',
    ];

    let validity = {
        let mut v = Vec::new();
        let nb = utc_time(now);
        let na = utc_time(now + VALIDITY_SECS);
        let content = 2 * (2 + 13); // two UTCTimes, each 0x17 0x0D + 13 bytes
        push_seq_header(&mut v, content);
        v.extend_from_slice(&[0x17, 0x0D]);
        v.extend_from_slice(&nb);
        v.extend_from_slice(&[0x17, 0x0D]);
        v.extend_from_slice(&na);
        v
    };

    let serial_bytes = serial();
    let tbs_content_len = 5 // version [0] EXPLICIT (A0 03 02 01 02)
        + 2 + 16 // serial
        + 2 + OID_DER.len() // signature alg
        + NAME.len()
        + validity.len()
        + NAME.len()
        + spki.len()
        + extensions.len();

    let mut tbs = Vec::with_capacity(tbs_content_len + 4);
    push_seq_header(&mut tbs, tbs_content_len);
    tbs.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]); // v3
    tbs.extend_from_slice(&[0x02, 0x10]);
    tbs.extend_from_slice(&serial_bytes);
    let mut alg = Vec::new();
    push_seq_header(&mut alg, OID_DER.len());
    alg.extend_from_slice(&OID_DER);
    tbs.extend_from_slice(&alg);
    tbs.extend_from_slice(NAME); // issuer == subject
    tbs.extend_from_slice(&validity);
    tbs.extend_from_slice(NAME);
    tbs.extend_from_slice(&spki);
    tbs.extend_from_slice(&extensions);

    let sig = sign_rfc10073(secret, CERT_SIGN_CTX, &tbs);
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
    // signatureValue } — wrap the three items.
    let inner = tbs.len() + alg.len() + 5 + sig.len();
    let mut cert = Vec::with_capacity(inner + 4);
    push_seq_header(&mut cert, inner);
    cert.extend_from_slice(&tbs);
    cert.extend_from_slice(&alg);
    cert.extend_from_slice(&[0x03, 0x82]);
    cert.push(((sig.len() + 1) >> 8) as u8);
    cert.push(((sig.len() + 1) & 0xFF) as u8);
    cert.push(0x00); // unused bits
    cert.extend_from_slice(&sig);
    CertificateDer::from(cert)
}

/// The RFC 10073 context connectome binds its certificate signatures
/// with (domain separation via the RFC's own ctx parameter).
pub const CERT_SIGN_CTX: &[u8; CERT_SIGN_CTX_SIZE] = b"connectome-cert-v1";

/// Verify a certificate's composite signature over its TBS (used by
/// nothing in TLS — the pin is the identity check — but exposed for
/// tests and future policy layers).
pub fn verify_self_signature(cert_der: &[u8]) -> bool {
    // The RFC signs the complete DER TBSCertificate — header included.
    let Ok((_, (tbs_elem_start, tbs_elem_len))) = embedded_key_and_tbs(cert_der) else {
        return false;
    };
    let tbs = &cert_der[tbs_elem_start..tbs_elem_start + tbs_elem_len];
    let pk = match embedded_key(cert_der) {
        Ok(pk) => pk,
        Err(_) => return false,
    };
    // signatureAlgorithm + signatureValue follow the TBS.
    let after_tbs = tbs_elem_start + tbs_elem_len;
    let Some((alg_start, alg_len)) = expect_tag(cert_der, after_tbs, 0x30) else {
        return false;
    };
    let Some((bit_start, bit_len)) = expect_tag(cert_der, alg_start + alg_len, 0x03) else {
        return false;
    };
    let Some(sig) = cert_der.get(bit_start + 1..bit_start + bit_len) else {
        return false;
    };
    connectome_crypto::rfc10073::verify_rfc10073(&pk, CERT_SIGN_CTX, tbs, sig)
}
