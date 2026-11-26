//! TLS/QUIC transport setup: process-wide crypto provider install and the
//! loopback endpoint pair every session test builds on.
//!
//! The provider is installed exactly once (`std::sync::Once`); every quinn
//! endpoint built by this crate runs on the installed default. PQ readiness
//! is probed against the provider's key-exchange groups, not assumed —
//! aws-lc-rs can lose X25519MLKEM768 on a dependency bump (spec §3.3).

use std::net::SocketAddr;
use std::sync::{Arc, Once};

use connectome_frame::ALPN;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, EndpointConfig, ServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig as RustlsClientConfig, DigitallySignedStruct, ServerConfig as RustlsServerConfig,
    SignatureScheme,
};

static PROVIDER: Once = Once::new();

/// Install the aws-lc-rs provider as rustls' process default (idempotent),
/// then report whether the default offers hybrid PQ group 4588
/// X25519MLKEM768.
///
/// `install_default` errs when ANOTHER provider is already installed
/// (process-wide). That is not our failure: the Once guards our own
/// double-install, and a foreign install means someone else owns the
/// process default — we proceed and let the handshake tell the truth.
pub fn provider_ready() -> bool {
    PROVIDER.call_once(|| {
        let _ = aws_lc_rs::default_provider().install_default();
    });
    aws_lc_rs::ALL_KX_GROUPS
        .iter()
        .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768)
}

/// Self-signed loopback endpoints sharing one ALPN (`connectome/1`).
///
/// Certificates are generated per call and never verified — loopback/dev
/// use only; real connections go through the identity-bound configs built
/// elsewhere. Both endpoints bind 127.0.0.1:0.
pub fn loopback_pair() -> (Endpoint, Endpoint) {
    provider_ready();
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("self-signed cert");
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let mut server_tls = RustlsServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server cert");
    server_tls.alpn_protocols = vec![ALPN.to_vec()];
    let server_config = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_tls).expect("server TLS 1.3 suites"),
    ));
    let server = Endpoint::server(server_config, "127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .expect("server endpoint");

    let mut client_tls = RustlsClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![ALPN.to_vec()];
    let client_config = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client_tls).expect("client TLS 1.3 suites"),
    ));

    let mut client = Endpoint::new(
        EndpointConfig::default(),
        None,
        std::net::UdpSocket::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .expect("client socket"),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    client.set_default_client_config(client_config);

    (client, server)
}

/// Accept-any certificate verifier — loopback/dev only.
#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ]
    }
}

/// Client TLS config pinning the DIALED crypto-ID (mode (i) at the TLS
/// layer when the cert carries it; mode (ii) still runs above — both
/// layers verify, defense in depth).
pub fn client_config_for_pin(
    pinned: &connectome_crypto::hashcite::HashCite,
) -> quinn::ClientConfig {
    provider_ready();
    let verifier = Arc::new(crate::verifier::ConnectomeClientCertVerifier::new(
        pinned.clone(),
    ));
    let mut tls = RustlsClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).expect("client TLS 1.3 suites"),
    ));
    // The same mesh transport law the unpinned dialer carries: a
    // pinned session idles exactly like an unpinned one.
    client.transport_config(mesh_transport_config());
    client
}

/// The mesh's transport law, one sentence: **a seat must answer or
/// die**. A keep-alive PING every [`MESH_KEEP_ALIVE`] holds a LIVE
/// session up (quinn's default idle timeout fires at ~30 s of
/// silence, and the mesh speaks only when packets flow); a DEAD
/// peer's seat must tear within [`MESH_IDLE_TIMEOUT`] — the ceiling
/// is tight, not generous, because every second a corpse occupies a
/// seat, the peer's fresh dials are refused as redundant
/// (`insert_if_absent` keeps the seated one) and their traffic is
/// dropped. A daemon restart must re-converge inside a couple of
/// keep-alive periods, not after a full minute.
///
/// Sessions still live as long as the document's membership: the dial
/// loop seats one connection per peer and keeps it — the ceiling only
/// ends seats whose peer stopped answering.
pub const MESH_KEEP_ALIVE: std::time::Duration = std::time::Duration::from_secs(5);
pub const MESH_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub fn mesh_transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(MESH_KEEP_ALIVE));
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(MESH_IDLE_TIMEOUT).expect("valid timeout"),
    ));
    Arc::new(transport)
}

/// Client config without a pin (loopback/dev; mode (ii) carries auth).
pub fn alpn_client_config() -> quinn::ClientConfig {
    provider_ready();
    let mut tls = RustlsClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).expect("client TLS 1.3 suites"),
    ));
    client.transport_config(mesh_transport_config());
    client
}

/// SNI wire form for a target profile (spec §4 of the shared-endpoint
/// design): 68 hex chars split into two 34-char labels plus the `.c`
/// marker — the only code that knows the format (ECH-ready law: a
/// future ECH encrypts this same inner SNI without touching anything
/// else).
pub fn sni_for(id: &connectome_crypto::hashcite::HashCite) -> String {
    let hex = connectome_crypto::cryptoid::to_hex(id); // 68 lowercase
    format!("{}.{}.c", &hex[..34], &hex[34..])
}

/// Inverse of [`sni_for`]: `None` for absent, non-connectome, or
/// malformed names (fail-closed inputs are the resolver's problem).
pub fn id_from_sni(sni: Option<&str>) -> Option<connectome_crypto::hashcite::HashCite> {
    let sni = sni?;
    let (a, rest) = sni.split_once('.')?;
    let (b, c) = rest.split_once('.')?;
    if c != "c" || a.len() != 34 || b.len() != 34 {
        return None;
    }
    if !a
        .chars()
        .chain(b.chars())
        .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
    {
        return None;
    }
    connectome_crypto::cryptoid::from_hex(&format!("{a}{b}")).ok()
}

/// Server config presenting `secret`'s composite certificate. Client auth
/// is at the session layer (bind proof, mode (ii)) — the TLS server cert
/// verifier accepts structurally-valid connectome client certs only if a
/// deployment turns mTLS on; v1 keeps TLS one-sided.
pub fn server_config_for(
    secret: &connectome_crypto::signature::CompositeSecretKey,
) -> quinn::ServerConfig {
    provider_ready();
    let ck = crate::cert::self_signed(secret, 24 * 365);
    let cert = ck.end_entity_cert().expect("one cert").clone().into_owned();
    // The private key is the Ed25519 seed we started from (cert module's
    // PKCS#8 form) — CertifiedKey wraps it opaquely, so rebuild the DER.
    let key_der = PrivateKeyDer::Pkcs8(crate::cert::ed25519_pkcs8(&secret.ed_seed()).into());
    let mut tls = RustlsServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key_der)
        .expect("server cert");
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut server = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls).expect("server TLS 1.3 suites"),
    ));
    // The accepted side of the same law: keep-alives flow from the
    // client, but the idle ceiling holds both ways (either end's
    // silence past it ends the session, named in the transport).
    server.transport_config(mesh_transport_config());
    server
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mesh seat law, pinned where the numbers live: the keep-alive
    /// holds a LIVE session, and the idle ceiling is tight enough that
    /// a DEAD peer's seat tears within a couple of keep-alive periods
    /// — not a full minute. A daemon restart leaves its old seat on the
    /// peer for the whole ceiling otherwise, and every fresh dial in
    /// that window is refused as redundant (the meshveil smoke's
    /// ping 0/5 ran inside exactly that window).
    #[test]
    fn mesh_idle_ceiling_is_tight() {
        assert_eq!(MESH_KEEP_ALIVE, std::time::Duration::from_secs(5));
        assert!(MESH_IDLE_TIMEOUT <= std::time::Duration::from_secs(15));
        // The ceiling rides on the keep-alive: silence longer than the
        // ceiling means the peer is gone, not merely quiet. Two
        // keep-alive periods must fit inside the ceiling, or a live
        // session on a lossy link could trip it.
        assert!(MESH_KEEP_ALIVE * 2 <= MESH_IDLE_TIMEOUT);
    }
}

#[cfg(test)]
mod sni_tests {
    use super::{id_from_sni, sni_for};
    use connectome_crypto::hashcite::HashCite;

    #[test]
    fn sni_roundtrip_is_exact() {
        let id = HashCite::new_sha256(&[7u8; 32]);
        assert_eq!(id_from_sni(Some(&sni_for(&id))), Some(id));
    }

    #[test]
    fn sni_labels_are_dns_legal() {
        let s = sni_for(&HashCite::new_sha256(&[9u8; 32]));
        let labels: Vec<&str> = s.split('.').collect();
        assert_eq!(labels.len(), 3, "34+34+c");
        assert_eq!(labels[2], "c");
        for l in &labels[..2] {
            assert_eq!(l.len(), 34, "label fits DNS limit 63");
            assert!(
                l.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            );
        }
    }

    #[test]
    fn sni_randomized_roundtrip_seeded() {
        // 256 seeded cites (no proptest dep): every id survives the pair.
        let mut state = 0x2545F4914F6CDD1Du64;
        for _ in 0..256 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&state.to_le_bytes());
            let id = HashCite::new_sha256(&b);
            assert_eq!(id_from_sni(Some(&sni_for(&id))), Some(id), "cite {state}");
        }
    }

    #[test]
    fn id_from_sni_refuses_foreign_forms() {
        assert_eq!(id_from_sni(None), None);
        assert_eq!(id_from_sni(Some("connectome")), None); // unpinned literal
        assert_eq!(id_from_sni(Some("deadbeef.deadbeef.c")), None); // short hex, not a cite
        assert_eq!(id_from_sni(Some("AAAA.BBBB.c")), None); // non-hex
        let valid = sni_for(&HashCite::new_sha256(&[1u8; 32]));
        let upper = valid.to_uppercase();
        assert_eq!(id_from_sni(Some(&upper)), None, "case law: lowercase only");
    }
}
