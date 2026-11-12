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

/// The mesh's transport defaults, one law for both roles: a keep-alive
/// PING every few seconds so an idle session never trips the QUIC
/// idle timeout (quinn's default fires at ~30 s of silence — the mesh
/// speaks only when packets flow, and a quiet tunnel must stay up),
/// and a generous idle ceiling on top.
///
/// Sessions live as long as the document's membership: the dial loop
/// seats one connection per peer and keeps it; without keep-alives
/// every quiet half-minute tore the seat down and the churn started
/// over.
fn mesh_transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(5)));
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(std::time::Duration::from_secs(60)).expect("valid timeout"),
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
