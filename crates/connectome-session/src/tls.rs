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
pub fn provider_ready() -> bool {
    PROVIDER.call_once(|| {
        aws_lc_rs::default_provider()
            .install_default()
            .expect("aws-lc-rs provider install");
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
