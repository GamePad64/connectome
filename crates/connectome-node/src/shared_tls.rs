//! The shared-endpoint cert resolver (spec §5): one quinn server
//! config serving N profiles. Fail-closed: a ClientHello whose SNI
//! names no configured profile aborts the handshake (resolve → None)
//! — never a default certificate, never a wrong profile's key.

use std::collections::HashMap;
use std::sync::Arc;

use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::CompositeSecretKey;
use rustls::server::ClientHello;
use rustls::sign::CertifiedKey;

#[derive(Debug)]
pub struct SharedCertResolver {
    by_id: HashMap<String, Arc<CertifiedKey>>,
}

impl SharedCertResolver {
    pub fn new(profiles: &[(HashCite, CompositeSecretKey)]) -> Self {
        // Same provider law as the rest of the TLS layer (tls.rs):
        // install once, ignore "already installed".
        connectome_session::tls::provider_ready();
        let by_id = profiles
            .iter()
            .map(|(id, secret)| {
                let ck = Arc::new(connectome_session::composite_signer::certified_key(secret));
                (connectome_crypto::cryptoid::to_hex(id), ck)
            })
            .collect();
        Self { by_id }
    }

    /// The profile's key (test/observation seam).
    pub fn key_for(&self, id: &HashCite) -> Option<Arc<CertifiedKey>> {
        self.by_id
            .get(&connectome_crypto::cryptoid::to_hex(id))
            .cloned()
    }
}

impl rustls::server::ResolvesServerCert for SharedCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let id = connectome_session::tls::id_from_sni(client_hello.server_name())?;
        self.key_for(&id)
    }
}

/// One quinn server config serving every profile (spec §5): SNI
/// resolves the profile; unknown names abort the handshake. The
/// accept loop learns the served profile from the handshake data's
/// server_name (quinn exposes it post-handshake) — no resolver
/// handle needed.
pub fn shared_server_config(profiles: &[(HashCite, CompositeSecretKey)]) -> quinn::ServerConfig {
    use quinn::crypto::rustls::QuicServerConfig;
    let resolver = SharedCertResolver::new(profiles);
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    tls.alpn_protocols = vec![connectome_frame::ALPN.to_vec()];
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls).expect("server TLS 1.3 suites"),
    ));
    server.transport_config(connectome_session::tls::mesh_transport_config());
    server
}
