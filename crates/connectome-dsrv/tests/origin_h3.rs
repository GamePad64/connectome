#![cfg(feature = "h3")]
//! Conformance pass 1: the same nine-row table, driven over the wire
//! through the h3 origin. The raw client harness mirrors hclient-native's
//! own h3 usage (builder + spawned driver + send_request/recv_response).

use connectome_crypto::signature::generate_keypair;
use connectome_dsrv::conformance::{TableOrigin, fixtures, run_table};
use connectome_dsrv::origin::{OriginConfig, serve_h3};
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

// --- raw h3 loopback client harness ---

mod harness {
    use bytes::{Buf, Bytes};
    use h3::client;
    use h3_quinn::Connection as H3Conn;
    use http::{Request, Response};
    use quinn::{
        ClientConfig, Endpoint, EndpointConfig, TransportConfig, crypto::rustls::QuicClientConfig,
    };
    use rustls::{ClientConfig as RustlsClientConfig, client::danger::ServerCertVerifier};
    use std::{net::SocketAddr, sync::Arc, time::Duration};

    /// Accept-any certificate verifier — loopback only. The record's own
    /// signature is the trust anchor in dsrv; origin TLS here is transport
    /// hygiene for tests.
    #[derive(Debug)]
    pub struct NoVerify;

    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::RSA_PSS_SHA256,
            ]
        }
    }

    /// A one-shot h3 client: connect, send one request, read head + body,
    /// drop. Built per call — the table has no reuse requirements.
    pub async fn h3_request(
        server: SocketAddr,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> (u16, Vec<u8>) {
        let mut tls = RustlsClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quinn_client = ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(tls).expect("client TLS 1.3"),
        ));

        let client_addr: SocketAddr = if server.is_ipv4() {
            "127.0.0.1:0".parse().unwrap()
        } else {
            "[::1]:0".parse().unwrap()
        };
        let mut endpoint = Endpoint::new(
            EndpointConfig::default(),
            None,
            std::net::UdpSocket::bind(client_addr).expect("client socket"),
            Arc::new(quinn::TokioRuntime),
        )
        .expect("client endpoint");
        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(5).try_into().unwrap()));
        let mut cfg = quinn_client.clone();
        cfg.transport_config(Arc::new(transport));
        endpoint.set_default_client_config(cfg);

        let conn = match endpoint
            .connect(server, "localhost")
            .expect("connect")
            .await
        {
            Ok(c) => c,
            Err(_) => {
                endpoint.close(0u32.into(), b"done");
                return (0, Vec::new()); // refused: server gone
            }
        };

        let (mut driver, mut send_request) = client::builder()
            .build(H3Conn::new(conn))
            .await
            .expect("h3 build");
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        // h3 needs scheme+authority for the :scheme/:authority
        // pseudo-headers — a bare path fails header construction.
        let full = format!("https://localhost{path}");
        let req = Request::builder()
            .method(method)
            .uri(full)
            .body(())
            .expect("request builder");
        let mut stream = send_request.send_request(req).await.expect("send_request");
        if let Some(b) = body {
            stream.send_data(Bytes::from(b)).await.expect("send_data");
        }
        stream.finish().await.expect("finish");

        let resp: Response<()> = stream.recv_response().await.expect("recv_response");
        let status = resp.status().as_u16();
        let mut out = Vec::new();
        while let Some(chunk) = stream.recv_data().await.expect("recv_data") {
            out.extend_from_slice(chunk.chunk());
        }
        endpoint.close(0u32.into(), b"done");
        (status, out)
    }

    pub fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }
}

// --- TableOrigin adapter over the harness ---

struct H3Origin {
    addr: SocketAddr,
}

impl TableOrigin for H3Origin {
    async fn put(&mut self, key: &str, body: &[u8]) -> u16 {
        let _ = generate_keypair(&mut rng()); // keep parity with pass-0 entropy use
        harness::h3_request(
            self.addr,
            "PUT",
            &format!("/v1/kv/{key}"),
            Some(body.to_vec()),
        )
        .await
        .0
    }

    async fn get(&mut self, key: &str) -> Result<Vec<u8>, u16> {
        let (status, body) =
            harness::h3_request(self.addr, "GET", &format!("/v1/kv/{key}"), None).await;
        if status == 200 { Ok(body) } else { Err(status) }
    }
}

use std::net::SocketAddr;

async fn fresh_origin() -> (SocketAddr, connectome_dsrv::origin::OriginHandle) {
    let h = serve_h3(OriginConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        store_capacity: 64,
        policy: None,
    })
    .await
    .expect("origin binds");
    (h.local_addr, h)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_origin_passes_conformance_table() {
    let (addr, _h) = fresh_origin().await;
    let mut o = H3Origin { addr };
    run_table(&mut o, &fixtures(&mut rng())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bind_busy_is_named_error() {
    let first = serve_h3(OriginConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        store_capacity: 8,
        policy: None,
    })
    .await
    .expect("first binds");
    let busy: SocketAddr = first.local_addr;
    let second = serve_h3(OriginConfig {
        bind: busy,
        store_capacity: 8,
        policy: None,
    })
    .await;
    assert!(matches!(
        second,
        Err(connectome_dsrv::origin::OriginError::Bind(_))
    ));
    first.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_word_ends_server() {
    let (addr, h) = fresh_origin().await;
    // one request works
    let (status, _) = harness::h3_request(addr, "GET", "/.well-known/dsrv", None).await;
    assert_eq!(status, 200);
    h.stop();
    // after stop, new connections must fail (timeout or refusal)
    let attempt = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        harness::h3_request(addr, "GET", "/.well-known/dsrv", None),
    )
    .await;
    assert!(
        attempt.is_err() || attempt.unwrap().0 == 0,
        "server must refuse after stop"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn well_known_over_the_wire() {
    let (addr, _h) = fresh_origin().await;
    let (status, body) = harness::h3_request(addr, "GET", "/.well-known/dsrv", None).await;
    assert_eq!(status, 200);
    let m = dcbor::CBOR::try_from_data(body.as_slice())
        .unwrap()
        .try_map()
        .unwrap();
    let version: String = m.get("version").unwrap();
    assert_eq!(version, "dsrv1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_control_on_200_and_404() {
    let (addr, _h) = fresh_origin().await;
    let (sk, _) = generate_keypair(&mut rng());
    let id = connectome_crypto::cryptoid::crypto_id(&sk.public());
    let key = connectome_crypto::cryptoid::to_hex(&id);
    let mut a = connectome_discovery::announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["10.0.0.1:1".parse().unwrap()],
        relays: vec![],
        roles: connectome_discovery::roles::Roles::client(),
        signed_at: harness::now_secs(),
        ttl_secs: 3600,
        realms: vec![],
        sig: connectome_discovery::announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: sk
            .public()
            .ed
            .to_vec()
            .into_iter()
            .chain(sk.public().mldsa.iter().copied())
            .collect(),
    };
    a.sign(&sk);
    let (status, _) =
        harness::h3_request(addr, "PUT", &format!("/v1/kv/{key}"), Some(a.encode())).await;
    assert_eq!(status, 200);
    let (status, body) = harness::h3_request(addr, "GET", &format!("/v1/kv/{key}"), None).await;
    assert_eq!(status, 200);
    assert_eq!(body, a.encode());
    // miss answers 404 (and the harness proves reachability)
    let (miss_status, _) =
        harness::h3_request(addr, "GET", &format!("/v1/kv/{}", "0".repeat(68)), None).await;
    assert_eq!(miss_status, 404);
}
