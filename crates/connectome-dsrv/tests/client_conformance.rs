#![cfg(all(feature = "client", feature = "http1", feature = "h3"))]
//! Conformance passes 3a/3b: the same nine-row table through
//! `DsrvClient` over hclient — once against the HTTP/1.1 origin, once
//! against the h3 origin.
//!
//! TLS note (spec §8): the record's own composite signature is the
//! trust anchor — the client re-verifies every record it reads. Origin
//! TLS here is transport hygiene for loopback tests only, so the test
//! transports use `danger_accept_invalid_certs` (hclient's
//! `dangerous-insecure`); production CDN fronts present public-CA
//! certificates and the runtime composes `with_platform_verifier`.

use connectome_crypto::cryptoid::{crypto_id, to_hex};
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::announce::{self, Announce};
use connectome_discovery::roles::Roles;
use connectome_dsrv::client::{ClientError, DsrvClient, PutAck, key_hex, normalize_base};
use connectome_dsrv::conformance::{TableOrigin, fixtures, run_table};
use connectome_dsrv::contract;
use connectome_dsrv::origin::{OriginConfig, OriginHandle, serve_h3, serve_http1};
use rand_core::UnwrapErr;
use std::net::SocketAddr;
use std::sync::Arc;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

// The graph carries two rustls crypto providers (aws-lc-rs via quinn,
// ring via hclient-tls-rustls) — rustls refuses to pick a default in
// that case, so the tests pin one process-wide, before any TLS config
// is built. aws-lc-rs matches what the origins themselves use.
static PROVIDER: std::sync::Once = std::sync::Once::new();

fn provider_ready() {
    PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

// --- hclient compositions (loopback TLS, per the header note) ---

fn insecure_tls() -> hclient_tls_rustls::Rustls {
    hclient_tls_rustls::Rustls::danger_accept_invalid_certs()
}

fn dns() -> hclient_dns::Overrides<hclient_dns_system::SystemDns<hclient_rt_tokio::Tokio>> {
    hclient_dns::Overrides::new(hclient_dns_system::SystemDns::new(hclient_rt_tokio::Tokio))
}

fn http11_client() -> Arc<hclient::Client> {
    provider_ready();
    let transport = hclient_native::Native::new(hclient_rt_tokio::Tokio, insecure_tls(), dns());
    Arc::new(
        hclient::Client::builder(transport)
            .build()
            .expect("client builds"),
    )
}

fn h3_client() -> Arc<hclient::Client> {
    provider_ready();
    let h3 =
        hclient_native::H3::new(hclient_rt_tokio::Tokio, insecure_tls(), dns()).expect("h3 stages");
    let transport = hclient_native::Native::new(hclient_rt_tokio::Tokio, insecure_tls(), dns())
        .http3(h3)
        .expect("http3 negotiated");
    Arc::new(
        hclient::Client::builder(transport)
            .build()
            .expect("client builds"),
    )
}

// --- TableOrigin adapter over DsrvClient ---
//
// The table feeds raw bodies; the client's API speaks Announce. Rows
// the client can express (valid, stale, expired, replay) go through
// `DsrvClient::put` — including the refusals it raises itself
// (verify/expired guards map to the same statuses the origin would).
// Rows only raw bytes can express (undecodable junk, record under a
// foreign key) go through the same inner transport, so the wire
// behaviour the table pins is still this client's stack end to end.

struct ClientOrigin {
    client: DsrvClient,
    base: String,
    /// Pinned on every raw request when the origin speaks h3: routing
    /// is advertisement-driven by default, and an IP literal with no
    /// Alt-Svc record would go down the TCP arm and fail the
    /// handshake. A demand answers before the resolver (route.rs's
    /// own rule); the conformance pass must exercise h3, not race it.
    require_h3: bool,
}

fn signed_at_now(body: &[u8]) -> Option<Announce> {
    Announce::decode(body).ok()
}

impl TableOrigin for ClientOrigin {
    async fn put(&mut self, key: &str, body: &[u8]) -> u16 {
        let Some(a) = signed_at_now(body) else {
            // Undecodable junk (the oversize row): the client API has no
            // shape for it — raw PUT, same transport.
            let url = format!("{}/v1/kv/{}", self.base, key);
            let mut rb = self.client.http.put(url).body(body.to_vec());
            if self.require_h3 {
                rb = rb.require_version(http::Version::HTTP_3);
            }
            let resp = rb.send().await.expect("transport");
            return resp.status().as_u16();
        };
        if to_hex(&a.crypto_id) != key {
            // Key-mismatch row: the client derives the path from the
            // record, so only a raw PUT can aim a record at a foreign
            // key.
            let url = format!("{}/v1/kv/{}", self.base, key);
            let mut rb = self.client.http.put(url).body(body.to_vec());
            if self.require_h3 {
                rb = rb.require_version(http::Version::HTTP_3);
            }
            let resp = rb.send().await.expect("transport");
            return resp.status().as_u16();
        }
        // Valid rows go through the client API itself — the pass is
        // the client's semantics, not the transport's.
        match self.client.put(&self.base, &a, contract::now_secs()).await {
            Ok(PutAck::Stored) => 200,
            Ok(PutAck::Stale) => 409,
            Err(ClientError::Refused(r)) => r.status(),
            Err(ClientError::Forged) => 403,
            Err(other) => panic!("unexpected client error on table row: {other:?}"),
        }
    }

    async fn get(&mut self, key: &str) -> Result<Vec<u8>, u16> {
        // The client returns verified records, not bytes; the table
        // pins exact bytes on the wire — raw GET through the same
        // transport. client.get()'s own semantics have dedicated tests
        // below.
        let url = format!("{}/v1/kv/{}", self.base, key);
        let mut rb = self.client.http.get(url);
        if self.require_h3 {
            rb = rb.require_version(http::Version::HTTP_3);
        }
        let resp = rb.send().await.expect("transport");
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(status);
        }
        let collected = resp.collect().await.expect("collect");
        Ok(collected.bytes().to_vec())
    }
}

async fn fresh_h3() -> (SocketAddr, OriginHandle) {
    let h = serve_h3(OriginConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        store_capacity: 64,
        policy: None,
    })
    .await
    .expect("h3 origin");
    (h.local_addr, h)
}

async fn fresh_http1() -> (SocketAddr, OriginHandle) {
    let h = serve_http1(OriginConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        store_capacity: 64,
        policy: None,
    })
    .await
    .expect("http1 origin");
    (h.local_addr, h)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_passes_conformance_table_http1() {
    let (addr, _h) = fresh_http1().await;
    let mut o = ClientOrigin {
        client: DsrvClient::new(http11_client()),
        base: format!("http://127.0.0.1:{}", addr.port()),
        require_h3: false,
    };
    run_table(&mut o, &fixtures(&mut rng())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_passes_conformance_table_h3() {
    let (addr, _h) = fresh_h3().await;
    let mut o = ClientOrigin {
        client: DsrvClient::new(h3_client()).with_version(http::Version::HTTP_3),
        base: format!("https://127.0.0.1:{}", addr.port()),
        require_h3: true,
    };
    run_table(&mut o, &fixtures(&mut rng())).await;
}

// --- client-level behavior tests ---

#[test]
fn base_url_normalization() {
    // trailing slash tolerated
    assert_eq!(
        normalize_base("https://example.com/").unwrap(),
        "https://example.com"
    );
    // scheme required
    assert!(matches!(
        normalize_base("noscheme.example"),
        Err(ClientError::BadBase(_))
    ));
    assert!(matches!(
        normalize_base("127.0.0.1:8080"),
        Err(ClientError::BadBase(_))
    ));
    // clean URL unchanged
    assert_eq!(
        normalize_base("http://localhost:9000").unwrap(),
        "http://localhost:9000"
    );
}

fn signed_record(sk: &connectome_crypto::signature::CompositeSecretKey, ttl: u32) -> Announce {
    let id = crypto_id(&sk.public());
    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["10.0.0.1:1".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: contract::now_secs(),
        ttl_secs: ttl,
        realms: vec![],
        sig: announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: sk
            .public()
            .ed
            .to_vec()
            .into_iter()
            .chain(sk.public().mldsa.iter().copied())
            .collect(),
    };
    a.sign(sk);
    a
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_put_then_get_roundtrip() {
    let (addr, _h) = fresh_http1().await;
    let client = DsrvClient::new(http11_client());
    let base = format!("http://127.0.0.1:{}", addr.port());
    let now = contract::now_secs();

    let (sk, _) = generate_keypair(&mut rng());
    let a = signed_record(&sk, 3600);
    let id = a.crypto_id.clone();

    assert!(matches!(
        client.put(&base, &a, now).await,
        Ok(PutAck::Stored)
    ));
    let got = client
        .get(&base, &id, now)
        .await
        .unwrap()
        .expect("live record");
    assert_eq!(got.encode(), a.encode());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_in_flight_returns_none() {
    // Review Focus 1: the origin serves bytes that were valid when
    // stored; the CLIENT judges freshness from the record, not the HTTP
    // status. A GET whose record died between store and read → Ok(None).
    let (addr, _h) = fresh_http1().await;
    let client = DsrvClient::new(http11_client());
    let base = format!("http://127.0.0.1:{}", addr.port());
    let now = contract::now_secs();

    let (sk, _) = generate_keypair(&mut rng());
    let a = signed_record(&sk, 60);
    let id = a.crypto_id.clone();
    assert!(matches!(
        client.put(&base, &a, now).await,
        Ok(PutAck::Stored)
    ));

    // the record is still alive at the origin…
    let raw = client
        .http
        .get(format!("{}/v1/kv/{}", base, to_hex(&id)))
        .send()
        .await
        .unwrap();
    assert_eq!(raw.status().as_u16(), 200, "origin still serves it");

    // …but past its expiry, the client answers None — never a dead record.
    assert!(client.get(&base, &id, now + 61).await.unwrap().is_none());
    // and exactly at expiry it is still served (house boundary: now > exp).
    assert!(client.get(&base, &id, now + 60).await.unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_put_refuses_expired_record() {
    // Never publish a dead record: the client refuses before the wire.
    let (addr, _h) = fresh_http1().await;
    let client = DsrvClient::new(http11_client());
    let base = format!("http://127.0.0.1:{}", addr.port());
    let now = contract::now_secs();

    let (sk, _) = generate_keypair(&mut rng());
    let a = signed_record(&sk, 60);
    let later = now + 61;
    assert!(matches!(
        client.put(&base, &a, later).await,
        Err(ClientError::Refused(contract::Refusal::Expired))
    ));
}

#[test]
fn key_hex_matches_to_hex() {
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    assert_eq!(key_hex(&id), to_hex(&id));
    assert_eq!(key_hex(&id).len(), 68);
}
