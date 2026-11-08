//! dsrv origin transports. The contract is Task 1's `Store`; transports
//! answer it byte-for-byte identically (the conformance table passes
//! over each). h3 lives here; the HTTP/1.1 arm (feature `http1`) shares
//! `route()` so semantics cannot drift.

use crate::contract::{Store, negative_cache_control, well_known_body};
use std::net::SocketAddr;
use std::sync::Mutex;
use tokio::sync::watch;

/// Where and how an origin listens.
#[derive(Clone, Debug)]
pub struct OriginConfig {
    pub bind: SocketAddr,
    pub store_capacity: usize,
}

/// A running origin. Dropping it does NOT stop it — call `stop`.
pub struct OriginHandle {
    pub local_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
}

impl OriginHandle {
    /// End the serve loop. Idempotent.
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

/// The one thing that can go wrong before serving: the bind. Named
/// refusal per spec §10 — everything after bind degrades quietly.
#[derive(Debug)]
pub enum OriginError {
    Bind(std::io::Error),
}

/// One origin's shared state behind the accept loop.
pub(crate) struct OriginState {
    pub store: Mutex<Store>,
}

impl OriginState {
    pub fn new(capacity: usize) -> Self {
        OriginState {
            store: Mutex::new(Store::new(capacity)),
        }
    }

    /// now for liveness math: wall clock. Records carry absolute
    /// `signed_at`, so the origin judges freshness on the clock.
    pub fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// The full route table, transport-independent: method, path, body →
/// (status, content-type, cache-control, response bytes). Every
/// transport calls exactly this — semantics cannot drift between them.
pub(crate) fn route(
    state: &OriginState,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Option<&'static str>, Option<String>, Vec<u8>) {
    let now = OriginState::now();
    if path == "/.well-known/dsrv" && method == "GET" {
        return (
            200,
            Some("application/cbor"),
            None,
            well_known_body(&state.store.lock().expect("store lock")),
        );
    }
    let Some(key) = path.strip_prefix("/v1/kv/") else {
        return (404, None, None, Vec::new());
    };
    match method {
        "PUT" => match state.store.lock().expect("store lock").handle_put(key, body, now) {
            Ok(entry) => (
                200,
                Some("application/cbor"),
                Some(entry.cache_control(now)),
                Vec::new(),
            ),
            Err(r) => (r.status(), None, None, Vec::new()),
        },
        "GET" => match state.store.lock().expect("store lock").handle_get(key, now) {
            Some(entry) => (
                200,
                Some("application/cbor"),
                Some(entry.cache_control(now)),
                entry.bytes,
            ),
            None => (
                404,
                Some("application/cbor"),
                Some(negative_cache_control().to_string()),
                Vec::new(),
            ),
        },
        _ => (404, None, None, Vec::new()),
    }
}

/// Refusals carry no cache headers (only 200s and 404s do).
pub(crate) fn cacheable(status: u16) -> bool {
    status == 200 || status == 404
}

#[cfg(feature = "h3")]
mod h3_arm {
    use super::{OriginConfig, OriginError, OriginHandle, OriginState, cacheable, route};
    use crate::contract;
    use crate::contract::Refusal;
    use bytes::{Buf, Bytes};
    use quinn::{
        Endpoint, ServerConfig as QuinnServerConfig, crypto::rustls::QuicServerConfig,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::Arc;
    use tokio::sync::watch;

    fn server_endpoint(bind: std::net::SocketAddr) -> Result<(Endpoint, std::net::SocketAddr), OriginError> {
        // Ephemeral self-signed cert — an origin holds records, never
        // keys (spec §2); fronted deployments terminate TLS at the edge.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .map_err(|e| OriginError::Bind(std::io::Error::other(e.to_string())))?;
        let cert_der = CertificateDer::from(cert.cert);
        let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| OriginError::Bind(std::io::Error::other(e.to_string())))?;
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = QuinnServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(tls)
                .map_err(|e| OriginError::Bind(std::io::Error::other(e.to_string())))?,
        ));

        let endpoint = Endpoint::server(config, bind).map_err(OriginError::Bind)?;
        let local = endpoint.local_addr().map_err(OriginError::Bind)?;
        Ok((endpoint, local))
    }

    /// Serve dsrv over HTTP/3 until the stop word fires.
    pub async fn serve_h3(cfg: OriginConfig) -> Result<OriginHandle, OriginError> {
        let (endpoint, local_addr) = server_endpoint(cfg.bind)?;
        let state = Arc::new(OriginState::new(cfg.store_capacity));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    incoming = endpoint.accept() => {
                        let Some(incoming) = incoming else { break };
                        let conn_state = Arc::clone(&state);
                        let mut conn_stop = stop_rx.clone();
                        tokio::spawn(async move {
                            let Ok(quinn_conn) = incoming.await else { return };
                            let Ok(mut h3) = h3::server::Connection::new(
                                h3_quinn::Connection::new(quinn_conn),
                            )
                            .await
                            else {
                                return;
                            };
                            loop {
                                tokio::select! {
                                    _ = conn_stop.changed() => {
                                        if *conn_stop.borrow() { break; }
                                    }
                                    req = h3.accept() => {
                                        let Ok(Some(resolver)) = req else { break };
                                        let Ok((request, mut stream)) = resolver.resolve_request().await else {
                                            break;
                                        };
                                        // Read the body up to the cap; one byte
                                        // past it → 413 without buffering more.
                                        let mut body: Vec<u8> = Vec::new();
                                        let mut oversize = false;
                                        while let Some(chunk) = stream.recv_data().await.unwrap_or(None) {
                                            let b: &[u8] = chunk.chunk();
                                            let room = contract::MAX_RECORD_BYTES - body.len();
                                            if b.len() > room {
                                                oversize = true;
                                                break;
                                            }
                                            body.extend_from_slice(b);
                                        }
                                        let (status, ctype, cache, payload) = if oversize {
                                            (
                                                Refusal::Oversize.status(),
                                                None,
                                                None,
                                                Vec::new(),
                                            )
                                        } else {
                                            route(
                                                &conn_state,
                                                request.method().as_str(),
                                                request.uri().path(),
                                                &body,
                                            )
                                        };
                                        let mut builder = http::Response::builder().status(status);
                                        if let Some(ct) = ctype {
                                            builder = builder.header("content-type", ct);
                                        }
                                        if cacheable(status)
                                            && let Some(cc) = &cache
                                        {
                                            builder = builder.header("cache-control", cc);
                                        }
                                        let resp = builder
                                            .body(())
                                            .expect("static response parts");
                                        if stream.send_response(resp).await.is_err() {
                                            break;
                                        }
                                        if !payload.is_empty()
                                            && stream.send_data(Bytes::from(payload)).await.is_err()
                                        {
                                            break;
                                        }
                                        let _ = stream.finish().await;
                                    }
                                }
                            }
                        });
                    }
                }
            }
            endpoint.close(0u32.into(), b"stopped");
        });

        Ok(OriginHandle {
            local_addr,
            stop_tx,
        })
    }
}

#[cfg(feature = "h3")]
pub use h3_arm::serve_h3;
