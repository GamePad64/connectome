//! dsrv origin transports. The contract is Task 1's `Store`; transports
//! answer it byte-for-byte identically (the conformance table passes
//! over each). h3 lives here; the HTTP/1.1 arm (feature `http1`) shares
//! `route()` so semantics cannot drift.

use crate::contract::{Store, negative_cache_control, well_known_body};
use std::net::SocketAddr;
use std::sync::Mutex;
use tokio::sync::watch;

/// The admission gate: wire bytes of the record's crypto-id → admit
/// (spec §3.3). Injected as bytes because this crate must not depend
/// on connectome-node; the runtime's origin spawn converts the
/// profile's policy into this closure.
pub type AdmissionGate = std::sync::Arc<dyn Fn(&[u8; 34]) -> bool + Send + Sync>;

/// Where and how an origin listens.
#[derive(Clone)]
pub struct OriginConfig {
    pub bind: SocketAddr,
    pub store_capacity: usize,
    /// Cache admission gate (spec §3.3, meshveil consumption design):
    /// wire bytes of the record's crypto-id → admit. `None` = open
    /// admission. Injected as bytes because this crate must not depend
    /// on connectome-node (the runtime's origin spawn converts the
    /// profile's policy into this closure).
    pub policy: Option<AdmissionGate>,
}

impl std::fmt::Debug for OriginConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginConfig")
            .field("bind", &self.bind)
            .field("store_capacity", &self.store_capacity)
            .field("policy", &self.policy.as_ref().map(|_| "set"))
            .finish()
    }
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
    /// Admission gate (`None` = open); consulted before `handle_put`
    /// touches the store. Bytes: the record's crypto-id wire triple.
    pub policy: Option<AdmissionGate>,
}

impl OriginState {
    pub fn new(capacity: usize, policy: Option<AdmissionGate>) -> Self {
        OriginState {
            store: Mutex::new(Store::new(capacity)),
            policy,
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
        "PUT" => {
            // Admission gate before the store (spec §3.3): decode the
            // record enough to name its crypto-id; a refused id gets
            // the key-mismatch refusal shape (403) and never lands.
            if let Some(gate) = &state.policy {
                // The path key IS the record's crypto-id hex (68 chars,
                // checked by parse_key in handle_put; we pre-check the
                // id the same way handle_put's KeyMismatch would).
                let refused = connectome_crypto::cryptoid::from_hex(key)
                    .ok()
                    .map(|id| {
                        let mut wire = [0u8; 34];
                        let ok = id.encode(&mut wire).is_ok();
                        ok && !gate(&wire)
                    })
                    .unwrap_or(false);
                if refused {
                    return (
                        crate::contract::Refusal::Forged.status(),
                        None,
                        None,
                        Vec::new(),
                    );
                }
            }
            match state
                .store
                .lock()
                .expect("store lock")
                .handle_put(key, body, now)
            {
                Ok(entry) => (
                    200,
                    Some("application/cbor"),
                    Some(entry.cache_control(now)),
                    Vec::new(),
                ),
                Err(r) => (r.status(), None, None, Vec::new()),
            }
        }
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
    use quinn::{Endpoint, ServerConfig as QuinnServerConfig, crypto::rustls::QuicServerConfig};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::{Arc, Once};
    use tokio::sync::watch;

    static PROVIDER: Once = Once::new();

    /// Install the aws-lc-rs provider as rustls' process default
    /// (idempotent). The graph can carry two providers (this crate's
    /// quinn/rustls stack is aws-lc-rs; an hclient-linked client stack
    /// is ring) — with both present rustls refuses to guess, and every
    /// `builder()` in the process panics. One default, installed once
    /// before the first TLS config, settles it for the whole process.
    fn provider_ready() {
        PROVIDER.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }

    fn server_endpoint(
        bind: std::net::SocketAddr,
    ) -> Result<(Endpoint, std::net::SocketAddr), OriginError> {
        provider_ready();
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
        let state = Arc::new(OriginState::new(cfg.store_capacity, cfg.policy.clone()));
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

#[cfg(feature = "http1")]
mod http1_arm {
    use super::{OriginConfig, OriginError, OriginHandle, OriginState, cacheable, route};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;

    /// Header block cap — a request line + headers bigger than this
    /// refuses before any larger allocation (trivial-DoS bound).
    const HEAD_CAP: usize = 16 * 1024;

    fn status_text(code: u16) -> &'static str {
        match code {
            200 => "OK",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            411 => "Length Required",
            413 => "Payload Too Large",
            503 => "Service Unavailable",
            _ => "Unknown",
        }
    }

    /// One request's parse: (method, path, content-length) or None
    /// (malformed — answer 400 and close).
    fn parse_head(buf: &[u8]) -> Option<(String, String, Option<usize>)> {
        let text = std::str::from_utf8(buf).ok()?;
        let (head, _rest) = text.split_once("\r\n\r\n")?;
        let mut lines = head.split("\r\n");
        let request_line = lines.next()?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next()?.to_ascii_uppercase();
        let path = parts.next()?.to_string();
        // A request line is METHOD SP TARGET SP HTTP/1.x; anything the
        // parser can't read as such is 400, not route-not-found.
        let version = parts.next()?;
        if !version.starts_with("HTTP/1.") {
            return None;
        }
        if !method.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        let mut content_length = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().ok();
            }
        }
        Some((method, path, content_length))
    }

    async fn serve_one(state: &OriginState, mut stream: TcpStream) {
        // Head, bounded: read until the double CRLF or the cap.
        let mut head_buf = Vec::with_capacity(1024);
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte).await {
                Ok(0) => return, // client went away
                Ok(_) => {
                    head_buf.push(byte[0]);
                    if head_buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                    if head_buf.len() > HEAD_CAP {
                        return; // oversize head: just close
                    }
                }
                Err(_) => return,
            }
        }
        let Some((method, path, content_length)) = parse_head(&head_buf) else {
            let _ = write_response(&mut stream, 400, None, None, Vec::new()).await;
            return;
        };

        // Body: exactly Content-Length bytes, bounded by the record cap.
        let mut body = Vec::new();
        if let Some(len) = content_length {
            if len > crate::contract::MAX_RECORD_BYTES {
                // Answer 413 without reading the rest; close after.
                let _ = write_response(
                    &mut stream,
                    crate::contract::Refusal::Oversize.status(),
                    None,
                    None,
                    Vec::new(),
                )
                .await;
                let _ = stream.shutdown().await;
                return;
            }
            let mut chunk = [0u8; 4096];
            while body.len() < len {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let room = len - body.len();
                        body.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    Err(_) => return,
                }
            }
        }

        let (status, ctype, cache, payload) = route(state, &method, &path, &body);
        let _ = write_response(&mut stream, status, ctype, cache.as_deref(), payload).await;
    }

    async fn write_response(
        stream: &mut TcpStream,
        status: u16,
        ctype: Option<&'static str>,
        cache: Option<&str>,
        payload: Vec<u8>,
    ) -> std::io::Result<()> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            status,
            status_text(status),
            payload.len()
        );
        if let Some(ct) = ctype {
            head.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        if cacheable(status)
            && let Some(cc) = cache
        {
            head.push_str(&format!("Cache-Control: {cc}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await?;
        if !payload.is_empty() {
            stream.write_all(&payload).await?;
        }
        stream.flush().await?;
        let _ = stream.shutdown().await;
        Ok(())
    }

    /// Serve dsrv over plain HTTP/1.1 (one exchange per connection) until
    /// the stop word fires. TLS at this arm is the CDN front's job — the
    /// origin sits behind it (spec §7 profiles).
    pub async fn serve_http1(cfg: OriginConfig) -> Result<OriginHandle, OriginError> {
        let listener = TcpListener::bind(cfg.bind)
            .await
            .map_err(OriginError::Bind)?;
        let local_addr = listener.local_addr().map_err(OriginError::Bind)?;
        let state = Arc::new(OriginState::new(cfg.store_capacity, cfg.policy.clone()));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue };
                        let conn_state = Arc::clone(&state);
                        tokio::spawn(async move {
                            serve_one(&conn_state, stream).await;
                        });
                    }
                }
            }
        });

        Ok(OriginHandle {
            local_addr,
            stop_tx,
        })
    }
}

#[cfg(feature = "http1")]
pub use http1_arm::serve_http1;
