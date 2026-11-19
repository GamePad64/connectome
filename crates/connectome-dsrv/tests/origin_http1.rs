#![cfg(feature = "http1")]
//! Conformance pass 2: the same nine-row table over a hand-rolled
//! HTTP/1.1 origin. Raw TCP harness — statuses and headers straight off
//! the wire.

use connectome_crypto::cryptoid::{crypto_id, to_hex};
use connectome_crypto::signature::generate_keypair;
use connectome_dsrv::conformance::{TableOrigin, fixtures, run_table};
use connectome_dsrv::origin::{OriginConfig, serve_http1};
use rand_core::UnwrapErr;
use std::net::SocketAddr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

/// One exchange: open TCP, write a full request, read the response head
/// + Content-Length body, close.
async fn http1_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> (u16, Vec<u8>, Option<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .expect("connect timeout")
    .expect("connect");

    let head = match body {
        Some(b) => format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            b.len()
        ),
        None => format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    };
    stream.write_all(head.as_bytes()).await.expect("write head");
    if let Some(b) = body {
        stream.write_all(b).await.expect("write body");
    }

    let mut buf = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut buf),
    )
    .await
    .expect("read timeout")
    .expect("read");

    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut cache_control = None;
    let mut body_start = buf.len();
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("cache-control:") {
            cache_control = Some(v.trim().to_string());
        }
    }
    if let Some(pos) = text.find("\r\n\r\n") {
        body_start = pos + 4;
    }
    (status, buf[body_start..].to_vec(), cache_control)
}

struct Http1Origin {
    addr: SocketAddr,
}

impl TableOrigin for Http1Origin {
    async fn put(&mut self, key: &str, body: &[u8]) -> u16 {
        let (status, _, _) =
            http1_request(self.addr, "PUT", &format!("/v1/kv/{key}"), Some(body)).await;
        status
    }

    async fn get(&mut self, key: &str) -> Result<Vec<u8>, u16> {
        let (status, body, _) =
            http1_request(self.addr, "GET", &format!("/v1/kv/{key}"), None).await;
        if status == 200 { Ok(body) } else { Err(status) }
    }
}

async fn fresh_origin() -> (SocketAddr, connectome_dsrv::origin::OriginHandle) {
    let h = serve_http1(OriginConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        store_capacity: 64,
        policy: None,
    })
    .await
    .expect("origin binds");
    (h.local_addr, h)
}

#[tokio::test]
async fn http1_origin_passes_conformance_table() {
    let (addr, _h) = fresh_origin().await;
    let mut o = Http1Origin { addr };
    run_table(&mut o, &fixtures(&mut rng())).await;
}

#[tokio::test]
async fn bind_busy_is_named_error() {
    let first = serve_http1(OriginConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        store_capacity: 8,
        policy: None,
    })
    .await
    .expect("first binds");
    let second = serve_http1(OriginConfig {
        bind: first.local_addr,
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

#[tokio::test]
async fn oversize_put_is_413() {
    let (addr, _h) = fresh_origin().await;
    let big = vec![0u8; connectome_dsrv::contract::MAX_RECORD_BYTES + 1];
    let (status, _, cc) = http1_request(
        addr,
        "PUT",
        &format!("/v1/kv/{}", "a".repeat(68)),
        Some(&big),
    )
    .await;
    assert_eq!(status, 413);
    assert_eq!(cc, None, "refusals carry no cache headers");
}

#[tokio::test]
async fn put_without_content_length_is_refused() {
    // No Content-Length on a PUT → body is empty → decode fails → 403.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (addr, _h) = fresh_origin().await;
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(
            format!(
                "PUT /v1/kv/{} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
                "b".repeat(68)
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    assert_eq!(status, 403);
}

#[tokio::test]
async fn garbage_request_is_400_or_close() {
    let (addr, _h) = fresh_origin().await;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"\x00\x01\x02 not-http at all\r\n\r\n")
        .await
        .unwrap();
    // Either a 400 comes back or the server closes; never a hang.
    let mut sink = Vec::new();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stream.read_to_end(&mut sink),
    )
    .await;
    assert!(res.is_ok(), "server must not hang on garbage");
    // If anything was answered, it must be a 400.
    let text = String::from_utf8_lossy(&sink);
    if let Some(line) = text.lines().next()
        && line.starts_with("HTTP/1.1 ")
    {
        let status: u16 = line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        assert_eq!(status, 400);
    }
}

#[tokio::test]
async fn well_known_and_cache_control_headers() {
    let (addr, _h) = fresh_origin().await;
    let (status, _, _cc) = http1_request(addr, "GET", "/.well-known/dsrv", None).await;
    assert_eq!(status, 200);

    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let key = to_hex(&id);
    let mut a = connectome_discovery::announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["10.0.0.1:1".parse().unwrap()],
        relays: vec![],
        roles: connectome_discovery::roles::Roles::client(),
        signed_at: connectome_dsrv::contract::now_secs(),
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
    let (status, _, _) =
        http1_request(addr, "PUT", &format!("/v1/kv/{key}"), Some(&a.encode())).await;
    assert_eq!(status, 200);
    let (status, body, cc) = http1_request(addr, "GET", &format!("/v1/kv/{key}"), None).await;
    assert_eq!(status, 200);
    assert_eq!(body, a.encode());
    let cc = cc.expect("200 carries cache-control");
    assert!(cc.starts_with("max-age="), "got {cc}");

    let (miss, _, miss_cc) =
        http1_request(addr, "GET", &format!("/v1/kv/{}", "c".repeat(68)), None).await;
    assert_eq!(miss, 404);
    assert_eq!(miss_cc.as_deref(), Some("max-age=30"));
}
