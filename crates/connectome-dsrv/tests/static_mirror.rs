#![cfg(feature = "client")]
//! The static-mirror profile (spec §7): a dumb file server with zero
//! dsrv code — pre-written record bytes at `/v1/kv/<hex68>`, 404
//! otherwise. `DsrvClient` must read from it (verified GET) and its
//! PUT must fail loudly (a mirror is read-only from the writer's side).

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::announce::{self, Announce};
use connectome_discovery::roles::Roles;
use connectome_dsrv::client::{ClientError, DsrvClient, key_hex};
use connectome_dsrv::contract;
use rand_core::UnwrapErr;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

/// One dumb exchange: parse the request line + Content-Length, answer
/// from a fixed table of bytes. No contract code — just a file server.
async fn mirror_serve_one(stream: TcpStream, files: Arc<Vec<(String, Vec<u8>)>>) {
    let (mut rd, mut wr) = stream.into_split();
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        match rd.read(&mut byte).await {
            Ok(0) => return,
            Ok(_) => {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
                if head.len() > 16 * 1024 {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let text = String::from_utf8_lossy(&head);
    let mut parts = text.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let mut content_length = 0usize;
    for line in text.lines().skip(1) {
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    // drain the body (PUT carries one) so the client sees a clean close
    let mut remaining = content_length;
    let mut sink = [0u8; 4096];
    while remaining > 0 {
        let n = rd.read(&mut sink).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        remaining = remaining.saturating_sub(n);
    }

    let (status, payload) = if method == "GET" {
        match files.iter().find(|(p, _)| p == path) {
            Some((_, bytes)) => (200, bytes.clone()),
            None => (404, Vec::new()),
        }
    } else {
        // a mirror answers writes with 403 — it does not accept them
        (403, Vec::new())
    };

    let reason = if status == 200 { "OK" } else { "Forbidden" };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = wr.write_all(resp.as_bytes()).await;
    if !payload.is_empty() {
        let _ = wr.write_all(&payload).await;
    }
    let _ = wr.flush().await;
}

async fn spawn_mirror(files: Vec<(String, Vec<u8>)>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mirror binds");
    let addr = listener.local_addr().expect("mirror addr");
    let files = Arc::new(files);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let files = Arc::clone(&files);
            tokio::spawn(mirror_serve_one(stream, files));
        }
    });
    addr
}

fn http_client() -> Arc<hclient::Client> {
    let tls = hclient_tls_rustls::Rustls::danger_accept_invalid_certs();
    let resolver =
        hclient_dns::Overrides::new(hclient_dns_system::SystemDns::new(hclient_rt_tokio::Tokio));
    let transport = hclient_native::Native::new(hclient_rt_tokio::Tokio, tls, resolver);
    Arc::new(
        hclient::Client::builder(transport)
            .build()
            .expect("client builds"),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsrv_client_reads_static_mirror() {
    let now = contract::now_secs();

    // a live record the mirror serves as a static file
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["10.0.0.1:1".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: now,
        ttl_secs: 3600,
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
    a.sign(&sk);

    // a tampered copy at another id — the mirror cannot know, the
    // client must refuse
    let (sk2, _) = generate_keypair(&mut rng());
    let id2 = crypto_id(&sk2.public());
    let mut b = Announce {
        crypto_id: id2.clone(),
        cert_hash: id2.clone(),
        addresses: vec!["10.0.0.2:1".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: now,
        ttl_secs: 3600,
        realms: vec![],
        sig: announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: {
            let pk = sk2.public();
            pk.ed
                .to_vec()
                .into_iter()
                .chain(pk.mldsa.iter().copied())
                .collect()
        },
    };
    b.sign(&sk2);
    let mut tampered = b.encode();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;

    let files = vec![
        (format!("/v1/kv/{}", key_hex(&id)), a.encode()),
        (format!("/v1/kv/{}", key_hex(&id2)), tampered),
    ];
    let addr = spawn_mirror(files).await;
    let client = DsrvClient::new(http_client());
    let base = format!("http://127.0.0.1:{}", addr.port());

    // GET hit → verified record
    let got = client
        .get(&base, &id, now)
        .await
        .expect("mirror GET ok")
        .expect("record live");
    assert_eq!(got.encode(), a.encode());

    // GET of tampered bytes → Forged (verify-before-use; the mirror
    // cannot be trusted, spec §8)
    assert!(matches!(
        client.get(&base, &id2, now).await,
        Err(ClientError::Forged)
    ));

    // GET miss → 404 → Ok(None)
    let (sk3, _) = generate_keypair(&mut rng());
    assert!(
        client
            .get(&base, &crypto_id(&sk3.public()), now)
            .await
            .expect("miss is ok")
            .is_none()
    );

    // PUT against a mirror → 403 → Err(Refused(Forbidden))
    assert!(matches!(
        client.put(&base, &a, now).await,
        Err(ClientError::Refused(contract::Refusal::Malformed))
            if contract::Refusal::Malformed.status() == 403
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsrv_client_put_non_2xx_is_err() {
    // Any non-{200,409,403,413} status is a contract-less answer:
    // ClientError::Status, not a silent Ok.
    let now = contract::now_secs();
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["10.0.0.1:1".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: now,
        ttl_secs: 3600,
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
    a.sign(&sk);

    // a mirror variant that answers PUT with 405 (route-not-allowed —
    // some CDNs do): the client must surface it, not guess
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let (mut rd, mut wr) = s.into_split();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if rd.read(&mut byte).await.unwrap_or(0) == 0 {
                    return;
                }
                head.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&head);
            let mut cl = 0usize;
            for line in text.lines().skip(1) {
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    cl = v.trim().parse().unwrap_or(0);
                }
            }
            let mut sink = [0u8; 4096];
            let mut remaining = cl;
            while remaining > 0 {
                let n = rd.read(&mut sink).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                remaining = remaining.saturating_sub(n);
            }
            let _ = wr
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            let _ = wr.flush().await;
        }
    });

    let client = DsrvClient::new(http_client());
    let base = format!("http://127.0.0.1:{}", addr.port());
    assert!(matches!(
        client.put(&base, &a, now).await,
        Err(ClientError::Status(405))
    ));
}
