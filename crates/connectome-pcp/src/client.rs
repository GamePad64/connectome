//! Thin UDP client for a PCP server (default port 5351): one request →
//! one response with retransmit per RFC 6887 §8.1.1 (initial 1 s,
//! doubling). The socket is the seam — the stub-server tests drive the
//! real transport.

use std::net::SocketAddr;

use tokio::net::UdpSocket;

use crate::wire::{DecodeError, MapRequest, MapResponse, PORT};

const INITIAL_TIMEOUT_MS: u64 = 1000;
const MAX_TRIES: u32 = 4;

#[derive(Debug)]
pub enum ClientError {
    /// The reply did not decode as a MAP response to our nonce.
    Decode(DecodeError),
    Io(std::io::Error),
}

impl From<std::io::Error> for ClientError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Send a MAP request to the well-known PCP port on `server_ip` and
/// decode the reply.
pub async fn map(
    server_ip: std::net::IpAddr,
    req: &MapRequest,
) -> Result<MapResponse, ClientError> {
    map_with(
        SocketAddr::new(server_ip, PORT),
        req,
        MAX_TRIES,
        INITIAL_TIMEOUT_MS,
    )
    .await
}

/// The retry loop with an injectable server address and schedule.
/// A reply is accepted only from the server's **IP** (port translation
/// and test stubs answer from other ports; the address is the identity).
pub async fn map_with(
    server: SocketAddr,
    req: &MapRequest,
    tries: u32,
    initial_timeout_ms: u64,
) -> Result<MapResponse, ClientError> {
    let bind_addr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    let packet = req.encode();
    let mut timeout_ms = initial_timeout_ms;
    for _ in 0..tries {
        sock.send_to(&packet, server).await?;
        let mut buf = [0u8; 2048];
        match tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            sock.recv_from(&mut buf),
        )
        .await
        {
            Ok(Ok((n, from))) => {
                if from.ip() == server.ip() {
                    return MapResponse::decode(&buf[..n], req.nonce).map_err(ClientError::Decode);
                }
                continue;
            }
            Ok(Err(e)) => return Err(ClientError::Io(e)),
            Err(_elapsed) => {
                timeout_ms = timeout_ms.saturating_mul(2);
                continue;
            }
        }
    }
    Err(ClientError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "no PCP response after the retry schedule",
    )))
}
