//! Thin UDP client for a NAT-PMP gateway: one request → one response
//! with RFC 6886 §3.1 retransmit (initial 250 ms, doubling, 9 tries).
//! The socket is the seam — no mocks needed for the transport test.

use std::net::{IpAddr, SocketAddr};

use tokio::net::UdpSocket;

use crate::wire::{DecodeError, PORT, Response};

const INITIAL_TIMEOUT_MS: u64 = 250;
const MAX_TRIES: u32 = 9;

#[derive(Debug)]
pub enum ClientError {
    /// The reply did not decode as a response to our op.
    Decode(DecodeError),
    Io(std::io::Error),
}

impl From<std::io::Error> for ClientError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Ask the gateway's well-known port (5351) one opcode and decode the
/// reply.
pub async fn request(gateway: IpAddr, packet: &[u8], want_op: u8) -> Result<Response, ClientError> {
    request_with(
        SocketAddr::new(gateway, PORT),
        packet,
        want_op,
        MAX_TRIES,
        INITIAL_TIMEOUT_MS,
    )
    .await
}

/// The retry loop with an injectable server address and schedule:
/// `tries` datagrams, per-try timeout starting at `initial_timeout_ms`
/// and doubling. A reply is accepted only from the server's **IP** (the
/// RFC pins the port at 5351, but a responder behind port translation —
/// and any test stub — answers from another port; the address is the
/// identity).
pub async fn request_with(
    server: SocketAddr,
    packet: &[u8],
    want_op: u8,
    tries: u32,
    initial_timeout_ms: u64,
) -> Result<Response, ClientError> {
    // Bind an ephemeral local port; the gateway replies to the sender.
    let bind_addr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    let mut timeout_ms = initial_timeout_ms;
    for _ in 0..tries {
        sock.send_to(packet, server).await?;
        let mut buf = [0u8; 2048];
        match tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            sock.recv_from(&mut buf),
        )
        .await
        {
            Ok(Ok((n, from))) => {
                if from.ip() == server.ip() {
                    return Response::decode(&buf[..n], want_op).map_err(ClientError::Decode);
                }
                // Off-target datagram: keep waiting within this try.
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
        "no NAT-PMP response after the retry schedule",
    )))
}
