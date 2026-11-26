//! UDP hole punching: the synchronized-race mechanism, nothing else.
//!
//! The *address exchange* is discovery's job (plan 3); this module takes a
//! candidate-provider closure and runs the classic punch: both sides dial
//! every candidate repeatedly (failed QUIC dials keep retrying from the
//! same local port, which is exactly what opens the NAT mapping), and the
//! first side whose handshake completes wins. Quinn reuses one local port
//! for all dials, so a mapping opened toward any candidate serves the
//! winning dial. Retry schedule: 8 rounds, 250 ms ± jitter.
//!
//! This "dial-race" form is theWireGuard-style simplification of the
//! punch: no raw punch datagrams and no side sockets — the authenticated
//! handshake IS the punch traffic. Works with any NAT that admits
//! endpoint-independent or address-dependent mappings; symmetric-NAT pairs
//! fail all rounds ⇒ `SessionError::Protocol` and the caller falls back
//! to a relay (plan 4).

use crate::cert::SessionError;
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::CompositeSecretKey;
use quinn::Endpoint;
use std::net::SocketAddr;
use std::time::Duration;

const ROUNDS: u32 = 8;
const ROUND_MS: u64 = 250;

/// The punched path result: the candidate address that answered, and the
/// authenticated session established over it.
pub async fn holes<F, Fut>(
    candidates_of: F,
    endpoint: &Endpoint,
    peer_id: HashCite,
    secret: &CompositeSecretKey,
) -> Result<(SocketAddr, crate::session::SessionHandle), SessionError>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Vec<SocketAddr>>,
{
    let local = endpoint.local_addr().map_err(SessionError::Io)?;
    let candidates = candidates_of(local).await;
    if candidates.is_empty() {
        return Err(SessionError::Protocol);
    }

    let config = crate::tls::client_config_for_pin(&peer_id);
    let mut rng_state = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0x9E3779B97F4A7C15);

    for round in 0..ROUNDS {
        for c in &candidates {
            // A failing dial is fine — the sends still open our mapping.
            // A succeeding one IS the punch.
            if let Ok(conn) = endpoint
                .connect_with(config.clone(), *c, &crate::tls::sni_for(&peer_id))
                .map_err(SessionError::Dial)?
                .await
            {
                crate::session::initiate_bind_on(&conn, secret).await?;
                return Ok((*c, crate::session::SessionHandle::new(peer_id, conn)));
            }
        }
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        let jitter = rng_state % 100;
        tokio::time::sleep(Duration::from_millis(ROUND_MS + jitter)).await;
        let _ = round;
    }
    Err(SessionError::Protocol)
}
