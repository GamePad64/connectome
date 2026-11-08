//! The dsrv client: PUT/GET against any dsrv origin — a live dsrv
//! origin or a static CDN mirror — without trusting either. The
//! record's own composite signature is the trust anchor (spec §8,
//! "trust no one"): every record read is decoded, verified and
//! freshness-checked here before it reaches a caller. TLS is transport
//! hygiene, not the trust decision; production composes a
//! public-CA-verified hclient (see connectome-runtime,
//! `build_default_client`).

use crate::contract::Refusal;
use connectome_crypto::cryptoid::to_hex;
use connectome_crypto::hashcite::HashCite;
use connectome_discovery::announce::Announce;
use std::sync::Arc;

/// A dsrv client over a composed hclient. Cloning the inner client
/// shares one connection pool — pass one `Arc` around.
pub struct DsrvClient {
    pub http: Arc<hclient::Client>,
    /// Optional protocol-version demand pinned on every request. An
    /// h3-only transport is advertisement-routed: an IP literal with
    /// no Alt-Svc record would otherwise fall to the TCP arm and fail
    /// the handshake. A caller composing the h3 arm pins
    /// `http::Version::HTTP_3` here; plain callers leave `None`.
    version: Option<http::Version>,
}

impl DsrvClient {
    pub fn new(http: Arc<hclient::Client>) -> Self {
        DsrvClient {
            http,
            version: None,
        }
    }

    /// Demand a protocol version on every request this client sends
    /// (fail rather than fall back).
    pub fn with_version(mut self, v: http::Version) -> Self {
        self.version = Some(v);
        self
    }

    fn pin<'a>(&self, rb: hclient::RequestBuilder<'a>) -> hclient::RequestBuilder<'a> {
        match self.version {
            Some(v) => rb.require_version(v),
            None => rb,
        }
    }
}

/// A PUT the origin accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutAck {
    /// 200 — stored (or a no-op replay).
    Stored,
    /// 409 — the origin holds a newer record; ours was not applied.
    Stale,
}

/// What can go wrong, in the order the contract layers it: transport
/// beneath, the origin's refusals above them, and the client's own
/// verify-before-use guards.
#[derive(Debug)]
pub enum ClientError {
    /// Transport-level failure (connect, TLS, timeout).
    Http(hclient::Error),
    /// The origin refused the record (403/413) or the client refused
    /// to send one (Expired guard on put).
    Refused(Refusal),
    /// Bytes read back fail the record's own signature — never hand
    /// these to a caller.
    Forged,
    /// Bytes read back do not decode as a record.
    Decode,
    /// A non-contract status no dsrv origin answers with (405, 502, …).
    Status(u16),
    /// Base URL is not an absolute http(s) URL.
    BadBase(String),
}

/// Path key for a record: its own crypto-ID, 68 lowercase hex.
pub fn key_hex(id: &HashCite) -> String {
    to_hex(id)
}

/// Trim one trailing `/`; require a scheme the client can speak.
pub fn normalize_base(base: &str) -> Result<String, ClientError> {
    let trimmed = base.strip_suffix('/').unwrap_or(base);
    let ok = trimmed.starts_with("https://") || trimmed.starts_with("http://");
    if !ok || trimmed.len() < "https://".len() {
        return Err(ClientError::BadBase(base.to_string()));
    }
    Ok(trimmed.to_string())
}

fn status_refusal(status: u16) -> Option<Refusal> {
    // Statuses collide by design (403 covers three refusals, 409 two):
    // a status-only answer cannot say which — the client reports one
    // representative per status class.
    if status == Refusal::Malformed.status() {
        Some(Refusal::Malformed)
    } else if status == Refusal::Oversize.status() {
        Some(Refusal::Oversize)
    } else if status == Refusal::Stale.status() {
        Some(Refusal::Stale)
    } else if status == Refusal::Capacity.status() {
        Some(Refusal::Capacity)
    } else {
        None
    }
}

impl DsrvClient {
    /// Publish a record. The client refuses to send a record already
    /// past its own expiry — a dead record never leaves the node
    /// (verify-before-store, spec §8). Path is derived from the
    /// record: `put` always aims at the record's own key.
    pub async fn put(
        &self,
        base: &str,
        a: &Announce,
        now: u64,
    ) -> Result<PutAck, ClientError> {
        if a.expired(now) {
            return Err(ClientError::Refused(Refusal::Expired));
        }
        let base = normalize_base(base)?;
        let url = format!("{}/v1/kv/{}", base, key_hex(&a.crypto_id));
        let rb = self.pin(self.http.put(url).body(a.encode()));
        let resp = rb.send().await.map_err(ClientError::Http)?;
        let status = resp.status().as_u16();
        match status {
            200 => Ok(PutAck::Stored),
            409 => Ok(PutAck::Stale),
            s => match status_refusal(s) {
                Some(r) => Err(ClientError::Refused(r)),
                None => Err(ClientError::Status(s)),
            },
        }
    }

    /// Fetch and vet a record. Contract statuses map as the origin
    /// would: 404 → no record; 403/413 → refused. A 200 is decoded,
    /// signature-verified, and freshness-checked *here* — an expired
    /// in-flight record answers `Ok(None)`, never a dead record (the
    /// cache may serve past the origin's expiry; the client is the
    /// last gate).
    pub async fn get(
        &self,
        base: &str,
        id: &HashCite,
        now: u64,
    ) -> Result<Option<Announce>, ClientError> {
        let base = normalize_base(base)?;
        let url = format!("{}/v1/kv/{}", base, key_hex(id));
        let rb = self.pin(self.http.get(url));
        let resp = rb.send().await.map_err(ClientError::Http)?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return match status_refusal(status) {
                Some(r) => Err(ClientError::Refused(r)),
                None => Err(ClientError::Status(status)),
            };
        }
        let collected = resp.collect().await.map_err(ClientError::Http)?;
        let bytes = collected.bytes();
        // Size gate before decode: a mirror serving more than a record
        // can ever be is not a record.
        if bytes.len() > crate::contract::MAX_RECORD_BYTES {
            return Err(ClientError::Refused(Refusal::Oversize));
        }
        let a = Announce::decode(bytes).map_err(|_| ClientError::Decode)?;
        // The record's key is its own id — a mirror that moved bytes
        // between paths is tampering.
        if to_hex(&a.crypto_id) != key_hex(id) {
            return Err(ClientError::Refused(Refusal::KeyMismatch));
        }
        if !a.verify() {
            return Err(ClientError::Forged);
        }
        // Freshness, judged on the record itself: signed_at + ttl on
        // the caller's clock. The origin already bounded liveness at
        // CACHE_MAX_TTL in its cache-control; the client's own gate is
        // the record's strict expiry — `expired` is the record's own,
        // stricter judgement.
        if a.expired(now) {
            return Ok(None);
        }
        Ok(Some(a))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_rejects_empty_and_short() {
        assert!(matches!(
            normalize_base(""),
            Err(ClientError::BadBase(_))
        ));
        assert!(matches!(
            normalize_base("http://"),
            Err(ClientError::BadBase(_))
        ));
        assert!(normalize_base("https://a.io").is_ok());
    }

    #[test]
    fn status_refusal_covers_the_table() {
        // one representative per status class; unknown statuses are None
        assert_eq!(status_refusal(403), Some(Refusal::Malformed));
        assert_eq!(status_refusal(413), Some(Refusal::Oversize));
        assert_eq!(status_refusal(409), Some(Refusal::Stale));
        assert_eq!(status_refusal(503), Some(Refusal::Capacity));
        assert_eq!(status_refusal(405), None);
        assert_eq!(status_refusal(200), None);
    }
}
