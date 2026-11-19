//! mDNS backend (spec §4.1, local link only).
//!
//! The wire carries NO signature (3.4 KiB composite doesn't fit a TXT/SRV
//! world and the handshake validates anyway) — records decoded from mDNS
//! are announce-shaped but *unverified*; the cache ranks them below signed
//! ones and the session handshake pins the peer.
//!
//! Instance name: base32 (RFC 4648, no padding) of the 34-byte crypto-ID
//! wire triple — exactly 55 chars, inside the 63-byte DNS label limit.
//! TXT: `v=1` and optional `ch=` base32 of the cert-hash cite (spec §4.1).

use crate::Source;
use crate::announce::{self, Announce};
use crate::roles::Roles;
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::{ED_PK, MLDSA_PK};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::net::SocketAddr;
use std::time::Duration;

pub const SERVICE_TYPE: &str = "_connectome._udp.local.";
const TXT_VERSION_KEY: &str = "v";
const TXT_VERSION_VAL: &str = "1";
const TXT_CERT_HASH_KEY: &str = "ch";

/// Default TTL for local-plane records (seconds). Short: the link is live.
pub const MDNS_TTL_SECS: u32 = 120;

/// base32(no-pad) of the 34-byte wire triple — the mDNS instance name.
pub fn instance_name(id: &HashCite) -> String {
    let mut triple = [0u8; 66];
    let n = id.encode(&mut triple).expect("cite fits");
    data_encoding::BASE32_NOPAD.encode(&triple[..n])
}

/// Inverse of [`instance_name`]; rejects wrong lengths.
pub fn decode_instance(name: &str) -> Option<HashCite> {
    if name.len() != 55 {
        return None;
    }
    let bytes = data_encoding::BASE32_NOPAD.decode(name.as_bytes()).ok()?;
    HashCite::decode(bytes.as_slice()).map(|(c, _)| c).ok()
}

/// TXT value for cert-hash: base32(no-pad) of the cite wire bytes.
pub fn encode_cert_hash_txt(ch: &HashCite) -> String {
    let mut triple = [0u8; 66];
    let n = ch.encode(&mut triple).expect("cite fits");
    data_encoding::BASE32_NOPAD.encode(&triple[..n])
}

/// Inverse of [`encode_cert_hash_txt`].
pub fn decode_cert_hash_txt(s: &str) -> Option<HashCite> {
    let bytes = data_encoding::BASE32_NOPAD.decode(s.as_bytes()).ok()?;
    HashCite::decode(bytes.as_slice()).map(|(c, _)| c).ok()
}

/// Build the local-plane announce shape (unsigned, placeholder pubkey).
/// `cert_hash` missing → zero SHA-256 cite. Cache accepts this only as
/// `Source::Mdns` (Option A).
pub fn local_announce(
    id: &HashCite,
    addresses: Vec<SocketAddr>,
    cert_hash: Option<&HashCite>,
    now: u64,
) -> Announce {
    let cert_hash = cert_hash
        .cloned()
        .unwrap_or_else(|| HashCite::new_sha256(&[0u8; 32]));
    Announce {
        crypto_id: id.clone(),
        cert_hash,
        addresses,
        relays: vec![],
        roles: Roles::client(),
        signed_at: now,
        ttl_secs: MDNS_TTL_SECS,
        // Unsigned record: no claims (spec Review Focus 1 — an unsigned
        // claim is unfalsifiable).
        realms: vec![],
        sig: announce::empty_sig(),
        // Placeholder: mDNS does not carry the composite pubkey. The
        // handshake pin is the real authentication step. Family 0
        // (PqV1) with zeroed key bytes — the cache's binding check
        // refuses claims on unsigned records anyway (Review Focus 1).
        pubkey_family: 0,
        pubkey_bytes: vec![0u8; ED_PK + MLDSA_PK],
    }
}

/// The mDNS backend. `poll` drives the library's event stream into the
/// cache — no background task in the library; the Node owns the loop.
pub struct MdnsDiscovery {
    daemon: ServiceDaemon,
    /// Full service name we published, to stop it on drop of the sender.
    published: Option<String>,
    /// The exact `ServiceInfo` handed to the daemon at register time —
    /// the observable half of the registration contract (tests read
    /// it; the daemon holds its own copy).
    registered: Option<ServiceInfo>,
}

impl MdnsDiscovery {
    pub fn new() -> Result<Self, crate::cache::CacheError> {
        let daemon = ServiceDaemon::new().map_err(|_| crate::cache::CacheError::Full)?;
        Ok(Self {
            daemon,
            published: None,
            registered: None,
        })
    }

    /// Announce our presence: instance = our crypto-ID, port, TXT carries
    /// protocol version and optional cert-hash cite. Addr-auto is ON:
    /// the spec's "IP comes from the source address" only works when the
    /// A-records exist — a registration without addresses yields Resolved
    /// events whose announces name no door (nothing to dial, merge_doors
    /// starves). With addr-auto the daemon fills host interface
    /// addresses at register time and tracks changes live.
    pub fn register(
        &mut self,
        id: &HashCite,
        port: u16,
        cert_hash: Option<&HashCite>,
    ) -> Result<(), crate::cache::CacheError> {
        let name = instance_name(id);
        let full = format!("{name}.{SERVICE_TYPE}");
        let ch_owned = cert_hash.map(encode_cert_hash_txt);
        let props: Vec<(&str, &str)> = match ch_owned.as_deref() {
            Some(ch) => vec![(TXT_VERSION_KEY, TXT_VERSION_VAL), (TXT_CERT_HASH_KEY, ch)],
            None => vec![(TXT_VERSION_KEY, TXT_VERSION_VAL)],
        };
        let info = ServiceInfo::new(SERVICE_TYPE, &name, &full, "", port, &props[..])
            .map_err(|_| crate::cache::CacheError::Malformed)?
            .enable_addr_auto();
        self.daemon
            .register(info.clone())
            .map_err(|_| crate::cache::CacheError::Full)?;
        self.published = Some(full);
        self.registered = Some(info);
        Ok(())
    }

    /// The `ServiceInfo` this backend registered (None before the first
    /// successful `register`). Tests read the registration contract off
    /// it — addr-auto, port, TXT — without touching multicast.
    pub fn registered_service_info(&self) -> Option<&ServiceInfo> {
        self.registered.as_ref()
    }

    /// Subscribe to browse events (call once; keep the receiver).
    pub fn browse(&self) -> Result<mdns_sd::Receiver<ServiceEvent>, crate::cache::CacheError> {
        self.daemon
            .browse(SERVICE_TYPE)
            .map_err(|_| crate::cache::CacheError::Full)
    }

    /// Drain one Resolved event into a local-plane announce. None for
    /// non-Resolved events or malformed instance names.
    pub fn record_from_event(ev: &ServiceEvent) -> Option<Announce> {
        match ev {
            ServiceEvent::ServiceResolved(info) => {
                let instance = info.get_fullname().split('.').next()?;
                let id = decode_instance(instance)?;
                let port = info.get_port();
                let addrs: Vec<SocketAddr> = info
                    .get_addresses()
                    .iter()
                    .map(|ip| SocketAddr::new(ip.to_ip_addr(), port))
                    .collect();
                let cert_hash = info
                    .get_properties()
                    .get(TXT_CERT_HASH_KEY)
                    .and_then(|p| decode_cert_hash_txt(p.val_str()));
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                Some(local_announce(&id, addrs, cert_hash.as_ref(), now))
            }
            _ => None,
        }
    }

    /// Graceful unregister (best-effort).
    pub fn unregister(&mut self) {
        if let Some(full) = self.published.take() {
            let _ = self.daemon.unregister(&full);
            std::thread::sleep(Duration::from_millis(10));
        }
        self.registered = None;
    }
}

impl Default for MdnsDiscovery {
    fn default() -> Self {
        Self::new().expect("mdns daemon")
    }
}

impl crate::Discovery for MdnsDiscovery {
    fn publish(&self, _a: &Announce) {
        // mDNS publish is register(); identity comes from the Node.
    }

    fn lookup(&self, id: &HashCite) -> Vec<(Announce, Source)> {
        // Backend does not block on multicast in lookup(); the Node loop
        // drains browse() into the cache. Returning nothing keeps the
        // trait total.
        let _ = id;
        Vec::new()
    }
}
