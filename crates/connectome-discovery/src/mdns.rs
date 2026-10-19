//! mDNS backend (spec §4.1, local link only).
//!
//! The wire carries NO signature (3.4 KiB composite doesn't fit a TXT/SRV
//! world and the handshake validates anyway) — records decoded from mDNS
//! are announce-shaped but *unverified*; the cache ranks them below signed
//! ones (plan Task 2's ranking) and the session handshake pins the peer.
//!
//! Instance name: base32 (RFC 4648, no padding) of the 34-byte crypto-ID
//! wire triple — exactly 55 chars, inside the 63-byte DNS label limit.
//! Both textual forms derive from the same 34 bytes (spec §3.1).

use crate::Source;
use crate::announce::Announce;
use connectome_crypto::hashcite::HashCite;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::net::SocketAddr;
use std::time::Duration;

pub const SERVICE_TYPE: &str = "_connectome._udp.local.";
const TXT_VERSION: &str = "v=1";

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

/// The mDNS backend. `poll` drives the library's event stream into the
/// cache — no background task in the library; the Node (plan 5) owns the
/// loop.
pub struct MdnsDiscovery {
    daemon: ServiceDaemon,
    /// Full service name we published, to stop it on drop of the sender.
    published: Option<String>,
}

impl MdnsDiscovery {
    pub fn new() -> Result<Self, crate::cache::CacheError> {
        let daemon = ServiceDaemon::new().map_err(|_| crate::cache::CacheError::Full)?;
        Ok(Self {
            daemon,
            published: None,
        })
    }

    /// Announce our presence: instance = our crypto-ID, port, TXT carries
    /// the protocol version (cert-hash arrives via dsrv/DHT where a signed
    /// record can carry it; the local link trusts the link itself).
    pub fn register(&mut self, id: &HashCite, port: u16) -> Result<(), crate::cache::CacheError> {
        let name = instance_name(id);
        let full = format!("{name}.{SERVICE_TYPE}");
        let props = [(TXT_VERSION, "")];
        let info = ServiceInfo::new(SERVICE_TYPE, &name, &full, "", port, &props[..])
            .map_err(|_| crate::cache::CacheError::Malformed)?;
        self.daemon
            .register(info)
            .map_err(|_| crate::cache::CacheError::Full)?;
        self.published = Some(full);
        Ok(())
    }

    /// Subscribe to browse events (call once; keep the receiver).
    pub fn browse(&self) -> Result<mdns_sd::Receiver<ServiceEvent>, crate::cache::CacheError> {
        self.daemon
            .browse(SERVICE_TYPE)
            .map_err(|_| crate::cache::CacheError::Full)
    }

    /// Drain one event batch into an announce-shaped record. Returns None
    /// for non-Resolved events or malformed instance names.
    pub fn record_from_event(ev: &ServiceEvent) -> Option<(HashCite, Vec<SocketAddr>)> {
        match ev {
            ServiceEvent::ServiceResolved(info) => {
                let host = info.get_hostname().trim_end_matches(".local.");
                // instance name is the leftmost label of the fullname
                let full = format!("{}.{}", info.get_fullname().split('.').next()?, host);
                let _ = full;
                let instance = info.get_fullname().split('.').next()?;
                let id = decode_instance(instance)?;
                let port = info.get_port();
                let addrs: Vec<SocketAddr> = info
                    .get_addresses()
                    .iter()
                    .map(|ip| SocketAddr::new(ip.to_ip_addr(), port))
                    .collect();
                Some((id, addrs))
            }
            _ => None,
        }
    }

    /// Graceful unregister (best-effort).
    pub fn unregister(&mut self) {
        if let Some(full) = self.published.take() {
            let _ = self.daemon.unregister(&full);
            // give the daemon a beat to say goodbye
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Default for MdnsDiscovery {
    fn default() -> Self {
        Self::new().expect("mdns daemon")
    }
}

impl crate::Discovery for MdnsDiscovery {
    fn publish(&self, _a: &Announce) {
        // mDNS publish is register(); identity comes from the Node's
        // config, not from an announce record — plan 5 wires it.
    }

    fn lookup(&self, id: &HashCite) -> Vec<(Announce, Source)> {
        // The backend itself does not block on multicast in lookup();
        // plan 5's Node loop drains browse() events into the cache.
        // Returning nothing here keeps the trait total.
        let _ = id;
        Vec::new()
    }
}
