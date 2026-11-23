//! Runtime configuration (plan Task 5). Defaults choose the quiet,
//! discoverable node: mDNS on, PX refresh every 5s, DHT on, NAT auto.
//! `dsrv_client` is the one field carrying a composed client — callers
//! who need verified TLS (platform verifier) bring their own; Task 6
//! wires the default composition behind this Option.

use connectome_discovery::policy::SubnetPolicy;
use std::path::PathBuf;
use std::sync::Arc;

/// Where the runtime runs its discovery plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode {
    /// Run the backends in this process.
    Embed,
    /// Ride a running daemon's discovery IPC (client lands Task 11).
    Attach,
    /// Attach when a daemon answers, embed otherwise.
    #[default]
    Auto,
}

/// NAT traversal effort.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum NatMode {
    /// Punch when the dial path asks for it (Task 10).
    #[default]
    Auto,
    /// Never punch; relay-only fallback.
    Off,
}

/// Test/override seams for the NAT driver: production leaves every
/// field at its default (real gateways, well-known ports, the SSDP
/// broadcast); tests inject the probe addresses.
#[derive(Clone, Debug)]
pub struct NatOverrides {
    /// Force the gateway address (skips SSDP discovery when set).
    pub gateway: Option<std::net::IpAddr>,
    /// Requested mapping lifetime override (production default
    /// 3600).
    pub lifetime_secs: u32,
    /// Injected UDP probe address for PCP/NAT-PMP (tests). When set,
    /// both probes ride this address instead of the gateway's
    /// well-known 5351 — the source-IP check still gates every
    /// reply.
    pub probe_addr: Option<std::net::SocketAddr>,
    /// Skip the NAT-PMP arm entirely (dead-arm tests).
    pub natpmp_disabled: bool,
    /// Skip the PCP arm entirely (dead-arm tests).
    pub pcp_disabled: bool,
    /// Injected UDP address for the SSDP M-SEARCH burst (tests).
    pub ssdp_probe: Option<std::net::SocketAddr>,
}

impl Default for NatOverrides {
    fn default() -> Self {
        NatOverrides {
            gateway: None,
            lifetime_secs: 3600,
            probe_addr: None,
            natpmp_disabled: false,
            pcp_disabled: false,
            ssdp_probe: None,
        }
    }
}

/// Which transport the embedded dsrv origin speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsrvTransport {
    /// HTTP/3 over QUIC with a self-signed cert (loopback / direct).
    H3,
    /// Plain HTTP/1.1, one exchange per connection (behind a CDN/TLS
    /// front, or tests).
    Http1,
}

/// Embedded dsrv origin: where it binds and what it speaks.
#[derive(Clone, Debug)]
pub struct DsrvOriginCfg {
    pub bind: std::net::SocketAddr,
    pub transport: DsrvTransport,
}

/// Runtime configuration. `Default` is the quiet, discoverable embed
/// node with no origin, no dsrv URLs, and no cache file.
#[derive(Clone)]
pub struct RuntimeConfig {
    pub mode: Mode,
    /// Link-local mDNS announcements and answers.
    pub mdns: bool,
    /// PX (peer exchange) refresh period, seconds.
    pub px_secs: u64,
    /// Answer PX requests. The daemon sets this false when the relay
    /// role owns `accept_bi` (one block, one owner).
    pub px_responder: bool,
    /// DHT overlay participation. Leaf mode without a bootstrap is
    /// harmless — it cures via PX/mDNS.
    pub dht: bool,
    pub nat: NatMode,
    /// STUN servers (`host:port`) for server-reflexive address
    /// discovery (empty = off; families/ports per RFC 8489 subset).
    pub stun_servers: Vec<String>,
    /// Run an embedded dsrv origin (spec §7).
    pub origin: Option<DsrvOriginCfg>,
    /// Static dsrv origins to publish/lookup against (CDN fronts).
    pub dsrv_urls: Vec<String>,
    /// A composed hclient. `None` → the runtime builds its default
    /// client (Task 6: platform-verifier TLS, system DNS); direct
    /// self-signed deployments hand in their own client here.
    pub dsrv_client: Option<Arc<hclient::Client>>,
    /// Discovery/gossip admission scope. Live law (meshveil consumption
    /// design §3.3): installed on the profile at `build`, every cache
    /// entry point (STORE, PX, dsrv PUT, IPC publish, mDNS) consults
    /// it. `None` → open admission.
    pub policy: Option<Arc<dyn SubnetPolicy>>,
    /// Persist the discovery cache here on stop; load on build.
    pub cache_path: Option<PathBuf>,
    /// Own-record TTL for the publisher (Task 6).
    pub ttl_secs: u32,
    /// Role bits the publisher signs into the own record. Roles
    /// belong to the profile owner — the daemon sets `client() |
    /// relay()` when it runs the relay role (Task 12); everything
    /// else stays `client()`.
    pub roles: connectome_discovery::roles::Roles,
    /// Realms this node claims in every self-announce (plan 9, spec §2).
    /// Empty = no claims. Claims ride the signature; the DHT overlay
    /// additionally STOREs the own announce under each claimed realm.
    pub realms: Vec<connectome_crypto::hashcite::HashCite>,
}

impl RuntimeConfig {
    /// The brief's defaults spelled out (struct-literal `Default`
    /// cannot express non-zero numbers).
    pub fn with_defaults() -> Self {
        RuntimeConfig {
            mode: Mode::default(),
            mdns: true,
            px_secs: 5,
            px_responder: true,
            dht: true,
            nat: NatMode::default(),
            stun_servers: Vec::new(),
            origin: None,
            dsrv_urls: Vec::new(),
            dsrv_client: None,
            policy: None,
            cache_path: None,
            ttl_secs: 3600,
            roles: connectome_discovery::roles::Roles::client(),
            realms: Vec::new(),
        }
    }
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        RuntimeConfig::with_defaults()
    }
}
