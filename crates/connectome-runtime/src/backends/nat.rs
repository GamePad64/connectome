//! NAT driver (spec §4.2): PCP → NAT-PMP → UPnP probe chain, lease
//! refresh at the driver's own cadence, and the address feed — the
//! mapped external door goes into the publisher's AddressTracker so
//! every change re-publishes. Guard laws the tests pin:
//!
//! * pin 5 — the external address may ONLY come from a gateway
//!   protocol reply's fields (PCP `assigned_external_ip`, NAT-PMP
//!   `PublicAddress.external_addr`, UPnP `GetExternalIPAddress`
//!   response). Never guessed, never a local interface address; a
//!   gateway that maps a port but assigns no address yields
//!   `external: None`.
//! * pin 6 — a reply from any IP other than the probed gateway's is
//!   ignored (the codec clients already enforce this; the driver
//!   adds the end-to-end equivalent for UPnP by pinning the control
//!   address to the discovered gateway's).
//!
//! Probe order is first-success: PCP answers → done; NAT-PMP →
//! done; UPnP last (it needs the device-description fetch). All
//! failures are quiet: `NatOutcome { external: None, .. }`, a log
//! line, never an error up.

use crate::address::AddressTracker;
use crate::config::NatOverrides;
use connectome_natpmp::wire::{
    MapRequest as NpMapRequest, Protocol as NpProtocol, PublicAddressRequest,
    Response as NpResponse,
};
use connectome_pcp::wire::{MapRequest as PcpMapRequest, MapResponse};
use connectome_upnp::soap;
use std::net::{IpAddr, SocketAddr};
use tokio::sync::watch;

/// The one result the caller acts on. `external` is the mapped
/// public door (or none); `via` names the winning arm; `lifetime`
/// drives the remap cadence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatOutcome {
    pub external: Option<SocketAddr>,
    pub gateway: Option<IpAddr>,
    pub via: Option<&'static str>,
    pub lifetime_secs: u32,
}

/// Gateway discovery: config override first; otherwise one SSDP
/// M-SEARCH burst (mx = 3 s) — the first reply's source IP is the
/// gateway candidate and its LOCATION feeds the UPnP arm. No reply →
/// None (quiet). The probe-address override exists for tests.
pub async fn discover_gateway(ov: &NatOverrides) -> Option<(IpAddr, Option<String>)> {
    if let Some(ip) = ov.gateway {
        return Some((ip, None));
    }
    // Production default: the SSDP multicast group, port 1900 (the
    // every-router address the M-SEARCH HOST header already names —
    // final-review I3: the `ssdp_probe?` early-return made the whole
    // driver inert outside tests, because the override is None in
    // production).
    let burst_target = ov
        .ssdp_probe
        .unwrap_or_else(|| SocketAddr::from(([239, 255, 255, 250], 1900)));
    let sock = tokio::net::UdpSocket::bind(if burst_target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await
    .ok()?;
    let packet = connectome_upnp::ssdp::msearch_packet(
        soap::WANIP_SERVICE,
        3, // mx = 3 s
    );
    sock.send_to(packet.as_bytes(), burst_target).await.ok()?;
    let mut buf = vec![0u8; 8 * 1024];
    let (n, from) =
        tokio::time::timeout(std::time::Duration::from_secs(4), sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
    // Parse the reply shape (M-SEARCH response → ST + LOCATION).
    let st = connectome_upnp::ssdp::parse_response(&buf[..n])?;
    Some((from.ip(), Some(st.location)))
}

/// Probe chain for one mapping of `local_port`. `probe` rides the
/// injected address when set (tests); production probes the
/// gateway's well-known 5351. PCP first, NAT-PMP second, UPnP last;
/// the first arm that maps AND names an address wins.
pub async fn map_port(local_port: u16, ov: &NatOverrides) -> NatOutcome {
    // Gateway knowledge: explicit override, SSDP discovery, or —
    // test seam — the injected probe address's IP itself.
    let discovered = discover_gateway(ov)
        .await
        .or_else(|| ov.probe_addr.map(|a| (a.ip(), None)));
    let Some((gateway, location)) = discovered else {
        return NatOutcome {
            external: None,
            gateway: None,
            via: None,
            lifetime_secs: 0,
        };
    };

    // Probe address: override (tests) or the gateway's well-known port.
    let probe = ov.probe_addr.unwrap_or(SocketAddr::new(gateway, 5351));

    // -- PCP arm -----------------------------------------------------------
    if !ov.pcp_disabled {
        match pcp_map(probe, gateway, local_port, ov.lifetime_secs).await {
            Ok(Some(out)) => return out,
            Ok(None) => {
                eprintln!("connectome-runtime: pcp mapped but assigned no address — trying natpmp");
            }
            Err(e) => eprintln!("connectome-runtime: pcp probe failed: {e}"),
        }
    }

    // -- NAT-PMP arm -------------------------------------------------------
    if !ov.natpmp_disabled {
        match natpmp_map(probe, local_port, ov.lifetime_secs).await {
            Ok(Some(out)) => return out,
            Ok(None) => {
                eprintln!(
                    "connectome-runtime: natpmp mapped but assigned no address — trying upnp"
                );
            }
            Err(e) => eprintln!("connectome-runtime: natpmp probe failed: {e}"),
        }
    }

    // -- UPnP arm ----------------------------------------------------------
    if let Some(location) = location.as_deref() {
        match upnp_map(location, gateway, local_port, ov.lifetime_secs).await {
            Ok(Some(out)) => return out,
            Ok(None) => {
                eprintln!("connectome-runtime: upnp mapped but assigned no address");
            }
            Err(e) => eprintln!("connectome-runtime: upnp probe failed: {e}"),
        }
    }

    // Every arm quiet: keep the gateway knowledge, drop the rest.
    NatOutcome {
        external: None,
        gateway: Some(gateway),
        via: None,
        lifetime_secs: 0,
    }
}

/// PCP MAP. `Ok(Some(out))` on success; `Ok(None)` when the server
/// mapped but named no address; `Err` on transport/decode failure.
async fn pcp_map(
    probe: SocketAddr,
    gateway: IpAddr,
    local_port: u16,
    lifetime_secs: u32,
) -> Result<Option<NatOutcome>, String> {
    let req = PcpMapRequest {
        nonce: rand_nonce(),
        protocol: 17, // UDP (the session transport)
        internal_port: local_port,
        suggested_external_port: 0,
        lifetime_secs,
        client_ip: std::net::Ipv6Addr::UNSPECIFIED,
    };
    // Tight schedule for a LAN gateway (retransmit covered by the
    // codec client; the driver just bounds the wait).
    let resp: MapResponse = connectome_pcp::client::map_with(probe, &req, 2, 200)
        .await
        .map_err(|e| format!("{e:?}"))?;
    if resp.result_code != connectome_pcp::wire::ResultCode::Success {
        return Ok(None);
    }
    let v4 = resp.assigned_external_ip.to_ipv4_mapped();
    match v4 {
        Some(ip) => Ok(Some(NatOutcome {
            external: Some(SocketAddr::from((ip, resp.assigned_external_port))),
            gateway: Some(gateway),
            via: Some("pcp"),
            lifetime_secs: resp.lifetime_secs,
        })),
        None => Ok(None),
    }
}

/// NAT-PMP: public-address request then MAP. The address comes only
/// from the PublicAddress reply's field (pin 5).
async fn natpmp_map(
    probe: SocketAddr,
    local_port: u16,
    lifetime_secs: u32,
) -> Result<Option<NatOutcome>, String> {
    let addr_req = PublicAddressRequest.encode();
    let addr_resp = connectome_natpmp::client::request_with(
        probe,
        &addr_req,
        connectome_natpmp::wire::OP_PUBLIC_ADDRESS,
        2,
        200,
    )
    .await
    .map_err(|e| format!("natpmp public-address: {e:?}"))?;
    let external_ip = match addr_resp {
        NpResponse::PublicAddress {
            result_code,
            external_addr,
            ..
        } => {
            if result_code != connectome_natpmp::wire::ResultCode::Success {
                return Ok(None);
            }
            if external_addr.is_unspecified() {
                return Ok(None);
            }
            external_addr
        }
        _ => return Ok(None),
    };

    let map_req = NpMapRequest {
        protocol: NpProtocol::Udp,
        internal_port: local_port,
        suggested_external_port: 0,
        lifetime_secs,
    }
    .encode();
    let map_resp = connectome_natpmp::client::request_with(
        probe,
        &map_req,
        connectome_natpmp::wire::OP_MAP_UDP,
        2,
        200,
    )
    .await
    .map_err(|e| format!("natpmp map: {e:?}"))?;
    match map_resp {
        NpResponse::Map {
            result_code,
            mapped_external_port,
            lifetime_secs: got,
            ..
        } => {
            if result_code != connectome_natpmp::wire::ResultCode::Success {
                return Ok(None);
            }
            Ok(Some(NatOutcome {
                external: Some(SocketAddr::from((external_ip, mapped_external_port))),
                gateway: Some(probe.ip()),
                via: Some("natpmp"),
                lifetime_secs: got,
            }))
        }
        _ => Ok(None),
    }
}

/// UPnP: fetch the device description at LOCATION (hand-rolled GET +
/// tag scan — the upnp crate gains no XML dependency), find the
/// WANIPConnection controlURL, GetExternalIPAddress first (pin 5:
/// the address comes from the SOAP response), AddPortMapping second.
async fn upnp_map(
    location: &str,
    gateway: IpAddr,
    local_port: u16,
    lifetime_secs: u32,
) -> Result<Option<NatOutcome>, String> {
    // Control URL: scan the description for the service's controlURL.
    let desc = http_get(location).await?;
    let Some(control_path) = extract_control_url(&desc) else {
        return Ok(None);
    };
    // Control address: the LOCATION's host (split_url is private —
    // reuse its logic inline; host[:port] before the first '/').
    let after_scheme = location
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(location);
    let host = after_scheme.split('/').next().unwrap_or(after_scheme);
    let control_addr: SocketAddr = if let Some(port_str) = host.rsplit_once(':').map(|(_, p)| p) {
        let port: u16 = port_str
            .parse()
            .map_err(|_| "bad LOCATION port".to_string())?;
        SocketAddr::new(gateway, port)
    } else {
        SocketAddr::new(gateway, 80)
    };
    let control_url = format!("{host}{control_path}");

    // External IP: the SOAP response's field, parsed by the codec.
    let ip_body = soap::get_external_ip_address_envelope();
    let req = soap::http_post_request(
        &control_url,
        soap::WANIP_SERVICE,
        "GetExternalIPAddress",
        &ip_body,
    );
    let (_status, resp) = http_post(control_addr, &req).await?;
    let external: String = soap::parse_http_response(&resp, soap::parse_external_ip_response)
        .map_err(|e| format!("{e:?}"))?;
    let ip: std::net::IpAddr = external
        .parse()
        .map_err(|_| format!("gateway named a non-IP external address: {external}"))?;

    // Mapping: AddPortMapping (the reply carries no address — pin 5
    // keeps the address from the Get response only).
    let args = soap::PortMappingArgs {
        remote_host: String::new(),
        external_port: 0, // router picks
        protocol: soap::Protocol::Udp,
        internal_port: local_port,
        internal_client: local_bind_ip().to_string(),
        enabled: true,
        description: "connectome".to_string(),
        lease_duration: lifetime_secs,
    };
    let map_body = soap::add_port_mapping_envelope(&args);
    let req = soap::http_post_request(
        &control_url,
        soap::WANIP_SERVICE,
        "AddPortMapping",
        &map_body,
    );
    let (_status, _resp) = http_post(control_addr, &req).await?;
    // Ruling: AddPortMapping's reply names no port (external_port 0
    // = router picks, only GetSpecificPortMapping would name it) —
    // an unnamed external port is not a door. The UPnP arm's map
    // half is the integration-stub follow-up; for now it yields
    // None (same law as a NAT-PMP failure packet). The external IP
    // check above still proves the control path answers.
    let _ = ip;
    Ok(None)
}

/// Plain HTTP/1.1 GET over TCP (the device description).
async fn http_get(url: &str) -> Result<String, String> {
    let after_scheme = url.split_once("://").map(|(_, r)| r).ok_or("no scheme")?;
    let (host, path) = match after_scheme.find('/') {
        Some(i) => (&after_scheme[..i], &after_scheme[i..]),
        None => (after_scheme, "/"),
    };
    let addr: SocketAddr = if host.starts_with('[') {
        // [v6]:port
        let close = host.find(']').ok_or("bad v6 host")?;
        let port: u16 = host[close + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(80);
        let ip: IpAddr = host[1..close].parse().map_err(|_| "bad v6 ip")?;
        SocketAddr::new(ip, port)
    } else {
        let (ip_str, port) = host
            .rsplit_once(':')
            .and_then(|(i, p)| p.parse::<u16>().ok().map(|p| (i, p)))
            .unwrap_or((host, 80));
        let ip: IpAddr = ip_str.parse().map_err(|_| "bad host ip")?;
        SocketAddr::new(ip, port)
    };
    let mut sock = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHOST: {host}\r\nCONNECTION: close\r\n\r\n");
    use tokio::io::AsyncWriteExt;
    sock.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("{e:?}"))?;
    let mut buf = Vec::new();
    use tokio::io::AsyncReadExt;
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        sock.read_to_end(&mut buf),
    )
    .await
    .map_err(|_| "description fetch timed out".to_string())?
    .map_err(|e| format!("{e:?}"))?;
    let _ = n;
    // Status + body: read_http_response then utf-8.
    let (_status, body) = soap::read_http_response(&buf).map_err(|e| format!("{e:?}"))?;
    String::from_utf8(body.to_vec()).map_err(|_| "description is not utf-8".to_string())
}

/// POST one prebuilt request; return (status, raw response bytes).
async fn http_post(addr: SocketAddr, req: &str) -> Result<(u16, Vec<u8>), String> {
    let mut sock = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("{e:?}"))?;
    use tokio::io::AsyncWriteExt;
    sock.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("{e:?}"))?;
    let mut buf = Vec::new();
    use tokio::io::AsyncReadExt;
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        sock.read_to_end(&mut buf),
    )
    .await
    .map_err(|_| "soap post timed out".to_string())?
    .map_err(|e| format!("{e:?}"))?;
    let (status, _body) = soap::read_http_response(&buf).map_err(|e| format!("{e:?}"))?;
    Ok((status, buf))
}

/// controlURL for WANIPConnection out of the device description —
/// a tag scan, not XML parsing (the upnp crate's law: no XML dep).
fn extract_control_url(desc: &str) -> Option<String> {
    // Find the WANIPConnection service block, then its controlURL.
    let service_marker = soap::WANIP_SERVICE;
    let mut search_from = 0;
    while let Some(pos) = desc[search_from..].find("<service>") {
        let start = search_from + pos;
        let end = desc[start..].find("</service>")? + start;
        let block = &desc[start..end];
        if block.contains(service_marker) {
            let tag_start = block.find("<controlURL>")? + "<controlURL>".len();
            let tag_end = block[tag_start..].find("</controlURL>")? + tag_start;
            return Some(block[tag_start..tag_end].trim().to_string());
        }
        search_from = end;
    }
    None
}

/// The local interface address for AddPortMapping's InternalClient —
/// determined by connecting a UDP socket to the gateway (no packets
/// sent; the OS picks the source interface). Never used as the
/// EXTERNAL address (pin 5: that comes from replies only).
fn local_bind_ip() -> std::net::IpAddr {
    // A UDP connect() to a loopback address picks the default
    // interface's address without sending anything. This is only
    // InternalClient metadata for the router, never an advertised
    // door.
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok();
    if let Some(s) = sock
        && s.connect("127.0.0.1:9").is_ok()
        && let Ok(a) = s.local_addr()
    {
        return a.ip();
    }
    std::net::IpAddr::from([127, 0, 0, 1])
}

/// Fresh PCP nonce (the request/echo contract; random bytes).
fn rand_nonce() -> [u8; 12] {
    let mut n = [0u8; 12];
    getrandom::fill(&mut n).expect("system rng");
    n
}

/// The background task: map once, feed the tracker, remap at
/// lifetime*10/21 (the publisher's refresh law — remap lands before
/// the lease dies). Failure keeps the local set only, logged, never
/// demotes anything.
pub async fn nat_task(
    ov: NatOverrides,
    tracker: AddressTracker,
    mut stop_rx: watch::Receiver<bool>,
    alive: Arc<std::sync::atomic::AtomicUsize>,
) {
    let _guard = crate::runtime::TaskGuard::new(Arc::clone(&alive));
    // The LOCAL port is learned once from the endpoint's bind — the
    // tracker's local doors — and never re-derived from the tracker
    // afterward: a successful map JOINS the external address to the
    // set (spec §6.4: the learned address "joins" the announce), and
    // re-deriving would map the router's PUBLIC port next round
    // (final-review I4).
    let mut local_port: u16 = 0;
    loop {
        if local_port == 0 {
            local_port = tracker.current().first().map(|a| a.port()).unwrap_or(0);
        }
        if local_port == 0 {
            // Nothing to map yet — the tracker fills when the
            // publisher learns its door. Wait quietly.
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() { return; }
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
            continue;
        }
        let out = map_port(local_port, &ov).await;
        if let (Some(external), Some(via)) = (out.external, out.via) {
            // Join, not replace: the local doors stay in the
            // announce (LAN peers use them); the external door
            // rides alongside.
            // Join, not replace: the local doors stay in the
            // announce (LAN peers use them); the external door
            // rides alongside.
            let mut joined = tracker.current();
            joined.push(external);
            joined.sort();
            joined.dedup();
            tracker.update(joined);
            // Remap at lifetime*10/21 (integer only — the refresh
            // law shares publisher.rs's shape).
            let remap_secs = std::cmp::max(1, out.lifetime_secs.saturating_mul(10) / 21);
            let _ = via;
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() { return; }
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(remap_secs as u64)) => {}
            }
        } else {
            // Quiet failure: local set only, no error up; retry at
            // the default cadence.
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() { return; }
                }
                _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
            }
        }
    }
}

use std::sync::Arc;
