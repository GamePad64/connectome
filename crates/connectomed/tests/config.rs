//! Task 12: `[discovery]` config — defaults, full roundtrip, and
//! named refusals (malformed config is a start-time refusal, spec
//! §10 — never a silent fallback).

use connectomed::config::{DiscoveryToml, parse};

#[test]
fn discovery_defaults() {
    // An empty [discovery] table parses to the quiet discoverable
    // defaults: mDNS on, PX 5s, DHT on, NAT auto, no origin, no URLs.
    let cfg = parse("[discovery]\n").expect("parse");
    assert!(cfg.discovery.mdns.is_none());
    let rt = cfg
        .discovery
        .into_runtime_cfg(true, false)
        .unwrap_or_else(|e| panic!("defaults build: {e}"));
    assert!(rt.mdns, "mdns defaults on");
    assert_eq!(rt.px_secs, 5, "px defaults 5s");
    assert!(rt.dht, "dht defaults on");
    assert_eq!(rt.nat, connectome_runtime::config::NatMode::Auto);
    assert!(rt.origin.is_none(), "no origin by default");
    assert!(rt.dsrv_urls.is_empty(), "no dsrv urls by default");
}

#[test]
fn discovery_full_roundtrip() {
    let cfg = parse(
        r#"
[discovery]
mdns = false
px_secs = 11
dht = false
nat = "off"
dsrv_urls = ["https://example.com/x"]

[discovery.origin]
bind = "127.0.0.1:8443"
transport = "http1"
"#,
    )
    .expect("parse");
    let rt = cfg
        .discovery
        .into_runtime_cfg(true, false)
        .unwrap_or_else(|e| panic!("builds: {e}"));
    assert!(!rt.mdns);
    assert_eq!(rt.px_secs, 11);
    assert!(!rt.dht);
    assert_eq!(rt.nat, connectome_runtime::config::NatMode::Off);
    assert_eq!(rt.dsrv_urls, vec!["https://example.com/x".to_string()]);
    let origin = rt.origin.expect("origin set");
    assert_eq!(
        origin.bind,
        std::net::SocketAddr::from(([127, 0, 0, 1], 8443))
    );
    assert_eq!(
        origin.transport,
        connectome_runtime::config::DsrvTransport::Http1
    );
}

#[test]
fn discovery_malformed_refused_by_name() {
    // nat "turbo" → Err naming nat.
    let toml: DiscoveryToml = toml::from_str(r#"nat = "turbo""#).expect("toml ok (string)");
    let err = toml
        .into_runtime_cfg(true, false)
        .err()
        .expect("nat refused");
    assert!(err.contains("nat"), "names the field: {err}");

    // transport "h2" → Err naming transport.
    let toml: DiscoveryToml =
        toml::from_str(r#"[discovery.origin]\nbind = "127.0.0.1:1"\ntransport = "h2""#)
            .or_else(|_| toml::from_str(r#"origin = { bind = "127.0.0.1:1", transport = "h2" }"#))
            .expect("toml ok");
    let err = toml
        .into_runtime_cfg(true, false)
        .err()
        .expect("transport refused");
    assert!(err.contains("transport"), "names the field: {err}");

    // Unparseable bind → Err naming bind.
    let toml: DiscoveryToml =
        toml::from_str(r#"origin = { bind = "not-an-addr", transport = "h3" }"#).expect("toml ok");
    let err = toml
        .into_runtime_cfg(true, false)
        .err()
        .expect("bind refused");
    assert!(err.contains("bind"), "names the field: {err}");

    // Bad dsrv URL → Err naming the entry.
    let toml: DiscoveryToml = toml::from_str(r#"dsrv_urls = ["not-a-url"]"#).expect("toml ok");
    let err = toml
        .into_runtime_cfg(true, false)
        .err()
        .expect("url refused");
    assert!(
        err.contains("dsrv_urls") && err.contains("not-a-url"),
        "names field and entry: {err}"
    );
}

#[test]
fn relay_flips_px_responder_off() {
    // Final-review I2: the relay role owns accept_bi for PX — a
    // relay-configured daemon must NOT also run the demuxer's PX
    // responder (one block, one owner). Non-relay keeps it on.
    let cfg = parse("[discovery]\n").expect("parse");
    let rt = cfg
        .discovery
        .into_runtime_cfg(true, false)
        .unwrap_or_else(|e| panic!("non-relay builds: {e}"));
    assert!(rt.px_responder, "non-relay answers PX");

    let cfg = parse("[discovery]\n").expect("parse");
    let rt = cfg
        .discovery
        .into_runtime_cfg(true, true)
        .unwrap_or_else(|e| panic!("relay builds: {e}"));
    assert!(!rt.px_responder, "relay leaves PX to the relay role");
}
