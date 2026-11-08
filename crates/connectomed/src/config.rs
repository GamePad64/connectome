//! Daemon config (spec §6.2): TOML at ~/.config/connectome/config.toml.
//! Secrets live ONLY in seed files — the config names profiles.

use std::collections::HashMap;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Config {
    /// profile name → policy tier ("open" | "static").
    #[serde(default)]
    pub profiles: HashMap<String, String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    /// When true, the default profile runs the relay-role accept/bridge loop
    /// (spec §8, plan 7 Task 3). Default off so plain clients stay quiet.
    #[serde(default)]
    pub relay: bool,
    /// Discovery plane (plan: discovery runtime). Defaults build the
    /// quiet discoverable node; malformed values are named refusals
    /// at start (spec §10).
    #[serde(default)]
    pub discovery: DiscoveryToml,
}

/// The `[discovery]` table. Every field optional; absence means the
/// runtime default. `into_runtime_cfg` folds it into a RuntimeConfig,
/// refusing bad values by name.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct DiscoveryToml {
    #[serde(default)]
    pub mdns: Option<bool>,
    #[serde(default)]
    pub px_secs: Option<u64>,
    #[serde(default)]
    pub dht: Option<bool>,
    /// "auto" | "off" (default "auto").
    #[serde(default)]
    pub nat: Option<String>,
    /// Embedded dsrv origin: { bind = "ip:port", transport = "h3" | "http1" }.
    #[serde(default)]
    pub origin: Option<OriginToml>,
    #[serde(default)]
    pub dsrv_urls: Option<Vec<String>>,
}

/// The `[discovery.origin]` table.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OriginToml {
    pub bind: String,
    /// "h3" | "http1".
    pub transport: String,
}

impl DiscoveryToml {
    /// Fold into a RuntimeConfig. `first_profile` carries the host
    /// singletons (mDNS registration, the origin) — later profiles
    /// never do (spec §2: one mdns/origin per host). `is_relay`
    /// flips `px_responder` off: the relay role owns `accept_bi` for
    /// PX (one block, one owner — final-review I2).
    pub fn into_runtime_cfg(
        &self,
        first_profile: bool,
        is_relay: bool,
    ) -> Result<connectome_runtime::config::RuntimeConfig, String> {
        let nat = match self.nat.as_deref() {
            None | Some("auto") => connectome_runtime::config::NatMode::Auto,
            Some("off") => connectome_runtime::config::NatMode::Off,
            Some(other) => {
                return Err(format!(
                    "discovery.nat: unknown value {other:?} (want \"auto\" or \"off\")"
                ));
            }
        };
        let origin = match &self.origin {
            None => None,
            Some(o) => {
                let bind: std::net::SocketAddr = o.bind.parse().map_err(|e| {
                    format!("discovery.origin.bind: cannot parse {:?}: {e}", o.bind)
                })?;
                let transport = match o.transport.as_str() {
                    "h3" => connectome_runtime::config::DsrvTransport::H3,
                    "http1" => connectome_runtime::config::DsrvTransport::Http1,
                    other => {
                        return Err(format!(
                            "discovery.origin.transport: unknown value {other:?} (want \"h3\" or \"http1\")"
                        ));
                    }
                };
                Some(connectome_runtime::config::DsrvOriginCfg { bind, transport })
            }
        };
        let dsrv_urls = match &self.dsrv_urls {
            None => Vec::new(),
            Some(urls) => {
                for u in urls {
                    if connectome_dsrv::client::normalize_base(u).is_err() {
                        return Err(format!(
                            "discovery.dsrv_urls: entry {u:?} does not normalize"
                        ));
                    }
                }
                urls.clone()
            }
        };
        Ok(connectome_runtime::config::RuntimeConfig {
            mdns: self.mdns.unwrap_or(true) && first_profile,
            px_secs: self.px_secs.unwrap_or(5),
            // The relay role owns accept_bi for PX (one block, one
            // owner) — the demuxer must not race it. `is_relay`
            // carries `cfg.relay` (build_discovery knows it).
            px_responder: !is_relay,
            dht: self.dht.unwrap_or(true),
            nat,
            origin: if first_profile { origin } else { None },
            dsrv_urls,
            ..connectome_runtime::config::RuntimeConfig::with_defaults()
        })
    }
}

pub fn parse(text: &str) -> Result<Config, toml::de::Error> {
    toml::from_str(text)
}

pub fn to_string(cfg: &Config) -> Result<String, toml::ser::Error> {
    toml::to_string_pretty(cfg)
}

/// Per-OS config dir (plan 6): CONNECTOME_DIR override; windows = APPDATA;
/// unix = HOME/.config. Android/IOS callers pass the app dir explicitly.
pub fn config_dir() -> std::path::PathBuf {
    config_dir_with(&|key| std::env::var_os(key))
}

/// Testable core (env-map injected).
pub fn config_dir_with(env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> std::path::PathBuf {
    if let Some(d) = env("CONNECTOME_DIR") {
        return d.into();
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = env("APPDATA") {
            let mut p = std::path::PathBuf::from(appdata);
            p.push("connectome");
            return p;
        }
    }
    let home = env("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_default();
    home.join(".config/connectome")
}
