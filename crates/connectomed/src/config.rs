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
}

pub fn parse(text: &str) -> Result<Config, toml::de::Error> {
    toml::from_str(text)
}

pub fn to_string(cfg: &Config) -> Result<String, toml::ser::Error> {
    toml::to_string_pretty(cfg)
}
