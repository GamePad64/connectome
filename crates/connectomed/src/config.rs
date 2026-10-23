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
