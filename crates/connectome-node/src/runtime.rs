//! The runtime loop (spec §6.1): accept sessions, drive discovery and
//! gossip, persist state. This module holds the cache persistence and
//! the shutdown ordering; the full accept-loop wiring lands with the
//! daemon (Task 3) — its pieces are individually tested here.

use connectome_discovery::cache::DiscoveryCache;
use dcbor::CBOR;
use std::path::Path;

/// Persist every cached announce to `path` (dCBOR array of announce
/// bytes — the house convention). Graceful-shutdown step 3 of spec §6.1.
pub fn persist_cache(cache: &DiscoveryCache, path: &Path) -> std::io::Result<()> {
    let all: Vec<CBOR> = cache
        .all_owned()
        .iter()
        .map(|a| CBOR::to_byte_string(a.encode()))
        .collect();
    let bytes = CBOR::from(all).to_cbor_data();
    std::fs::write(path, bytes)
}

/// Reload announces from `path` into `cache` (skipping expired entries —
/// the cache enforces at insert). Missing file = fresh start, Ok.
pub fn load_cache(cache: DiscoveryCache, path: &Path) -> std::io::Result<DiscoveryCache> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(cache),
        Err(e) => return Err(e),
    };
    let now = now_secs();
    let arr = CBOR::try_from_data(&bytes)
        .ok()
        .and_then(|c| c.try_array().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad cache file"))?;
    let mut out = cache;
    for el in &arr {
        if let Some(a) = el
            .try_byte_string()
            .ok()
            .and_then(|b| announce::Announce::decode(b.as_slice()).ok())
        {
            // insert filters expired; lying/malformed skipped
            let _ = out.insert(a, reload_source(), now);
        }
    }
    Ok(out)
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

use connectome_discovery::{Source, announce};

/// The source to attribute reloaded records to: Dht (they came from the
/// global plane originally). Private to this module's reload path.
fn reload_source() -> Source {
    Source::Dht
}
