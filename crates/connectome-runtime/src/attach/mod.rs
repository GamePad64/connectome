//! Attach mode (spec §3): ride a running daemon's discovery IPC
//! instead of running the backends in-process. [`Client`] is the
//! one-shot-exchange caller the [`crate::runtime::Handle`] fronts in
//! `Attach`/`Auto` modes; [`transport`] is the moved IPC transport
//! (was connectomed's `ipc_transport` — the daemon re-exports it, so
//! ctl and its tests compile untouched).
//!
//! Wire contract (house style): requests are positional arrays
//! `[cmd, args]`; replies are Maps `{ok: v}` / `{err: text}`. One
//! connection per exchange (the connectomectl pattern — no pooled
//! state to keep alive).

pub mod transport;

use connectome_crypto::hashcite::HashCite;
use connectome_discovery::announce::Announce;
use std::io::{Read, Write};
use std::path::PathBuf;

/// The mode string a caller sees from its own front door. The wire
/// reply carries only `{sources, entries}` — the daemon cannot know
/// how the caller reached it; the caller's transport is the mode by
/// definition.
pub const ATTACH_MODE_STR: &str = "attach";

/// What can go wrong reaching or talking to the daemon. Named
/// refusals only; every exchange error rides back as `Err(String)`
/// from the method itself.
#[derive(Debug)]
pub enum AttachError {
    /// The daemon socket does not exist or connect refused — `Auto`'s
    /// fallback signal, `Attach`'s build error.
    NoDaemon(String),
}

impl std::fmt::Display for AttachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AttachError::NoDaemon(e) => write!(f, "no daemon to attach to: {e}"),
        }
    }
}

impl std::error::Error for AttachError {}

/// The daemon discovery base dir: `CONNECTOME_DIR` override, else
/// `HOME/.config/connectome` (mirrors `connectomed::config::config_dir_with`
/// — the rule is three lines and the runtime cannot depend on the
/// daemon binary crate).
pub fn default_base() -> PathBuf {
    if let Some(d) = std::env::var_os("CONNECTOME_DIR") {
        return PathBuf::from(d);
    }
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".config/connectome"))
        .unwrap_or_default()
}

/// One attach client. Holds only the base path — every exchange
/// connects, sends, reads, drops (the ctl pattern).
#[derive(Clone, Debug)]
pub struct Client {
    base: PathBuf,
}

impl Client {
    /// Attach to the daemon serving `base`. Socket missing or
    /// refused → [`AttachError::NoDaemon`] (Auto's fallback signal).
    pub fn connect(base: &std::path::Path) -> Result<Self, AttachError> {
        // Probe: one real connect+release. A daemon that answers
        // nothing will still accept (the listener is the liveness
        // contract); a dead socket fails here, at build time.
        let mut sock =
            transport::connect(base).map_err(|e| AttachError::NoDaemon(e.to_string()))?;
        // The probe doubles as a capability check: `discovery.status`
        // must answer with an ok-map (an older daemon without the
        // discovery methods answers an err value — also refused).
        let req = request_bytes(
            "discovery.status",
            dcbor::CBOR::from(Vec::<dcbor::CBOR>::new()),
        );
        let reply = exchange(&mut sock, &req.to_cbor_data())
            .map_err(|e| AttachError::NoDaemon(e.to_string()))?;
        let cbor = dcbor::CBOR::try_from_data(reply.as_slice())
            .map_err(|e| AttachError::NoDaemon(format!("reply does not decode: {e:?}")))?;
        let has_ok = cbor
            .try_map()
            .map(|m| m.contains_key("ok"))
            .unwrap_or(false);
        if !has_ok {
            return Err(AttachError::NoDaemon(
                "daemon has no discovery methods".to_string(),
            ));
        }
        Ok(Client {
            base: base.to_path_buf(),
        })
    }

    /// One raw framed exchange; the reply bytes → CBOR. `dcbor::CBOR`
    /// is `Rc`-backed (`!Send`): the caller hands request BYTES so
    /// nothing `Rc` lives across the await — spawned futures holding
    /// a `Handle` stay `Send`.
    async fn ask_raw_bytes(&self, bytes: Vec<u8>) -> Result<dcbor::CBOR, String> {
        let base = self.base.clone();
        let reply: Vec<u8> = tokio::task::spawn_blocking(move || {
            let mut sock = transport::connect(&base).map_err(|e| e.to_string())?;
            exchange(&mut sock, &bytes).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("exchange join: {e:?}"))??;
        dcbor::CBOR::try_from_data(reply.as_slice())
            .map_err(|e| format!("reply does not decode: {e:?}"))
    }

    /// One raw framed exchange; the reply CBOR back. Exposed for
    /// tests (wire-shape assertions) and the build-time probe.
    pub async fn ask_raw(&self, req: &dcbor::CBOR) -> Result<dcbor::CBOR, String> {
        self.ask_raw_bytes(req.to_cbor_data()).await
    }

    /// Verify-before-store on the daemon side; `Source::Dht` there.
    pub async fn publish(&self, a: &Announce) -> Result<(), String> {
        let bytes = {
            let req = request_bytes(
                "discovery.publish",
                dcbor::CBOR::from(vec![dcbor::CBOR::to_byte_string(a.encode())]),
            );
            req.to_cbor_data()
        };
        let reply = self.ask_raw_bytes(bytes).await?;
        expect_ok(&reply, "publish")
    }

    /// Ranked, live-only cached records for `id` (the daemon filters
    /// expired on its own `now`).
    pub async fn lookup(
        &self,
        id: &HashCite,
        now: u64,
    ) -> Result<Vec<(Announce, connectome_discovery::Source)>, String> {
        let _ = now; // the daemon judges expiry on its own clock
        let hex = connectome_crypto::cryptoid::to_hex(id);
        let bytes = {
            let req = request_bytes(
                "discovery.lookup",
                dcbor::CBOR::from(vec![dcbor::CBOR::from(hex)]),
            );
            req.to_cbor_data()
        };
        let reply = self.ask_raw_bytes(bytes).await?;
        let map = reply
            .try_map()
            .map_err(|_| "lookup: reply is not a map".to_string())?;
        let ok: dcbor::CBOR = map.get("ok").ok_or_else(|| err_text(&reply, "lookup"))?;
        let arr = ok
            .try_array()
            .map_err(|_| "lookup: reply is not an array".to_string())?;
        arr.iter()
            .map(|c| {
                let bytes = c
                    .try_byte_string()
                    .map_err(|_| "lookup: record is not bytes".to_string())?;
                let a = Announce::decode(&bytes).map_err(|e| format!("lookup: record: {e:?}"))?;
                Ok((a, connectome_discovery::Source::Dht))
            })
            .collect()
    }

    /// The daemon's `{sources, entries}`; the mode string is
    /// synthesized locally (see [`ATTACH_MODE_STR`]).
    pub async fn status(&self) -> Result<crate::runtime::RuntimeStatus, String> {
        let req = request_bytes(
            "discovery.status",
            dcbor::CBOR::from(Vec::<dcbor::CBOR>::new()),
        );
        let reply = self.ask_raw_bytes(req.to_cbor_data()).await?;
        let map = reply
            .try_map()
            .map_err(|_| "status: reply is not a map".to_string())?;
        let ok: dcbor::CBOR = map.get("ok").ok_or_else(|| err_text(&reply, "status"))?;
        let m = ok.try_map().map_err(|_| "status: not a map".to_string())?;
        let get_u64 = |k: &str| -> Result<u64, String> {
            m.get::<_, dcbor::CBOR>(k)
                .and_then(|v| u64::try_from(v.clone()).ok())
                .ok_or_else(|| format!("status: no {k}"))
        };
        Ok(crate::runtime::RuntimeStatus {
            mode: ATTACH_MODE_STR,
            sources: get_u64("sources")? as usize,
            entries: get_u64("entries")? as usize,
        })
    }
}

/// `[cmd, args]` request bytes.
fn request_bytes(cmd: &str, args: dcbor::CBOR) -> dcbor::CBOR {
    dcbor::CBOR::from(vec![dcbor::CBOR::from(cmd), args])
}

/// u32-BE framed exchange over one connection (the ctl pattern).
fn exchange(sock: &mut transport::IpcStream, req: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    sock.write_all(&(req.len() as u32).to_be_bytes())?;
    sock.write_all(req)?;
    let mut len = [0u8; 4];
    sock.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    let mut reply = vec![0u8; n];
    sock.read_exact(&mut reply)?;
    Ok(reply)
}

/// The `ok` value of a reply map, or the `err` text as the failure.
fn expect_ok(reply: &dcbor::CBOR, what: &str) -> Result<(), String> {
    let has_ok = reply
        .try_map()
        .map(|m| m.contains_key("ok"))
        .unwrap_or(false);
    if has_ok {
        return Ok(());
    }
    Err(err_text(reply, what))
}

/// Pull the `err` text out of a reply map (fallback message when the
/// shape is wrong — errors are values, never panics).
fn err_text(reply: &dcbor::CBOR, what: &str) -> String {
    let text: Option<String> = reply.try_map().ok().and_then(|m| m.get("err"));
    text.map(|t| format!("{what}: {t}"))
        .unwrap_or_else(|| format!("{what}: unexpected reply shape"))
}
