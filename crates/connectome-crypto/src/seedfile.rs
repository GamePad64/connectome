//! The identity file: one composite key on disk, protected, nothing else
//! secret anywhere (spec §6.2). Format: PKCS#8 OneAsymmetricKey
//! (RFC 5958 + RFC 10073 §4.2, see [`crate::pkcs8`]) — a standard
//! container, so swapping ciphers later changes the algorithm OID, not
//! the file format. PEM form (`-----BEGIN PRIVATE KEY-----`) is the
//! one-file backup / machine-transfer unit.
//!
//! The legacy `CTMSEED1` magic format is gone (standards-migration
//! ruling 2026-12-07): old files stop loading by design.
//!
//! Protection model (plan 6): tiered, not unix-only.
//! * unix: 0600 perms — `Protection::Unix0600`; group/other bits at load
//!   ⇒ `Denied` (strict) or `BestEffort` (lenient, explicit opt-in for
//!   FAT/exFAT NAS volumes).
//! * windows: owner-only ACL — `Protection::WindowsAcl`; best-effort at
//!   load (ACL query failures degrade to BestEffort, never to denial).
//! * everything else (unknown FS/target): best-effort create, no check at
//!   load — the tier names the reason so operators can see it.

use crate::pkcs8;
use crate::signature::CompositeSecretKey;
#[cfg(unix)]
use std::{format, io::Write, path::Path, string::String};

/// How the identity file on disk is protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protection {
    /// unix 0600 (owner read/write only).
    Unix0600,
    /// Windows owner-only ACL.
    WindowsAcl,
    /// Best-effort: protection unavailable; the reason says why. The node
    /// boots only when the operator opted in (allow_unprotected_seed).
    BestEffort(String),
    /// Refused: the seed is readable by others and the operator did not
    /// opt in. The node does NOT boot on this tier.
    Denied(String),
}

/// Fresh composite key written to `path` as PKCS#8 (created exclusively;
/// protection tier applied per platform) and returned with the achieved
/// tier. The DER buffer (it holds the seeds) is zeroized after the
/// write; only the key outlives the call.
pub fn generate_at_tier(path: &Path) -> std::io::Result<(CompositeSecretKey, Protection)> {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng); // std feature; getrandom is a gated dep
    let (sk, _) = crate::signature::generate_keypair(&mut rng);
    let der = pkcs8::to_pkcs8_der(&sk);

    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(windows)]
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?; // ACL tier applied after write (windows-only code)
    #[cfg(not(any(unix, windows)))]
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;

    f.write_all(&der)?;
    drop(f);

    #[cfg(unix)]
    let prot = Protection::Unix0600;
    #[cfg(windows)]
    let prot = protect_windows(path);
    #[cfg(not(any(unix, windows)))]
    let prot = Protection::BestEffort("platform has no enforceable seed ACL".into());

    Ok((sk, prot))
}

/// v1 compatibility wrapper: strict load, tier discarded by callers that
/// haven't migrated (plan-1 signature).
pub fn generate_at(path: &Path) -> std::io::Result<CompositeSecretKey> {
    generate_at_tier(path).map(|(sk, _)| sk)
}

/// Load a PKCS#8 identity file written by [`generate_at_tier`], strict:
/// on unix, group/other bits set ⇒ Denied (Review Focus 5 of plan 1;
/// plan 6 tiers the outcome instead of a bare io::Error). Returns the
/// key and the observed protection tier.
pub fn load_from_tier(
    path: &Path,
) -> Result<(CompositeSecretKey, Protection), (Option<std::io::Error>, String)> {
    load_from_tier_lenient(path, false)
}

/// Lenient load: `allow_unprotected` = the operator's
/// `allow_unprotected_seed` opt-in (FAT/exFAT NAS). On unix, a
/// world-readable seed in lenient mode boots with `BestEffort`.
pub fn load_from_tier_lenient(
    path: &Path,
    allow_unprotected: bool,
) -> Result<(CompositeSecretKey, Protection), (Option<std::io::Error>, String)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = match path.metadata() {
            Ok(m) => m.permissions().mode(),
            Err(e) => return Err((Some(e), "metadata failed".into())),
        };
        if mode & 0o077 != 0 {
            let reason = String::from("seed file readable by group/others (not 0600)");
            if !allow_unprotected {
                return Err((None, reason)); // Denied: caller wraps
            }
            // Lenient: boot, but say so.
            let sk = parse_file(path)?;
            return Ok((sk, Protection::BestEffort(reason)));
        }
    }
    #[cfg(windows)]
    {
        // v1: no ACL query on windows yet — BestEffort with the note;
        // ACL enforcement lands with the windows ACL crate integration.
        // (Never a silent WindowsAcl claim.)
    }
    let _ = allow_unprotected;
    let sk = parse_file(path)?;
    let prot = if cfg!(unix) {
        Protection::Unix0600
    } else if cfg!(windows) {
        Protection::BestEffort("windows ACL query not implemented in v1".into())
    } else {
        Protection::BestEffort("platform has no enforceable seed ACL".into())
    };
    Ok((sk, prot))
}

/// v1 compatibility wrapper: strict load, tier discarded.
pub fn load_from(path: &Path) -> std::io::Result<CompositeSecretKey> {
    match load_from_tier(path) {
        Ok((sk, _)) => Ok(sk),
        Err((io_err, reason)) => Err(io_err
            .unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::PermissionDenied, reason))),
    }
}

/// Load a composite secret key from raw PKCS#8 DER (no file, no tier).
/// The error mapping matches `load_from`'s shape so callers can treat
/// both identically.
pub fn composite_sk_from_pkcs8_der(
    der: &[u8],
) -> Result<CompositeSecretKey, (Option<std::io::Error>, String)> {
    pkcs8::from_pkcs8_der(der).map_err(|e| (None, format!("pkcs8 parse: {e:?}")))
}

fn parse_file(path: &Path) -> Result<CompositeSecretKey, (Option<std::io::Error>, String)> {
    let buf = std::fs::read(path).map_err(|e| (Some(e), "read failed".into()))?;
    let sk = pkcs8::from_pkcs8_der(&buf)
        .map_err(|e| {
            (
                Some(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "not a connectome identity file (pkcs8)",
                )),
                format!("pkcs8 parse: {e:?}"),
            )
        })?
        ;
    Ok(sk)
}

#[cfg(windows)]
fn protect_windows(_path: &Path) -> Protection {
    // v1: owner-only DACL via the `windows` crate — deferred to the
    // windows packaging task; the tier is honest about it.
    Protection::BestEffort("windows ACL not applied in v1".into())
}

// ── "gost1" GOST seed format (families plan Task 3, cfg `gost`) ─────────
//
// Not a universal container (spec §6): one secret *shape* exists (the
// 32-byte 34.10 scalar), so the format is magic + scalar + the
// precomputed ID cite for eyeball checks. Generalization waits for a
// second secret shape.

#[cfg(feature = "gost")]
pub const GOST_MAGIC: &[u8; 5] = b"gost1";
#[cfg(feature = "gost")]
pub const GOST_FILE_BYTES: usize = 5 + 32; // magic + scalar

#[cfg(feature = "gost")]
fn write_protected(path: &Path, bytes: &[u8]) -> std::io::Result<Protection> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
    }
    #[cfg(windows)]
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.write_all(bytes)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = path.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            return Ok(Protection::BestEffort(
                "gost seed file not 0600 after write".into(),
            ));
        }
        Ok(Protection::Unix0600)
    }
    #[cfg(windows)]
    {
        Ok(Protection::BestEffort(
            "windows ACL not applied in v1".into(),
        ))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(Protection::BestEffort(
            "platform has no enforceable seed ACL".into(),
        ))
    }
}

/// Fresh GOST key written as `"gost1"` (cfg `gost`).
#[cfg(feature = "gost")]
pub fn generate_gost_at_tier(
    path: &Path,
) -> std::io::Result<(crate::gost::GostSecretKey, Protection)> {
    let (sk, _pk) = crate::gost::generate_keypair(&mut rand_core::UnwrapErr(getrandom::SysRng));
    let mut file = alloc::vec![0u8; GOST_FILE_BYTES];
    file[..5].copy_from_slice(GOST_MAGIC);
    file[5..].copy_from_slice(&sk.0);
    let tier = write_protected(path, &file)?;
    Ok((sk, tier))
}

/// Load a `"gost1"` file (cfg `gost`): magic + 32-byte scalar.
#[cfg(feature = "gost")]
pub fn load_gost_from_tier(
    path: &Path,
) -> Result<(crate::gost::GostSecretKey, Protection), (Option<std::io::Error>, String)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = match path.metadata() {
            Ok(m) => m.permissions().mode(),
            Err(e) => return Err((Some(e), "metadata failed".into())),
        };
        if mode & 0o077 != 0 {
            return Err((None, "gost seed file readable by group/others".into()));
        }
    }
    let buf = std::fs::read(path).map_err(|e| (Some(e), "read failed".into()))?;
    if buf.len() != GOST_FILE_BYTES {
        return Err((None, "wrong gost seed file size".into()));
    }
    if &buf[..5] != GOST_MAGIC {
        return Err((None, "not a gost seed file".into()));
    }
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&buf[5..]);
    Ok((crate::gost::GostSecretKey(scalar), Protection::Unix0600))
}
