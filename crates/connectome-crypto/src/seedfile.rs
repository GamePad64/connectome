//! The seed file: one composite key on disk, protected, nothing else
//! secret anywhere (spec §6.2). Format: MAGIC(8) ‖ ed_seed(32) ‖
//! mldsa_seed(32) — 72 bytes total (seed-form ruling 2026-10-17).
//!
//! Protection model (plan 6): tiered, not unix-only.
//! * unix: 0600 perms — `Protection::Unix0600`; group/other bits at load
//!   ⇒ `Denied` (strict) or `BestEffort` (lenient, explicit opt-in for
//!   FAT/exFAT NAS volumes).
//! * windows: owner-only ACL — `Protection::WindowsAcl`; best-effort at
//!   load (ACL query failures degrade to BestEffort, never to denial).
//! * everything else (unknown FS/target): best-effort create, no check at
//!   load — the tier names the reason so operators can see it.

use crate::signature::{CompositeSecretKey, MLDSA_SEED, generate_keypair};
#[cfg(unix)]
use std::{format, io::Write, path::Path, string::String};
use zeroize::Zeroize;

/// Magic and format version in one constant: `"1"` is the format version.
pub const MAGIC: &[u8; 8] = b"CTMSEED1";
/// Storage form of the Ed25519 half is its 32-byte seed (seed-form ruling).
pub const ED_SEED: usize = 32;
/// Whole file: magic + both seeds.
pub const FILE_BYTES: usize = 8 + ED_SEED + MLDSA_SEED; // 72

/// How the seed file on disk is protected.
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

/// Fresh composite key written to `path` (created exclusively; protection
/// tier applied per platform) and returned with the achieved tier.
/// The buffer is zeroized after the write; only the key outlives the call.
pub fn generate_at_tier(path: &Path) -> std::io::Result<(CompositeSecretKey, Protection)> {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng); // std feature; getrandom is a gated dep
    let (sk, mldsa_seed) = generate_keypair(&mut rng);
    let mut ed_seed = sk.ed_seed();
    let mut buf = [0u8; FILE_BYTES];
    buf[..8].copy_from_slice(MAGIC);
    buf[8..8 + ED_SEED].copy_from_slice(&ed_seed);
    buf[8 + ED_SEED..].copy_from_slice(&mldsa_seed);
    ed_seed.zeroize();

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

    f.write_all(&buf)?;
    buf.zeroize();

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

/// Load a seed file written by [`generate_at_tier`], strict: on unix,
/// group/other bits set ⇒ Denied (Review Focus 5 of plan 1; plan 6 tiers
/// the outcome instead of a bare io::Error). Returns the key and the
/// observed protection tier.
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
    crate::pkcs8::from_pkcs8_der(der)
        .map_err(|e| (None, format!("pkcs8 parse: {e:?}")))
}

fn parse_file(path: &Path) -> Result<CompositeSecretKey, (Option<std::io::Error>, String)> {
    let buf = std::fs::read(path).map_err(|e| (Some(e), "read failed".into()))?;
    if buf.len() != FILE_BYTES {
        return Err((
            Some(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "wrong seed file size",
            )),
            "wrong size".into(),
        ));
    }
    if &buf[..8] != MAGIC {
        return Err((
            Some(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not a connectome seed file",
            )),
            "bad magic".into(),
        ));
    }
    let mut ed_seed = [0u8; ED_SEED];
    ed_seed.copy_from_slice(&buf[8..8 + ED_SEED]);
    let mut mldsa_seed = [0u8; MLDSA_SEED];
    mldsa_seed.copy_from_slice(&buf[8 + ED_SEED..]);
    let sk = CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed)
        .map_err(|e| (None, format!("key parse: {e:?}")))?;
    ed_seed.zeroize();
    mldsa_seed.zeroize();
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
