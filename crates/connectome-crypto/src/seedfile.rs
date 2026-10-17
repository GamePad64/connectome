//! The seed file: one composite key on disk, 0600, nothing else secret
//! anywhere (spec §6.2). Format: MAGIC(8) ‖ ed_seed(32) ‖ mldsa_seed(32)
//! — 72 bytes total (seed-form ruling 2026-10-17).

use crate::signature::{CompositeSecretKey, MLDSA_SEED, generate_keypair};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{format, io::Write, path::Path};
use zeroize::Zeroize;

/// Magic and format version in one constant: `"1"` is the format version.
pub const MAGIC: &[u8; 8] = b"CTMSEED1";
/// Storage form of the Ed25519 half is its 32-byte seed (seed-form ruling).
pub const ED_SEED: usize = 32;
/// Whole file: magic + both seeds.
pub const FILE_BYTES: usize = 8 + ED_SEED + MLDSA_SEED; // 72

/// Fresh composite key written to `path` (created exclusively, mode 0600 on
/// unix) and returned. The buffer is zeroized after the write; only the
/// returned key outlives the call.
pub fn generate_at(path: &Path) -> std::io::Result<CompositeSecretKey> {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng); // std feature; getrandom is a gated dep
    let (sk, mldsa_seed) = generate_keypair(&mut rng);
    let mut ed_seed = sk.ed_seed();
    let mut buf = [0u8; FILE_BYTES];
    buf[..8].copy_from_slice(MAGIC);
    buf[8..8 + ED_SEED].copy_from_slice(&ed_seed);
    buf[8 + ED_SEED..].copy_from_slice(&mldsa_seed);
    ed_seed.zeroize();
    #[cfg(unix)]
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    #[cfg(not(unix))]
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(&buf)?;
    buf.zeroize();
    Ok(sk)
}

/// Load a seed file written by [`generate_at`]. On unix the mode is checked
/// before any content is read: group/other bits set ⇒ `PermissionDenied`.
/// Wrong size or wrong magic ⇒ `InvalidData`.
pub fn load_from(path: &Path) -> std::io::Result<CompositeSecretKey> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = path.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "seed file must be 0600",
            ));
        }
    }
    let buf = std::fs::read(path)?;
    if buf.len() != FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "wrong seed file size",
        ));
    }
    if &buf[..8] != MAGIC {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a connectome seed file",
        ));
    }
    let mut ed_seed = [0u8; ED_SEED];
    ed_seed.copy_from_slice(&buf[8..8 + ED_SEED]);
    let mut mldsa_seed = [0u8; MLDSA_SEED];
    mldsa_seed.copy_from_slice(&buf[8 + ED_SEED..]);
    let sk = CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{e:?}")))?;
    ed_seed.zeroize();
    mldsa_seed.zeroize();
    Ok(sk)
}
