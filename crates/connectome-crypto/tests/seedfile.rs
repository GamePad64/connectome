use connectome_crypto::seedfile;
use connectome_crypto::signature::CompositePublicKey;

#[test]
fn generate_then_load_roundtrips() {
    let dir = std::env::temp_dir().join(format!("ctm-seed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("seed.bin");

    let sk = seedfile::generate_at(&path).unwrap();
    let back = seedfile::load_from(&path).unwrap();
    let a: CompositePublicKey = sk.public();
    let b: CompositePublicKey = back.public();
    assert_eq!(a.ed, b.ed);
    assert_eq!(a.mldsa, b.mldsa);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn refuses_wrong_magic_and_short_file() {
    let dir = std::env::temp_dir().join(format!("ctm-seed-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("seed.bin");
    std::fs::write(&path, b"NOTASEED\0").unwrap();
    assert!(seedfile::load_from(&path).is_err());
    std::fs::write(&path, [0u8; 100]).unwrap();
    assert!(seedfile::load_from(&path).is_err());
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn refuses_world_readable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("ctm-seed-perm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("seed.bin");
    seedfile::generate_at(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(seedfile::load_from(&path).is_err());
    std::fs::remove_dir_all(&dir).ok();
}
