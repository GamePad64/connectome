//! Seed protection tier tests (plan 6 Task 1): unix 0600 works, 0644 is
//! Denied, tiers are reported, best-effort path is injectable.

#[cfg(unix)]
mod unix_tests {
    use connectome_crypto::seedfile::{self, Protection};
    use std::os::unix::fs::PermissionsExt;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ctm-tier-{}-{}", tag, std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn generate_reports_unix0600_and_load_accepts() {
        let dir = tmpdir("ok");
        let path = dir.join("seed.bin");
        let (sk, prot) = seedfile::generate_at_tier(&path).unwrap();
        assert!(
            matches!(prot, Protection::Unix0600),
            "unix fs reports Unix0600, got {prot:?}"
        );
        let (back, prot2) = seedfile::load_from_tier(&path).unwrap();
        assert!(matches!(prot2, Protection::Unix0600));
        assert_eq!(back.public().ed, sk.public().ed);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn world_readable_is_denied_with_reason() {
        let dir = tmpdir("deny");
        let path = dir.join("seed.bin");
        let _ = seedfile::generate_at_tier(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        // Strict mode (default): Err(None, reason) = Denied — never
        // silently world-readable. The reason is the deny contract.
        match seedfile::load_from_tier(&path) {
            Err((None, reason)) => assert!(!reason.is_empty(), "deny reason present"),
            Err((Some(io), _)) => panic!("must be a policy denial, not io: {io}"),
            Ok(_) => panic!("0644 seed must be Denied in strict mode"),
        }
        // Lenient mode (allow_unprotected_seed): boots with BestEffort tier.
        let (_sk, prot) = seedfile::load_from_tier_lenient(&path, true).unwrap();
        assert!(matches!(prot, Protection::BestEffort(_)));
        std::fs::remove_dir_all(&dir).ok();
    }
}
