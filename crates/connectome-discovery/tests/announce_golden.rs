//! Golden vector for the announce wire form (Review Focus 1): a
//! fixed-identity record must encode to the exact same bytes forever;
//! any drift is a spec event, not a refactor.

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::signature::CompositeSecretKey;
use connectome_discovery::announce::Announce;
use connectome_discovery::roles::Roles;

#[test]
fn golden_announce_stability() {
    let ed_seed = [0x42u8; 32];
    let mldsa_seed: [u8; 32] =
        std::fs::read("../../crates/connectome-crypto/tests/vectors/mldsa_sk.bin")
            .unwrap()
            .try_into()
            .unwrap();
    let sk = CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed).unwrap();
    let id = crypto_id(&sk.public());

    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id,
        addresses: vec!["192.168.1.10:7000".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: 1_700_000_000,
        ttl_secs: 3600,
        realms: vec![],
        sig: connectome_discovery::announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: sk
            .public()
            .ed
            .to_vec()
            .into_iter()
            .chain(sk.public().mldsa.iter().copied())
            .collect(),
    };
    a.sign(&sk);

    let bytes = a.encode();
    let hex = data_encoding::HEXLOWER.encode(&bytes);
    let path = "tests/vectors/announce.hex";
    match std::fs::read_to_string(path) {
        Ok(expected) => {
            assert_eq!(
                hex,
                expected.trim(),
                "announce wire form changed — spec event"
            );
            // and the golden bytes still decode + verify
            let back = Announce::decode(&bytes).expect("golden decodes");
            assert!(back.verify(), "golden verifies");
        }
        Err(_) => {
            std::fs::create_dir_all("tests/vectors").unwrap();
            std::fs::write(path, format!("{hex}\n")).unwrap();
        }
    }
}
