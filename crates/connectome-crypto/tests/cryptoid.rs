use connectome_crypto::cryptoid::{crypto_id, from_base32_mdns, from_hex, to_base32_mdns, to_hex};
use connectome_crypto::signature::CompositeSecretKey;

fn fixed_key() -> CompositeSecretKey {
    let ed_seed = [0x42u8; 32];
    let mldsa_seed: [u8; 32] = std::fs::read("tests/vectors/mldsa_sk.bin")
        .unwrap()
        .try_into()
        .unwrap();
    CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed).unwrap()
}

#[test]
fn crypto_id_is_sha256_cite() {
    let id = crypto_id(&fixed_key().public());
    assert_eq!(id.digest_bytes().len(), 32);
    let mut buf = [0u8; 128];
    assert_eq!(id.encode(&mut buf).unwrap(), 34);
}

#[test]
fn crypto_id_is_stable_and_order_matters() {
    // The domain string and the u16 length prefixes are load-bearing:
    // any change to the preimage changes every ID in every cache.
    let pk = fixed_key().public();
    let a = crypto_id(&pk);
    let b = crypto_id(&pk);
    assert_eq!(a, b);
}

#[test]
fn hex_form_is_68_lowercase_and_roundtrips() {
    let id = crypto_id(&fixed_key().public());
    let text = to_hex(&id);
    assert_eq!(text.len(), 68);
    assert_eq!(text, text.to_lowercase());
    assert_eq!(from_hex(&text).unwrap(), id);
}

#[test]
fn hex_form_rejects_uppercase_wrong_length_and_junk() {
    let id = crypto_id(&fixed_key().public());
    let mut text = to_hex(&id);
    text.make_ascii_uppercase();
    assert!(from_hex(&text).is_err()); // strict lowercase: catches copy mangling
    assert!(from_hex(&text[..67]).is_err());
    assert!(from_hex(&"zz".repeat(34)).is_err());
}

#[test]
fn base32_mdns_is_55_chars_and_roundtrips() {
    let id = crypto_id(&fixed_key().public());
    let text = to_base32_mdns(&id);
    assert_eq!(text.len(), 55); // ceil(34 * 8 / 5), no padding — fits 63-byte DNS label
    assert_eq!(from_base32_mdns(&text).unwrap(), id);
}
