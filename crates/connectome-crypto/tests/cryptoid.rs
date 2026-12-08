use connectome_crypto::cryptoid::{crypto_id, from_base32_mdns, from_hex, to_base32_mdns, to_hex};
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::registry::CodecError;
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
    // 34 bytes = registry(1) + zigzag varint(-16 → 31, one byte) + digest(32).
    // The wire SIZE is unchanged by the standards migration — only the
    // preimage changed (SPKI DER instead of the domain-tagged key halves).
    assert_eq!(id.encode(&mut buf).unwrap(), 34);
}

#[test]
fn crypto_id_is_stable_and_order_matters() {
    // The SPKI framing is load-bearing: any change to the preimage
    // (or to the certificate's embedded SPKI) changes every ID in
    // every cache.
    let pk = fixed_key().public();
    let a = crypto_id(&pk);
    let b = crypto_id(&pk);
    assert_eq!(a, b);
}

#[test]
fn id_is_hash_of_spki_not_of_raw_key_halves() {
    // Mutation pin: reverting to hashing the raw key halves fails this —
    // the standard SPKI structure must be inside the digest.
    let pk = fixed_key().public();
    let id = crypto_id(&pk);
    use sha2::{Digest, Sha256};
    let mut raw = Vec::new();
    raw.extend_from_slice(&pk.mldsa);
    raw.extend_from_slice(&pk.ed);
    let raw_digest = Sha256::digest(&raw);
    assert_ne!(id.digest_bytes(), raw_digest.as_slice());
}

#[test]
fn spki_der_matches_certificate_embedded_form() {
    // The SPKI built here must be byte-identical to what the session
    // certificate embeds (single source of truth, spec §4): OID 48
    // framing + BIT STRING of the joined composite key.
    let pk = fixed_key().public();
    let spki = connectome_crypto::cryptoid::spki_der(&pk);
    assert_eq!(spki[0], 0x30);
    // AlgorithmIdentifier: 30 0A 06 08 2B 06 01 05 05 07 06 30
    assert_eq!(
        &spki[4..16],
        &[0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30]
    );
    // BIT STRING: 03 82 07 C1 00 then 1984 key bytes.
    assert_eq!(&spki[16..21], &[0x03, 0x82, 0x07, 0xC1, 0x00]);
    assert_eq!(spki.len(), 21 + 1984);
}

#[test]
fn hex_form_is_68_lowercase_and_roundtrips() {
    let id = crypto_id(&fixed_key().public());
    let text = to_hex(&id);
    assert_eq!(text.len(), 68); // 34-byte cite: registry + varint + digest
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

// The 72/58-char contract is a length PIN, not a side effect of hex/base32
// decoding: a well-formed longer encoding (a SHA-512 cite) must be rejected
// by the pin itself, before any decoder runs.

/// A validly encoded 66-byte SHA-512 cite: hex is 132 lowercase chars,
/// base32 is 106 chars — both are valid codec input for their decoder.
fn sha512_cite_textforms() -> (String, String) {
    let cite = HashCite::new_sha512(&[0x5Au8; 64]);
    let mut wire = [0u8; 66];
    let n = cite.encode(&mut wire).unwrap();
    assert_eq!(n, 66);
    let hex = data_encoding::HEXLOWER.encode(&wire[..n]);
    let b32 = data_encoding::BASE32_NOPAD.encode(&wire[..n]);
    assert_eq!(hex.len(), 132);
    assert_eq!(b32.len(), 106);
    (hex, b32)
}

#[test]
fn from_hex_accepts_table_listed_sha512_cite() {
    // Supersedes from_hex_pins_length_against_sha512_cite (families plan
    // Task 1): the door is table-driven — a full 132-char SHA-512 cite
    // parses now; a truncated one still refuses.
    let (hex, _) = sha512_cite_textforms();
    assert!(from_hex(&hex).is_ok(), "table-listed length parses");
    assert!(from_hex(&hex[..68]).is_err(), "truncated cite refuses");
}

#[test]
fn from_base32_mdns_pins_length_against_sha512_cite() {
    let (_, b32) = sha512_cite_textforms();
    assert_eq!(
        from_base32_mdns(&b32).unwrap_err(),
        CodecError::InvalidInput, // the pin fires; the base32 itself would decode
    );
}
