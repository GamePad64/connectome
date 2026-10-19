//! Topic identity (spec §5.1): content address of the description.

use connectome_crypto::hashcite::HashCite;
use dcbor::CBOR;

/// `TopicId = HashCite(canonical description)` — self-naming: subscribe
/// knowing only the ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicId(pub HashCite);

impl TopicId {
    /// HashCite over `[name, schema_version]`, canonically encoded.
    pub fn from_description(name: &str, schema_version: u32) -> Self {
        let desc: Vec<CBOR> = vec![CBOR::from(name), CBOR::from(schema_version)];
        let bytes = CBOR::from(desc).to_cbor_data();
        let digest: [u8; 32] = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(b"connectome-topic-v1");
            h.update(&bytes);
            h.finalize().into()
        };
        Self(HashCite::new_sha256(&digest))
    }

    pub fn digest_bytes(&self) -> &[u8] {
        self.0.digest_bytes()
    }
}

// One-way by construction: `describe` does not exist. The description
// travels out-of-band (config, human, or a bootstrap record).
