//! The one conformance table (spec §11's nine rows). Every dsrv
//! implementation — the pure core, the h3 origin, the HTTP/1.1 origin,
//! and the hclient client against both — passes this exact table; a
//! transport never changes the semantics.

use crate::contract;
use connectome_crypto::cryptoid::{crypto_id, to_hex};
use connectome_crypto::signature::{CompositeSecretKey, generate_keypair};
use connectome_discovery::announce::{self, Announce};
use connectome_discovery::roles::Roles;
use std::future::Future;

/// What any dsrv implementation must answer. Statuses only; bodies are
/// checked separately where the transport can express them. Futures are
/// `Send` so passes can run inside a multi-thread tokio runtime.
pub trait TableOrigin {
    fn put(&mut self, key: &str, body: &[u8]) -> impl Future<Output = u16> + Send;
    fn get(&mut self, key: &str) -> impl Future<Output = Result<Vec<u8>, u16>> + Send;
}

/// The table's fixed inputs, built once per pass.
pub struct Fixtures {
    /// Valid record, signed_at = T0.
    pub a1: Vec<u8>,
    pub a1_key: String,
    /// Same id as a1, signed_at = T0+1 (newer).
    pub a2: Vec<u8>,
    /// a1 with one corrupted signature byte.
    pub forged: Vec<u8>,
    /// signed_at = T0 - 7200, ttl 60 → dead at now = T0.
    pub expired: Vec<u8>,
    /// Valid record under a different id.
    pub other: Vec<u8>,
    pub other_key: String,
    /// Well-formed hex68 no record uses.
    pub miss_key: String,
    /// MAX_RECORD_BYTES + 1 of junk.
    pub oversize: Vec<u8>,
    /// The a1/a2 signing secret — a pass that needs a bumped refresh of
    /// the same identity re-signs with this (capacity row, core only).
    pub sk: std::sync::Arc<CompositeSecretKey>,
    /// The "now" the fixtures are anchored to. The table passes it to
    /// the origin under test where the transport allows a clock; a wire
    /// origin uses its own clock — same value, live-built fixtures.
    pub now: u64,
}

fn signed(sk: &CompositeSecretKey, signed_at: u64, ttl: u32, addr: &str) -> Announce {
    let id = crypto_id(&sk.public());
    let mut a = Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec![addr.parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at,
        ttl_secs: ttl,
        realms: vec![],
        sig: announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: sk
            .public()
            .ed
            .to_vec()
            .into_iter()
            .chain(sk.public().mldsa.iter().copied())
            .collect(),
    };
    a.sign(sk);
    a
}

/// Build the fixture set. `now` is the table's "now" — wire passes hand
/// the live clock (origins judge freshness on their own time); the pure
/// core pass may pin a frozen epoch. `rng` feeds the keypairs (the
/// caller's dev-deps own entropy — the lib stays dependency-honest).
pub fn fixtures_with_now(rng: &mut impl rand_core::CryptoRng, now: u64) -> Fixtures {
    let (sk, _) = generate_keypair(rng);
    let sk = std::sync::Arc::new(sk);
    let a1 = signed(&sk, now, 3600, "10.0.0.1:1234");
    let a1_key = to_hex(&a1.crypto_id);
    let mut a2 = signed(&sk, now + 1, 3600, "10.0.0.1:1234");
    a2.addresses = vec!["10.0.0.2:1234".parse().unwrap()];
    a2.sign(&sk);

    let mut forged_bytes = a1.encode();
    let last = forged_bytes.len() - 1;
    forged_bytes[last] ^= 0xFF; // corrupt the signature's last byte

    let expired = signed(&sk, now - 7200, 60, "10.0.0.1:1234").encode();
    let (sk_other, _) = generate_keypair(rng);
    let other = signed(&sk_other, now, 3600, "10.0.0.1:1234");
    let other_key = to_hex(&other.crypto_id);

    // A well-formed hex68 key nothing in this fixture set ever claims.
    let (sk_miss, _) = generate_keypair(rng);
    let miss_key = to_hex(&crypto_id(&sk_miss.public()));

    Fixtures {
        a1: a1.encode(),
        a1_key,
        a2: a2.encode(),
        forged: forged_bytes,
        expired,
        other: other.encode(),
        other_key,
        miss_key,
        oversize: vec![0u8; contract::MAX_RECORD_BYTES + 1],
        sk,
        now,
    }
}

/// Wire-pass convenience: fixtures anchored to the live clock.
pub fn fixtures(rng: &mut impl rand_core::CryptoRng) -> Fixtures {
    fixtures_with_now(rng, contract::now_secs())
}

/// Run all nine rows. Panics (test asserts) on the first violated row.
pub async fn run_table<O: TableOrigin>(o: &mut O, fx: &Fixtures) {
    // 1. PUT valid → 200; GET → exact bytes.
    assert_eq!(o.put(&fx.a1_key, &fx.a1).await, 200, "row 1: PUT valid");
    assert_eq!(
        o.get(&fx.a1_key).await,
        Ok(fx.a1.clone()),
        "row 1: GET exact bytes"
    );

    // 2. PUT forged → 403.
    assert_eq!(o.put(&fx.a1_key, &fx.forged).await, 403, "row 2: forged");

    // 3. PUT expired → 409.
    assert_eq!(o.put(&fx.a1_key, &fx.expired).await, 409, "row 3: expired");

    // 4. PUT a2 (newer) then a1 (older) → 409; GET still a2.
    assert_eq!(o.put(&fx.a1_key, &fx.a2).await, 200, "row 4: PUT newer");
    assert_eq!(o.put(&fx.a1_key, &fx.a1).await, 409, "row 4: stale refused");
    assert_eq!(
        o.get(&fx.a1_key).await,
        Ok(fx.a2.clone()),
        "row 4: GET still newer"
    );

    // 5. PUT other-id record under a1's key → 403 (key ≠ crypto_id).
    assert_eq!(
        o.put(&fx.a1_key, &fx.other).await,
        403,
        "row 5: key mismatch"
    );

    // 6. PUT a2 again (replay) → 200; state identical.
    assert_eq!(o.put(&fx.a1_key, &fx.a2).await, 200, "row 6: replay");
    assert_eq!(
        o.get(&fx.a1_key).await,
        Ok(fx.a2.clone()),
        "row 6: same bytes"
    );

    // 7. GET miss → 404.
    assert_eq!(o.get(&fx.miss_key).await, Err(404), "row 7: miss 404");

    // 8. PUT oversize → 413.
    assert_eq!(
        o.put(&fx.a1_key, &fx.oversize).await,
        413,
        "row 8: oversize"
    );

    // Row 9 (capacity → 503) is core-only — `CoreOrigin` in the crate
    // tests drives a `Store` with capacity 1 for it; HTTP origins with
    // unbounded stores never answer 503 from the table.
}
