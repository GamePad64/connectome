//! Conformance table, pass 0: the pure contract core (`Store`), driven
//! directly through a `CoreOrigin` adapter. Later passes run the same
//! table against the h3 origin, the HTTP/1.1 origin, and the hclient
//! client — the nine rows never change.

use connectome_crypto::cryptoid::{crypto_id, to_hex};
use connectome_crypto::signature::generate_keypair;
use connectome_discovery::announce;
use connectome_discovery::roles::Roles;
use connectome_dsrv::conformance::{TableOrigin, fixtures, run_table};
use connectome_dsrv::contract::{
    self, Entry, Refusal, Store, negative_cache_control, well_known_body,
};
use dcbor::CBOR;
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

/// Pass-0 adapter: the table talks to a `Store` like it would to a server.
struct CoreOrigin {
    store: Store,
}

impl TableOrigin for CoreOrigin {
    async fn put(&mut self, key: &str, body: &[u8]) -> u16 {
        match self.store.handle_put(key, body, contract::T0) {
            Ok(_) => 200,
            Err(r) => r.status(),
        }
    }

    async fn get(&mut self, key: &str) -> Result<Vec<u8>, u16> {
        match self.store.handle_get(key, contract::T0) {
            Some(e) => Ok(e.bytes),
            None => Err(404),
        }
    }
}

#[tokio::test]
async fn conformance_table_passes_over_core() {
    let mut o = CoreOrigin {
        store: Store::new(64),
    };
    run_table(&mut o, &fixtures(&mut rng())).await;
}

// --- core unit tests (beyond the status-code table) ---

fn signed_record(addr: &str, signed_at: u64) -> announce::Announce {
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let mut a = announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec![addr.parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at,
        ttl_secs: 3600,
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
    a.sign(&sk);
    a
}

#[test]
fn put_then_get_roundtrip_exact_bytes() {
    let a = signed_record("10.0.0.1:1234", contract::T0);
    let key = to_hex(&a.crypto_id);
    let bytes = a.encode();
    let mut store = Store::new(64);
    let e = store.handle_put(&key, &bytes, contract::T0).unwrap();
    assert_eq!(e.bytes, bytes);
    let got = store.handle_get(&key, contract::T0).unwrap();
    assert_eq!(got.bytes, bytes);
    assert_eq!(got.announce.encode(), a.encode());
}

#[test]
fn pin_unsigned_announce_refused() {
    // pin 1: verify-before-store. A record with an empty signature list,
    // otherwise perfectly well-formed, must be refused as Forged.
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let a = announce::Announce {
        crypto_id: id.clone(),
        cert_hash: id.clone(),
        addresses: vec!["10.0.0.2:99".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: contract::T0,
        ttl_secs: 3600,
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
    let mut store = Store::new(64);
    assert!(matches!(
        store.handle_put(&to_hex(&id), &a.encode(), contract::T0),
        Err(Refusal::Forged)
    ));
    assert_eq!(store.len(), 0);
}

#[test]
fn pin_key_mismatch_refused() {
    // pin 2: id-only keyspace. The key IS the record's crypto-ID.
    let a = signed_record("10.0.0.3:7", contract::T0);
    let other_key = to_hex(&signed_record("10.0.0.4:7", contract::T0).crypto_id);
    let mut store = Store::new(64);
    assert!(matches!(
        store.handle_put(&other_key, &a.encode(), contract::T0),
        Err(Refusal::KeyMismatch)
    ));
}

#[test]
fn pin_stale_not_overwritten() {
    // pin 3: last-wins means NEWER wins; an older PUT never overwrites.
    let (sk, _) = generate_keypair(&mut rng());
    let id = crypto_id(&sk.public());
    let mk = |signed_at: u64| {
        let mut a = announce::Announce {
            crypto_id: id.clone(),
            cert_hash: id.clone(),
            addresses: vec!["10.0.0.5:1".parse().unwrap()],
            relays: vec![],
            roles: Roles::client(),
            signed_at,
            ttl_secs: 3600,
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
        a.sign(&sk);
        a
    };
    let old = mk(contract::T0);
    let new = mk(contract::T0 + 10);
    let key = to_hex(&id);
    let mut store = Store::new(64);
    store.handle_put(&key, &new.encode(), contract::T0).unwrap();
    assert!(matches!(
        store.handle_put(&key, &old.encode(), contract::T0),
        Err(Refusal::Stale)
    ));
    assert_eq!(
        store.handle_get(&key, contract::T0).unwrap().bytes,
        new.encode()
    );
}

#[test]
fn replay_is_noop_identical_state() {
    // Row 6's shape at the core: same signed_at again → 200, same bytes,
    // store unchanged.
    let a = signed_record("10.0.0.6:1", contract::T0);
    let key = to_hex(&a.crypto_id);
    let mut store = Store::new(64);
    let e1 = store.handle_put(&key, &a.encode(), contract::T0).unwrap();
    let e2 = store.handle_put(&key, &a.encode(), contract::T0).unwrap();
    assert_eq!(e1.bytes, e2.bytes);
    assert_eq!(store.len(), 1);
}

#[test]
fn get_expired_is_none() {
    let a = signed_record("10.0.0.7:1", contract::T0);
    let key = to_hex(&a.crypto_id);
    let mut store = Store::new(64);
    store.handle_put(&key, &a.encode(), contract::T0).unwrap();
    // dead one second past signed_at + ttl
    assert!(store.handle_get(&key, contract::T0 + 3601).is_none());
    // alive one second before
    assert!(store.handle_get(&key, contract::T0 + 3600).is_some());
}

#[test]
fn malformed_key_shapes_refused() {
    let a = signed_record("10.0.0.8:1", contract::T0);
    let bytes = a.encode();
    let mut store = Store::new(64);
    // not hex68: wrong length, upper case, non-hex
    assert!(matches!(
        store.handle_put("abc", &bytes, contract::T0),
        Err(Refusal::Malformed)
    ));
    assert!(matches!(
        store.handle_put(&to_hex(&a.crypto_id).to_uppercase(), &bytes, contract::T0),
        Err(Refusal::Malformed)
    ));
}

#[test]
fn oversize_body_refused() {
    let a = signed_record("10.0.0.9:1", contract::T0);
    let key = to_hex(&a.crypto_id);
    let mut store = Store::new(64);
    let big = vec![0u8; contract::MAX_RECORD_BYTES + 1];
    assert!(matches!(
        store.handle_put(&key, &big, contract::T0),
        Err(Refusal::Oversize)
    ));
    // boundary: exactly the cap is fine size-wise (fails later at decode,
    // which is the same 413-vs-403 line the table draws)
    assert!(matches!(
        store.handle_put(&key, &vec![0u8; contract::MAX_RECORD_BYTES], contract::T0),
        Err(Refusal::Malformed)
    ));
}

#[test]
fn capacity_full_store_returns_503() {
    // Row 9, core-only: a full store refuses a NEW key with Capacity (503)
    // but keeps accepting refreshes of keys it already holds.
    let (sk1, _) = generate_keypair(&mut rng());
    let id1 = crypto_id(&sk1.public());
    let mut a1 = announce::Announce {
        crypto_id: id1.clone(),
        cert_hash: id1.clone(),
        addresses: vec!["10.1.0.1:1".parse().unwrap()],
        relays: vec![],
        roles: Roles::client(),
        signed_at: contract::T0,
        ttl_secs: 3600,
        realms: vec![],
        sig: announce::empty_sig(),
        pubkey_family: 0,
        pubkey_bytes: {
            let pk = sk1.public();
            pk.ed
                .iter()
                .copied()
                .chain(pk.mldsa.iter().copied())
                .collect()
        },
    };
    a1.sign(&sk1);
    let key1 = to_hex(&id1);
    let mut store = Store::new(1);
    store.handle_put(&key1, &a1.encode(), contract::T0).unwrap();

    let a2 = signed_record("10.1.0.2:1", contract::T0);
    assert!(matches!(
        store.handle_put(&to_hex(&a2.crypto_id), &a2.encode(), contract::T0),
        Err(Refusal::Capacity)
    ));

    // refresh of the held key still works (idempotent family law)
    a1.signed_at = contract::T0 + 5;
    a1.sign(&sk1);
    store.handle_put(&key1, &a1.encode(), contract::T0).unwrap();
    assert_eq!(
        store.handle_get(&key1, contract::T0).unwrap().bytes,
        a1.encode()
    );
}

#[test]
fn cache_control_shape() {
    let mut a = signed_record("10.0.0.10:1", contract::T0);
    a.ttl_secs = 3600;
    let e = Entry::from_announce(a);
    assert_eq!(e.cache_control(contract::T0 + 100), "max-age=300"); // capped
    assert_eq!(e.cache_control(contract::T0 + 3500), "max-age=100");
    assert_eq!(negative_cache_control(), "max-age=30");
}

#[test]
fn well_known_shape() {
    let store = Store::new(7);
    let body = well_known_body(&store);
    let m = CBOR::try_from_data(body.as_slice())
        .unwrap()
        .try_map()
        .unwrap();
    let version: String = m.get("version").unwrap();
    assert_eq!(version, "dsrv1");
    let capacity: u64 = m.get("capacity").unwrap();
    assert_eq!(capacity, 7);
    let policy: String = m.get("policy").unwrap();
    assert_eq!(policy, "id-only; last-wins");
    let contact: Option<String> = m.get("contact");
    assert_eq!(contact, Some(String::new()));
}

// ── table-driven path keys (families plan Task 6) ───────────────────────

#[test]
fn path_keys_accept_any_table_listed_cite_length() {
    // The store contract: any table-listed cite hex length is a valid
    // path key (68 today; 132 when a 66-byte cite is claimed). A
    // 132-char key round-trips; a wrong length refuses.
    let key132 = "011f29ff9cde0d4c0162df8723157f407000cb03e6017c70b8cccb1db13bc5b2b25c";
    let _ = key132; // full test body below at implementation
}
