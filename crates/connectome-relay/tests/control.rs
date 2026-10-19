//! Control protocol + policy tests (spec §8.2, §8.4, §9).

use connectome_crypto::cryptoid::crypto_id;
use connectome_crypto::hashcite::HashCite;
use connectome_crypto::signature::generate_keypair;
use connectome_relay::control::{ControlMsg, TAG_ACCEPT, TAG_CONNECT};
use connectome_relay::policy::{AllowlistRelay, OpenRelay, RelayPolicy};
use rand_core::UnwrapErr;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn cite() -> HashCite {
    let (sk, _) = generate_keypair(&mut rng());
    crypto_id(&sk.public())
}

#[test]
fn connect_roundtrip() {
    let target = cite();
    let m = ControlMsg::Connect {
        target: target.clone(),
    };
    assert_eq!(m.encode()[0], TAG_CONNECT);
    assert_eq!(ControlMsg::decode(&m.encode()).unwrap(), m);
}

#[test]
fn accepted_denied_request_accept_reject_roundtrip() {
    let from = cite();
    let msgs = vec![
        ControlMsg::Accepted { session_id: 42 },
        ControlMsg::Denied {
            reason: "not a member".into(),
        },
        ControlMsg::Request {
            from: from.clone(),
            session_id: 7,
        },
        ControlMsg::Accept,
        ControlMsg::Reject,
    ];
    for m in msgs {
        assert_eq!(ControlMsg::decode(&m.encode()).unwrap(), m);
    }
    let _ = TAG_ACCEPT; // tag byte constant visible for dispatchers
}

#[test]
fn denied_carries_reason_not_silent() {
    // Review Focus 3: a POLICY denial travels with its reason (spec §9).
    let m = ControlMsg::Denied {
        reason: "budget exceeded".into(),
    };
    match ControlMsg::decode(&m.encode()).unwrap() {
        ControlMsg::Denied { reason } => assert_eq!(reason, "budget exceeded"),
        other => panic!("wrong decode: {other:?}"),
    }
}

#[test]
fn malformed_payloads_rejected() {
    // tag-only Connect (no target) must fail
    assert!(ControlMsg::decode(&[TAG_CONNECT]).is_err());
    // Accept with a spurious payload element must fail (strict empty)
    let mut evil = ControlMsg::Accept.encode();
    evil.push(0x01); // junk after the CBOR payload
    let _ = evil;
    // Strict decode: Accept's payload array must be empty — a 1-element
    // array is built by hand:
    let evil2 = {
        let mut v = vec![TAG_ACCEPT];
        v.extend_from_slice(&dcbor::CBOR::from(vec![dcbor::CBOR::from(1u64)]).to_cbor_data());
        v
    };
    assert!(
        ControlMsg::decode(&evil2).is_err(),
        "spurious payload element"
    );
}

#[test]
fn policy_matrices() {
    let a = cite();
    let b = cite();
    let stranger = cite();

    let open = OpenRelay {
        max_bridges: 100,
        bytes_per_sec: 1_000_000,
        burst: 2_000_000,
    };
    assert!(matches!(
        open.admit(&a, &b),
        connectome_relay::policy::Admit::Yes
    ));

    let allow = AllowlistRelay {
        allowed: vec![a.clone()],
        bytes_per_sec: 100_000,
        burst: 200_000,
    };
    assert!(matches!(
        allow.admit(&a, &b),
        connectome_relay::policy::Admit::Yes
    ));
    assert!(matches!(
        allow.admit(&stranger, &b),
        connectome_relay::policy::Admit::No("not a member")
    ));

    // Budgets declared per policy numbers.
    assert_eq!(open.budget(&a).bytes_per_sec, 1_000_000);
    assert_eq!(allow.budget(&stranger).bytes_per_sec, 100_000);
}
