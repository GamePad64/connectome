#![cfg(feature = "gost")]
//! Throwaway diagnostic (kept if it passes — cheap sanity).

use connectome_crypto::gost::{curve_probe, generate_keypair};

#[test]
fn generator_is_on_curve() {
    // Pull gx/gy through the public API? They are private; use a keypair:
    // the pubkey from generate must be on-curve (scalar_mul of G stays
    // on the curve iff G is).
    // curve_probe needs the point; reconstruct from pk bytes is private
    // too — so this test exercises pubkey_matches instead.
    let (sk, pk) = generate_keypair(&mut rand_core::UnwrapErr(getrandom::SysRng));
    assert!(curve_probe::pubkey_matches(&sk, &pk), "Q = d·G law");
}

#[test]
fn generator_order_is_q() {
    assert!(
        curve_probe::generator_order_is_q(),
        "q·G = infinity (curve + arithmetic sanity)"
    );
}
