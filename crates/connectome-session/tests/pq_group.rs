#[test]
fn default_provider_negotiates_x25519mlkem768() {
    // spec's PQ story (§3.3) rests on TLS stack offering hybrid
    // group. aws-lc-rs loses it on dependency bump, fails first.
    assert!(connectome_session::tls::provider_ready());
}
