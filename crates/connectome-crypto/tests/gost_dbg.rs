#![cfg(feature = "gost")]
// throwaway: probe small scalars through curve_probe
use connectome_crypto::gost::curve_probe;

#[test]
fn probe_small_scalars() {
    let ks = [
        "0000000000000000000000000000000000000000000000000000000000000002",
        "0000000000000000000000000000000000000000000000000000000000000003",
        "0000000000000000000000000000000000000000000000000000000000000005",
    ];
    for k in ks {
        println!("{k}·G = {:?}", curve_probe::k_times_g(k));
    }
    println!("q·G = {:?}", curve_probe::q_times_g_point());
    println!("double_g = {:?}", curve_probe::double_g());
    println!("field_ops = {:?}", curve_probe::field_ops());
    let (n, d, l) = curve_probe::double_g_pieces();
    println!("num = {n:x}");
    println!("den = {d:x}");
    println!("lambda = {l:x}");
}
