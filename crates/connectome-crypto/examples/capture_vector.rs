//! One-shot: writes tests/vectors/mldsa_sk.bin and prints the regression
//! block for composite-regression.md. Deterministic except for the ML-DSA
//! keygen seed, which is why the seed is captured once and kept
//! (seed-form ruling 2026-10-17: the file stores the 32-byte ML-DSA seed).
use connectome_crypto::signature::{CompositeSecretKey, generate_keypair};

/// Anchored to the crate dir so the run cwd does not matter (tests read
/// the same files relative to the package root, where `cargo test` runs).
const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors");

fn main() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng); // SysRng is TryCryptoRng; UnwrapErr makes it CryptoRng
    // Only the ML-DSA half is captured; the Ed25519 half stays the fixed
    // test seed so the golden vector pins a fully deterministic key.
    let (_fresh, mldsa_seed) = generate_keypair(&mut rng);
    let ed_seed = [0x42u8; 32];
    let sk = CompositeSecretKey::from_parts(&ed_seed, &mldsa_seed).unwrap();
    std::fs::create_dir_all(VECTORS).unwrap();
    std::fs::write(format!("{VECTORS}/mldsa_sk.bin"), mldsa_seed).unwrap();
    std::fs::write(
        format!("{VECTORS}/ed_pk_hex.txt"),
        format!("{}\n", hex(&sk.public().ed)),
    )
    .unwrap();
    let list = sk.sign(b"connectome vector 1");
    let mut buf = [0u8; 16384];
    let n = list.encode(&mut buf).unwrap();
    std::fs::write(
        format!("{VECTORS}/sig_list_hex.txt"),
        format!("{}\n", hex(&buf[..n])),
    )
    .unwrap();
    println!("ed_pk_hex      = {}", hex(&sk.public().ed));
    println!("mldsa_pk_hex   = {}", hex(&sk.public().mldsa));
    println!("msg            = \"connectome vector 1\"");
    println!("sig_list_hex   = {}", hex(&buf[..n]));
}

fn hex(b: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(b)
}
