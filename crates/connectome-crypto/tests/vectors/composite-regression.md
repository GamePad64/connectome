# Composite signature regression vector

Regression vector, captured 2026-10-17; **not an official ML-DSA test
vector** — regenerate deliberately when algorithms change (edit
`examples/capture_vector.rs`, rerun it, commit the new files together).

Storage form per the seed-form ruling 2026-10-17: the key material file
`mldsa_sk.bin` holds the **32-byte ML-DSA-65 seed** (the earlier plan
stored a 2560-byte expanded key, which does not exist for ML-DSA-65 —
that size is ML-DSA-44's expanded SK; ml-dsa 0.1.1's only validated
full-key constructor is `SigningKey::from_seed(&[u8; 32])`).

## Key construction

- Ed25519 seed: `0x42` repeated 32 times (fixed, deterministic).
- ML-DSA-65 seed: `mldsa_sk.bin` (32 bytes, random once — this file).

## Captured values (source of truth: the `.txt` files)

The golden test `golden_vector_stability` in `tests/signatures.rs`
compares against the `.txt` files byte-for-byte; the prose below records
only what is small enough to transcribe safely. Full values:

- `ed_pk_hex.txt` — Ed25519 public key, verified transcription:

  ```
  2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12
  ```

- `sig_list_hex.txt` — hex SignatureList over `msg = "connectome
  vector 1"` (3382 bytes when decoded; starts `0201250040`, ends
  `...060e171f272e`). The ML-DSA-65 pk (1952 B) and signature (3309 B)
  printed by the example are derivable from the seed file — rerun
  `cargo run -p connectome-crypto --example capture_vector` with the
  same `mldsa_sk.bin` in place to reproduce them exactly.

## Wire anatomy of sig_list_hex (3382 bytes)

`02` count ‖ `01` (COSEAlg) `25` (zigzag −19 = Ed25519) `0040` (64)
‖ 64 B Ed25519 sig ‖ `01` `61` (zigzag −49 = ML-DSA-65) `0ced` (3309)
‖ 3309 B ML-DSA-65 sig.
