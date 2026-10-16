# Test vectors

- `mldsa_sk.bin` — ML-DSA-65 **seed** (32 bytes) of the regression key
  (seed-form ruling 2026-10-17).
- `ed_pk_hex.txt` — hex Ed25519 public key of the same composite key
  (Ed seed fixed at `0x42`×32).
- `sig_list_hex.txt` — hex SignatureList over `"connectome vector 1"`.
- `composite-regression.md` — provenance + wire anatomy.

Regenerate via `cargo run -p connectome-crypto --example capture_vector`
(overwrites all four); only do that deliberately — the golden test pins
these bytes (spec §10: a change here is a spec event).
