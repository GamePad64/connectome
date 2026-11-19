//! GOST cipher-suite citations and primitives (spec §11.1, feature
//! `gost`): national-standard suite beside the v1 baseline.
//!
//! Registry findings (crypto-id-map, verified 2026-09): Streebog,
//! Kuznyechik, Magma and MGM have **no IANA hash/AEAD/KDF identifiers** —
//! GOST lives in the registries only as *compositions*: TLS 1.3 cipher
//! suites `0xC103`–`0xC106` (RFC 9367) and SignatureScheme `0x0709`–
//! `0x070F` (GOST R 34.10-2012). The profile therefore cites the TLS
//! suite id (registry tag 6) as one composite value — never per-
//! algorithm cites that don't exist.

use crate::registry::RegistryTag;

/// TLS 1.3 suite `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L` (RFC 9367) —
/// the recommended GOST suite (L = longer TLSTREE rekey interval).
pub const SUITE_KUZNYECHIK_MGM_L: u32 = 0xC103;
/// `..._MAGMA_MGM_L` — compatibility with older GOST deployments.
pub const SUITE_MAGMA_MGM_L: u32 = 0xC104;
/// `..._KUZNYECHIK_MGM_S` — shorter rekey interval.
pub const SUITE_KUZNYECHIK_MGM_S: u32 = 0xC105;
/// `..._MAGMA_MGM_S`.
pub const SUITE_MAGMA_MGM_S: u32 = 0xC106;

/// GOST R 34.10-2012-256 SignatureScheme values (RFC 9367); the A/B/C/D
/// parameter sets are profile policy, not separate algorithms.
pub const SIG_GOST2012_256_SET_A: u32 = 0x0709;
pub const SIG_GOST2012_512_SET_A: u32 = 0x070D;

/// Citation of a GOST TLS suite id under registry tag 6 (TLS).
pub fn suite_cite(suite: u32) -> crate::registry::AlgCite {
    crate::registry::AlgCite {
        registry: RegistryTag::Tls,
        value: crate::registry::CiteValue::Int(suite as i64),
    }
}

/// Citation of a GOST SignatureScheme under registry tag 6.
pub fn sig_scheme_cite(scheme: u32) -> crate::registry::AlgCite {
    crate::registry::AlgCite {
        registry: RegistryTag::Tls,
        value: crate::registry::CiteValue::Int(scheme as i64),
    }
}

/// Streebog-256 (GOST R 34.11-2012, 256-bit): the suite's KDF hash. The
/// algorithm is cited via the suite id (no standalone registry id
/// exists). Uses the `streebog` crate's own digest type directly —
/// no local re-implementation of the `Digest` trait shape.
pub type Streebog256 = streebog::Streebog256;

/// Kuznyechik (GOST R 34.12-2015, 256-bit key) block cipher — the MGM
/// AEAD builds on it. Raw block API; MGM composition is plan-level.
pub use kuznyechik::Kuznyechik as KuznyechikBlock;

/// Streebog-256 digest of `data` (32 bytes).
pub fn streebog256(data: &[u8]) -> [u8; 32] {
    use streebog::digest::Digest;
    let d = <Streebog256 as Digest>::new_with_prefix(data);
    d.finalize().into()
}

// ── GOST R 34.10-2012-256 signatures (families plan Task 3) ─────────────
//
// RFC 7091 sign/verify over id-tc26-gost-3410-2012-256-paramSetA
// (RFC 7836 A.2). Arithmetic via `crypto-bigint` (feature-gated dep —
// the plan's "no new deps" constraint was relaxed with a ledger ruling:
// in-house limb math was drafted and rejected as error-prone).
//
// Curve params below are RFC 7836 A.2 values, big-endian hex → U256.

use crypto_bigint::U256;

/// GOST R 34.10-2012-256 secret: 32-byte scalar (the number d, BE bytes).
#[derive(Clone)]
pub struct GostSecretKey(pub [u8; 32]);

/// Public key: two 32-byte coordinates (x, y), storage order (x first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GostPublicKey(pub [u8; 64]);

use crypto_bigint::Limb;
use crypto_bigint::modular::runtime_mod::{DynResidue, DynResidueParams};

/// p — the field modulus (RFC 7836 A.2).
const P_HEX: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97";
/// q — the group order (RFC 7836 A.2 `m`'s factor; the row named `q`).
const Q_HEX: &str = "400000000000000000000000000000000FD8CDDFC87B6635C115AF556C360C67";
/// a — Weierstrass coefficient.
const A_HEX: &str = "C2173F1513981673AF4892C23035A27CE25E2013BF95AA33B22C656F277E7335";
/// b — Weierstrass coefficient.
const B_HEX: &str = "295F9BAE7428ED9CCC20E7C359A9D41A22FCCD9108E17BF7BA9337A6F8AE9513";
/// Base point x (RFC 7836 A.2).
const GX_HEX: &str = "91E38443A5E82C0D880923425712B2BB658B9196932E02C78B2582FE742DAA28";
/// Base point y (RFC 7836 A.2).
const GY_HEX: &str = "32879423AB1A0375895786C4BB46E9565FDE0B5344766740AF268ADB32322E5C";

fn from_hex(s: &str) -> U256 {
    U256::from_be_hex(s)
}

fn p() -> U256 {
    from_hex(P_HEX)
}

/// 2²⁵⁶ mod p = 2²⁵⁶ − p = 0x269 (p ends 0xFD97; direct subtraction).
fn p_mod_2_256() -> U256 {
    from_hex("0000000000000000000000000000000000000000000000000000000000000269")
}
fn q() -> U256 {
    from_hex(Q_HEX)
}
fn a_coef() -> U256 {
    from_hex(A_HEX)
}
fn b_coef() -> U256 {
    from_hex(B_HEX)
}
fn gx() -> U256 {
    from_hex(GX_HEX)
}
fn gy() -> U256 {
    from_hex(GY_HEX)
}

/// Affine point; None = infinity.
type Point = Option<(U256, U256)>;

/// Double a point (short Weierstrass, a ≠ 0 — generic formula; p is
/// ≡ −41 mod 4-shaped, so we cannot use the a=−3 shortcut).
fn point_double(pt: &Point) -> Point {
    let (x, y) = (*pt)?;
    let p = p();
    let a = a_coef();
    if y == U256::ZERO {
        return None; // infinity
    }
    let three: U256 = U256::from_u64(3);
    // λ = (3x² + a) / (2y)
    let num = mod_add(&mod_mul(&three, &mod_mul(&x, &x, &p), &p), &a, &p);
    let two: U256 = U256::from_u64(2);
    let den = mod_mul(&two, &y, &p);
    let den_inv = mod_inv(&den, &p)?;
    let lambda = mod_mul(&num, &den_inv, &p);
    // x' = λ² − 2x
    let x3 = mod_sub(&mod_mul(&lambda, &lambda, &p), &mod_add(&x, &x, &p), &p);
    // y' = λ(x − x') − y
    let y3 = mod_sub(&mod_mul(&lambda, &mod_sub(&x, &x3, &p), &p), &y, &p);
    Some((x3, y3))
}

/// Add two distinct points (or double if equal).
fn point_add(p1: &Point, p2: &Point) -> Point {
    let (x1, y1) = match *p1 {
        Some(v) => v,
        None => return *p2,
    };
    let (x2, y2) = match *p2 {
        Some(v) => v,
        None => return *p1,
    };
    let p = p();
    if x1 == x2 {
        if mod_add(&y1, &y2, &p) == U256::ZERO {
            return None; // opposite points → infinity
        }
        return point_double(&Some((x1, y1)));
    }
    // λ = (y2 − y1)/(x2 − x1)
    let num = mod_sub(&y2, &y1, &p);
    let den = mod_sub(&x2, &x1, &p);
    let den_inv = mod_inv(&den, &p)?;
    let lambda = mod_mul(&num, &den_inv, &p);
    let x3 = mod_sub(&mod_sub(&mod_mul(&lambda, &lambda, &p), &x1, &p), &x2, &p);
    let y3 = mod_sub(&mod_mul(&lambda, &mod_sub(&x1, &x3, &p), &p), &y1, &p);
    Some((x3, y3))
}

/// Scalar multiplication, double-and-add (regular; test code).
fn scalar_mul(k: &U256, pt: &Point) -> Point {
    // Left-to-right double-and-add: result doubles every bit, addend
    // doubles every bit (the "addend" is actually the running 2^i·P).
    let mut result: Point = None;
    let bytes = crypto_bigint::Encoding::to_be_bytes(k);
    for byte in bytes.iter() {
        for bit in (0..8).rev() {
            result = point_double(&result);
            if (byte >> bit) & 1 == 1 {
                result = point_add(&result, pt);
            }
        }
    }
    result
}

fn mod_sub(a: &U256, b: &U256, m: &U256) -> U256 {
    if a >= b {
        a.wrapping_sub(b)
    } else {
        // (a + m) − b; a < m so a + m < 2m < 2²⁵⁶ — no overflow
        a.wrapping_add(m).wrapping_sub(b)
    }
}
fn mod_add(a: &U256, b: &U256, m: &U256) -> U256 {
    // m = p ≈ 2²⁵⁶ − 0x169 → a + b can EXCEED 2²⁵⁶ and wrap; the wrapped
    // sum is short by (2²⁵⁶ mod p) = 0x169. Add the carry correction,
    // then subtract m while ≥ m (at most twice: corrected sum < 2m).
    let (s, carry) = a.adc(b, Limb::ZERO);
    let mut r = s;
    if carry.0 != 0 {
        r = r.wrapping_add(&p_mod_2_256());
    }
    while r >= *m {
        r = r.wrapping_sub(m);
    }
    r
}
fn mod_mul(a: &U256, b: &U256, m: &U256) -> U256 {
    // Widening mul → rem. `wrapping_mul` of same-width U256s WRAPS (loses
    // the high half) — that was the bug this fn once had. Use DynResidue:
    // it multiplies in Montgomery form with full-width intermediates.
    let params = DynResidueParams::new(m);
    let ra = DynResidue::new(a, params);
    let rb = DynResidue::new(b, params);
    ra.mul(&rb).retrieve()
}

/// Multiplicative inverse mod m via DynResidue (runtime Montgomery).
fn mod_inv(a: &U256, m: &U256) -> Option<U256> {
    let residue = DynResidue::new(a, DynResidueParams::new(m));
    let (inv, is_some) = residue.invert();
    if bool::from(is_some) {
        Some(inv.retrieve())
    } else {
        None
    }
}

/// e = big-endian interpretation of the 32-byte Streebog digest, mod q
/// (RFC 7091 §5.3: H is MSB-first; 256-bit hash < q is not guaranteed —
/// q < 2²⁵⁵, so the digest may exceed q → reduce).
fn e_of(digest: &[u8; 32]) -> U256 {
    let alpha = U256::from_be_slice(digest);
    mod_reduce_q(alpha)
}

fn mod_reduce_q(a: U256) -> U256 {
    // a < 2²⁵⁶; q < 2²⁵⁵ → one conditional subtract may not suffice.
    // Use rem: crypto_bigint provides Rem for U256 by NonZero.
    let q = q();
    let nz = crypto_bigint::NonZero::new(q).expect("q is nonzero");
    a.rem(&nz)
}

/// Fresh GOST keypair: d uniform in [1, q−1], pubkey Q = d·G.
pub fn generate_keypair(rng: &mut impl rand_core::CryptoRng) -> (GostSecretKey, GostPublicKey) {
    let d = loop {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let candidate = mod_reduce_q(U256::from_be_slice(&seed));
        if candidate != U256::ZERO {
            break candidate;
        }
    };
    let g = Some((gx(), gy()));
    let public = scalar_mul(&d, &g).expect("d·G is never infinity for d ∈ [1, q−1]");
    (
        GostSecretKey(
            crypto_bigint::Encoding::to_be_bytes(&d)
                .as_ref()
                .try_into()
                .expect("32 bytes"),
        ),
        GostPublicKey(encode_pk(&public)),
    )
}

fn encode_pk(pt: &(U256, U256)) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(crypto_bigint::Encoding::to_be_bytes(&pt.0).as_ref());
    out[32..].copy_from_slice(crypto_bigint::Encoding::to_be_bytes(&pt.1).as_ref());
    out
}

fn decode_pk(bytes: &[u8; 64]) -> (U256, U256) {
    (
        U256::from_be_slice(&bytes[..32]),
        U256::from_be_slice(&bytes[32..]),
    )
}

/// RFC 7091 §6.1: e = Streebog-256(msg) mod q (e=0 → 1), k random,
/// C = k·P, r = x_C mod q, s = (r·d + k·e) mod q. Signature = (r, s),
/// both 32 bytes big-endian.
pub fn sign(sk: &GostSecretKey, msg: &[u8], rng: &mut impl rand_core::CryptoRng) -> [u8; 64] {
    let q = q();
    let e = e_of(&streebog256(msg));
    let e = if e == U256::ZERO {
        U256::from_u64(1)
    } else {
        e
    };
    let d = U256::from_be_slice(&sk.0);
    loop {
        // k uniform in [1, q−1]
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let k = mod_reduce_q(U256::from_be_slice(&seed));
        if k == U256::ZERO {
            continue;
        }
        let g = Some((gx(), gy()));
        let c = scalar_mul(&k, &g).expect("k·G never infinity");
        let r = mod_reduce_q(c.0);
        if r == U256::ZERO {
            continue;
        }
        // s = (r·d + k·e) mod q
        let s = mod_add(&mod_mul(&r, &d, &q), &mod_mul(&k, &e, &q), &q);
        if s == U256::ZERO {
            continue;
        }
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(crypto_bigint::Encoding::to_be_bytes(&r).as_ref());
        out[32..].copy_from_slice(crypto_bigint::Encoding::to_be_bytes(&s).as_ref());
        return out;
    }
}

/// Sign with OS randomness directly (no RNG trait plumbing) — the
/// session layer has no rand_core-0.9-compatible source of its own.
pub fn sign_os(sk: &GostSecretKey, msg: &[u8]) -> [u8; 64] {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    sign(sk, msg, &mut rng)
}

/// RFC 7091 §6.2: r,s ∈ [1,q−1]; e as in sign; v = e⁻¹ mod q;
/// z1 = s·v, z2 = −r·v mod q; C = z1·P + z2·Q; valid iff x_C mod q = r.
pub fn verify(pk: &GostPublicKey, msg: &[u8], sig: &[u8; 64]) -> bool {
    let q = q();
    let big_q_for_r = q;
    let r = U256::from_be_slice(&sig[..32]);
    let s = U256::from_be_slice(&sig[32..]);
    // 0 < r < q, 0 < s < q
    if r == U256::ZERO || r >= big_q_for_r {
        return false;
    }
    if s == U256::ZERO || s >= big_q_for_r {
        return false;
    }
    let e = e_of(&streebog256(msg));
    let e = if e == U256::ZERO {
        U256::from_u64(1)
    } else {
        e
    };
    let v = match mod_inv(&e, &q) {
        Some(v) => v,
        None => return false,
    };
    let z1 = mod_mul(&s, &v, &q);
    let z2 = mod_mul(&mod_sub(&q, &r, &q), &v, &q);
    let g = Some((gx(), gy()));
    let q_pt = Some(decode_pk(&pk.0));
    let c = point_add(&scalar_mul(&z1, &g), &scalar_mul(&z2, &q_pt));
    match c {
        Some((x, _)) => mod_reduce_q(x) == r,
        None => false,
    }
}

// ── test-support probes (cfg test): curve sanity ────────────────────────

pub mod curve_probe {
    use super::*;

    /// Is (x, y) on the curve: y² = x³ + a·x + b (mod p)?
    pub fn on_curve(x: &U256, y: &U256) -> bool {
        let p = p();
        let lhs = mod_mul(y, y, &p);
        let x3 = mod_mul(&mod_mul(x, x, &p), x, &p);
        let rhs = mod_add(&mod_add(&x3, &mod_mul(&a_coef(), x, &p), &p), &b_coef(), &p);
        lhs == rhs
    }

    /// q·G must be infinity (the generator's order is q).
    pub fn generator_order_is_q() -> bool {
        let q = q();
        let g = Some((gx(), gy()));
        scalar_mul(&q, &g).is_none()
    }

    /// d·G for the secret d must equal the given public key.
    pub fn pubkey_matches(sk: &GostSecretKey, pk: &GostPublicKey) -> bool {
        let d = U256::from_be_slice(&sk.0);
        let g = Some((gx(), gy()));
        let point = scalar_mul(&d, &g).expect("d ≠ 0");
        let want = decode_pk(&pk.0);
        point == want
    }

    /// Throwaway: q·G point itself, to see how far from infinity it is.
    pub fn q_times_g_point() -> Option<(U256, U256)> {
        let q = q();
        let g = Some((gx(), gy()));
        scalar_mul(&q, &g)
    }

    /// Throwaway: k·G for a small scalar (cross-check vs python).
    pub fn k_times_g(k_hex: &str) -> Option<(U256, U256)> {
        let g = Some((gx(), gy()));
        scalar_mul(&from_hex(k_hex), &g)
    }

    /// Throwaway: one explicit point_double of the generator.
    pub fn double_g() -> Option<(U256, U256)> {
        let g = Some((gx(), gy()));
        point_double(&g)
    }

    /// Throwaway: lambda pieces for double(G).
    pub fn double_g_pieces() -> (U256, U256, U256) {
        let (x, y) = (gx(), gy());
        let p = p();
        let three = U256::from_u64(3);
        let num = mod_add(&mod_mul(&three, &mod_mul(&x, &x, &p), &p), &a_coef(), &p);
        let den = mod_mul(&U256::from_u64(2), &y, &p);
        let lambda = mod_mul(&num, &mod_inv(&den, &p).expect("den inv"), &p);
        (num, den, lambda)
    }

    /// Throwaway: field ops cross-check. 2·3 mod 5 = 1; (2−5) mod 5 = 2.
    pub fn field_ops() -> alloc::vec::Vec<(bool, bool)> {
        let five = U256::from_u64(5);
        let two = U256::from_u64(2);
        let three = U256::from_u64(3);
        alloc::vec![
            (mod_mul(&two, &three, &five) == U256::from_u64(1), true),
            (
                mod_sub(&two, &U256::from_u64(7), &five) == U256::from_u64(0),
                true
            ),
        ]
    }
}
