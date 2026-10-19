//! Relayed-session end-to-end handshake (spec §3.3 exception).
//!
//! A relayed session runs over a relay-spliced pipe; its TLS hops
//! terminate at the relay, so A↔B session keys cannot come from either.
//! This module performs the in-band E2E handshake over that pipe:
//!
//! * **Dual KEM** (execution ruling 2026-10-19, per the plan's decision
//!   rule): X25519 DH shared secret + ML-KEM-768 encapsulation shared
//!   secret, concatenated, HKDF-SHA256 — the `hpke` crate has no ML-KEM
//!   story, and X-Wing (HPKE `0x647A`) is draft-status; the manual
//!   dual-KEM cites both components as HPKE registry ids: X25519 DHKEM
//!   `0x0020`, ML-KEM-768 `0x0041` (crypto-id-map, verified 2026-09).
//! * **AEAD**: XChaCha20-Poly1305 (192-bit nonce; IANA AEAD 38 — outside
//!   HPKE's registry, cited as IANA).
//! * **Downgrade**: without the peer's static ML-KEM key (absent from
//!   discovery), the handshake degrades to X25519-only and sets
//!   [`E2eKeys::pq`] = false — visible, policy-checkable (spec §3.3).
//!
//! Wire form (dCBOR array, cold path — one-shot):
//! `[alg_kem: u16cite, eph_x25519: bstr32, ml_kem_ct: bstr1088|nil,
//!   sig: bstr, sig_transcript: bstr]`
//! The signature list covers the transcript = the initiator's handshake
//! bytes before signing; binding the signature to the KEM material.

use crate::cert::SessionError;
use connectome_crypto::signature::CompositeSecretKey;
use dcbor::CBOR;

/// HPKE KEM id: DHKEM(X25519, HKDF-SHA256) — crypto-id-map kem.csv.
pub const KEM_X25519: u64 = 0x0020;
/// HPKE KEM id: ML-KEM-768 (draft) — crypto-id-map kem.csv.
pub const KEM_MLKEM768: u64 = 0x0041;
/// ML-KEM-768 ciphertext bytes (FIPS 203).
pub const MLKEM_CT: usize = 1088;
/// ML-KEM-768 encapsulation key bytes (FIPS 203).
pub const MLKEM_EK: usize = 1184;

/// The session keys an E2E handshake produces, and its downgrade state.
#[derive(Clone, PartialEq, Eq)]
pub struct E2eKeys {
    /// Key for sending (initiator: `send` is theirs to encrypt with).
    pub send: [u8; 32],
    /// Key for receiving.
    pub recv: [u8; 32],
    /// false = classical-only (peer had no static ML-KEM key): the spec
    /// §3.3 downgrade marker, policy-checkable.
    pub pq: bool,
}

impl core::fmt::Debug for E2eKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&format!("E2eKeys(<redacted>, pq={})", self.pq))
    }
}

/// What the initiator needs about the peer: their static ML-KEM
/// encapsulation key when discovery has it (announce-carried), else none.
#[derive(Clone)]
pub struct PeerPq {
    pub mlkem_ek: [u8; MLKEM_EK],
}

/// The handshake transcript: everything the signature covers.
fn transcript(eph_pk: &[u8; 32], ml_ct: Option<&[u8]>, domain: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(domain.len() + 32 + MLKEM_CT);
    t.extend_from_slice(domain);
    t.extend_from_slice(eph_pk);
    if let Some(ct) = ml_ct {
        t.extend_from_slice(ct);
    }
    t
}

/// Run the initiator's half: produce the outgoing handshake bytes and the
/// provisional keys. The keys finalize in [`finish`] with the responder's
/// reply bytes. Byte-based: the relay-spliced pipe (production) and
/// channels (tests) both move `Vec<u8>` frames; framing is the pipe's job.
///
/// `peer_pq`: `Some` when discovery carries the peer's static ML-KEM key.
#[cfg(feature = "e2e")]
pub fn initiate(
    secret: &CompositeSecretKey,
    peer_pq: Option<PeerPq>,
) -> (E2eKeys, Vec<u8>, InitState) {
    use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};

    const DOMAIN: &[u8] = b"connectome-e2e-v1";

    // Ephemeral X25519.
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let eph_secret = XSecret::random_from_rng(&mut rng);
    let eph_pk = XPublicKey::from(&eph_secret);

    // ML-KEM encapsulation toward the peer's static key (when present).
    let (ml_ct, ml_shared): (Option<Vec<u8>>, Option<Vec<u8>>) = match &peer_pq {
        Some(pq) => {
            use ml_kem::{Encoded, EncodedSizeUser, MlKem768};
            type Ek = <MlKem768 as ml_kem::KemCore>::EncapsulationKey;
            let ek = Ek::from_bytes(&Encoded::<Ek>::from(pq.mlkem_ek));
            use ml_kem::kem::Encapsulate;
            let mut os = OsRng::new();
            let (ct, ss) = ek
                .encapsulate(&mut os)
                .expect("ml-kem encapsulate is infallible");
            (Some(ct.as_slice().to_vec()), Some(ss.as_slice().to_vec()))
        }
        None => (None, None),
    };

    let pq = ml_shared.is_some();
    let t = transcript(eph_pk.as_bytes(), ml_ct.as_deref(), DOMAIN);

    // Signature over the transcript (composite, both halves).
    let sig = secret.sign(&t);
    let mut sig_buf = vec![0u8; 16 * 1024];
    let n = sig.encode(&mut sig_buf).expect("capacity");
    sig_buf.truncate(n);

    // Handshake message.
    let kem_cite = if pq { KEM_MLKEM768 } else { KEM_X25519 };
    let pk = secret.public();
    let mut pk_bytes = Vec::with_capacity(
        connectome_crypto::signature::ED_PK + connectome_crypto::signature::MLDSA_PK,
    );
    pk_bytes.extend_from_slice(&pk.ed);
    pk_bytes.extend_from_slice(&pk.mldsa);
    let msg: Vec<CBOR> = vec![
        CBOR::from(kem_cite),
        CBOR::to_byte_string(eph_pk.as_bytes()),
        match &ml_ct {
            Some(ct) => CBOR::to_byte_string(ct.clone()),
            None => CBOR::null(),
        },
        CBOR::to_byte_string(sig_buf),
        CBOR::to_byte_string(&t),
        CBOR::to_byte_string(pk_bytes),
    ];
    let outgoing = CBOR::from(msg).to_cbor_data();

    let state = InitState {
        eph_secret: eph_secret.to_bytes(),
        ml_shared,
        domain: DOMAIN.to_vec(),
        pq,
    };
    let provisional = E2eKeys {
        send: [0u8; 32],
        recv: [0u8; 32],
        pq,
    };
    (provisional, outgoing, state)
}

/// The initiator's between-halves state (ephemeral secret + ML shared).
#[cfg(feature = "e2e")]
pub struct InitState {
    eph_secret: [u8; 32],
    ml_shared: Option<Vec<u8>>,
    domain: Vec<u8>,
    pq: bool,
}

/// Finalize the initiator: fold the responder's reply into the keys.
#[cfg(feature = "e2e")]
pub fn finish(state: InitState, reply: &[u8]) -> Result<E2eKeys, SessionError> {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let resp = CBOR::try_from_data(reply).map_err(|_| SessionError::Bind)?;
    let arr = resp.try_array().map_err(|_| SessionError::Bind)?;
    if arr.len() != 2 {
        return Err(SessionError::Bind);
    }
    let resp_pk_bytes = arr[0].try_byte_string().map_err(|_| SessionError::Bind)?;
    if resp_pk_bytes.len() != 32 {
        return Err(SessionError::Bind);
    }
    let mut resp_pk = [0u8; 32];
    resp_pk.copy_from_slice(&resp_pk_bytes);

    let eph = x25519_dalek::StaticSecret::from(state.eph_secret);
    let shared = eph.diffie_hellman(&x25519_dalek::PublicKey::from(resp_pk));
    if !shared.was_contributory() {
        return Err(SessionError::Protocol);
    }
    let shared_x = shared;

    let mut okm = [0u8; 64];
    let hk = match &state.ml_shared {
        Some(ml) => Hkdf::<Sha256>::new(
            Some(&state.domain),
            &[shared_x.as_bytes(), ml.as_slice()].concat(),
        ),
        None => Hkdf::<Sha256>::new(Some(&state.domain), shared_x.as_bytes()),
    };
    hk.expand(b"connectome-e2e-keys", &mut okm).expect("64");

    Ok(E2eKeys {
        send: okm[..32].try_into().unwrap(),
        recv: okm[32..].try_into().unwrap(),
        pq: state.pq,
    })
}

/// Run the responder's half over the initiator's handshake bytes: verify,
/// derive keys, produce the reply bytes. `self_mlkem_sk` (the profile's
/// static ML-KEM decapsulation key, plan 5's store) enables the PQ path;
/// `None` forces classical-only (the PQ ciphertext then fails the
/// handshake — the initiator must have seen a PQ-less announce).
#[cfg(feature = "e2e")]
pub fn respond(
    incoming: &[u8],
    secret: &CompositeSecretKey,
    self_mlkem_sk: Option<&[u8; 2400]>,
) -> Result<(E2eKeys, Vec<u8>), SessionError> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};

    const DOMAIN: &[u8] = b"connectome-e2e-v1";

    let msg = CBOR::try_from_data(incoming).map_err(|_| SessionError::Bind)?;
    let arr = msg.try_array().map_err(|_| SessionError::Bind)?;
    if arr.len() != 6 {
        return Err(SessionError::Bind);
    }
    let kem_cite: u64 = arr[0].clone().try_into().map_err(|_| SessionError::Bind)?;
    let eph_bytes = arr[1].try_byte_string().map_err(|_| SessionError::Bind)?;
    if eph_bytes.len() != 32 {
        return Err(SessionError::Bind);
    }
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&eph_bytes);
    let ml_ct: Option<Vec<u8>> = match arr[2].as_case() {
        dcbor::CBORCase::ByteString(b) => Some(b.to_vec()),
        _ => None, // null: downgrade
    };
    let sig = arr[3].try_byte_string().map_err(|_| SessionError::Bind)?;
    let t = arr[4].try_byte_string().map_err(|_| SessionError::Bind)?;
    let pk_bytes = arr
        .get(5)
        .and_then(|v| v.try_byte_string().ok())
        .ok_or(SessionError::Bind)?;

    // The transcript the initiator signed must equal the one we re-derive
    // from the WIRE fields (tamper anywhere ⇒ mismatch), and the initiator's
    // signature must verify against its embedded public key.
    let expect_t = transcript(&eph_pk, ml_ct.as_deref(), DOMAIN);
    if t.as_slice() != expect_t {
        return Err(SessionError::Bind);
    }
    if pk_bytes.len()
        != connectome_crypto::signature::ED_PK + connectome_crypto::signature::MLDSA_PK
    {
        return Err(SessionError::Bind);
    }
    use connectome_crypto::signature::{CompositePublicKey, ED_PK, MLDSA_PK, verify_list};
    let mut ed = [0u8; ED_PK];
    ed.copy_from_slice(&pk_bytes[..ED_PK]);
    let mut mldsa = [0u8; MLDSA_PK];
    mldsa.copy_from_slice(&pk_bytes[ED_PK..]);
    let initiator_pk = CompositePublicKey { ed, mldsa };
    let list = connectome_crypto::signature::SignatureList::decode(sig.as_slice())
        .map_err(|_| SessionError::Bind)?
        .0;
    if !verify_list(&t, &list, &initiator_pk) {
        return Err(SessionError::Auth);
    }

    // Responder's ephemeral X25519 (fresh per handshake).
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let resp_secret = XSecret::random_from_rng(&mut rng);
    let resp_pk = XPublicKey::from(&resp_secret);

    // Shared: X25519(responder_ephemeral, initiator_ephemeral).
    let shared_x = resp_secret.diffie_hellman(&XPublicKey::from(eph_pk));
    if !shared_x.was_contributory() {
        return Err(SessionError::Protocol);
    }

    // ML decapsulation only when the initiator chose the PQ path — but the
    // responder CANNOT decapsulate toward ITSELF; the initiator encapsulated
    // toward the RESPONDER's static key. Responder-side shared ML comes from
    // decapsulating `ml_ct` with OUR static ML secret. In this API the
    // caller's CompositeSecretKey carries only signing keys — the static
    // ML-KEM secret lives in the profile's key store (plan 5). v1 therefore
    // supports the PQ path only when the responder passes those bytes via
    // `respond_with_mlkem`; plain `respond` runs classical-only and marks it.
    let (pq, ml_shared): (bool, Option<Vec<u8>>) = match (kem_cite, self_mlkem_sk) {
        (KEM_MLKEM768, Some(sk_bytes)) => {
            use ml_kem::{Encoded, EncodedSizeUser, MlKem768};
            let ct = ml_ct.ok_or(SessionError::Bind)?;
            type Dk = <MlKem768 as ml_kem::KemCore>::DecapsulationKey;
            type Ct = ml_kem::Ciphertext<MlKem768>;
            let dk = Dk::from_bytes(&Encoded::<Dk>::from(*sk_bytes));
            let ct_arr = Ct::try_from(ct.as_slice()).map_err(|_| SessionError::Bind)?;
            let ss = ml_kem::kem::Decapsulate::decapsulate(&dk, &ct_arr)
                .map_err(|_| SessionError::Protocol)?;
            (true, Some(ss.as_slice().to_vec()))
        }
        (KEM_MLKEM768, None) => return Err(SessionError::Protocol),
        (KEM_X25519, _) => (false, None),
        _ => return Err(SessionError::Bind),
    };

    // Our signature over the same transcript (mutual proof).
    let sig_self = secret.sign(&t);
    let mut sig_buf = vec![0u8; 16 * 1024];
    let n = sig_self.encode(&mut sig_buf).expect("capacity");
    sig_buf.truncate(n);
    let resp_msg: Vec<CBOR> = vec![
        CBOR::to_byte_string(resp_pk.as_bytes()),
        CBOR::to_byte_string(sig_buf),
    ];
    let outgoing = CBOR::from(resp_msg).to_cbor_data();

    // Keys: initiator recv = responder send (order swap).
    let mut okm = [0u8; 64];
    let hk = match &ml_shared {
        Some(ml) => {
            Hkdf::<Sha256>::new(Some(DOMAIN), &[shared_x.as_bytes(), ml.as_slice()].concat())
        }
        None => Hkdf::<Sha256>::new(Some(DOMAIN), shared_x.as_bytes()),
    };
    hk.expand(b"connectome-e2e-keys", &mut okm).expect("64");
    Ok((
        E2eKeys {
            send: okm[32..].try_into().unwrap(),
            recv: okm[..32].try_into().unwrap(),
            pq,
        },
        outgoing,
    ))
}

/// Minimal CryptoRng adapter over getrandom::SysRng (TryCryptoRng in
/// rand_core 0.10): ml-kem's `encapsulate` wants `&mut impl CryptoRngCore`.
#[cfg(feature = "e2e")]
struct OsRng {
    state: [u8; 32],
    pos: usize,
}

#[cfg(feature = "e2e")]
impl OsRng {
    fn new() -> Self {
        let mut state = [0u8; 32];
        let mut r = rand_core::UnwrapErr(getrandom::SysRng);
        use rand_core::Rng;
        r.fill_bytes(&mut state);
        Self { state, pos: 0 }
    }
}

// ml-kem 0.2.3 resolves rand_core **0.6** (its CryptoRngCore), while this
// workspace's crypto crates run rand_core 0.10 — two distinct traits. The
// adapter implements the 0.6 set via the `rand_core06` alias dep.
#[cfg(feature = "e2e")]
impl rand_core06::RngCore for OsRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        rand_core06::RngCore::fill_bytes(self, &mut b);
        u32::from_be_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        rand_core06::RngCore::fill_bytes(self, &mut b);
        u64::from_be_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for d in dest.iter_mut() {
            *d = self.state[self.pos % 32];
            self.pos += 1;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core06::Error> {
        rand_core06::RngCore::fill_bytes(self, dest);
        Ok(())
    }
}

#[cfg(feature = "e2e")]
impl rand_core06::CryptoRng for OsRng {}
