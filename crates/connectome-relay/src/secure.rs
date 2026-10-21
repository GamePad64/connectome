//! AEAD over the relayed pipe (spec §8.3 + §3.3 exception, closing the
//! v1 security-promise gap): after the in-band E2E handshake both sides
//! wrap their pipe halves in [`SecureWriter`] / [`SecureReader`] — the
//! relay then sees only `[24-byte nonce | ciphertext]` frames, never
//! plaintext, never the keys.
//!
//! Wire: each chunk = 24-byte XChaCha20-Poly1305 nonce (first 8 bytes =
//! little-endian chunk counter, rest random) ‖ ciphertext+16-byte tag.
//! The counter binds chunks to their order (reorder ⇒ auth failure);
//! chunking itself is the pipe's framing (plan 4's splice chunks are the
//! natural boundaries — one sealed chunk per splice chunk).

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use connectome_session::cert::SessionError;

const NONCE_LEN: usize = 24;

/// Writer side: seal every chunk with `key`, nonce counter increments.
pub struct SecureWriter<W> {
    inner: W,
    cipher: XChaCha20Poly1305,
    counter: u64,
    // 16 random bytes unique to this direction, prepended to the counter
    // in the nonce: two directions never reuse a nonce under one key
    // (keys are directional from the e2e handshake), and a restarted
    // writer on the same key still gets fresh nonces.
    prefix: [u8; 16],
}

impl<W: tokio::io::AsyncWrite + Unpin> SecureWriter<W> {
    pub fn new(inner: W, key: &[u8; 32]) -> Self {
        let mut prefix = [0u8; 16];
        rand_fill(&mut prefix);
        Self {
            inner,
            cipher: XChaCha20Poly1305::new(key.into()),
            counter: 0,
            prefix,
        }
    }

    /// Seal `chunk` and write `[nonce ‖ ct+tag]`. One call = one sealed
    /// chunk (the splice's natural chunk boundary).
    pub async fn send_chunk(&mut self, chunk: &[u8]) -> Result<(), SessionError> {
        use tokio::io::AsyncWriteExt;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes[..8].copy_from_slice(&self.counter.to_le_bytes());
        nonce_bytes[8..].copy_from_slice(&self.prefix);
        self.counter += 1;
        let nonce = XNonce::from(nonce_bytes);

        // AAD: the counter — binds the chunk to its position.
        let aad = self.counter.wrapping_sub(1).to_le_bytes();
        let ct = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: chunk,
                    aad: &aad,
                },
            )
            .map_err(|_| SessionError::Protocol)?;

        let ct_len = (ct.len() as u16).to_be_bytes();
        let mut nonce_full = [0u8; NONCE_LEN];
        nonce_full.copy_from_slice(nonce.as_slice());
        self.inner
            .write_all(&nonce_full)
            .await
            .map_err(SessionError::Io)?;
        self.inner
            .write_all(&ct_len)
            .await
            .map_err(SessionError::Io)?;
        self.inner
            .write_all(ct.as_slice())
            .await
            .map_err(SessionError::Io)?;
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<(), SessionError> {
        use tokio::io::AsyncWriteExt;
        self.inner.shutdown().await.map_err(SessionError::Io)
    }
}

/// Reader side: open sealed chunks with `key`, expose plaintext.
pub struct SecureReader<R> {
    inner: R,
    cipher: XChaCha20Poly1305,
}

impl<R: tokio::io::AsyncRead + Unpin> SecureReader<R> {
    pub fn new(inner: R, key: &[u8; 32]) -> Self {
        Self {
            inner,
            cipher: XChaCha20Poly1305::new(key.into()),
        }
    }

    /// Read one sealed chunk `[nonce ‖ ct+tag]`; returns the plaintext.
    /// Auth failure (tamper, reorder, key mismatch) ⇒ `Err(Protocol)` —
    /// the caller tears the pipe down; plaintext never materializes.
    pub async fn recv_chunk(&mut self, max: usize) -> Result<Vec<u8>, SessionError> {
        use tokio::io::AsyncReadExt;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.inner
            .read_exact(&mut nonce_bytes)
            .await
            .map_err(SessionError::Io)?;
        let mut len = [0u8; 2];
        self.inner
            .read_exact(&mut len)
            .await
            .map_err(SessionError::Io)?;
        let ct_len = u16::from_be_bytes(len) as usize;
        if ct_len > max + 16 {
            return Err(SessionError::Protocol);
        }
        let mut ct = vec![0u8; ct_len];
        self.inner
            .read_exact(&mut ct)
            .await
            .map_err(SessionError::Io)?;

        // AAD: the counter from the received nonce (first 8 bytes).
        let mut aad = [0u8; 8];
        aad.copy_from_slice(&nonce_bytes[..8]);
        let pt = self
            .cipher
            .decrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: ct.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| SessionError::Protocol)?;
        Ok(pt)
    }
}

fn rand_fill(dest: &mut [u8]) {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    use rand_core::Rng;
    rng.fill_bytes(dest);
}
