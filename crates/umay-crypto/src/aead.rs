//! XChaCha20-Poly1305 with random nonces only.

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::{CryptoError, rng};

/// XChaCha20-Poly1305 nonce length (192 bits).
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// Length of a wrapped 32-byte key: ciphertext plus tag.
pub const WRAPPED_KEY_LEN: usize = 32 + TAG_LEN;

/// Output of an encryption: a fresh random nonce and `ciphertext || tag`.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    /// Random nonce used for this encryption.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext followed by the 16-byte tag.
    pub ciphertext: Vec<u8>,
}

/// A wrapped 32-byte key (Vault Key) with its nonce.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WrappedKey {
    /// Random nonce used for this wrap.
    pub nonce: [u8; NONCE_LEN],
    /// 32-byte ciphertext followed by the tag.
    pub ciphertext: [u8; WRAPPED_KEY_LEN],
}

impl core::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Ciphertext is not secret, but printing it is never useful.
        f.debug_struct("Sealed").field("ciphertext_len", &self.ciphertext.len()).finish_non_exhaustive()
    }
}

/// Encrypts `plaintext` under `key` with a fresh random nonce.
pub(crate) fn seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Sealed, CryptoError> {
    let nonce: [u8; NONCE_LEN] = rng::array()?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut buf = Vec::new();
    buf.try_reserve_exact(plaintext.len().saturating_add(TAG_LEN)).map_err(|_| CryptoError::OutOfMemory)?;
    buf.extend_from_slice(plaintext);
    // Encryption only fails for inputs longer than the cipher allows (~256 GiB).
    cipher.encrypt_in_place(&XNonce::from(nonce), aad, &mut buf).map_err(|_| CryptoError::Authentication)?;
    Ok(Sealed { nonce, ciphertext: buf })
}

/// Decrypts and authenticates. The plaintext is zeroized when dropped.
pub(crate) fn open(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext.len() < TAG_LEN {
        return Err(CryptoError::Authentication);
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut buf = Zeroizing::new(Vec::new());
    buf.try_reserve_exact(ciphertext.len()).map_err(|_| CryptoError::OutOfMemory)?;
    buf.extend_from_slice(ciphertext);
    cipher.decrypt_in_place(&XNonce::from(*nonce), aad, &mut *buf).map_err(|_| CryptoError::Authentication)?;
    Ok(buf)
}
