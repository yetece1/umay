//! 256-bit key types of the key hierarchy.

use core::fmt;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
#[cfg(not(feature = "locked-memory"))]
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::aead::{self, NONCE_LEN, Sealed, WRAPPED_KEY_LEN, WrappedKey};
use crate::{CryptoError, ID_LEN, labels, rng};

/// Keys created in pages that could not be locked (see [`memory_locked`]).
#[cfg(feature = "locked-memory")]
static LOCK_FAILURES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Whether every key created so far lives in locked, dump-excluded memory.
/// Always `false` without the `locked-memory` feature.
#[must_use]
pub fn memory_locked() -> bool {
    #[cfg(feature = "locked-memory")]
    {
        LOCK_FAILURES.load(core::sync::atomic::Ordering::Relaxed) == 0
    }
    #[cfg(not(feature = "locked-memory"))]
    {
        false
    }
}

/// Storage for one 256-bit key: a dedicated locked page with
/// `locked-memory`, a zeroizing heap box otherwise. Zeroized on drop either way.
struct KeyCell(
    #[cfg(feature = "locked-memory")] umay_sys::LockedBuf,
    #[cfg(not(feature = "locked-memory"))] SecretBox<[u8; 32]>,
);

impl KeyCell {
    #[cfg(feature = "locked-memory")]
    fn init(f: impl FnOnce(&mut [u8; 32]) -> Result<(), CryptoError>) -> Result<Self, CryptoError> {
        let mut buf = umay_sys::LockedBuf::new(32).ok_or(CryptoError::OutOfMemory)?;
        if !buf.lock_status().is_applied() {
            // Reported through `memory_locked`, not fatal: RLIMIT_MEMLOCK is
            // often small and the key is still zeroized and dump-excluded.
            LOCK_FAILURES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        let bytes: &mut [u8; 32] = buf.as_mut_slice().try_into().map_err(|_| CryptoError::OutOfMemory)?;
        f(bytes)?;
        Ok(Self(buf))
    }

    #[cfg(not(feature = "locked-memory"))]
    fn init(f: impl FnOnce(&mut [u8; 32]) -> Result<(), CryptoError>) -> Result<Self, CryptoError> {
        let mut res = Ok(());
        let key = SecretBox::init_with_mut(|b: &mut [u8; 32]| res = f(b));
        res.map(|()| Self(key))
    }

    #[cfg(feature = "locked-memory")]
    fn bytes(&self) -> &[u8; 32] {
        match self.0.as_slice().try_into() {
            Ok(b) => b,
            Err(_) => unreachable!("LockedBuf::new(32) holds exactly 32 bytes"),
        }
    }

    #[cfg(not(feature = "locked-memory"))]
    fn bytes(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }

    /// For test vectors only.
    #[cfg(any(test, feature = "insecure-test-kdf"))]
    fn from_bytes(bytes: &[u8; 32]) -> Self {
        match Self::init(|b| {
            *b = *bytes;
            Ok(())
        }) {
            Ok(k) => k,
            Err(_) => unreachable!("test key allocation failed"),
        }
    }
}

macro_rules! key32 {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        pub struct $name(KeyCell);

        impl $name {
            /// Builds the key in place (locked memory with `locked-memory`).
            fn init(f: impl FnOnce(&mut [u8; 32]) -> Result<(), CryptoError>) -> Result<Self, CryptoError> {
                KeyCell::init(f).map(Self)
            }

            fn bytes(&self) -> &[u8; 32] {
                self.0.bytes()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

key32! {
    /// The random 256-bit Vault Key. Used only to derive [`Subkeys`].
    VaultKey
}
key32! {
    /// Key Encryption Key derived from the master password (and Secret Key).
    /// Wraps the [`VaultKey`].
    Kek
}
key32! {
    /// Quick-unlock record key, `VAULT_FORMAT.md` §12.4. Wraps the [`VaultKey`].
    QuickUnlockKey
}
key32! {
    /// XChaCha20-Poly1305 key for manifest or item records.
    AeadKey
}
key32! {
    /// HMAC-SHA256 key for device-local state (`K_local`).
    MacKey
}

/// HKDF-SHA256 with a 32-byte output written straight into `out`.
pub(crate) fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8; 32]) -> Result<(), CryptoError> {
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, out).map_err(|_| CryptoError::Kdf)
}

fn label_info(label: &[u8], extra: &[&[u8]]) -> Vec<u8> {
    let mut info = Vec::with_capacity(label.len() + 1 + extra.iter().map(|e| e.len()).sum::<usize>());
    labels::push_label(&mut info, label);
    for e in extra {
        info.extend_from_slice(e);
    }
    info
}

/// The subkeys derived from a [`VaultKey`], `VAULT_FORMAT.md` §4.4.
#[derive(Debug)]
pub struct Subkeys {
    /// `K_item`: encrypts item records.
    pub item: AeadKey,
    /// `K_manifest`: encrypts the manifest record.
    pub manifest: AeadKey,
    /// `K_local`: MACs device-local state.
    pub local: MacKey,
}

impl VaultKey {
    /// Generates a new random Vault Key.
    ///
    /// # Errors
    /// [`CryptoError::Rng`] if the OS generator fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Self::init(|b| rng::fill(b))
    }

    /// Derives `K_item`, `K_manifest` and `K_local`.
    ///
    /// # Errors
    /// Only on an internal HKDF failure.
    pub fn subkeys(&self, vault_id: &[u8; ID_LEN]) -> Result<Subkeys, CryptoError> {
        // The spec's info strings for subkeys have no 0x00 terminator (§4.4).
        Ok(Subkeys {
            item: AeadKey::init(|b| hkdf32(vault_id, self.bytes(), labels::SUBKEY_ITEM, b))?,
            manifest: AeadKey::init(|b| hkdf32(vault_id, self.bytes(), labels::SUBKEY_MANIFEST, b))?,
            local: MacKey::init(|b| hkdf32(vault_id, self.bytes(), labels::SUBKEY_LOCAL, b))?,
        })
    }

    /// A second copy of this key, for re-opening the same vault file later
    /// (the local agent refreshes its vault when the file changes).
    ///
    /// # Errors
    /// Only on allocation failure of protected key storage.
    pub fn try_clone(&self) -> Result<Self, CryptoError> {
        Self::init(|b| {
            b.copy_from_slice(self.bytes());
            Ok(())
        })
    }

    fn from_plaintext(pt: &[u8]) -> Result<Self, CryptoError> {
        let pt: &[u8; 32] = pt.try_into().map_err(|_| CryptoError::Authentication)?;
        Self::init(|b| {
            b.copy_from_slice(pt);
            Ok(())
        })
    }
}

fn wrap(key: &[u8; 32], vk: &VaultKey, aad: &[u8]) -> Result<WrappedKey, CryptoError> {
    let sealed = aead::seal(key, vk.bytes(), aad)?;
    let ciphertext: [u8; WRAPPED_KEY_LEN] =
        sealed.ciphertext.as_slice().try_into().map_err(|_| CryptoError::Authentication)?;
    Ok(WrappedKey { nonce: sealed.nonce, ciphertext })
}

fn unwrap(key: &[u8; 32], wrapped: &WrappedKey, aad: &[u8]) -> Result<VaultKey, CryptoError> {
    let pt = aead::open(key, &wrapped.nonce, &wrapped.ciphertext, aad)?;
    VaultKey::from_plaintext(&pt)
}

impl Kek {
    pub(crate) fn derive(
        salt: &[u8],
        ikm: &[u8],
        vault_id: &[u8; ID_LEN],
        slot_id: &[u8; ID_LEN],
    ) -> Result<Self, CryptoError> {
        let info = label_info(labels::KEK, &[vault_id, slot_id]);
        Self::init(|b| hkdf32(salt, ikm, &info, b))
    }

    /// Wraps the Vault Key with a fresh random nonce. `aad` is `AAD_slot`.
    ///
    /// # Errors
    /// [`CryptoError::Rng`] if the OS generator fails.
    pub fn wrap_vault_key(&self, vk: &VaultKey, aad: &[u8]) -> Result<WrappedKey, CryptoError> {
        wrap(self.bytes(), vk, aad)
    }

    /// Unwraps the Vault Key.
    ///
    /// # Errors
    /// [`CryptoError::Authentication`] for a wrong key or modified slot.
    pub fn unwrap_vault_key(&self, wrapped: &WrappedKey, aad: &[u8]) -> Result<VaultKey, CryptoError> {
        unwrap(self.bytes(), wrapped, aad)
    }
}

impl QuickUnlockKey {
    /// `K_qu = HKDF-SHA256(salt = record_id, ikm = D, info = "umay/v1/quick-unlock")`.
    ///
    /// `device_secret` is `D`, released by the platform after user verification.
    ///
    /// # Errors
    /// Only on an internal HKDF failure.
    pub fn derive(device_secret: &[u8; 32], record_id: &[u8; ID_LEN]) -> Result<Self, CryptoError> {
        Self::init(|b| hkdf32(record_id, device_secret, labels::QUICK_UNLOCK, b))
    }

    /// Wraps the Vault Key for a quick-unlock record.
    ///
    /// # Errors
    /// [`CryptoError::Rng`] if the OS generator fails.
    pub fn wrap_vault_key(&self, vk: &VaultKey, aad: &[u8]) -> Result<WrappedKey, CryptoError> {
        wrap(self.bytes(), vk, aad)
    }

    /// Unwraps the Vault Key from a quick-unlock record.
    ///
    /// # Errors
    /// [`CryptoError::Authentication`] for a wrong key or modified record.
    pub fn unwrap_vault_key(&self, wrapped: &WrappedKey, aad: &[u8]) -> Result<VaultKey, CryptoError> {
        unwrap(self.bytes(), wrapped, aad)
    }
}

impl AeadKey {
    /// Encrypts with a fresh random nonce.
    ///
    /// # Errors
    /// [`CryptoError::Rng`] if the OS generator fails, [`CryptoError::OutOfMemory`]
    /// if the output buffer cannot be allocated.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, CryptoError> {
        aead::seal(self.bytes(), plaintext, aad)
    }

    /// Decrypts and authenticates. The returned plaintext is zeroized on drop.
    ///
    /// # Errors
    /// [`CryptoError::Authentication`] for a wrong key, wrong AAD or modified data.
    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        aead::open(self.bytes(), nonce, ciphertext, aad)
    }
}

impl MacKey {
    fn hmac(&self) -> Result<Hmac<Sha256>, CryptoError> {
        <Hmac<Sha256> as KeyInit>::new_from_slice(self.bytes()).map_err(|_| CryptoError::Kdf)
    }

    /// `HMAC-SHA256(K_local, parts[0] || parts[1] || ...)`.
    ///
    /// # Errors
    /// Only on an internal HMAC failure.
    pub fn mac(&self, parts: &[&[u8]]) -> Result<[u8; 32], CryptoError> {
        let mut m = self.hmac()?;
        for p in parts {
            m.update(p);
        }
        Ok(m.finalize().into_bytes().into())
    }

    /// Verifies a tag in constant time.
    #[must_use]
    pub fn verify(&self, parts: &[&[u8]], tag: &[u8; 32]) -> bool {
        let Ok(mut m) = self.hmac() else { return false };
        for p in parts {
            m.update(p);
        }
        m.verify_slice(tag).is_ok()
    }
}

/// Test-vector helpers. Only exist with the `insecure-test-kdf` feature, which
/// cannot be compiled into a release build.
#[cfg(any(test, feature = "insecure-test-kdf"))]
impl VaultKey {
    /// A Vault Key with known bytes, for test vectors.
    #[doc(hidden)]
    #[must_use]
    pub fn insecure_from_bytes(bytes: &[u8; 32]) -> Self {
        Self(KeyCell::from_bytes(bytes))
    }

    /// The raw Vault Key bytes, for test vectors.
    #[doc(hidden)]
    #[must_use]
    pub fn insecure_bytes(&self) -> [u8; 32] {
        *self.bytes()
    }
}

#[cfg(any(test, feature = "insecure-test-kdf"))]
macro_rules! insecure_bytes {
    ($($name:ident),*) => {$(
        impl $name {
            /// The raw key bytes, for test vectors.
            #[doc(hidden)]
            #[must_use]
            pub fn insecure_bytes(&self) -> [u8; 32] {
                *self.bytes()
            }

            /// A key with known bytes, for test vectors.
            #[doc(hidden)]
            #[must_use]
            pub fn insecure_from_bytes(bytes: &[u8; 32]) -> Self {
                Self(KeyCell::from_bytes(bytes))
            }
        }
    )*};
}
#[cfg(any(test, feature = "insecure-test-kdf"))]
insecure_bytes!(Kek, QuickUnlockKey, AeadKey, MacKey);
