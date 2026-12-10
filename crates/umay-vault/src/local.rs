//! Device-local state, `VAULT_FORMAT.md` §12.3: never synced, never in the
//! sync folder.
//!
//! One CBOR file, `state.cbor`, in the state directory:
//!
//! ```text
//! local-state = {
//!   0: 1,                       ; schema version
//!   1: bstr .size 16,           ; device id
//!   ? 2: profile,
//!   ? 3: [* known-vault],
//!   ? 4: bstr .size 16,         ; default vault id
//!   ? 5: device-settings,
//!   ? 6: [* paired-extension],  ; at most 32
//!   * int => any                ; unknown keys are kept
//! }
//! paired-extension = {
//!   0: bstr .size 16,           ; pairing id
//!   1: bstr,                    ; extension public key (at most 65 bytes)
//!   2: tstr,                    ; label (1..64 bytes)
//!   3: int,                     ; paired_at (unix seconds)
//!   * int => any
//! }
//! device-settings = {
//!   ? 0: bool,                  ; capture exclusion (default true)
//!   ? 1: bool,                  ; keep unlocked in tray (default false)
//!   ? 2: uint,                  ; theme (Theme, default 0)
//!   ? 3: uint,                  ; accent (Accent, default 0)
//!   ? 4: uint,                  ; decoration (Decoration, default 0)
//!   ? 5: uint,                  ; language (LanguagePref, default 0)
//!   ? 6: uint,                  ; disclaimer version acknowledged (default 0)
//!   * int => any
//! }
//! profile     = { 0: bstr .size 16, 1: int, * int => any }   ; profile id, created_at
//! known-vault = {
//!   0: bstr .size 16,           ; vault id
//!   1: tstr,                    ; absolute path of the vault file
//!   ? 2: tstr,                  ; local alias chosen by the user
//!   ? 3: bstr .size 88,         ; high-water mark (§10.3), MACed under K_local
//!   ? 4: uint,                  ; colour (VaultColor, default 0)
//!   ? 5: uint,                  ; icon (VaultIcon, default 0)
//!   * int => any
//! }
//! ```
//!
//! The file holds no secret: the Secret Key lives in platform secure storage
//! (`umay_sys::secret_store`), and high-water marks carry their own MAC, so a
//! tampered mark is detected when the vault is opened (`THREAT_MODEL.md` L4).
//! Paths and aliases are not encrypted; the file is owner-only (L3).
//!
//! Every update is read-modify-write under an exclusive lock, so concurrent
//! `umay` processes do not lose each other's changes.

use core::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::cbor::{self, Key, Value};
use crate::model::{DeviceId, Extra};
use crate::rollback::{HIGH_WATER_MARK_LEN, HighWaterMark};

/// File name of the local state inside the state directory.
pub const STATE_FILE: &str = "state.cbor";
const LOCK_FILE: &str = "state.lock";
/// Largest accepted state file.
pub const MAX_STATE_FILE: usize = 1 << 20;
/// Most vaults one device remembers.
pub const MAX_KNOWN_VAULTS: usize = 1000;
/// Longest alias in bytes.
pub const MAX_ALIAS: usize = 64;
/// Most browser extensions one device keeps paired.
pub const MAX_PAIRED_EXTENSIONS: usize = 32;
/// Longest extension label in bytes.
pub const MAX_EXTENSION_LABEL: usize = 64;
/// Longest stored extension public key (uncompressed SEC1 P-256 point).
const MAX_EXTENSION_KEY: usize = 65;

/// Why local state could not be read or written. Carries no file contents.
#[derive(Debug)]
#[non_exhaustive]
pub enum LocalStateError {
    /// The file exists but is not valid local state.
    Corrupted(&'static str),
    /// A vault path is not valid UTF-8 or not absolute.
    BadPath,
    /// An alias is empty, too long, or already used by another vault.
    BadAlias,
    /// More than [`MAX_KNOWN_VAULTS`] vaults.
    TooManyVaults,
    /// More than [`MAX_PAIRED_EXTENSIONS`] paired extensions.
    TooManyExtensions,
    /// The profile cannot be removed while vaults are registered.
    VaultsRegistered,
    /// I/O error.
    Io(io::Error),
}

impl fmt::Display for LocalStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupted(why) => write!(f, "the local state file is damaged ({why})"),
            Self::BadPath => f.write_str("vault paths must be absolute and valid UTF-8"),
            Self::BadAlias => f.write_str("aliases must be 1 to 64 characters and unique"),
            Self::TooManyVaults => f.write_str("too many vaults registered on this device"),
            Self::TooManyExtensions => f.write_str("too many browser extensions paired with this device"),
            Self::VaultsRegistered => f.write_str("forget the registered vaults before removing the profile"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LocalStateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for LocalStateError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

type Result<T> = core::result::Result<T, LocalStateError>;

/// This device's profile: one person's set of vaults sharing one Secret Key (§12.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Random profile id; names the Secret Key entry in secure storage.
    pub id: [u8; 16],
    /// When the profile was created or enrolled on this device (unix seconds).
    pub created_at: i64,
    /// The Recovery Kit has not been confirmed yet (CBOR key 2, written only
    /// when `true`; absent means confirmed).
    pub kit_pending: bool,
    extra: Extra,
}

impl Profile {
    /// A new profile record; the Recovery Kit counts as confirmed.
    #[must_use]
    pub fn new(id: [u8; 16], created_at: i64) -> Self {
        Self { id, created_at, kit_pending: false, extra: Extra::new() }
    }

    /// The secure-storage entry name for this profile's Secret Key.
    #[must_use]
    pub fn secret_key_name(&self) -> String {
        format!("secret-key-{}", hex(&self.id))
    }
}

macro_rules! look_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $var:ident = $n:literal),+ $(,)? }) => {
        $(#[$m])*
        #[repr(u8)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub enum $name {
            $($(#[$vm])* $var = $n),+
        }

        impl $name {
            /// The stored number to a value; `None` for a number this version does not know.
            #[must_use]
            pub fn from_u8(n: u8) -> Option<Self> {
                match n {
                    $($n => Some(Self::$var),)+
                    _ => None,
                }
            }

            /// The number stored in the state file.
            #[must_use]
            pub fn as_u8(self) -> u8 {
                self as u8
            }
        }
    };
}

look_enum! {
    /// Colour scheme of the desktop app.
    Theme {
        /// Follow the operating system.
        #[default]
        System = 0,
        /// Always light.
        Light = 1,
        /// Always dark.
        Dark = 2,
    }
}

look_enum! {
    /// Accent colour of the desktop app.
    Accent {
        /// Gold (default).
        #[default]
        Gold = 0,
        /// Rose.
        Rose = 1,
        /// Lavender.
        Lavender = 2,
        /// Sea.
        Sea = 3,
        /// Sage.
        Sage = 4,
    }
}

look_enum! {
    /// How much decoration and motion the desktop app uses.
    Decoration {
        /// Decorations and animations (default).
        #[default]
        Lively = 0,
        /// Plain, no animation.
        Calm = 1,
    }
}

look_enum! {
    /// Language of the desktop app.
    LanguagePref {
        /// Follow the operating system.
        #[default]
        System = 0,
        /// Turkish.
        Turkish = 1,
        /// English.
        English = 2,
    }
}

look_enum! {
    /// Colour of a vault in the desktop app.
    VaultColor {
        /// Gold.
        #[default]
        Gold = 0,
        /// Rose.
        Rose = 1,
        /// Lavender.
        Lavender = 2,
        /// Sea.
        Sea = 3,
        /// Sage.
        Sage = 4,
        /// Clay.
        Clay = 5,
    }
}

look_enum! {
    /// Icon of a vault in the desktop app.
    VaultIcon {
        /// Wing.
        #[default]
        Wing = 0,
        /// Home.
        Home = 1,
        /// Work.
        Work = 2,
        /// Star.
        Star = 3,
        /// Heart.
        Heart = 4,
        /// Shield.
        Shield = 5,
        /// Key.
        Key = 6,
        /// Leaf.
        Leaf = 7,
    }
}

/// A vault this device knows about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownVault {
    /// Vault id from the file header.
    pub vault_id: [u8; 16],
    /// Absolute path of the vault file.
    pub path: PathBuf,
    /// Optional local alias for selecting the vault.
    pub alias: Option<String>,
    /// The newest state this device has seen (§10.3).
    pub high_water: Option<HighWaterMark>,
    /// Stored colour number; unknown numbers are kept so a rewrite preserves them.
    pub color: Option<u8>,
    /// Stored icon number; unknown numbers are kept so a rewrite preserves them.
    pub icon: Option<u8>,
    extra: Extra,
}

impl KnownVault {
    /// A new entry without a high-water mark.
    #[must_use]
    pub fn new(vault_id: [u8; 16], path: PathBuf, alias: Option<String>) -> Self {
        Self { vault_id, path, alias, high_water: None, color: None, icon: None, extra: Extra::new() }
    }

    /// The vault's colour; default for an absent or unknown number.
    #[must_use]
    pub fn color(&self) -> VaultColor {
        self.color.and_then(VaultColor::from_u8).unwrap_or_default()
    }

    /// The vault's icon; default for an absent or unknown number.
    #[must_use]
    pub fn icon(&self) -> VaultIcon {
        self.icon.and_then(VaultIcon::from_u8).unwrap_or_default()
    }
}

/// A browser extension paired with this device. Not secret: the public key
/// only lets the agent verify the extension's signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedExtension {
    /// Random pairing id.
    pub id: [u8; 16],
    /// The extension's public key (uncompressed SEC1; validity is the agent's concern).
    pub public_key: Vec<u8>,
    /// Label shown to the user (1..=[`MAX_EXTENSION_LABEL`] bytes).
    pub label: String,
    /// When the pairing was approved (unix seconds).
    pub paired_at: i64,
    /// Unknown keys.
    pub extra: Extra,
}

/// Settings that belong to this device, not to a vault.
/// `None` means "use the default".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceSettings {
    /// Exclude app windows from screen capture where the platform allows it.
    pub capture_exclusion: Option<bool>,
    /// Keep the session unlocked while the window is hidden in the tray.
    pub keep_in_tray: Option<bool>,
    /// Stored [`Theme`] number; unknown numbers are kept so a rewrite preserves them.
    pub theme: Option<u8>,
    /// Stored [`Accent`] number (same rule).
    pub accent: Option<u8>,
    /// Stored [`Decoration`] number (same rule).
    pub decoration: Option<u8>,
    /// Stored [`LanguagePref`] number (same rule).
    pub language: Option<u8>,
    /// Newest disclaimer version the user acknowledged.
    pub disclaimer_ack: Option<u32>,
    /// Unknown keys.
    pub extra: Extra,
}

impl DeviceSettings {
    /// Capture exclusion, default on.
    #[must_use]
    pub fn capture_exclusion(&self) -> bool {
        self.capture_exclusion.unwrap_or(true)
    }

    /// Keep unlocked in the tray, default off.
    #[must_use]
    pub fn keep_in_tray(&self) -> bool {
        self.keep_in_tray.unwrap_or(false)
    }

    /// Colour scheme, default follows the system.
    #[must_use]
    pub fn theme(&self) -> Theme {
        self.theme.and_then(Theme::from_u8).unwrap_or_default()
    }

    /// Accent colour, default gold.
    #[must_use]
    pub fn accent(&self) -> Accent {
        self.accent.and_then(Accent::from_u8).unwrap_or_default()
    }

    /// Decoration level, default lively.
    #[must_use]
    pub fn decoration(&self) -> Decoration {
        self.decoration.and_then(Decoration::from_u8).unwrap_or_default()
    }

    /// Interface language, default follows the system.
    #[must_use]
    pub fn language(&self) -> LanguagePref {
        self.language.and_then(LanguagePref::from_u8).unwrap_or_default()
    }

    /// Newest acknowledged disclaimer version, 0 when none.
    #[must_use]
    pub fn disclaimer_ack(&self) -> u32 {
        self.disclaimer_ack.unwrap_or(0)
    }

    fn encode(&self) -> Value {
        let mut m = Vec::new();
        if let Some(b) = self.capture_exclusion {
            m.push((0, Value::Bool(b)));
        }
        if let Some(b) = self.keep_in_tray {
            m.push((1, Value::Bool(b)));
        }
        for (k, n) in [(2, self.theme), (3, self.accent), (4, self.decoration), (5, self.language)] {
            if let Some(n) = n {
                m.push((k, Value::uint(u64::from(n))));
            }
        }
        if let Some(n) = self.disclaimer_ack {
            m.push((6, Value::uint(u64::from(n))));
        }
        m.extend(self.extra.iter().map(|(k, v)| (*k, v.clone())));
        Value::Map(m)
    }

    fn decode(v: Value) -> Result<Self> {
        const BAD: LocalStateError = LocalStateError::Corrupted("device settings");
        let mut f = Fields::new(v, "device settings")?;
        let mut flag = |k| match f.take(k) {
            None => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(b)),
            Some(_) => Err(BAD),
        };
        let capture_exclusion = flag(0)?;
        let keep_in_tray = flag(1)?;
        let theme = take_u8(&mut f, 2, BAD)?;
        let accent = take_u8(&mut f, 3, BAD)?;
        let decoration = take_u8(&mut f, 4, BAD)?;
        let language = take_u8(&mut f, 5, BAD)?;
        let disclaimer_ack = match f.take(6) {
            None => None,
            Some(v) => Some(as_uint(&v).and_then(|n| u32::try_from(n).ok()).ok_or(BAD)?),
        };
        Ok(Self {
            capture_exclusion,
            keep_in_tray,
            theme,
            accent,
            decoration,
            language,
            disclaimer_ack,
            extra: f.extra(),
        })
    }
}

/// The device-local state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalState {
    /// This device's id, written into every manifest and item it changes.
    pub device_id: DeviceId,
    /// The profile, once created or enrolled.
    pub profile: Option<Profile>,
    /// Known vaults.
    pub vaults: Vec<KnownVault>,
    /// The vault commands use when none is named.
    pub default_vault: Option<[u8; 16]>,
    /// Settings of this device.
    pub device_settings: DeviceSettings,
    /// Paired browser extensions.
    pub paired_extensions: Vec<PairedExtension>,
    extra: Extra,
}

/// Lowercase hex of an id.
#[must_use]
pub fn hex(b: &[u8]) -> String {
    use fmt::Write as _;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

impl LocalState {
    /// Fresh state with a new random device id.
    ///
    /// # Errors
    /// [`LocalStateError::Io`] if the random number generator fails.
    pub fn new() -> Result<Self> {
        let device_id = umay_crypto::rng::array().map_err(|_| io::Error::other("random number generator failed"))?;
        Ok(Self {
            device_id,
            profile: None,
            vaults: Vec::new(),
            default_vault: None,
            device_settings: DeviceSettings::default(),
            paired_extensions: Vec::new(),
            extra: Extra::new(),
        })
    }

    /// Adds a pairing with a fresh random id; an entry with the same public
    /// key is replaced. Returns the id.
    ///
    /// # Errors
    /// [`LocalStateError::TooManyExtensions`] when the limit is reached (after
    /// replacement); [`LocalStateError::Io`] if the random number generator fails.
    pub fn pair_extension(&mut self, public_key: Vec<u8>, label: String, now: i64) -> Result<[u8; 16]> {
        let existing = self.paired_extensions.iter().position(|p| p.public_key == public_key);
        if existing.is_none() && self.paired_extensions.len() >= MAX_PAIRED_EXTENSIONS {
            return Err(LocalStateError::TooManyExtensions);
        }
        let id = loop {
            let id: [u8; 16] =
                umay_crypto::rng::array().map_err(|_| io::Error::other("random number generator failed"))?;
            if self.paired_extensions.iter().all(|p| p.id != id) {
                break id;
            }
        };
        if let Some(i) = existing {
            self.paired_extensions.remove(i);
        }
        self.paired_extensions.push(PairedExtension { id, public_key, label, paired_at: now, extra: Extra::new() });
        Ok(id)
    }

    /// Removes a pairing. Returns whether it existed.
    pub fn unpair_extension(&mut self, id: &[u8; 16]) -> bool {
        let before = self.paired_extensions.len();
        self.paired_extensions.retain(|p| &p.id != id);
        before != self.paired_extensions.len()
    }

    /// The pairing with `id`.
    #[must_use]
    pub fn paired_extension(&self, id: &[u8; 16]) -> Option<&PairedExtension> {
        self.paired_extensions.iter().find(|p| &p.id == id)
    }

    /// The entry for `vault_id`.
    #[must_use]
    pub fn vault(&self, vault_id: &[u8; 16]) -> Option<&KnownVault> {
        self.vaults.iter().find(|v| &v.vault_id == vault_id)
    }

    /// Adds or updates a vault entry. A new entry becomes the default if there
    /// is none. An existing high-water mark is kept.
    ///
    /// # Errors
    /// [`LocalStateError::BadPath`], [`LocalStateError::BadAlias`],
    /// [`LocalStateError::TooManyVaults`].
    pub fn register_vault(&mut self, vault_id: [u8; 16], path: PathBuf, alias: Option<String>) -> Result<()> {
        if !path.is_absolute() || path.to_str().is_none() {
            return Err(LocalStateError::BadPath);
        }
        if let Some(a) = &alias
            && (a.is_empty()
                || a.len() > MAX_ALIAS
                || a.chars().any(char::is_control)
                || self.vaults.iter().any(|v| v.vault_id != vault_id && v.alias.as_deref() == Some(a)))
        {
            return Err(LocalStateError::BadAlias);
        }
        if let Some(v) = self.vaults.iter_mut().find(|v| v.vault_id == vault_id) {
            v.path = path;
            if alias.is_some() {
                v.alias = alias;
            }
        } else {
            if self.vaults.len() >= MAX_KNOWN_VAULTS {
                return Err(LocalStateError::TooManyVaults);
            }
            self.vaults.push(KnownVault::new(vault_id, path, alias));
        }
        if self.default_vault.is_none() {
            self.default_vault = Some(vault_id);
        }
        Ok(())
    }

    /// Forgets a vault on this device (the file itself is untouched).
    /// Returns whether it was known.
    pub fn forget_vault(&mut self, vault_id: &[u8; 16]) -> bool {
        let before = self.vaults.len();
        self.vaults.retain(|v| &v.vault_id != vault_id);
        if self.default_vault.as_ref() == Some(vault_id) {
            self.default_vault = self.vaults.first().map(|v| v.vault_id);
        }
        before != self.vaults.len()
    }

    /// Removes the profile and the default vault from this device's state.
    /// The caller deletes the stored Secret Key first.
    ///
    /// # Errors
    /// [`LocalStateError::VaultsRegistered`] if any vault is still registered.
    pub fn remove_profile(&mut self) -> Result<()> {
        if !self.vaults.is_empty() {
            return Err(LocalStateError::VaultsRegistered);
        }
        self.profile = None;
        self.default_vault = None;
        Ok(())
    }

    /// Stores a high-water mark, unless the stored one is newer: a slower
    /// concurrent process must not lower the mark another one raised.
    ///
    /// The vault must already be registered; returns whether it was.
    pub fn record_high_water(&mut self, mark: HighWaterMark) -> bool {
        let Some(v) = self.vaults.iter_mut().find(|v| v.vault_id == mark.vault_id) else { return false };
        if v.high_water.is_none_or(|old| mark.revision >= old.revision) {
            v.high_water = Some(mark);
        }
        true
    }

    /// Replaces the high-water mark unconditionally, e.g. after the user
    /// accepted a suspected rollback on purpose.
    pub fn reset_high_water(&mut self, mark: HighWaterMark) -> bool {
        let Some(v) = self.vaults.iter_mut().find(|v| v.vault_id == mark.vault_id) else { return false };
        v.high_water = Some(mark);
        true
    }

    // ----- encoding -----

    /// CBOR encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut m: Vec<(Key, Value)> = vec![(0, Value::uint(1)), (1, Value::bytes(&self.device_id))];
        if let Some(p) = &self.profile {
            let mut pm = vec![(0, Value::bytes(&p.id)), (1, Value::int(p.created_at))];
            if p.kit_pending {
                pm.push((2, Value::Bool(true)));
            }
            pm.extend(p.extra.iter().map(|(k, v)| (*k, v.clone())));
            m.push((2, Value::Map(pm)));
        }
        if !self.vaults.is_empty() {
            let list = self
                .vaults
                .iter()
                .map(|v| {
                    // `register_vault` only accepts UTF-8 paths; decode checks it too.
                    let mut vm = vec![(0, Value::bytes(&v.vault_id)), (1, Value::text(&v.path.to_string_lossy()))];
                    if let Some(a) = &v.alias {
                        vm.push((2, Value::text(a)));
                    }
                    if let Some(h) = &v.high_water {
                        vm.push((3, Value::bytes(&h.to_bytes())));
                    }
                    if let Some(c) = v.color {
                        vm.push((4, Value::uint(u64::from(c))));
                    }
                    if let Some(i) = v.icon {
                        vm.push((5, Value::uint(u64::from(i))));
                    }
                    vm.extend(v.extra.iter().map(|(k, x)| (*k, x.clone())));
                    Value::Map(vm)
                })
                .collect();
            m.push((3, Value::Array(list)));
        }
        if let Some(d) = &self.default_vault {
            m.push((4, Value::bytes(d)));
        }
        if self.device_settings != DeviceSettings::default() {
            m.push((5, self.device_settings.encode()));
        }
        if !self.paired_extensions.is_empty() {
            let list = self
                .paired_extensions
                .iter()
                .map(|p| {
                    let mut pm = vec![
                        (0, Value::bytes(&p.id)),
                        (1, Value::bytes(&p.public_key)),
                        (2, Value::text(&p.label)),
                        (3, Value::int(p.paired_at)),
                    ];
                    pm.extend(p.extra.iter().map(|(k, x)| (*k, x.clone())));
                    Value::Map(pm)
                })
                .collect();
            m.push((6, Value::Array(list)));
        }
        m.extend(self.extra.iter().map(|(k, v)| (*k, v.clone())));
        cbor::encode(&Value::Map(m)).to_vec()
    }

    /// Decodes [`Self::encode`] output. Untrusted input: never panics.
    ///
    /// # Errors
    /// [`LocalStateError::Corrupted`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_STATE_FILE {
            return Err(LocalStateError::Corrupted("too large"));
        }
        let v = cbor::decode(bytes).map_err(|_| LocalStateError::Corrupted("cbor"))?;
        let mut f = Fields::new(v, "state")?;
        if f.take(0).and_then(|v| as_uint(&v)) != Some(1) {
            return Err(LocalStateError::Corrupted("version"));
        }
        let device_id = f.take(1).and_then(|v| as_id(&v)).ok_or(LocalStateError::Corrupted("device id"))?;
        let profile = f
            .take(2)
            .map(|v| {
                let mut p = Fields::new(v, "profile")?;
                let id = p.take(0).and_then(|v| as_id(&v)).ok_or(LocalStateError::Corrupted("profile id"))?;
                let created_at = p.take(1).and_then(|v| as_int(&v)).ok_or(LocalStateError::Corrupted("profile"))?;
                let kit_pending = match p.take(2) {
                    None => false,
                    Some(Value::Bool(b)) => b,
                    Some(_) => return Err(LocalStateError::Corrupted("profile")),
                };
                Ok::<_, LocalStateError>(Profile { id, created_at, kit_pending, extra: p.extra() })
            })
            .transpose()?;
        let vaults = match f.take(3) {
            None => Vec::new(),
            Some(Value::Array(a)) if a.len() <= MAX_KNOWN_VAULTS => {
                a.into_iter().map(decode_vault).collect::<Result<Vec<_>>>()?
            }
            Some(_) => return Err(LocalStateError::Corrupted("vaults")),
        };
        for (i, v) in vaults.iter().enumerate() {
            if vaults.iter().skip(i + 1).any(|w| w.vault_id == v.vault_id) {
                return Err(LocalStateError::Corrupted("duplicate vault"));
            }
        }
        let default_vault =
            f.take(4).map(|v| as_id(&v).ok_or(LocalStateError::Corrupted("default vault"))).transpose()?;
        let device_settings = f.take(5).map(DeviceSettings::decode).transpose()?.unwrap_or_default();
        let paired_extensions = match f.take(6) {
            None => Vec::new(),
            Some(Value::Array(a)) if a.len() <= MAX_PAIRED_EXTENSIONS => {
                a.into_iter().map(decode_extension).collect::<Result<Vec<_>>>()?
            }
            Some(_) => return Err(LocalStateError::Corrupted("paired extensions")),
        };
        for (i, p) in paired_extensions.iter().enumerate() {
            if paired_extensions.iter().skip(i + 1).any(|q| q.id == p.id) {
                return Err(LocalStateError::Corrupted("duplicate paired extension"));
            }
        }
        Ok(Self { device_id, profile, vaults, default_vault, device_settings, paired_extensions, extra: f.extra() })
    }

    // ----- files -----

    /// Reads `dir/state.cbor`. `Ok(None)` if it does not exist yet.
    ///
    /// # Errors
    /// I/O errors and [`LocalStateError::Corrupted`].
    pub fn load(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join(STATE_FILE);
        let bytes = match read_limited(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Self::decode(&bytes).map(Some)
    }

    /// Locks the state, loads it (or creates fresh state), applies `f`, and
    /// writes the result atomically if `f` succeeds. Returns `f`'s value.
    ///
    /// `dir` must already exist and be owner-only.
    ///
    /// # Errors
    /// Whatever `f` returns, I/O errors, [`LocalStateError::Corrupted`].
    pub fn update<T, E: From<LocalStateError>>(
        dir: &Path,
        f: impl FnOnce(&mut Self) -> core::result::Result<T, E>,
    ) -> core::result::Result<T, E> {
        let _lock = lock(dir).map_err(LocalStateError::from)?;
        let mut state = match Self::load(dir)? {
            Some(s) => s,
            None => Self::new()?,
        };
        let out = f(&mut state)?;
        let bytes = state.encode();
        crate::store::write_atomic(&dir.join(STATE_FILE), &bytes, |b| Self::decode(b).is_ok())
            .map_err(LocalStateError::from)?;
        Ok(out)
    }
}

fn lock(dir: &Path) -> io::Result<File> {
    let f = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(LOCK_FILE))?;
    f.lock()?;
    Ok(f)
}

fn read_limited(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let f = File::open(path)?;
    let mut buf = Vec::new();
    f.take(u64::try_from(MAX_STATE_FILE).unwrap_or(u64::MAX).saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > MAX_STATE_FILE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "local state file is too large"));
    }
    Ok(buf)
}

fn decode_vault(v: Value) -> Result<KnownVault> {
    let mut f = Fields::new(v, "vault")?;
    let vault_id = f.take(0).and_then(|v| as_id(&v)).ok_or(LocalStateError::Corrupted("vault id"))?;
    let path = match f.take(1) {
        Some(Value::Text(t)) if Path::new(t.as_str()).is_absolute() => PathBuf::from(t.as_str()),
        _ => return Err(LocalStateError::Corrupted("vault path")),
    };
    let alias = match f.take(2) {
        None => None,
        Some(Value::Text(t)) if !t.is_empty() && t.len() <= MAX_ALIAS => Some(t.to_string()),
        Some(_) => return Err(LocalStateError::Corrupted("alias")),
    };
    let high_water = match f.take(3) {
        None => None,
        Some(Value::Bytes(b)) => {
            let arr: &[u8; HIGH_WATER_MARK_LEN] =
                b.as_slice().try_into().map_err(|_| LocalStateError::Corrupted("high-water mark"))?;
            Some(HighWaterMark::from_bytes(arr))
        }
        Some(_) => return Err(LocalStateError::Corrupted("high-water mark")),
    };
    let color = take_u8(&mut f, 4, LocalStateError::Corrupted("vault look"))?;
    let icon = take_u8(&mut f, 5, LocalStateError::Corrupted("vault look"))?;
    Ok(KnownVault { vault_id, path, alias, high_water, color, icon, extra: f.extra() })
}

fn decode_extension(v: Value) -> Result<PairedExtension> {
    const BAD: LocalStateError = LocalStateError::Corrupted("paired extension");
    let mut f = Fields::new(v, "paired extension")?;
    let id = f.take(0).and_then(|v| as_id(&v)).ok_or(BAD)?;
    let public_key = match f.take(1) {
        Some(Value::Bytes(b)) if b.len() <= MAX_EXTENSION_KEY => b.to_vec(),
        _ => return Err(BAD),
    };
    let label = match f.take(2) {
        Some(Value::Text(t)) if !t.is_empty() && t.len() <= MAX_EXTENSION_LABEL => t.to_string(),
        _ => return Err(BAD),
    };
    let paired_at = f.take(3).and_then(|v| as_int(&v)).ok_or(BAD)?;
    Ok(PairedExtension { id, public_key, label, paired_at, extra: f.extra() })
}

struct Fields(Vec<(Key, Value)>);

impl Fields {
    fn new(v: Value, what: &'static str) -> Result<Self> {
        match v {
            Value::Map(m) => Ok(Self(m)),
            _ => Err(LocalStateError::Corrupted(what)),
        }
    }

    fn take(&mut self, k: Key) -> Option<Value> {
        let i = self.0.iter().position(|(key, _)| *key == k)?;
        Some(self.0.swap_remove(i).1)
    }

    fn extra(self) -> Extra {
        self.0.into_iter().collect()
    }
}

/// An optional unsigned value that must fit `u8`; anything else is `bad`.
fn take_u8(f: &mut Fields, k: Key, bad: LocalStateError) -> Result<Option<u8>> {
    match f.take(k) {
        None => Ok(None),
        Some(v) => as_uint(&v).and_then(|n| u8::try_from(n).ok()).map(Some).ok_or(bad),
    }
}

fn as_uint(v: &Value) -> Option<u64> {
    match v {
        Value::Int(i) => u64::try_from(*i).ok(),
        _ => None,
    }
}

fn as_int(v: &Value) -> Option<i64> {
    match v {
        Value::Int(i) => i64::try_from(*i).ok(),
        _ => None,
    }
}

fn as_id(v: &Value) -> Option<[u8; 16]> {
    match v {
        Value::Bytes(b) => b.as_slice().try_into().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark(id: [u8; 16], revision: u64) -> HighWaterMark {
        HighWaterMark { vault_id: id, revision, manifest_hash: [7; 32], mac: [9; 32] }
    }

    fn abs(p: &str) -> PathBuf {
        if cfg!(windows) { PathBuf::from(format!("C:\\{p}")) } else { PathBuf::from(format!("/{p}")) }
    }

    #[test]
    fn round_trip() {
        let mut s = LocalState::new().unwrap();
        s.profile = Some(Profile::new([1; 16], 1_700_000_000));
        s.register_vault([2; 16], abs("a.umay"), Some("work".into())).unwrap();
        s.register_vault([3; 16], abs("b.umay"), None).unwrap();
        assert!(s.record_high_water(mark([2; 16], 5)));
        let back = LocalState::decode(&s.encode()).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.default_vault, Some([2; 16]));
    }

    fn profile_map(state: &LocalState) -> Vec<(Key, Value)> {
        let Value::Map(m) = cbor::decode(&state.encode()).unwrap() else { panic!("not a map") };
        let Some((_, Value::Map(pm))) = m.into_iter().find(|(k, _)| *k == 2) else { panic!("no profile") };
        pm
    }

    #[test]
    fn profile_kit_pending_round_trip() {
        let mut s = LocalState::new().unwrap();
        let mut p = Profile::new([1; 16], 5);
        p.kit_pending = true;
        s.profile = Some(p);
        assert!(profile_map(&s).iter().any(|(k, v)| *k == 2 && *v == Value::Bool(true)));
        assert!(LocalState::decode(&s.encode()).unwrap().profile.unwrap().kit_pending);
        s.profile.as_mut().unwrap().kit_pending = false;
        assert!(profile_map(&s).iter().all(|(k, _)| *k != 2));
        assert!(!LocalState::decode(&s.encode()).unwrap().profile.unwrap().kit_pending);
    }

    #[test]
    fn profile_without_key_2_is_confirmed() {
        let mut s = LocalState::new().unwrap();
        s.profile = Some(Profile::new([1; 16], 5));
        assert!(profile_map(&s).iter().all(|(k, _)| *k != 2));
        assert!(!LocalState::decode(&s.encode()).unwrap().profile.unwrap().kit_pending);
    }

    #[test]
    fn profile_unknown_keys_preserved() {
        let mut s = LocalState::new().unwrap();
        s.profile = Some(Profile::new([1; 16], 5));
        let Value::Map(mut m) = cbor::decode(&s.encode()).unwrap() else { panic!("not a map") };
        for (k, v) in &mut m {
            if *k == 2 {
                let Value::Map(pm) = v else { panic!("not a map") };
                pm.push((9, Value::text("future")));
            }
        }
        let back = LocalState::decode(&cbor::encode(&Value::Map(m))).unwrap();
        assert!(profile_map(&back).iter().any(|(k, v)| *k == 9 && *v == Value::text("future")));
    }

    #[test]
    fn profile_non_bool_key_2_is_corrupted() {
        let mut s = LocalState::new().unwrap();
        s.profile = Some(Profile::new([1; 16], 5));
        let Value::Map(mut m) = cbor::decode(&s.encode()).unwrap() else { panic!("not a map") };
        for (k, v) in &mut m {
            if *k == 2 {
                let Value::Map(pm) = v else { panic!("not a map") };
                pm.push((2, Value::uint(1)));
            }
        }
        assert!(LocalState::decode(&cbor::encode(&Value::Map(m))).is_err());
    }

    #[test]
    fn remove_profile_refused_with_vaults() {
        let mut s = LocalState::new().unwrap();
        s.profile = Some(Profile::new([1; 16], 5));
        s.register_vault([2; 16], abs("a.umay"), None).unwrap();
        assert!(matches!(s.remove_profile(), Err(LocalStateError::VaultsRegistered)));
        assert!(s.profile.is_some());
        assert!(s.default_vault.is_some());
    }

    #[test]
    fn remove_profile_clears_profile_and_default() {
        let mut s = LocalState::new().unwrap();
        s.profile = Some(Profile::new([1; 16], 5));
        s.default_vault = Some([2; 16]);
        s.remove_profile().unwrap();
        assert!(s.profile.is_none());
        assert!(s.default_vault.is_none());
    }

    #[test]
    fn unknown_keys_survive() {
        let s = LocalState::new().unwrap();
        let mut v = cbor::decode(&s.encode()).unwrap();
        if let Value::Map(m) = &mut v {
            m.push((99, Value::text("future")));
        }
        let back = LocalState::decode(&cbor::encode(&v)).unwrap();
        assert_eq!(cbor::decode(&back.encode()).unwrap(), v);
    }

    #[test]
    fn device_settings_round_trip_and_defaults() {
        let s = LocalState::new().unwrap();
        assert!(s.device_settings.capture_exclusion());
        assert!(!s.device_settings.keep_in_tray());
        // Default settings are not written at all.
        let Value::Map(m) = cbor::decode(&s.encode()).unwrap() else { panic!() };
        assert!(m.iter().all(|(k, _)| *k != 5));

        let mut s2 = s.clone();
        s2.device_settings.capture_exclusion = Some(false);
        s2.device_settings.keep_in_tray = Some(true);
        let back = LocalState::decode(&s2.encode()).unwrap();
        assert_eq!(back, s2);
        assert!(!back.device_settings.capture_exclusion());
        assert!(back.device_settings.keep_in_tray());

        // An unknown key inside the device settings map survives a rewrite.
        let mut v = cbor::decode(&s2.encode()).unwrap();
        if let Value::Map(m) = &mut v {
            for (k, val) in m.iter_mut() {
                if *k == 5
                    && let Value::Map(dm) = val
                {
                    dm.push((42, Value::text("future")));
                }
            }
        }
        let back = LocalState::decode(&cbor::encode(&v)).unwrap();
        assert_eq!(back.device_settings.extra.len(), 1);
        assert_eq!(cbor::decode(&back.encode()).unwrap(), v);

        // Wrong value types are rejected, never panic.
        for bad in [Value::uint(1), Value::Map(vec![(0, Value::uint(1))]), Value::Map(vec![(1, Value::Null)])] {
            let mut v = cbor::decode(&s.encode()).unwrap();
            if let Value::Map(m) = &mut v {
                m.push((5, bad));
            }
            assert!(matches!(
                LocalState::decode(&cbor::encode(&v)),
                Err(LocalStateError::Corrupted("device settings"))
            ));
        }
    }

    fn key(n: u8) -> Vec<u8> {
        let mut k = vec![4u8; 65];
        k[64] = n;
        k
    }

    fn key6_state(entries: Vec<Value>) -> Vec<u8> {
        let mut v = cbor::decode(&LocalState::new().unwrap().encode()).unwrap();
        if let Value::Map(m) = &mut v {
            m.push((6, Value::Array(entries)));
        }
        cbor::encode(&v).to_vec()
    }

    fn entry(id: &[u8], pk: &[u8], label: &str) -> Value {
        Value::Map(vec![(0, Value::bytes(id)), (1, Value::bytes(pk)), (2, Value::text(label)), (3, Value::int(7))])
    }

    #[test]
    fn paired_extensions_round_trip() {
        let mut s = LocalState::new().unwrap();
        s.pair_extension(key(1), "Firefox".into(), 100).unwrap();
        s.pair_extension(key(2), "Chrome".into(), 200).unwrap();
        s.paired_extensions[1].extra.insert(9, Value::text("future"));
        let back = LocalState::decode(&s.encode()).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.paired_extensions.len(), 2);
        assert_eq!(back.paired_extensions[1].extra.get(&9), Some(&Value::text("future")));
    }

    #[test]
    fn pair_same_key_replaces() {
        let mut s = LocalState::new().unwrap();
        let a = s.pair_extension(key(1), "old".into(), 1).unwrap();
        let b = s.pair_extension(key(1), "new".into(), 2).unwrap();
        assert_ne!(a, b);
        assert_eq!(s.paired_extensions.len(), 1);
        assert!(s.paired_extension(&a).is_none());
        let p = s.paired_extension(&b).unwrap();
        assert_eq!((p.label.as_str(), p.paired_at), ("new", 2));
    }

    #[test]
    fn pair_limit() {
        let mut s = LocalState::new().unwrap();
        for i in 0..32 {
            s.pair_extension(key(i), "x".into(), 1).unwrap();
        }
        assert!(matches!(s.pair_extension(key(32), "x".into(), 1), Err(LocalStateError::TooManyExtensions)));
        assert_eq!(s.paired_extensions.len(), 32);
        // Replacing an existing key at the limit is allowed.
        s.pair_extension(key(0), "y".into(), 2).unwrap();
        assert_eq!(s.paired_extensions.len(), 32);
    }

    #[test]
    fn unpair_removes() {
        let mut s = LocalState::new().unwrap();
        let a = s.pair_extension(key(1), "x".into(), 1).unwrap();
        assert!(s.unpair_extension(&a));
        assert!(!s.unpair_extension(&a));
        assert!(s.paired_extension(&a).is_none());
        assert!(s.paired_extensions.is_empty());
    }

    #[test]
    fn decode_rejects_bad_key6() {
        let id = [5u8; 16];
        let pk = key(1);
        let many: Vec<Value> = (0..33u8).map(|i| entry(&[i; 16], &key(i), "x")).collect();
        let cases = [
            many,
            vec![entry(&id, &key(1), "a"), entry(&id, &key(2), "b")],
            vec![entry(&id, &pk, &"l".repeat(65))],
            vec![entry(&id, &pk, "")],
            vec![entry(&id[..15], &pk, "a")],
            vec![entry(&id, &[4u8; 66], "a")],
        ];
        for c in cases {
            assert!(matches!(LocalState::decode(&key6_state(c)), Err(LocalStateError::Corrupted(_))));
        }
        let ok = LocalState::decode(&key6_state(vec![entry(&id, &pk, &"l".repeat(64))])).unwrap();
        assert_eq!(ok.paired_extensions.len(), 1);
    }

    #[test]
    fn state_without_key6_unchanged() {
        let mut s = LocalState::new().unwrap();
        s.pair_extension(key(1), "x".into(), 1).unwrap();
        let id = s.paired_extensions[0].id;
        s.unpair_extension(&id);
        let Value::Map(m) = cbor::decode(&s.encode()).unwrap() else { panic!() };
        assert!(m.iter().all(|(k, _)| *k != 6));
        let fresh = LocalState::new().unwrap();
        let Value::Map(m) = cbor::decode(&fresh.encode()).unwrap() else { panic!() };
        assert!(m.iter().all(|(k, _)| *k != 6));
    }

    #[test]
    fn high_water_never_goes_down_unless_reset() {
        let mut s = LocalState::new().unwrap();
        s.register_vault([2; 16], abs("a.umay"), None).unwrap();
        s.record_high_water(mark([2; 16], 5));
        s.record_high_water(mark([2; 16], 3));
        assert_eq!(s.vault(&[2; 16]).unwrap().high_water.unwrap().revision, 5);
        s.reset_high_water(mark([2; 16], 3));
        assert_eq!(s.vault(&[2; 16]).unwrap().high_water.unwrap().revision, 3);
        assert!(!s.record_high_water(mark([8; 16], 1)));
    }

    #[test]
    fn aliases_and_paths_are_checked() {
        let mut s = LocalState::new().unwrap();
        assert!(matches!(s.register_vault([2; 16], PathBuf::from("rel.umay"), None), Err(LocalStateError::BadPath)));
        s.register_vault([2; 16], abs("a.umay"), Some("x".into())).unwrap();
        assert!(matches!(s.register_vault([3; 16], abs("b.umay"), Some("x".into())), Err(LocalStateError::BadAlias)));
        assert!(matches!(
            s.register_vault([3; 16], abs("b.umay"), Some(String::new())),
            Err(LocalStateError::BadAlias)
        ));
        // Re-registering the same vault with its own alias is fine.
        s.register_vault([2; 16], abs("moved.umay"), Some("x".into())).unwrap();
        assert_eq!(s.vault(&[2; 16]).unwrap().path, abs("moved.umay"));
    }

    #[test]
    fn forgetting_the_default_picks_another() {
        let mut s = LocalState::new().unwrap();
        s.register_vault([2; 16], abs("a.umay"), None).unwrap();
        s.register_vault([3; 16], abs("b.umay"), None).unwrap();
        assert!(s.forget_vault(&[2; 16]));
        assert_eq!(s.default_vault, Some([3; 16]));
        assert!(!s.forget_vault(&[2; 16]));
    }

    #[test]
    fn garbage_never_panics() {
        let good = {
            let mut s = LocalState::new().unwrap();
            s.profile = Some(Profile::new([1; 16], 1));
            s.register_vault([2; 16], abs("a.umay"), Some("w".into())).unwrap();
            s.record_high_water(mark([2; 16], 1));
            s.encode()
        };
        for i in 0..good.len() {
            let _ = LocalState::decode(&good[..i]);
            for bit in 0..8 {
                let mut b = good.clone();
                b[i] ^= 1 << bit;
                let _ = LocalState::decode(&b);
            }
        }
        assert!(LocalState::decode(&[]).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "directory fsync is not supported under Miri")]
    fn update_is_persistent() {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("umay-local-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(LocalState::load(&dir).unwrap().is_none());
        let id = LocalState::update(&dir, |s| Ok::<_, LocalStateError>(s.device_id)).unwrap();
        let again = LocalState::update(&dir, |s| {
            s.register_vault([2; 16], abs("a.umay"), None)?;
            Ok::<_, LocalStateError>(s.device_id)
        })
        .unwrap();
        assert_eq!(id, again);
        let loaded = LocalState::load(&dir).unwrap().unwrap();
        assert_eq!(loaded.vaults.len(), 1);
        // A failing closure writes nothing.
        let r: core::result::Result<(), LocalStateError> = LocalState::update(&dir, |s| {
            s.vaults.clear();
            Err(LocalStateError::BadAlias)
        });
        assert!(r.is_err());
        assert_eq!(LocalState::load(&dir).unwrap().unwrap().vaults.len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
    // ----- appearance keys (appearance) -----

    fn set_device_key(state: &LocalState, k: Key, v: Value) -> Vec<u8> {
        let mut doc = cbor::decode(&state.encode()).unwrap();
        let Value::Map(m) = &mut doc else { panic!() };
        match m.iter_mut().find(|(key, _)| *key == 5) {
            Some((_, Value::Map(dm))) => dm.push((k, v)),
            _ => m.push((5, Value::Map(vec![(k, v)]))),
        }
        cbor::encode(&doc).to_vec()
    }

    fn state_with_vault() -> LocalState {
        let mut s = LocalState::new().unwrap();
        s.register_vault([2; 16], abs("a.umay"), None).unwrap();
        s
    }

    fn set_vault_key(state: &LocalState, k: Key, v: &Value) -> Vec<u8> {
        let mut doc = cbor::decode(&state.encode()).unwrap();
        let Value::Map(m) = &mut doc else { panic!() };
        for (key, val) in m.iter_mut() {
            if *key == 3
                && let Value::Array(a) = val
                && let Some(Value::Map(vm)) = a.first_mut()
            {
                vm.push((k, v.clone()));
            }
        }
        cbor::encode(&doc).to_vec()
    }

    #[test]
    fn appearance_keys_round_trip() {
        let mut s = state_with_vault();
        s.device_settings.theme = Some(Theme::Dark.as_u8());
        s.device_settings.accent = Some(Accent::Sage.as_u8());
        s.device_settings.decoration = Some(Decoration::Calm.as_u8());
        s.device_settings.language = Some(LanguagePref::English.as_u8());
        s.device_settings.disclaimer_ack = Some(3);
        s.vaults[0].color = Some(VaultColor::Clay.as_u8());
        s.vaults[0].icon = Some(VaultIcon::Leaf.as_u8());
        let back = LocalState::decode(&s.encode()).unwrap();
        assert_eq!(back, s);
        let d = &back.device_settings;
        assert_eq!(d.theme(), Theme::Dark);
        assert_eq!(d.accent(), Accent::Sage);
        assert_eq!(d.decoration(), Decoration::Calm);
        assert_eq!(d.language(), LanguagePref::English);
        assert_eq!(d.disclaimer_ack(), 3);
        assert_eq!(back.vaults[0].color(), VaultColor::Clay);
        assert_eq!(back.vaults[0].icon(), VaultIcon::Leaf);
        for n in 0..=u8::MAX {
            assert_eq!(Theme::from_u8(n).map_or(n, Theme::as_u8), n);
            assert_eq!(VaultIcon::from_u8(n).map_or(n, VaultIcon::as_u8), n);
        }
    }

    #[test]
    fn appearance_keys_fall_back_and_survive_rewrite() {
        let s = state_with_vault();
        let bytes = set_device_key(&s, 2, Value::uint(9));
        let bytes = {
            let s = LocalState::decode(&bytes).unwrap();
            set_device_key(&s, 3, Value::uint(200))
        };
        let s = LocalState::decode(&bytes).unwrap();
        let bytes = set_vault_key(&s, 5, &Value::uint(50));
        let back = LocalState::decode(&bytes).unwrap();
        assert_eq!(back.device_settings.theme(), Theme::System);
        assert_eq!(back.device_settings.accent(), Accent::Gold);
        assert_eq!(back.vaults[0].icon(), VaultIcon::Wing);
        let again = LocalState::decode(&back.encode()).unwrap();
        assert_eq!(again.device_settings.theme, Some(9));
        assert_eq!(again.device_settings.accent, Some(200));
        assert_eq!(again.vaults[0].icon, Some(50));
    }

    #[test]
    fn appearance_keys_wrong_type_is_corrupted() {
        let s = state_with_vault();
        for k in 2..=6 {
            for bad in [Value::text("dark"), Value::Bool(true), Value::int(-1)] {
                assert!(
                    matches!(
                        LocalState::decode(&set_device_key(&s, k, bad)),
                        Err(LocalStateError::Corrupted("device settings"))
                    ),
                    "key {k}"
                );
            }
        }
        // Too large for the type.
        assert!(matches!(
            LocalState::decode(&set_device_key(&s, 2, Value::uint(256))),
            Err(LocalStateError::Corrupted("device settings"))
        ));
        assert!(matches!(
            LocalState::decode(&set_device_key(&s, 6, Value::uint(u64::from(u32::MAX) + 1))),
            Err(LocalStateError::Corrupted("device settings"))
        ));
        for k in [4, 5] {
            for bad in [Value::Bool(true), Value::int(-1), Value::uint(256)] {
                assert!(matches!(
                    LocalState::decode(&set_vault_key(&s, k, &bad)),
                    Err(LocalStateError::Corrupted("vault look"))
                ));
            }
        }
    }

    #[test]
    fn state_without_appearance_keys_loads() {
        let mut s = state_with_vault();
        let mut doc = cbor::decode(&s.encode()).unwrap();
        let Value::Map(m) = &mut doc else { panic!() };
        m.push((5, Value::Map(vec![(0, Value::Bool(false)), (1, Value::Bool(true))])));
        let back = LocalState::decode(&cbor::encode(&doc)).unwrap();
        s.device_settings.capture_exclusion = Some(false);
        s.device_settings.keep_in_tray = Some(true);
        assert_eq!(back, s);
        let d = &back.device_settings;
        assert_eq!(
            (d.theme(), d.accent(), d.decoration(), d.language(), d.disclaimer_ack()),
            (Theme::System, Accent::Gold, Decoration::Lively, LanguagePref::System, 0)
        );
        assert_eq!((back.vaults[0].color(), back.vaults[0].icon()), (VaultColor::Gold, VaultIcon::Wing));
        // Defaults are not written back.
        let Value::Map(m) = cbor::decode(&back.encode()).unwrap() else { panic!() };
        let Some((_, Value::Map(dm))) = m.into_iter().find(|(k, _)| *k == 5) else { panic!() };
        assert_eq!(dm.len(), 2);
    }

    #[test]
    fn vault_look_goes_with_the_entry() {
        let mut s = state_with_vault();
        s.vaults[0].color = Some(VaultColor::Rose.as_u8());
        s.vaults[0].icon = Some(VaultIcon::Heart.as_u8());
        assert!(s.forget_vault(&[2; 16]));
        s.register_vault([2; 16], abs("a.umay"), None).unwrap();
        assert_eq!((s.vaults[0].color(), s.vaults[0].icon()), (VaultColor::Gold, VaultIcon::Wing));
        assert_eq!((s.vaults[0].color, s.vaults[0].icon), (None, None));
    }
}
