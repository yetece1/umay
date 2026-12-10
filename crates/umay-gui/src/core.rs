//! The Rust side of the app's trust boundary: what the Tauri commands do,
//! as plain functions over the local agent.
//!
//! The app never holds a Vault Key. It asks the agent (started from the
//! `umay` executable next to it, so the CLI and the app share one session) to
//! unlock and lock, and reads the agent's status. Every argument from the web
//! view is validated before any agent is contacted or started.
//!
//! Secret values leave the agent one field of one item at a time
//! ([`Core::reveal_field`], [`Core::copy_field`], [`Core::totp_code`]), and
//! only for the item revision the user was shown.

use core::fmt;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use secrecy::ExposeSecret;
use umay_agent::client::Client;
use umay_agent::proto::{ErrorCode, MAX_PAIRED, Request, Response, VaultId, VaultInfo, WriteOp};
use umay_app::agent::{AgentFailure, AgentLauncher};
use umay_app::native::install::{self, InstallOutcome, Presence, UninstallOutcome};
use umay_app::native::manifest;
use umay_app::onboarding::{self, NewVault};
use umay_app::transfer::{self, PlainKind, SourceFormat};
use umay_app::{AppError, Context};
use umay_breach::{Hibp, Transport};
use umay_crypto::{MasterPassword, SecretKey};
use umay_sys::secret_store::{SecretStore, StoreError};
use umay_vault::MAX_ITEM_BODY;
use umay_vault::local::{KnownVault, LocalState, Profile, hex};
use umay_vault::model::{
    Extra, Item, ItemData, ItemId, ItemKind, ItemState, KindBody, MAX_ANCESTORS, MAX_PASSWORD_HISTORY, SecretText,
};
use umay_vault::session::{Notices, OpenVault};
use zeroize::Zeroizing;

use crate::dialogs::{FileDialogs, NoDialogs};
use crate::dto::{
    AddVaultReq, AgentState, AppStatus, AppearanceDto, AuditRowDto, BreachChecked, BreachDto, BreachRowDto,
    BrowserSupportDto, BrowserSupportRowDto, BrowserSupportState, ChangePasswordReq, ClockWarningDto, Copied,
    CopyGeneratedReq, CreateReq, CreateVaultReq, Created, CreatedDto, DeviceSettingsDto, DeviceSettingsReq, EnrollReq,
    ExportBackupReq, ExportKind, ExportPlainReq, ExportedDto, FieldRef, FieldReq, GenerateReq, GeneratedDto, ImportReq,
    ImportedDto, ItemReq, ItemView, KindCountsDto, KitDto, KitPasswordReq, KitPiece, ListReq, MAX_SEPARATOR_BYTES,
    NoticeDto, OpenedDto, PairOutcomeDto, PairedBrowserDto, PasswordReq, PendingPairingDto, PickExportReq, PickReq,
    PickedDto, PlainExportedDto, PreviewDto, PreviewReq, Revealed, SaveKitReq, Saved, SavedKitDto, SearchReq,
    SecretStoreDto, SettingsDto, ShownKitDto, StateOpDto, StateReq, StrengthDto, StrengthReq, SummaryDto, TotpCodeDto,
    UnlockOutcome, UnlockReq, UpdateReq, UrlReq, VaultDto, VaultLookReq, VaultReq, VaultSettingsReq, WarningDto,
    count_u32, parse_hex_id, source_format_name,
};
use crate::error::{CmdError, StartFailure};

/// Overrides the `umay` path in test builds only.
const CLI_PATH_ENV: &str = "UMAY_CLI_PATH";

/// The `umay` executable the agent is started from: next to the app's own
/// executable. `UMAY_CLI_PATH` overrides it only in an insecure test build.
///
/// # Errors
/// [`CmdError::AgentStartFailed`] with [`StartFailure::CliMissing`] if there
/// is no such file.
pub fn cli_exe_path() -> Result<PathBuf, CmdError> {
    let missing = CmdError::AgentStartFailed { reason: StartFailure::CliMissing };
    let path = match std::env::var_os(CLI_PATH_ENV) {
        Some(p) if umay_app::insecure_test_build() => PathBuf::from(p),
        _ => {
            let exe = std::env::current_exe().map_err(|_| missing)?;
            exe.parent().ok_or(missing)?.join(format!("umay{}", std::env::consts::EXE_SUFFIX))
        }
    };
    if path.is_file() { Ok(path) } else { Err(missing) }
}

/// Test hooks, accepted only by an insecure test build
/// ([`Core::set_test_hooks`]).
#[derive(Default)]
pub struct TestHooks {
    /// Added to the clipboard helper's environment.
    pub child_env: Vec<(OsString, OsString)>,
    /// `open_item_url` appends the URL and a newline to this file instead of
    /// opening it.
    pub open_sink: Option<PathBuf>,
    /// Replaces the breach check's transport (no network in tests).
    pub breach: Option<Box<dyn Transport + Send + Sync>>,
    /// Replaces the native file dialogs: a scripted queue of answers.
    pub dialogs: Option<Box<dyn FileDialogs>>,
    /// Replaces how long a Recovery Kit stays held after it was shown.
    pub kit_hold_ttl: Option<Duration>,
    /// Replaces where the Secret Key is stored (a store whose keyring is
    /// unreachable, `SecretStore::simulate_unavailable_platform`). It must
    /// use the core's state directory.
    pub secret_store: Option<SecretStore>,
}

impl fmt::Debug for TestHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestHooks")
            .field("child_env", &self.child_env)
            .field("open_sink", &self.open_sink)
            .field("breach", &self.breach.as_ref().map(|_| "<fake>"))
            .field("dialogs", &self.dialogs.as_ref().map(|_| "<fake>"))
            .field("kit_hold_ttl", &self.kit_hold_ttl)
            .field("secret_store", &self.secret_store.as_ref().map(|_| "<replaced>"))
            .finish()
    }
}

/// What a picked path is for: the pick and its use must agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickPurpose {
    /// A file to create a vault in.
    NewVault,
    /// An existing vault file to register.
    ExistingVault,
    /// A file to import from; `preview_import` turns it into an
    /// [`ImportStamp`].
    ImportSource,
    /// A new file for an encrypted backup.
    ExportBackup,
    /// A new file for a plaintext Bitwarden JSON export.
    ExportBitwardenJson,
    /// A new file for a plaintext Bitwarden CSV export.
    ExportBitwardenCsv,
}

impl PickPurpose {
    /// The purpose of a pick for an export of `kind`.
    #[must_use]
    pub fn export(kind: ExportKind) -> Self {
        match kind {
            ExportKind::Backup => Self::ExportBackup,
            ExportKind::Plain(PlainKind::BitwardenJson) => Self::ExportBitwardenJson,
            ExportKind::Plain(PlainKind::BitwardenCsv) => Self::ExportBitwardenCsv,
        }
    }
}

/// The import file the user previewed last (plan Decision 1): what
/// `import_items` reads again. The parsed items are not kept; the
/// digest refuses a file that changed since the preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportStamp {
    /// The picked path.
    pub path: PathBuf,
    /// SHA-256 of the previewed bytes.
    pub digest: [u8; 32],
    /// The resolved format.
    pub format: SourceFormat,
}

/// A path the user chose in a native dialog. It never leaves the core: the
/// web view gets [`PickedDto`] only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picked {
    /// The chosen path.
    pub path: PathBuf,
    /// What it was chosen for.
    pub purpose: PickPurpose,
}

/// A Recovery Kit held in memory while the kit screen shows it, so the
/// screen can save it without asking for the password again. The web view
/// knows only `handle`. It holds the Secret Key, so it has no `Debug` output
/// of its value.
pub struct KitHold {
    /// Opaque id the web view quotes when it asks to save the kit.
    pub handle: [u8; 16],
    /// The profile's Secret Key.
    pub key: SecretKey,
    /// The kit's date: when the profile was set up on this device (unix
    /// seconds).
    pub created_at: i64,
    /// When the hold expires.
    pub until: Instant,
}

impl fmt::Debug for KitHold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KitHold")
            .field("key", &"<redacted>")
            .field("created_at", &self.created_at)
            .field("until", &self.until)
            .finish_non_exhaustive()
    }
}

/// The pairing code the confirmation dialog was last shown a token for.
/// The web view knows only `token`; the code stays here. No `Debug`.
struct PairingToken {
    /// Opaque id of this pending code ([`PendingPairingDto::token`]).
    token: [u8; 16],
    /// The agent's pending code the token stands for.
    code: Zeroizing<String>,
}

/// How the agent took a `PairConfirm`.
enum Answer {
    /// Carried out.
    Done,
    /// Refused: the request changed or timed out, or (accepting) storing the
    /// pairing failed, e.g. at the paired-browser limit.
    Refused,
    /// No agent runs any more.
    NoAgent,
}

/// The app's state: the device context, the agent launcher and the vault
/// last unlocked through the app.
pub struct Core {
    ctx: Context,
    launcher: AgentLauncher,
    /// The vault last selected (set by a successful [`Core::unlock`]), not
    /// proof that it is unlocked: unlock and `lock_all` may interleave, and
    /// [`Core::current_unlocked`] asks the agent. Kept across locks so the
    /// lock watcher sees the vault go from unlocked to locked.
    current: Mutex<Option<VaultId>>,
    /// Empty except in tests.
    hooks: TestHooks,
    /// Hashes of the last [`GENERATED_KEPT`] generated values, newest last:
    /// the only values [`Core::copy_generated`] copies.
    generated: Mutex<VecDeque<[u8; 32]>>,
    /// How breach checks reach Have I Been Pwned: [`Hibp`], or a fake in
    /// tests ([`TestHooks::breach`]).
    breach: Box<dyn Transport + Send + Sync>,
    /// Native file dialogs: the platform's, or a fake in tests
    /// ([`TestHooks::dialogs`]).
    dialogs: Box<dyn FileDialogs>,
    /// The last path picked in a dialog and not yet used. Cleared when used
    /// and by [`Core::clear_holds`].
    picked: Mutex<Option<Picked>>,
    /// The Recovery Kit awaiting the kit screen. Cleared by
    /// [`Core::clear_holds`].
    kit_hold: Mutex<Option<KitHold>>,
    /// The import file previewed last. Cleared by a successful import, a new
    /// [`Core::pick_import_file`] and [`Core::clear_holds`].
    import_stamp: Mutex<Option<ImportStamp>>,
    /// The pending pairing code behind the token the dialog holds. Not
    /// cleared by a lock: pairing needs no unlocked vault.
    pairing: Mutex<Option<PairingToken>>,
    /// Where browser support looks for browsers; `None` reads the process
    /// environment ([`Core::with_browser_env`]).
    browser_env: Option<manifest::Env>,
}

/// How long a Recovery Kit stays held after it was shown.
const KIT_HOLD_TTL: Duration = Duration::from_secs(600);
/// The file name the Recovery Kit's save dialog proposes.
pub const KIT_FILE_NAME: &str = "Umay Recovery Kit.txt";

/// Whether this platform can exclude a window from screen capture.
const CAPTURE_SUPPORTED: bool = cfg!(any(target_os = "windows", target_os = "macos"));

/// How many generated values [`Core::copy_generated`] remembers.
const GENERATED_KEPT: usize = 16;
/// Domain separation of the hashes of generated values.
const GENERATED_LABEL: &[u8] = b"umay-gui generated";

/// A registered vault as the web view sees it.
fn vault_dto(v: &KnownVault, default: Option<VaultId>) -> VaultDto {
    let id = hex(&v.vault_id);
    let name = v.alias.clone().unwrap_or_else(|| id[..8].to_owned());
    VaultDto {
        id,
        name,
        is_default: default == Some(v.vault_id),
        path: v.path.to_string_lossy().into_owned(),
        color: v.color().into(),
        icon: v.icon().into(),
    }
}

impl Core {
    /// Opens the context for `state_dir` (or the platform default). The
    /// agent is started from `cli_exe`; with `file_store` the Secret Key is
    /// read only from the owner-only file (tests), never the keyring.
    ///
    /// # Errors
    /// [`CmdError::Internal`] if the state directory cannot be found or
    /// created.
    pub fn new(state_dir: Option<&Path>, cli_exe: PathBuf, file_store: bool) -> Result<Self, CmdError> {
        let ctx = Context::new(state_dir, file_store)?;
        Ok(Self {
            ctx,
            launcher: AgentLauncher { exe: cli_exe, file_store },
            current: Mutex::new(None),
            hooks: TestHooks::default(),
            generated: Mutex::new(VecDeque::new()),
            breach: Box::new(Hibp::new()),
            dialogs: Box::new(NoDialogs),
            picked: Mutex::new(None),
            kit_hold: Mutex::new(None),
            import_stamp: Mutex::new(None),
            pairing: Mutex::new(None),
            browser_env: None,
        })
    }

    /// Uses `env` instead of the process environment (`HOME`, ...) to find
    /// the browsers for browser support. Test plumbing only, so tests need
    /// not change the shared process environment; the app never calls it
    /// and no command reaches it.
    #[must_use]
    pub fn with_browser_env(mut self, env: manifest::Env) -> Self {
        self.browser_env = Some(env);
        self
    }

    /// Uses `dialogs` for the native file dialogs.
    #[must_use]
    pub fn with_dialogs(mut self, dialogs: Box<dyn FileDialogs>) -> Self {
        self.dialogs = dialogs;
        self
    }

    /// Installs test hooks.
    ///
    /// # Errors
    /// [`CmdError::Refused`] unless this is an insecure test build.
    pub fn set_test_hooks(&mut self, mut hooks: TestHooks) -> Result<(), CmdError> {
        if !umay_app::insecure_test_build() {
            return Err(CmdError::Refused);
        }
        if let Some(t) = hooks.breach.take() {
            self.breach = t;
        }
        if let Some(d) = hooks.dialogs.take() {
            self.dialogs = d;
        }
        if let Some(store) = hooks.secret_store.take() {
            self.ctx.store = store;
        }
        self.hooks = hooks;
        Ok(())
    }

    /// Profile, registered vaults, agent state and the current vault.
    ///
    /// # Errors
    /// [`CmdError::Internal`] if the local state is unreadable. Agent
    /// failures are reported in [`AppStatus::agent`], not as errors.
    pub fn app_status(&self) -> Result<AppStatus, CmdError> {
        let state = self.ctx.state()?;
        let vaults = state.vaults.iter().map(|v| vault_dto(v, state.default_vault)).collect();
        let agent = match self.agent_status() {
            Ok(None) => AgentState::NotRunning,
            Ok(Some(unlocked)) => AgentState::Running { unlocked: unlocked.iter().map(|id| hex(id)).collect() },
            Err(AgentFailure::OtherBuild) => AgentState::OtherBuild,
            Err(_) => AgentState::Unreachable,
        };
        Ok(AppStatus {
            has_profile: state.profile.is_some(),
            kit_pending: state.profile.as_ref().is_some_and(|p| p.kit_pending),
            vaults,
            agent,
            current: self.current().map(|id| hex(&id)),
            appearance: AppearanceDto::from(&state.device_settings),
        })
    }

    /// Unlocks a registered vault in the agent, starting the agent (with the
    /// default idle time) if none runs.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] before anything else is done, then
    /// profile, vault, agent and password errors.
    pub fn unlock(&self, req: UnlockReq) -> Result<UnlockOutcome, CmdError> {
        let vault_id = req.validate()?;
        let state = self.ctx.state()?;
        Context::require_profile(&state)?;
        let known = state.vault(&vault_id).ok_or(CmdError::VaultNotFound)?;
        // As in the CLI: a missing file is reported without starting the agent.
        if !known.path.is_file() {
            return Err(CmdError::VaultFileMissing);
        }
        self.agent_unlock(vault_id, req.password, req.accept_rollback).map_err(|e| match e {
            CmdError::Refused => self.why_refused(&state),
            other => other,
        })
    }

    /// Why the agent refused an unlock, as far as this process can tell: it
    /// refuses (with a message for the CLI only) when it cannot read the
    /// Secret Key. A key this process cannot find either is
    /// [`CmdError::SecretKeyMissing`], or [`CmdError::KeyringUnavailable`]
    /// when the keyring that may hold it is unreachable; a keyring that
    /// refused access is [`CmdError::KeyringDenied`]. Otherwise the refusal
    /// stays [`CmdError::Refused`].
    fn why_refused(&self, state: &LocalState) -> CmdError {
        let Some(profile) = &state.profile else { return CmdError::NoProfile };
        match self.ctx.load_secret_key(profile) {
            Ok(_) => CmdError::Refused,
            // An unreadable stored key: the way out is the missing key's.
            Err(AppError::Store(StoreError::Corrupted)) => CmdError::SecretKeyMissing,
            Err(e) => self.key_error(e),
        }
    }

    /// `e` as a command error, where a Secret Key not found while the
    /// platform keyring is unreachable is [`CmdError::KeyringUnavailable`]:
    /// the key may well be in that keyring.
    fn key_error(&self, e: AppError) -> CmdError {
        match e {
            AppError::SecretKeyMissing if self.ctx.store.uses_platform() && !self.ctx.store.platform_available() => {
                CmdError::KeyringUnavailable
            }
            e => e.into(),
        }
    }

    /// Unlocks a registered vault in the agent (started if none runs) and
    /// makes it the current vault: the one path every unlock takes.
    fn agent_unlock(
        &self,
        vault_id: VaultId,
        password: Zeroizing<String>,
        accept_rollback: bool,
    ) -> Result<UnlockOutcome, CmdError> {
        let mut client = self.connect_or_start()?;
        let request = Request::Unlock { vault_id, password, accept_rollback, idle_secs: None };
        match client.call(&request).map_err(AgentFailure::from)? {
            Response::Unlocked { notices } => {
                *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Some(vault_id);
                Ok(UnlockOutcome::Unlocked { notices: notices.into_iter().map(NoticeDto::from).collect() })
            }
            Response::RollbackSuspected { seen, found, written_by, written_at } => {
                let mut by = hex(&written_by);
                by.truncate(8);
                Ok(UnlockOutcome::RollbackSuspected { seen, found, written_by: by, written_at })
            }
            _ => Err(CmdError::Internal),
        }
    }

    /// Unlocks a vault this process just created, enrolled or added, with
    /// the password just typed (so the user types it once).
    /// A suspected rollback is not expected for a file just written or
    /// opened here; it is an internal error.
    fn unlock_new(&self, vault_id: VaultId, password: Zeroizing<String>) -> Result<Vec<NoticeDto>, CmdError> {
        match self.agent_unlock(vault_id, password, false)? {
            UnlockOutcome::Unlocked { notices } => Ok(notices),
            UnlockOutcome::RollbackSuspected { .. } => Err(CmdError::Internal),
        }
    }

    /// Locks every vault in the agent. No agent running is success.
    ///
    /// # Errors
    /// The agent cannot be reached or is another build.
    pub fn lock_all(&self) -> Result<(), CmdError> {
        // First, whatever the agent does: held state must not outlive a lock.
        self.clear_holds();
        let Some(mut client) = self.launcher.connect(&self.ctx.dir)? else { return Ok(()) };
        match client.call(&Request::Lock { vault_id: None }).map_err(AgentFailure::from)? {
            Response::Ok => Ok(()),
            _ => Err(CmdError::Internal),
        }
    }

    /// Forgets the picked path, the import stamp and the held Recovery Kit.
    /// Called whenever the app locks: by [`Core::lock_all`], the lock
    /// watcher and the exit path.
    pub fn clear_holds(&self) {
        *self.picked.lock().unwrap_or_else(PoisonError::into_inner) = None;
        *self.import_stamp.lock().unwrap_or_else(PoisonError::into_inner) = None;
        *self.kit_hold.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Forgets the held Recovery Kit only (the picked path stays). Called
    /// when the window is hidden to the tray: a hidden kit screen must not
    /// keep the Secret Key held until the hold expires.
    pub fn clear_kit_hold(&self) {
        *self.kit_hold.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Opens a save dialog for the file a new vault will be created in. A
    /// later pick replaces an earlier one; a cancelled dialog keeps nothing
    /// (not even an earlier pick).
    ///
    /// Blocks until the user answers: call it off the main thread.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] before the dialog opens.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn pick_new_vault_path(&self, req: PickReq) -> Result<Option<PickedDto>, CmdError> {
        req.validate()?;
        let path = self.dialogs.save(&req.title, None, &req.default_file_name());
        Ok(self.record_pick(path, PickPurpose::NewVault))
    }

    /// Opens a dialog for an existing vault file (`*.umay` or any file).
    /// Replaces and cancels as [`Core::pick_new_vault_path`].
    ///
    /// Blocks until the user answers: call it off the main thread.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] before the dialog opens.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn pick_existing_vault_path(&self, req: PickReq) -> Result<Option<PickedDto>, CmdError> {
        req.validate()?;
        let path = self.dialogs.open(&req.title, true);
        Ok(self.record_pick(path, PickPurpose::ExistingVault))
    }

    fn record_pick(&self, path: Option<PathBuf>, purpose: PickPurpose) -> Option<PickedDto> {
        let picked = path.map(|path| Picked { path, purpose });
        let dto = picked.as_ref().map(|p| PickedDto { display: p.path.display().to_string() });
        *self.picked.lock().unwrap_or_else(PoisonError::into_inner) = picked;
        dto
    }

    /// Consumes the picked path if it was picked for `purpose`. A pick for
    /// another purpose is dropped too: the two flows must not mix.
    pub fn take_picked(&self, purpose: PickPurpose) -> Option<PathBuf> {
        let picked = self.picked.lock().unwrap_or_else(PoisonError::into_inner).take()?;
        (picked.purpose == purpose).then_some(picked.path)
    }

    /// The path picked for `purpose`, left in place: a step refused before
    /// it wrote anything (wrong password, a typo in the Secret Key, no
    /// consent for the file store) can be retried without picking again.
    /// [`Core::used_pick`] drops it once the step wrote. A pick for another
    /// purpose is dropped, as by [`Core::take_picked`].
    ///
    /// # Errors
    /// [`CmdError::NoPathPicked`].
    fn picked_for(&self, purpose: PickPurpose) -> Result<PathBuf, CmdError> {
        let mut picked = self.picked.lock().unwrap_or_else(PoisonError::into_inner);
        match &*picked {
            Some(p) if p.purpose == purpose => Ok(p.path.clone()),
            Some(_) => {
                *picked = None;
                Err(CmdError::NoPathPicked)
            }
            None => Err(CmdError::NoPathPicked),
        }
    }

    /// Drops the pick `path` for `purpose` once a step has used it (unless
    /// the user picked again meanwhile).
    fn used_pick(&self, path: &Path, purpose: PickPurpose) {
        let mut picked = self.picked.lock().unwrap_or_else(PoisonError::into_inner);
        if picked.as_ref().is_some_and(|p| p.purpose == purpose && p.path == path) {
            *picked = None;
        }
    }

    /// Opens a dialog for a file to import from (any file: no `*.umay`
    /// filter). Forgets any earlier import stamp; replaces and cancels as
    /// [`Core::pick_new_vault_path`].
    ///
    /// Blocks until the user answers: call it off the main thread.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] before the dialog opens.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn pick_import_file(&self, req: PickReq) -> Result<Option<PickedDto>, CmdError> {
        req.validate()?;
        *self.import_stamp.lock().unwrap_or_else(PoisonError::into_inner) = None;
        let path = self.dialogs.open(&req.title, false);
        Ok(self.record_pick(path, PickPurpose::ImportSource))
    }

    /// Reads the file picked with [`Core::pick_import_file`] (at most
    /// [`transfer::MAX_SOURCE`] bytes), resolves its format and parses it
    ///: counts per kind and the parser's warnings, or for an
    /// Umay backup only that it is one. No password is asked and nothing of
    /// the items is kept: the core stores the path, the format and a digest
    /// of the bytes ([`ImportStamp`]) for [`Core::import_items`].
    ///
    /// A refused preview keeps the pick, so the format can be chosen by hand
    /// and the preview run again; a successful one uses it up.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `format`;
    /// [`CmdError::NoPathPicked`]; [`CmdError::TooLarge`] (from the file's
    /// size, before reading it); [`CmdError::ImportFormatUnknown`],
    /// [`CmdError::ImportEncrypted`], [`CmdError::ImportMalformed`] (also an
    /// explicit `umay_backup` that is not an Umay backup, and a source that
    /// is not a regular file),
    /// [`CmdError::TooManyItems`]; [`CmdError::Internal`] if the file cannot
    /// be read.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn preview_import(&self, req: PreviewReq) -> Result<PreviewDto, CmdError> {
        let requested = req.validate()?;
        let path = self.picked_for(PickPurpose::ImportSource)?;
        let bytes = read_import_source(&path)?;
        let format = transfer::resolve_format(&bytes, requested)?;
        let (counts, warnings) = match format {
            SourceFormat::Backup => {
                // Checked by its header here, so a file that is not a
                // backup never reaches the import's backup password.
                if transfer::resolve_format(&bytes, None).ok() != Some(SourceFormat::Backup) {
                    return Err(CmdError::ImportMalformed);
                }
                (None, Vec::new())
            }
            SourceFormat::File(f) => {
                let parsed = transfer::parse(&bytes, f)?;
                (Some(KindCountsDto::from(transfer::count_kinds(&parsed.items))), parsed.warnings)
            }
        };
        let more = warnings.len().saturating_sub(transfer::MAX_SHOWN_WARNINGS);
        let dto = PreviewDto {
            display: path.display().to_string(),
            format: source_format_name(format).to_owned(),
            backup: format == SourceFormat::Backup,
            counts,
            warnings: warnings.iter().take(transfer::MAX_SHOWN_WARNINGS).map(WarningDto::from).collect(),
            more_warnings: count_u32(more),
        };
        *self.import_stamp.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(ImportStamp { path: path.clone(), digest: transfer::digest(&bytes), format });
        self.used_pick(&path, PickPurpose::ImportSource);
        Ok(dto)
    }

    /// Imports the file previewed last into a registered vault in direct
    /// mode: the file is read again and must be the bytes
    /// previewed; it is parsed again (an Umay backup is opened with the
    /// backup password and its active items taken); the vault is opened
    /// with the master password and the items not already in it are added
    /// with the tag in one atomic write (all or nothing). The agent, if it
    /// holds the vault, is then asked to re-read the file.
    ///
    /// The stamp is used up by a successful import; every error keeps it
    /// (one the user can fix is retried without a new preview).
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId`, `format` (also a
    /// format other than the previewed one), `password` or `backupPassword`
    /// (also one given for a plaintext file or missing for a backup);
    /// [`CmdError::InvalidValue`] naming `tag`; [`CmdError::NoPathPicked`]
    /// (nothing previewed); [`CmdError::SourceChanged`] (also a file that
    /// can no longer be read: moved, deleted or replaced); the preview's
    /// parse errors; [`CmdError::WrongPassword`] (master password),
    /// [`CmdError::BackupNotOpened`] (backup password or a damaged backup),
    /// [`CmdError::RollbackSuspected`]; profile, vault and save errors (the
    /// vault file is then unchanged).
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn import_items(&self, req: ImportReq) -> Result<ImportedDto, CmdError> {
        let args = req.validate()?;
        let stamp = self.import_stamp.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let stamp = stamp.ok_or(CmdError::NoPathPicked)?;
        if args.format != stamp.format {
            return Err(CmdError::InvalidArgument { field: "format" });
        }
        let backup = stamp.format == SourceFormat::Backup;
        if req.backup_password.is_some() != backup {
            return Err(CmdError::InvalidArgument { field: "backupPassword" });
        }
        // The previewed file read then: any failure now means it was
        // moved, deleted or replaced since.
        let bytes = read_import_source(&stamp.path).map_err(|_| CmdError::SourceChanged)?;
        if transfer::digest(&bytes) != stamp.digest {
            return Err(CmdError::SourceChanged);
        }
        let (parsed, warnings) = match stamp.format {
            SourceFormat::File(f) => {
                let p = transfer::parse(&bytes, f)?;
                (Some(p.items), p.warnings.len())
            }
            SourceFormat::Backup => (None, 0),
        };
        let known = self.known_vault(args.vault_id)?;
        let (mut open, mut all) = self.open_direct(&known, &req.password)?;
        let items = match (parsed, &req.backup_password) {
            (Some(items), _) => items,
            (None, Some(backup_password)) => {
                // A string the KDF refuses cannot be the backup password.
                let bpw = MasterPassword::new(backup_password).map_err(|_| CmdError::BackupNotOpened)?;
                transfer::backup_items(&bytes, &bpw).map_err(backup_error)?
            }
            (None, None) => return Err(CmdError::Internal),
        };
        drop(bytes);
        let outcome =
            transfer::import_items(&mut open, &self.ctx.dir, items, args.tag.as_deref(), false, umay_app::now())?;
        drop(open);
        // The write is done; the agent's refresh is best effort (a locked
        // vault or no agent has nothing to refresh).
        let _ = self.vault_info(args.vault_id);
        let mut held = self.import_stamp.lock().unwrap_or_else(PoisonError::into_inner);
        if held.as_ref() == Some(&stamp) {
            *held = None;
        }
        drop(held);
        all.0.extend(outcome.notices.0);
        let n = count_u32;
        Ok(ImportedDto {
            added: n(outcome.added),
            duplicates: n(outcome.duplicates),
            warnings: n(warnings),
            plaintext_source: !backup,
            display: stamp.path.display().to_string(),
            notices: notices(all.0),
        })
    }

    /// Opens a save dialog for an export of `kind`,
    /// proposing `<name> backup <YYYY-MM-DD>.umay`, `<name> export.json` or
    /// `<name> export.csv` (date in UTC) in the documents folder. The chosen
    /// target is checked at once: an existing file is refused, and for a
    /// plaintext export so is a registered vault's folder or a recognised
    /// sync folder. A refused target is not kept (the user picks again).
    /// Replaces and cancels as [`Core::pick_new_vault_path`]; the import
    /// stamp is left alone.
    ///
    /// Blocks until the user answers: call it off the main thread.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `title`, `name` or `kind`, before
    /// the dialog opens; [`CmdError::FileExists`];
    /// [`CmdError::PathRefused`], [`CmdError::DirectoryMissing`] (plaintext).
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn pick_export_file(&self, req: PickExportReq) -> Result<Option<PickedDto>, CmdError> {
        let kind = req.validate()?;
        let purpose = PickPurpose::export(kind);
        let name = req.default_file_name(kind, &umay_app::time::format_date(umay_app::now()));
        let dir = self.dialogs.documents_dir();
        let Some(path) = self.dialogs.save(&req.title, dir.as_deref(), &name) else {
            return Ok(self.record_pick(None, purpose));
        };
        match self.check_export_target(&path, kind) {
            Ok(path) => Ok(self.record_pick(Some(path), purpose)),
            Err(e) => {
                self.record_pick(None, purpose);
                Err(e)
            }
        }
    }

    /// `path` made absolute if nothing exists there, and for a plaintext
    /// export if it is outside every vault and recognised sync folder.
    fn check_export_target(&self, path: &Path, kind: ExportKind) -> Result<PathBuf, CmdError> {
        let path = transfer::new_file_path(path)?;
        if let ExportKind::Plain(_) = kind {
            transfer::check_plaintext_target(&self.ctx.state()?, &path)?;
        }
        Ok(path)
    }

    /// Writes an encrypted backup of a registered vault to the file picked
    /// with [`Core::pick_export_file`]: the backup password's
    /// strength is checked first (`MIN_BACKUP_SCORE`, the vault's alias as
    /// a hint), before any key derivation; then the vault is opened in
    /// direct mode, the backup's key derivation calibrated (about a second)
    /// and the new file written atomically. An existing file is never
    /// replaced.
    ///
    /// The pick is used up by a successful export; every error keeps it (one
    /// the user can fix is retried without picking again).
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `vaultId`, `password` or
    /// `backupPassword`; [`CmdError::NoPathPicked`]; profile and vault
    /// errors; [`CmdError::TooWeak`]; [`CmdError::InvalidValue`] naming
    /// `backupPassword` for characters a password may not contain;
    /// [`CmdError::WrongPassword`]; [`CmdError::RollbackSuspected`];
    /// [`CmdError::FileExists`] (the file appeared since the pick);
    /// [`CmdError::Internal`] if it cannot be written.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn export_backup(&self, req: ExportBackupReq) -> Result<ExportedDto, CmdError> {
        let vault_id = req.validate()?;
        let path = self.picked_for(PickPurpose::ExportBackup)?;
        let known = self.known_vault(vault_id)?;
        let hints: Vec<&str> = known.alias.as_deref().into_iter().collect();
        umay_app::password::check_new_backup_password(&req.backup_password, &hints)
            .map_err(|s| CmdError::TooWeak { score: s.score })?;
        let backup_password = MasterPassword::new(&req.backup_password)
            .map_err(|_| CmdError::InvalidValue { field: "backupPassword" })?;
        let (open, all) = self.open_direct(&known, &req.password)?;
        let items = transfer::export_backup(&open, &path, &backup_password, umay_app::now())?;
        drop(open);
        self.used_pick(&path, PickPurpose::ExportBackup);
        Ok(ExportedDto { display: path.display().to_string(), items: count_u32(items), notices: notices(all.0) })
    }

    /// Writes every item of a registered vault in clear text to the file
    /// picked for the same `kind` with [`Core::pick_export_file`].
    /// Only with `confirmed`. The target is checked again just before the
    /// write (no file there, outside every vault and recognised sync
    /// folder); the file is owner-only on Unix.
    ///
    /// The pick is used up by a successful export; every error keeps it.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `confirmed`, `kind` (`backup`
    /// included), `vaultId` or `password`; [`CmdError::NoPathPicked`] (also
    /// a pick for another kind, which is dropped); profile and vault errors;
    /// [`CmdError::WrongPassword`]; [`CmdError::RollbackSuspected`];
    /// [`CmdError::FileExists`], [`CmdError::PathRefused`],
    /// [`CmdError::DirectoryMissing`] (the target changed since the pick);
    /// [`CmdError::Internal`] if it cannot be written.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn export_plaintext(&self, req: ExportPlainReq) -> Result<PlainExportedDto, CmdError> {
        let (vault_id, kind) = req.validate()?;
        let purpose = PickPurpose::export(ExportKind::Plain(kind));
        let path = self.picked_for(purpose)?;
        let known = self.known_vault(vault_id)?;
        let (open, all) = self.open_direct(&known, &req.password)?;
        transfer::check_plaintext_target(&self.ctx.state()?, &path)?;
        let exported = transfer::export_plaintext(&open, kind, &path)?;
        drop(open);
        self.used_pick(&path, purpose);
        let more = exported.warnings.len().saturating_sub(transfer::MAX_SHOWN_WARNINGS);
        Ok(PlainExportedDto {
            display: path.display().to_string(),
            warnings: exported.warnings.iter().take(transfer::MAX_SHOWN_WARNINGS).map(WarningDto::from).collect(),
            more_warnings: count_u32(more),
            formula_like_cells: count_u32(exported.formula_like_cells),
            notices: notices(all.0),
        })
    }

    /// Whether the platform keyring is reachable, so the
    /// UI knows whether to ask for consent to the owner-only file. Writes
    /// nothing. With the file store chosen explicitly, `platform` is false
    /// and `file_store` true: the key goes to the owner-only file without
    /// asking.
    ///
    /// # Errors
    /// None today; a `Result` like every command.
    pub fn secret_store_status(&self) -> Result<SecretStoreDto, CmdError> {
        let store = &self.ctx.store;
        Ok(SecretStoreDto { platform: store.platform_available(), file_store: !store.uses_platform() })
    }

    /// Creates a vault in the file picked with
    /// [`Core::pick_new_vault_path`], and this device's profile first if it
    /// has none (with the Recovery Kit pending), then unlocks it in the
    /// agent with the same password. The name is also the local
    /// alias when that alias is free. The Recovery Kit comes back (and is
    /// held for saving) while the profile's kit is unconfirmed.
    ///
    /// A failure after the profile was written keeps the profile and its
    /// key, so the next create reuses them.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`], [`CmdError::TooWeak`],
    /// [`CmdError::InvalidValue`] naming `password`, then
    /// [`CmdError::NoPathPicked`], [`CmdError::FileExists`],
    /// [`CmdError::DirectoryMissing`], [`CmdError::KeyringUnavailable`]
    /// (nothing written), store, vault and agent errors.
    pub fn create_vault(&self, req: CreateVaultReq) -> Result<CreatedDto, CmdError> {
        req.validate()?;
        umay_app::password::check_new_master_password(&req.password, &[req.name.as_str()])
            .map_err(|s| CmdError::TooWeak { score: s.score })?;
        let password = MasterPassword::new(&req.password).map_err(|_| CmdError::InvalidValue { field: "password" })?;
        let picked = self.picked_for(PickPurpose::NewVault)?;
        let path = onboarding::check_new_vault_path(&picked)?;
        // Decided before anything is written, so the alias never fails the create.
        let alias = free_alias(&self.ctx.state()?, &path, &req.name);
        let new = NewVault { path: &path, name: Some(&req.name), alias, password: &password };
        let created = onboarding::create_vault(&self.ctx, &new, req.allow_file_store, true, umay_app::now())?;
        self.used_pick(&picked, PickPurpose::NewVault);
        let onboarding::Created { vault, profile, secret_key, .. } = created;
        let vault_id = vault.vault.vault_id();
        drop(vault);
        drop(password);
        let notices = self.unlock_new(vault_id, req.password)?;
        let kit = if profile.kit_pending { Some(self.start_kit_hold(&profile, secret_key)?) } else { None };
        Ok(CreatedDto { vault_id: hex(&vault_id), kit, notices })
    }

    /// Enrolls this device into the vault file picked with
    /// [`Core::pick_existing_vault_path`] with the Secret Key typed from a
    /// Recovery Kit: the vault is opened with both before anything
    /// is written; then the key is stored, the profile written (kit
    /// confirmed: it was typed from the kit), the vault registered and
    /// unlocked in the agent.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`], [`CmdError::SecretKeyTypo`],
    /// [`CmdError::SecretKeyMalformed`], [`CmdError::AlreadyEnrolled`],
    /// [`CmdError::NoPathPicked`], [`CmdError::WrongPassword`] (wrong
    /// password or Secret Key, not a vault file),
    /// [`CmdError::KeyringUnavailable`], store and agent errors.
    pub fn enroll_device(&self, req: EnrollReq) -> Result<OpenedDto, CmdError> {
        req.validate()?;
        let sk = SecretKey::parse(req.secret_key.as_str())?;
        // A string the KDF refuses cannot be the password.
        let password = MasterPassword::new(&req.password).map_err(|_| CmdError::WrongPassword)?;
        let before = self.ctx.state()?;
        if before.profile.is_some() {
            return Err(CmdError::AlreadyEnrolled);
        }
        let picked = self.picked_for(PickPurpose::ExistingVault)?;
        let opened =
            onboarding::enroll(&self.ctx, &picked, sk, &password, None, req.allow_file_store, umay_app::now())?;
        self.used_pick(&picked, PickPurpose::ExistingVault);
        drop(password);
        self.opened(opened, &before, req.password)
    }

    /// Registers the vault file picked with
    /// [`Core::pick_existing_vault_path`] (opened with the master password
    /// and this profile's Secret Key) and unlocks it in the agent.
    /// A vault registered already gets the new path (`updated`).
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`], [`CmdError::NoProfile`],
    /// [`CmdError::NoPathPicked`], [`CmdError::SecretKeyMissing`],
    /// [`CmdError::WrongPassword`] (also another profile's vault, or not a
    /// vault file), [`CmdError::RollbackSuspected`], agent errors.
    pub fn add_vault(&self, req: AddVaultReq) -> Result<OpenedDto, CmdError> {
        req.validate()?;
        let before = self.ctx.state()?;
        Context::require_profile(&before)?;
        let password = MasterPassword::new(&req.password).map_err(|_| CmdError::WrongPassword)?;
        let picked = self.picked_for(PickPurpose::ExistingVault)?;
        let opened = onboarding::add_vault(&self.ctx, &picked, &password, None)?;
        self.used_pick(&picked, PickPurpose::ExistingVault);
        drop(password);
        self.opened(opened, &before, req.password)
    }

    /// The result of an enroll or add: whether the vault was registered
    /// `before`, and the open's notices followed by the unlock's.
    fn opened(
        &self,
        (open, opened): (OpenVault, Notices),
        before: &LocalState,
        password: Zeroizing<String>,
    ) -> Result<OpenedDto, CmdError> {
        let vault_id = open.vault.vault_id();
        drop(open);
        let mut all = notices(opened.0);
        all.extend(self.unlock_new(vault_id, password)?);
        Ok(OpenedDto { vault_id: hex(&vault_id), updated: before.vault(&vault_id).is_some(), notices: all })
    }

    /// Forgets a registered vault on this device: locks it in the
    /// agent first (no agent running is fine), then removes it from the
    /// local state; the first remaining vault becomes the default if it was
    /// the default. The file is not touched. Forgetting the last vault keeps
    /// the profile.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`], [`CmdError::VaultNotFound`]; agent
    /// errors (nothing is forgotten then).
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn forget_vault(&self, req: VaultReq) -> Result<(), CmdError> {
        let vault_id = req.validate()?;
        if self.ctx.state()?.vault(&vault_id).is_none() {
            return Err(CmdError::VaultNotFound);
        }
        if let Some(mut client) = self.launcher.connect(&self.ctx.dir)? {
            match client.call(&Request::Lock { vault_id: Some(vault_id) }).map_err(AgentFailure::from)? {
                Response::Ok => {}
                _ => return Err(CmdError::Internal),
            }
        }
        if !onboarding::forget_vault(&self.ctx, &vault_id)? {
            return Err(CmdError::VaultNotFound);
        }
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if *current == Some(vault_id) {
            *current = None;
        }
        Ok(())
    }

    /// Removes this device's profile while no vault is registered:
    /// every vault is locked in the agent first (no agent running is
    /// fine), then the Secret Key is deleted from every store, then the
    /// profile. The held Recovery Kit goes with it.
    ///
    /// # Errors
    /// Agent errors (nothing removed then); [`CmdError::NoProfile`],
    /// [`CmdError::VaultsRegistered`] (checked under the state lock),
    /// [`CmdError::KeyringUnavailable`] (the key may be in the unreachable
    /// keyring: the profile is kept); store and local state errors.
    pub fn remove_profile(&self) -> Result<(), CmdError> {
        // Refused before anything is locked (checked again under the lock).
        if !self.ctx.state()?.vaults.is_empty() {
            return Err(CmdError::VaultsRegistered);
        }
        // A vault forgotten elsewhere (the CLI does not lock it) may still be
        // unlocked: nothing of this profile stays open after it is gone.
        self.lock_all()?;
        onboarding::remove_profile(&self.ctx)?;
        *self.kit_hold.lock().unwrap_or_else(PoisonError::into_inner) = None;
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = None;
        Ok(())
    }

    /// Shows the Recovery Kit after the master password of a registered
    /// vault was proved by opening that vault directly (`THREAT_MODEL.md`
    /// A-2), and holds it for saving (replacing any earlier hold). With
    /// `unlock`, the vault is then unlocked in the agent with the same
    /// password (the kit gate at start,); a failure there does not
    /// withhold the kit, it is reported as `unlocked: false`.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] before anything else;
    /// [`CmdError::VaultNotFound`], [`CmdError::VaultFileMissing`],
    /// [`CmdError::WrongPassword`] (no Secret Key is read then),
    /// [`CmdError::RollbackSuspected`]; profile and Secret Key errors.
    pub fn show_recovery_kit(&self, req: KitPasswordReq) -> Result<ShownKitDto, CmdError> {
        let vault_id = req.validate()?;
        let known = self.known_vault(vault_id)?;
        drop(self.open_direct(&known, &req.password)?);
        let profile = Context::require_profile(&self.ctx.state()?)?;
        let (key, _) = self.ctx.load_secret_key(&profile)?;
        let kit = self.start_kit_hold(&profile, key)?;
        let unlocked = req.unlock
            && matches!(self.agent_unlock(vault_id, req.password, false), Ok(UnlockOutcome::Unlocked { .. }));
        Ok(ShownKitDto { kit, unlocked })
    }

    /// Saves the held Recovery Kit as a text file: the template
    /// from the web view, with the profile's date (`YYYY-MM-DD`, UTC) and
    /// the Secret Key filled in, written atomically and owner-only where
    /// the user chose in a save dialog. The hold stays for another save.
    ///
    /// Blocks until the user answers the dialog: call it off the main
    /// thread.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] before anything else;
    /// [`CmdError::KitHoldExpired`] if no live hold has this handle (also
    /// when the app locked while the dialog was open);
    /// [`CmdError::PathRefused`] inside a registered vault's folder or a
    /// recognised sync folder; [`CmdError::FileExists`] if the picked file
    /// exists (never replaced); [`CmdError::Internal`] if the file cannot be
    /// written.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn save_recovery_kit_text(&self, req: SaveKitReq) -> Result<SavedKitDto, CmdError> {
        let (handle, pieces) = req.validate()?;
        let (key, created_at, qr) = self.held_kit(&handle, pieces.contains(&KitPiece::Qr))?;
        let dir = self.dialogs.documents_dir();
        let Some(path) = self.dialogs.save(&req.title, dir.as_deref(), KIT_FILE_NAME) else {
            return Ok(SavedKitDto { saved: false });
        };
        // A lock while the dialog was open drops the hold: write nothing.
        drop(self.held_kit(&handle, false)?);
        umay_app::paths::check_not_synced(&self.ctx.state()?, &path)?;
        let date = umay_app::time::format_date(created_at);
        let len = pieces
            .iter()
            .map(|p| match p {
                KitPiece::Text(t) => t.len(),
                KitPiece::Date => date.len(),
                KitPiece::SecretKey => key.len(),
                KitPiece::Qr => qr.as_ref().map_or(0, |q| q.len()),
            })
            .sum();
        // Sized up front so the buffer never reallocates (and leaves no copy).
        let mut text = Zeroizing::new(String::with_capacity(len));
        for p in &pieces {
            text.push_str(match p {
                KitPiece::Text(t) => t,
                KitPiece::Date => &date,
                KitPiece::SecretKey => &key,
                KitPiece::Qr => qr.as_ref().map_or("", |q| q.as_str()),
            });
        }
        // Same writer as the exports: owner-only temporary file, fsync, strict
        // no-replace rename; an existing file is `FileExists`.
        umay_app::transfer::write_new(&path, text.as_bytes())?;
        Ok(SavedKitDto { saved: true })
    }

    /// The Secret Key (display form), date and, if `with_qr`, the QR code as
    /// dense terminal art of the live hold named `handle`. An expired hold
    /// is dropped.
    #[allow(clippy::type_complexity)]
    fn held_kit(
        &self,
        handle: &[u8; 16],
        with_qr: bool,
    ) -> Result<(Zeroizing<String>, i64, Option<Zeroizing<String>>), CmdError> {
        let mut hold = self.kit_hold.lock().unwrap_or_else(PoisonError::into_inner);
        if hold.as_ref().is_some_and(|h| Instant::now() >= h.until) {
            *hold = None;
        }
        match &*hold {
            Some(h) if umay_crypto::ct_eq(&h.handle, handle) => {
                let qr = if with_qr { Some(onboarding::qr_matrix(&h.key)?.to_dense_text()?) } else { None };
                Ok((Zeroizing::new(h.key.to_display_string().expose_secret().to_owned()), h.created_at, qr))
            }
            _ => Err(CmdError::KitHoldExpired),
        }
    }

    /// Records that the user saved the Recovery Kit: the profile's kit is
    /// no longer pending, and the held kit is dropped (whether or not one
    /// is still held).
    ///
    /// # Errors
    /// [`CmdError::NoProfile`]; local state errors.
    pub fn confirm_recovery_kit(&self) -> Result<(), CmdError> {
        *self.kit_hold.lock().unwrap_or_else(PoisonError::into_inner) = None;
        onboarding::set_kit_pending(&self.ctx, false)?;
        Ok(())
    }

    /// Holds `key` for the kit screen (replacing any earlier hold) under a
    /// new random handle for [`KIT_HOLD_TTL`] (or the test hook's time), and
    /// returns the kit to show.
    fn start_kit_hold(&self, profile: &Profile, key: SecretKey) -> Result<KitDto, CmdError> {
        let kit = onboarding::kit_data(profile, &key)?;
        let qr_svg_data_url = svg_data_url(&onboarding::qr_svg(&kit.qr));
        let handle: [u8; 16] = umay_crypto::rng::array().map_err(|_| CmdError::Internal)?;
        let ttl = self.hooks.kit_hold_ttl.unwrap_or(KIT_HOLD_TTL);
        // An out-of-range test TTL expires at once.
        let until = Instant::now().checked_add(ttl).unwrap_or_else(Instant::now);
        let dto = KitDto {
            handle: hex(&handle),
            created_at: kit.created_at,
            secret_key: Zeroizing::new(kit.secret_key.expose().to_owned()),
            qr_svg_data_url,
        };
        *self.kit_hold.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(KitHold { handle, key, created_at: kit.created_at, until });
        Ok(dto)
    }

    /// Stops whatever agent runs for this state directory (e.g. one of
    /// another build) and waits until it is gone.
    ///
    /// # Errors
    /// The agent cannot be reached or does not stop in time.
    pub fn stop_other_agent(&self) -> Result<(), CmdError> {
        umay_app::agent::stop_and_wait(&self.ctx.dir)?;
        Ok(())
    }

    /// Whether the current vault is still unlocked: `None` if no vault was
    /// unlocked through the app, `Some(false)` if the agent is gone, is
    /// another build, or no longer has the vault unlocked.
    ///
    /// # Errors
    /// The agent runs but cannot be reached.
    pub fn current_unlocked(&self) -> Result<Option<bool>, CmdError> {
        let Some(id) = self.current() else { return Ok(None) };
        match self.agent_status() {
            Ok(Some(unlocked)) => Ok(Some(unlocked.contains(&id))),
            Ok(None) | Err(AgentFailure::OtherBuild | AgentFailure::Lost) => Ok(Some(false)),
            Err(e) => Err(e.into()),
        }
    }

    /// Makes `vault_id` the current vault if the agent has it unlocked;
    /// otherwise returns `false` and leaves the current vault as it is.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] before the agent is asked; the agent
    /// runs but cannot be reached, is another build, or stays busy.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn select_vault(&self, req: VaultReq) -> Result<bool, CmdError> {
        let vault_id = req.validate()?;
        let unlocked = retry_busy(|| self.agent_status())?.is_some_and(|ids| ids.contains(&vault_id));
        if unlocked {
            *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Some(vault_id);
        }
        Ok(unlocked)
    }

    /// Summaries of the active (or, with `trash`, the trashed) items of an
    /// unlocked vault, optionally of one kind, sorted by title.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] before the agent is asked;
    /// [`CmdError::Locked`] if no agent runs or the vault is not unlocked;
    /// agent errors.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn list_items(&self, req: ListReq) -> Result<Vec<SummaryDto>, CmdError> {
        let vault_id = req.validate()?;
        let state = if req.trash { ItemState::Trashed } else { ItemState::Active };
        summaries(self.vault_call(&Request::List { vault_id, state, kind: req.kind.map(ItemKind::from) })?)
    }

    /// Active items whose title, tags, user name or URLs contain the query
    /// (case-insensitive); an empty query lists every active item.
    ///
    /// # Errors
    /// As [`Core::list_items`].
    pub fn search_items(&self, req: SearchReq) -> Result<Vec<SummaryDto>, CmdError> {
        let vault_id = req.validate()?;
        let request = if req.query.is_empty() {
            Request::List { vault_id, state: ItemState::Active, kind: None }
        } else {
            Request::Search { vault_id, query: req.query }
        };
        summaries(self.vault_call(&request)?)
    }

    /// One item without its secret values (see [`crate::view`]).
    ///
    /// # Errors
    /// As [`Core::list_items`], and [`CmdError::ItemNotFound`].
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn item_view(&self, req: ItemReq) -> Result<ItemView, CmdError> {
        let (vault_id, id) = req.validate()?;
        let (item, revision) = self.get_item(vault_id, id)?;
        Ok(crate::view::item_view(id, revision, &item))
    }

    /// The value of one field (not the TOTP code: that is copied or shown
    /// with its timing by [`Core::totp_code`]).
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] (also for [`FieldRef::Totp`]) before the
    /// agent is asked; [`CmdError::ItemChanged`] if the item is no longer at
    /// `revision`; [`CmdError::NoSuchField`]; as [`Core::item_view`].
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn reveal_field(&self, req: FieldReq) -> Result<Revealed, CmdError> {
        let (vault_id, id) = req.validate()?;
        if req.field == FieldRef::Totp {
            return Err(CmdError::InvalidArgument { field: "field" });
        }
        let item = self.item_at(vault_id, id, req.revision)?;
        let value = crate::view::resolve_field(&item, &req.field).ok_or(CmdError::NoSuchField)?;
        Ok(Revealed { value })
    }

    /// Copies one field (for [`FieldRef::Totp`] the current code) through the
    /// clipboard helper, which clears it after the vault's delay.
    ///
    /// # Errors
    /// As [`Core::reveal_field`] (the TOTP code is allowed), and
    /// [`CmdError::ClipboardFailed`].
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn copy_field(&self, req: FieldReq) -> Result<Copied, CmdError> {
        let (vault_id, id) = req.validate()?;
        let item = self.item_at(vault_id, id, req.revision)?;
        let value = crate::view::resolve_field(&item, &req.field).ok_or_else(|| {
            // TOTP parameters that exist but make no code are `NoTotp`, as in `totp_code`.
            if req.field == FieldRef::Totp && umay_app::totp::params_of(&item).is_some() {
                CmdError::NoTotp
            } else {
                CmdError::NoSuchField
            }
        })?;
        drop(item);
        let secs = umay_app::clipboard::clamp_delay(Some(self.vault_info(vault_id)?.clipboard_clear_secs));
        umay_app::clipboard::copy(&self.launcher.exe, &self.hooks.child_env, &value, secs)
            .map_err(|_| CmdError::ClipboardFailed)?;
        Ok(Copied { clear_after_secs: secs })
    }

    /// The current TOTP code of a login or TOTP item, with its timing and
    /// any reason the clock may make it wrong.
    ///
    /// # Errors
    /// As [`Core::item_view`], and [`CmdError::NoTotp`].
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn totp_code(&self, req: ItemReq) -> Result<TotpCodeDto, CmdError> {
        let (vault_id, id) = req.validate()?;
        let (item, _) = self.get_item(vault_id, id)?;
        let params = umay_app::totp::params_of(&item).ok_or(CmdError::NoTotp)?;
        let latest_change = self.vault_info(vault_id)?.latest_change;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| CmdError::Internal)?.as_secs();
        let code = umay_app::totp::code_at(params, now).map_err(|_| CmdError::NoTotp)?;
        let clock = umay_app::totp::clock_warnings(i64::try_from(now).unwrap_or(i64::MAX), latest_change)
            .into_iter()
            .map(ClockWarningDto::from)
            .collect();
        Ok(TotpCodeDto { code: code.code, seconds_left: code.seconds_left, period: code.period, clock })
    }

    /// Opens one login URL in the default browser, if
    /// [`crate::urls::openable_url`] accepts it.
    ///
    /// # Errors
    /// As [`Core::reveal_field`] (`index` instead of `field`), and
    /// [`CmdError::UrlNotOpenable`] or [`CmdError::OpenFailed`].
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn open_item_url(&self, req: UrlReq) -> Result<(), CmdError> {
        let (vault_id, id) = req.validate()?;
        let item = self.item_at(vault_id, id, req.revision)?;
        let Some(KindBody::Login(login)) = &item.data.body else { return Err(CmdError::NoSuchField) };
        let index = usize::try_from(req.index).map_err(|_| CmdError::NoSuchField)?;
        let stored = login.urls.get(index).ok_or(CmdError::NoSuchField)?;
        let url = crate::urls::openable_url(stored.url.expose()).ok_or(CmdError::UrlNotOpenable)?;
        if let Some(sink) = &self.hooks.open_sink {
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                // Owner-only, like the clipboard sink of the CLI.
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(sink).map_err(|_| CmdError::Internal)?;
            return writeln!(f, "{url}").map_err(|_| CmdError::Internal);
        }
        umay_sys::open::open_url(url.as_str()).map_err(|_| CmdError::OpenFailed)
    }

    /// Creates an item of `kind` from the patch (applied to an empty item).
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] or [`CmdError::InvalidValue`] before
    /// the agent is asked; [`CmdError::TooLarge`] if the item would not fit
    /// the vault; [`CmdError::Locked`] and agent errors.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn create_item(&self, req: CreateReq) -> Result<Created, CmdError> {
        let vault_id = req.validate()?;
        let kind = ItemKind::from(req.kind);
        let data = crate::edit::new_item(kind, &req.patch)?;
        check_size(&created_estimate(kind, &data, unix_now()))?;
        let op = WriteOp::Create { kind, data, skip_duplicate: false };
        match self.vault_call(&Request::Write { vault_id, ops: vec![op] })? {
            Response::Written(w) => match w.ids.as_slice() {
                [id] => Ok(Created { item_id: hex(&id.0), notices: notices(w.notices) }),
                _ => Err(CmdError::Internal),
            },
            _ => Err(CmdError::Internal),
        }
    }

    /// Applies the patch to the item at `base_revision`.
    ///
    /// When the patch is re-sent after a conflict (`rebased_from` is the id
    /// of the revision the form was built from) and it changes the custom
    /// fields, that revision must be in the item's history with the same
    /// custom fields as now, since the patch refers to stored fields by
    /// position. Revisions are found by id: a sync merge can
    /// give the item another device's history, whose revision numbers
    /// repeat this one's.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] for malformed ids;
    /// [`CmdError::Conflict`] if the item is no longer at `base_revision`
    /// (here or in the agent); [`CmdError::CustomFieldsChanged`];
    /// [`CmdError::InvalidArgument`] or [`CmdError::InvalidValue`] for the
    /// patch; [`CmdError::TooLarge`]; as [`Core::item_view`].
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn update_item(&self, req: UpdateReq) -> Result<Saved, CmdError> {
        let (vault_id, id, rebased_from) = req.validate()?;
        let (item, revision) = self.get_item(vault_id, id)?;
        if revision != req.base_revision {
            return Err(CmdError::Conflict);
        }
        if req.patch.custom.is_some()
            && let Some(from) = rebased_from
            && from != item.rev_id
        {
            let unchanged = item.history.iter().find(|h| h.snapshot.rev_id == from).is_some_and(|h| {
                crate::edit::custom_fields_equal(&h.snapshot.data.custom_fields, &item.data.custom_fields)
            });
            if !unchanged {
                return Err(CmdError::CustomFieldsChanged);
            }
        }
        let data = crate::edit::apply_patch(&item.data, item.kind, &req.patch)?;
        check_size(&updated_estimate(&item, &data, unix_now()))?;
        let op = WriteOp::Update { id, base_revision: req.base_revision, kind: item.kind, data };
        drop(item);
        match self.vault_call(&Request::Write { vault_id, ops: vec![op] })? {
            Response::Written(w) => Ok(Saved { notices: notices(w.notices) }),
            _ => Err(CmdError::Internal),
        }
    }

    /// Trashes, restores or deletes an item, if it is still at `revision`.
    ///
    /// The agent's state ops take no revision, so the revision is checked
    /// just before the write; a change landing between the two is not
    /// detected.
    ///
    /// # Errors
    /// As [`Core::reveal_field`] (without the field errors).
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn change_item_state(&self, req: StateReq) -> Result<Saved, CmdError> {
        let (vault_id, id) = req.validate()?;
        drop(self.item_at(vault_id, id, req.revision)?);
        let op = match req.op {
            StateOpDto::Trash => WriteOp::Trash { id },
            StateOpDto::Restore => WriteOp::Restore { id },
            StateOpDto::Delete => WriteOp::Delete { id },
        };
        match self.vault_call(&Request::Write { vault_id, ops: vec![op] })? {
            Response::Written(w) => Ok(Saved { notices: notices(w.notices) }),
            _ => Err(CmdError::Internal),
        }
    }

    /// Generates a password or passphrase and remembers its hash, so that
    /// [`Core::copy_generated`] can copy it. Needs no agent.
    ///
    /// # Errors
    /// [`CmdError::InvalidValue`] naming `length`, `words`, `classes` or
    /// `separator`; [`CmdError::Internal`] if the system random number
    /// generator fails.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn generate_password(&self, req: GenerateReq) -> Result<GeneratedDto, CmdError> {
        let (result, length_field) = match req {
            GenerateReq::Password { length, lower, upper, digits, symbols, avoid_ambiguous } => (
                umay_gen::generate_password(&umay_gen::PasswordSpec {
                    length,
                    lower,
                    upper,
                    digits,
                    symbols,
                    avoid_ambiguous,
                }),
                "length",
            ),
            GenerateReq::Passphrase { words, separator, capitalize, number } => {
                if separator.len() > MAX_SEPARATOR_BYTES {
                    return Err(CmdError::InvalidValue { field: "separator" });
                }
                (
                    umay_gen::generate_passphrase(&umay_gen::PassphraseSpec { words, separator, capitalize, number }),
                    "words",
                )
            }
        };
        let g = result.map_err(|e| match e {
            umay_gen::GenError::Length => CmdError::InvalidValue { field: length_field },
            umay_gen::GenError::NoClasses => CmdError::InvalidValue { field: "classes" },
            _ => CmdError::Internal,
        })?;
        let mut kept = self.generated.lock().unwrap_or_else(PoisonError::into_inner);
        if kept.len() == GENERATED_KEPT {
            kept.pop_front();
        }
        kept.push_back(umay_crypto::hash::labeled_sha256(GENERATED_LABEL, &[g.value.as_bytes()]));
        Ok(GeneratedDto { value: g.value, entropy_bits: g.entropy_bits })
    }

    /// Rates a password. Needs no agent.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] naming `password` or `hints`;
    /// [`CmdError::Internal`] if the estimator fails.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn password_strength(&self, req: StrengthReq) -> Result<StrengthDto, CmdError> {
        req.validate()?;
        let hints: Vec<&str> = req.hints.iter().map(String::as_str).collect();
        let s = umay_gen::estimate(&req.password, &hints).ok_or(CmdError::Internal)?;
        Ok(StrengthDto {
            score: s.score,
            guesses_log10: s.guesses_log10,
            warning: s.warning_code,
            suggestions: s.suggestion_codes,
            truncated: s.truncated,
        })
    }

    /// Copies a value [`Core::generate_password`] returned among the last
    /// [`GENERATED_KEPT`] through the clipboard helper. The delay is the
    /// vault's if `vault_id` names an unlocked vault, else the default.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`]; [`CmdError::Refused`] for any other
    /// value (this command is not a way to put arbitrary text on the
    /// clipboard); [`CmdError::ClipboardFailed`]; agent errors other than
    /// the vault being locked.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn copy_generated(&self, req: CopyGeneratedReq) -> Result<Copied, CmdError> {
        let vault_id = req.validate()?;
        // Plain comparison: the hash of a value the web view supplies is not secret.
        let hash = umay_crypto::hash::labeled_sha256(GENERATED_LABEL, &[req.value.as_bytes()]);
        if !self.generated.lock().unwrap_or_else(PoisonError::into_inner).contains(&hash) {
            return Err(CmdError::Refused);
        }
        let configured = match vault_id.map(|id| self.vault_info(id)) {
            None | Some(Err(CmdError::Locked)) => None,
            Some(info) => Some(info?.clipboard_clear_secs),
        };
        let secs = umay_app::clipboard::clamp_delay(configured);
        umay_app::clipboard::copy(&self.launcher.exe, &self.hooks.child_env, &req.value, secs)
            .map_err(|_| CmdError::ClipboardFailed)?;
        Ok(Copied { clear_after_secs: secs })
    }

    /// Renews the idle lock of an unlocked vault (a request the agent counts
    /// as activity), for as long as the user edits.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`]; [`CmdError::Locked`] if no agent runs
    /// or the vault is not unlocked; agent errors.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn keep_alive(&self, req: VaultReq) -> Result<(), CmdError> {
        self.vault_info(req.validate()?).map(|_| ())
    }

    /// The weak and reused passwords of an unlocked vault, from the agent's
    /// `Audit` (scores and counts only, never a password).
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`]; [`CmdError::Locked`]; agent errors.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn audit(&self, req: VaultReq) -> Result<Vec<AuditRowDto>, CmdError> {
        let vault_id = req.validate()?;
        match self.vault_call(&Request::Audit { vault_id })? {
            Response::Audit(rows) => Ok(rows.iter().map(AuditRowDto::from).collect()),
            _ => Err(CmdError::Internal),
        }
    }

    /// Checks one login's password against Have I Been Pwned (only the
    /// 5-character SHA-1 prefix is sent). The password is read through the
    /// agent's `GetItem` and stays in this process. The UI asks for consent
    /// before calling this.
    ///
    /// # Errors
    /// As [`Core::item_view`], and [`CmdError::NoPassword`] if the item is
    /// not a login with a password. A failed check is
    /// [`BreachDto::Unknown`], not an error.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn breach_item(&self, req: ItemReq) -> Result<BreachDto, CmdError> {
        let (vault_id, id) = req.validate()?;
        let (item, _) = self.get_item(vault_id, id)?;
        let Some(KindBody::Login(login)) = &item.data.body else { return Err(CmdError::NoPassword) };
        let password = login.password.as_ref().filter(|p| !p.expose().is_empty()).ok_or(CmdError::NoPassword)?;
        Ok(BreachDto::from(&umay_breach::check(&*self.breach, password.expose())))
    }

    /// Checks every audited password against Have I Been Pwned. A bulk read
    /// (`THREAT_MODEL.md` A-2): the vault is opened in this process with the
    /// master password typed for it, never through the agent session, which
    /// is not used and stays as it is. One row per `audit` row, in its order,
    /// and the notices of the open (it merges sync conflict copies, which
    /// may write the vault).
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] before anything else;
    /// [`CmdError::WrongPassword`] (nothing is sent then);
    /// [`CmdError::RollbackSuspected`]; profile, vault and Secret Key
    /// errors. Failed checks are [`BreachDto::Unknown`] rows.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn breach_all(&self, req: PasswordReq) -> Result<BreachChecked, CmdError> {
        let vault_id = req.validate()?;
        let known = self.known_vault(vault_id)?;
        let (open, opened) = self.open_direct(&known, &req.password)?;
        drop(req);
        let (entries, passwords) = umay_app::audit::passwords_for_audit(&open);
        drop(open);
        let list: Vec<&str> = passwords.iter().map(SecretText::expose).collect();
        let statuses = umay_breach::check_many(&*self.breach, &list);
        drop(list);
        drop(passwords);
        if statuses.len() != entries.len() {
            return Err(CmdError::Internal);
        }
        let rows = entries
            .iter()
            .zip(&statuses)
            .map(|(e, s)| BreachRowDto { item_id: hex(&e.id.0), breach: BreachDto::from(s) })
            .collect();
        Ok(BreachChecked { rows, notices: notices(opened.0) })
    }

    /// Changes the master password in direct mode. The new password must
    /// pass the CLI's rule (checked before the vault is opened); only the
    /// Vault Key is re-wrapped, so an agent holding the vault keeps serving
    /// it.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`]; [`CmdError::TooWeak`];
    /// [`CmdError::InvalidValue`] naming `new` for characters a password
    /// may not contain; [`CmdError::WrongPassword`] for a wrong `current`;
    /// [`CmdError::RollbackSuspected`]; profile, vault and save errors (the
    /// file is then unchanged).
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn change_password(&self, req: ChangePasswordReq) -> Result<Saved, CmdError> {
        let vault_id = req.validate()?;
        let known = self.known_vault(vault_id)?;
        let hints: Vec<&str> = known.alias.as_deref().into_iter().collect();
        umay_app::password::check_new_master_password(&req.new, &hints)
            .map_err(|s| CmdError::TooWeak { score: s.score })?;
        let new = MasterPassword::new(&req.new).map_err(|_| CmdError::InvalidValue { field: "new" })?;
        let (mut open, mut all) = self.open_direct(&known, &req.current)?;
        let saved = umay_app::password::change_password(&self.ctx, &mut open, &new, umay_app::now())?;
        drop(open);
        all.0.extend(saved.0);
        Ok(Saved { notices: notices(all.0) })
    }

    /// The vault's stored settings and the agent's idle lock, from the
    /// agent's `Status` (which, unlike `Info`, does not renew the idle
    /// lock), and this device's settings.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`]; [`CmdError::Locked`] if no agent runs
    /// or it does not hold the vault; agent and local state errors.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn get_settings(&self, req: VaultReq) -> Result<SettingsDto, CmdError> {
        let vault_id = req.validate()?;
        let status = retry_busy(|| match self.launcher.connect(&self.ctx.dir)? {
            Some(mut client) => match client.call(&Request::Status)? {
                Response::Status(s) => Ok(Some(s)),
                _ => Err(AgentFailure::Lost),
            },
            None => Ok(None),
        })?
        .ok_or(CmdError::Locked)?;
        if !status.unlocked.contains(&vault_id) {
            return Err(CmdError::Locked);
        }
        let (autolock, clipboard) =
            status.vault_settings.iter().find(|(id, _, _)| *id == vault_id).map_or((None, None), |(_, a, c)| (*a, *c));
        let state = self.ctx.state()?;
        Ok(SettingsDto {
            autolock_setting: autolock,
            clipboard_setting: clipboard,
            effective_idle_secs: status.idle_secs,
            idle_override: status.idle_override,
            capture_exclusion: state.device_settings.capture_exclusion(),
            capture_supported: CAPTURE_SUPPORTED,
            keep_in_tray: state.device_settings.keep_in_tray(),
            default_vault: state.default_vault.map(|id| hex(&id)),
        })
    }

    /// Changes the vault's auto-lock and clipboard settings in direct mode
    /// (the bounds are checked before the vault is opened), then asks the
    /// agent, if it holds the vault, to re-read the file so its idle lock
    /// and [`Core::get_settings`] follow.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`]; [`CmdError::InvalidValue`] naming
    /// `autolock` or `clipboard`; [`CmdError::WrongPassword`];
    /// [`CmdError::RollbackSuspected`]; profile, vault and save errors (the
    /// file is then unchanged).
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn set_vault_settings(&self, req: VaultSettingsReq) -> Result<Saved, CmdError> {
        let (vault_id, change) = req.validate()?;
        let known = self.known_vault(vault_id)?;
        let (mut open, mut all) = self.open_direct(&known, &req.password)?;
        let saved = umay_app::settings::change_vault_settings(&self.ctx, &mut open, &change, umay_app::now())?;
        drop(open);
        // The write is done; the agent's refresh is best effort (a locked
        // vault or no agent has nothing to refresh).
        let _ = self.vault_info(vault_id);
        all.0.extend(saved.0);
        Ok(Saved { notices: notices(all.0) })
    }

    /// This device's settings in effect (defaults applied), read from the
    /// local state without the agent or an unlocked vault: the window reads
    /// them at start-up and when it is closed.
    ///
    /// # Errors
    /// Local state errors.
    pub fn device_settings(&self) -> Result<DeviceSettingsDto, CmdError> {
        let state = self.ctx.state()?;
        Ok(DeviceSettingsDto {
            capture_exclusion: state.device_settings.capture_exclusion(),
            keep_in_tray: state.device_settings.keep_in_tray(),
            default_vault: state.default_vault.map(|id| hex(&id)),
            appearance: AppearanceDto::from(&state.device_settings),
        })
    }

    /// Changes this device's settings in the local state; absent values are
    /// kept. Returns the settings in effect afterwards.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`]; [`CmdError::VaultNotFound`] if
    /// `default_vault` is not registered (nothing is written); local state
    /// errors.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn set_device_settings(&self, req: DeviceSettingsReq) -> Result<DeviceSettingsDto, CmdError> {
        let default_vault = req.validate()?;
        self.ctx
            .update_state(|s| {
                if let Some(id) = default_vault {
                    if s.vault(&id).is_none() {
                        return Err(umay_app::AppError::VaultNotFound(String::new()));
                    }
                    s.default_vault = Some(id);
                }
                if let Some(b) = req.capture_exclusion {
                    s.device_settings.capture_exclusion = Some(b);
                }
                if let Some(b) = req.keep_in_tray {
                    s.device_settings.keep_in_tray = Some(b);
                }
                if let Some(v) = req.theme {
                    s.device_settings.theme = Some(umay_vault::local::Theme::from(v).as_u8());
                }
                if let Some(v) = req.accent {
                    s.device_settings.accent = Some(umay_vault::local::Accent::from(v).as_u8());
                }
                if let Some(v) = req.decoration {
                    s.device_settings.decoration = Some(umay_vault::local::Decoration::from(v).as_u8());
                }
                if let Some(v) = req.language {
                    s.device_settings.language = Some(umay_vault::local::LanguagePref::from(v).as_u8());
                }
                if let Some(n) = req.disclaimer_ack {
                    s.device_settings.disclaimer_ack = Some(n);
                }
                Ok(DeviceSettingsDto {
                    capture_exclusion: s.device_settings.capture_exclusion(),
                    keep_in_tray: s.device_settings.keep_in_tray(),
                    default_vault: s.default_vault.map(|id| hex(&id)),
                    appearance: AppearanceDto::from(&s.device_settings),
                })
            })
            .map_err(CmdError::from)
    }

    /// Sets the colour and icon of a registered vault in the local state.
    /// Needs no unlocked vault; the vault file is untouched.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] for a malformed id;
    /// [`CmdError::VaultNotFound`] if it is not registered (nothing is
    /// written); local state errors.
    // Owned like every command argument (the Tauri command hands it over).
    #[allow(clippy::needless_pass_by_value)]
    pub fn set_vault_look(&self, req: VaultLookReq) -> Result<VaultDto, CmdError> {
        let id = req.validate()?;
        self.ctx
            .update_state(|s| {
                let default = s.default_vault;
                let Some(v) = s.vaults.iter_mut().find(|v| v.vault_id == id) else {
                    return Err(umay_app::AppError::VaultNotFound(String::new()));
                };
                v.color = Some(umay_vault::local::VaultColor::from(req.color).as_u8());
                v.icon = Some(umay_vault::local::VaultIcon::from(req.icon).as_u8());
                Ok(vault_dto(v, default))
            })
            .map_err(CmdError::from)
    }

    // ----- Browser pairing -----

    /// The pairing request waiting for confirmation: its label and a token
    /// for this pending code (the same code keeps its token, a new one gets
    /// a new token). The code itself never leaves the core. `None` if no
    /// agent runs or nothing is pending. Needs no unlocked vault.
    ///
    /// # Errors
    /// The agent runs but cannot be reached, is another build, or stays
    /// busy.
    pub fn pending_pairing(&self) -> Result<Option<PendingPairingDto>, CmdError> {
        let Some((code, label)) = self.agent_pending_pairing()? else {
            *self.pairing.lock().unwrap_or_else(PoisonError::into_inner) = None;
            return Ok(None);
        };
        let mut held = self.pairing.lock().unwrap_or_else(PoisonError::into_inner);
        let token = match held.as_ref() {
            Some(t) if umay_crypto::ct_eq(t.code.as_bytes(), code.as_bytes()) => t.token,
            _ => {
                let token: [u8; 16] = umay_crypto::rng::array().map_err(|_| CmdError::Internal)?;
                *held = Some(PairingToken { token, code });
                token
            }
        };
        Ok(Some(PendingPairingDto { token: hex(&token), label }))
    }

    /// Compares what the user typed (whitespace removed, in constant time)
    /// with the code behind `token` and answers the agent: accept if they
    /// match, reject if not. If the token's code is no longer the pending
    /// one (expired, replaced, answered, no agent), nothing is sent and the
    /// outcome is [`PairOutcomeDto::Gone`]. A matching code the agent cannot
    /// store because the paired-browser limit is reached is
    /// [`PairOutcomeDto::TooMany`].
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] for a malformed token; agent errors
    /// ([`CmdError::OutcomeUnknown`] if the connection broke after the
    /// answer was sent).
    pub fn confirm_pairing(&self, token: &str, typed_code: &str) -> Result<PairOutcomeDto, CmdError> {
        let token = parse_hex_id(token).ok_or(CmdError::InvalidArgument { field: "token" })?;
        let typed: Zeroizing<String> = Zeroizing::new(typed_code.chars().filter(|c| !c.is_whitespace()).collect());
        let Some(code) = self.still_pending(&token)? else { return Ok(PairOutcomeDto::Gone) };
        let same = umay_crypto::ct_eq(typed.as_bytes(), code.as_bytes());
        // The agent accepts only a 6-digit code, so a rejection names the
        // pending code, never what was typed (as `umay browser pair`).
        match self.answer_pairing(&token, &code, same)? {
            Answer::Done if same => Ok(PairOutcomeDto::Connected),
            Answer::Done => Ok(PairOutcomeDto::CodesDiffer),
            // An accept is also refused when storing the pairing hit the
            // limit. Told apart by the state, not the agent's text: re-pairing
            // a key already paired does not count, so no check before.
            Answer::Refused if same && self.ctx.state()?.paired_extensions.len() >= MAX_PAIRED => {
                Ok(PairOutcomeDto::TooMany)
            }
            Answer::Refused | Answer::NoAgent => Ok(PairOutcomeDto::Gone),
        }
    }

    /// Rejects the pending request if `token` still names its code;
    /// otherwise (expired, replaced, answered, no agent) does nothing.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] for a malformed token; agent errors.
    pub fn reject_pairing(&self, token: &str) -> Result<(), CmdError> {
        let token = parse_hex_id(token).ok_or(CmdError::InvalidArgument { field: "token" })?;
        if let Some(code) = self.still_pending(&token)? {
            self.answer_pairing(&token, &code, false)?;
        }
        Ok(())
    }

    /// The paired browsers, from the local state (no agent needed).
    ///
    /// # Errors
    /// Local state errors.
    pub fn paired_browsers(&self) -> Result<Vec<PairedBrowserDto>, CmdError> {
        Ok(self
            .ctx
            .state()?
            .paired_extensions
            .into_iter()
            .map(|p| PairedBrowserDto { id: hex(&p.id), label: p.label, paired_at: p.paired_at })
            .collect())
    }

    /// Forgets the paired browser `id` in the local state (as `umay browser
    /// remove`). The agent reads the state for every signed request, so the
    /// browser's next request is refused. A well-formed id that is not (or
    /// no longer) paired counts as already removed: the goal is reached, and
    /// another process may have removed it first.
    ///
    /// # Errors
    /// [`CmdError::InvalidArgument`] if `id` is not a well-formed browser
    /// id; local state errors.
    pub fn remove_paired_browser(&self, id: &str) -> Result<(), CmdError> {
        let id = parse_hex_id(id).ok_or(CmdError::InvalidArgument { field: "id" })?;
        self.ctx.update_state(|s| Ok(s.unpair_extension(&id)))?;
        Ok(())
    }

    /// The agent's pending pairing request `(code, label)`; `None` if no
    /// agent runs (or it went away while answering) or nothing is pending.
    fn agent_pending_pairing(&self) -> Result<Option<(Zeroizing<String>, String)>, CmdError> {
        let reply = retry_busy(|| match self.launcher.connect(&self.ctx.dir)? {
            Some(mut client) => Ok(Some(client.call(&Request::PairPending)?)),
            None => Ok(None),
        });
        match reply {
            Ok(Some(Response::PairPendingInfo(info))) => Ok(info.map(|(code, label)| (Zeroizing::new(code), label))),
            Ok(None) | Err(AgentFailure::Lost) => Ok(None),
            Ok(Some(_)) => Err(CmdError::Internal),
            Err(e) => Err(e.into()),
        }
    }

    /// The code behind `token` if it is still the agent's pending code;
    /// otherwise `None`, and the token is forgotten.
    fn still_pending(&self, token: &[u8; 16]) -> Result<Option<Zeroizing<String>>, CmdError> {
        let held = {
            let held = self.pairing.lock().unwrap_or_else(PoisonError::into_inner);
            match held.as_ref() {
                Some(t) if umay_crypto::ct_eq(&t.token, token) => t.code.clone(),
                _ => return Ok(None),
            }
        };
        let current = self.agent_pending_pairing()?;
        if current.is_some_and(|(code, _)| umay_crypto::ct_eq(code.as_bytes(), held.as_bytes())) {
            Ok(Some(held))
        } else {
            self.forget_pairing_token(token);
            Ok(None)
        }
    }

    /// Sends `PairConfirm` for the pending `code`. `token` is used up
    /// whatever the answer, but only if it is still the held one: a token
    /// minted meanwhile for a newer request survives.
    fn answer_pairing(&self, token: &[u8; 16], code: &Zeroizing<String>, accept: bool) -> Result<Answer, CmdError> {
        let reply = match self.launcher.connect(&self.ctx.dir)? {
            Some(mut client) => client.call(&Request::PairConfirm { code: String::clone(code), accept }),
            None => return Ok(Answer::NoAgent),
        };
        self.forget_pairing_token(token);
        match reply.map_err(AgentFailure::from) {
            Ok(Response::Ok) => Ok(Answer::Done),
            Err(AgentFailure::Agent { code: ErrorCode::Refused, .. }) => Ok(Answer::Refused),
            Err(AgentFailure::NotRunning) => Ok(Answer::NoAgent),
            Ok(_) => Err(CmdError::Internal),
            Err(e) => Err(e.into()),
        }
    }

    /// Forgets the held token if it is still `token`.
    fn forget_pairing_token(&self, token: &[u8; 16]) {
        let mut held = self.pairing.lock().unwrap_or_else(PoisonError::into_inner);
        if held.as_ref().is_some_and(|t| t.token == *token) {
            *held = None;
        }
    }

    // ----- Browser support -----

    /// Whether each supported browser has the native messaging host
    /// manifest, and the Flatpak/Snap browsers found.
    ///
    /// # Errors
    /// [`CmdError::HomeUnknown`] if the home directory is not known.
    pub fn browser_support(&self) -> Result<BrowserSupportDto, CmdError> {
        let env = self.browser_env()?;
        let rows = install::status(&env)
            .into_iter()
            .map(|r| {
                let state = match r.outcome {
                    Presence::Installed => BrowserSupportState::Installed,
                    Presence::NotInstalled => BrowserSupportState::NotInstalled,
                    Presence::NotFound => BrowserSupportState::NotFound,
                };
                support_row(r.browser, state, None)
            })
            .collect();
        let sandboxed = manifest::sandboxed_browser_dirs(manifest::Os::CURRENT, &env)
            .into_iter()
            .filter(|d| d.is_dir())
            .map(|d| d.display().to_string())
            .collect();
        Ok(BrowserSupportDto { rows, sandboxed })
    }

    /// Writes the host manifest for every browser found, naming the `umay`
    /// executable the agent is started from (browsers start `umay
    /// __native-host`, not the app).
    ///
    /// # Errors
    /// [`CmdError::HomeUnknown`] if the home directory is not known;
    /// [`CmdError::CliMissing`] if that `umay` is missing;
    /// [`CmdError::Internal`] if its path cannot be
    /// resolved. Per-browser failures are rows, not errors.
    pub fn install_browser_support(&self) -> Result<BrowserSupportDto, CmdError> {
        let env = self.browser_env()?;
        if !self.launcher.exe.is_file() {
            return Err(CmdError::CliMissing);
        }
        let exe = install::exe_path_string(&self.launcher.exe).map_err(|_| CmdError::Internal)?;
        let report = install::install(&env, &exe);
        let rows = report
            .rows
            .into_iter()
            .map(|r| match r.outcome {
                InstallOutcome::Installed => support_row(r.browser, BrowserSupportState::Installed, None),
                InstallOutcome::NotFound => support_row(r.browser, BrowserSupportState::NotFound, None),
                InstallOutcome::Failed(e) => support_row(r.browser, BrowserSupportState::Failed, Some(e)),
            })
            .collect();
        let sandboxed = report.sandboxed.iter().map(|d| d.display().to_string()).collect();
        Ok(BrowserSupportDto { rows, sandboxed })
    }

    /// Removes Umay's host manifests from every browser.
    ///
    /// # Errors
    /// [`CmdError::HomeUnknown`] if the home directory is not known.
    /// Per-browser failures are rows, not errors.
    pub fn uninstall_browser_support(&self) -> Result<BrowserSupportDto, CmdError> {
        let env = self.browser_env()?;
        let rows = install::uninstall(&env)
            .into_iter()
            .map(|r| match r.outcome {
                UninstallOutcome::Removed => support_row(r.browser, BrowserSupportState::Removed, None),
                UninstallOutcome::NotInstalled => support_row(r.browser, BrowserSupportState::NotInstalled, None),
                UninstallOutcome::Failed(e) => support_row(r.browser, BrowserSupportState::Failed, Some(e)),
            })
            .collect();
        Ok(BrowserSupportDto { rows, sandboxed: Vec::new() })
    }

    /// The directories browser support works in: the injected ones, or the
    /// process environment's with this core's state directory.
    fn browser_env(&self) -> Result<manifest::Env, CmdError> {
        if let Some(env) = &self.browser_env {
            return Ok(env.clone());
        }
        manifest::Env::from_process(self.ctx.dir.clone()).ok_or(CmdError::HomeUnknown)
    }

    /// The registered vault, if its file is on disk (reported before any key
    /// derivation, as in [`Core::unlock`]).
    fn known_vault(&self, vault_id: VaultId) -> Result<KnownVault, CmdError> {
        let state = self.ctx.state()?;
        Context::require_profile(&state)?;
        let known = state.vault(&vault_id).cloned().ok_or(CmdError::VaultNotFound)?;
        if !known.path.is_file() {
            return Err(CmdError::VaultFileMissing);
        }
        Ok(known)
    }

    /// Opens `known` in this process with the master password (direct
    /// mode); a suspected rollback is refused.
    fn open_direct(
        &self,
        known: &KnownVault,
        password: &str,
    ) -> Result<(OpenVault, umay_vault::session::Notices), CmdError> {
        // A string the KDF refuses cannot be the password.
        let password = MasterPassword::new(password).map_err(|_| CmdError::WrongPassword)?;
        umay_app::direct::open(&self.ctx, known, &password).map_err(|e| self.key_error(e))
    }

    /// The item and its revision.
    fn get_item(&self, vault_id: VaultId, id: ItemId) -> Result<(Box<Item>, u64), CmdError> {
        match self.vault_call(&Request::GetItem { vault_id, id })? {
            Response::Item { item, revision } => Ok((item, revision)),
            _ => Err(CmdError::Internal),
        }
    }

    /// The item, if it is still at `revision` (checked before any field is
    /// read).
    fn item_at(&self, vault_id: VaultId, id: ItemId, revision: u64) -> Result<Box<Item>, CmdError> {
        let (item, current) = self.get_item(vault_id, id)?;
        if current != revision {
            return Err(CmdError::ItemChanged);
        }
        Ok(item)
    }

    fn vault_info(&self, vault_id: VaultId) -> Result<VaultInfo, CmdError> {
        match self.vault_call(&Request::Info { vault_id })? {
            Response::Info(info) => Ok(info),
            _ => Err(CmdError::Internal),
        }
    }

    /// Sends a request about one vault to the running agent, retrying once
    /// if it is busy. Never starts an agent: without one, nothing is
    /// unlocked.
    ///
    /// The retry is safe for every request, writes included: the agent
    /// answers `Busy` only when it turns a connection away at its connection
    /// limit, before it reads the request, so the first attempt did nothing.
    fn vault_call(&self, request: &Request) -> Result<Response, CmdError> {
        let reply = retry_busy(|| match self.launcher.connect(&self.ctx.dir)? {
            Some(mut client) => Ok(Some(client.call(request)?)),
            None => Ok(None),
        });
        match reply {
            Ok(Some(r)) => Ok(r),
            Ok(None) => Err(CmdError::Locked),
            Err(AgentFailure::Agent { code: ErrorCode::NotFound, .. }) => Err(CmdError::ItemNotFound),
            Err(e) => Err(e.into()),
        }
    }

    fn current(&self) -> Option<VaultId> {
        *self.current.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The unlocked vaults of a running agent of this build; `None` if no
    /// agent runs.
    fn agent_status(&self) -> Result<Option<Vec<VaultId>>, AgentFailure> {
        let Some(mut client) = self.launcher.connect(&self.ctx.dir)? else { return Ok(None) };
        match client.call(&Request::Status)? {
            Response::Status(s) => Ok(Some(s.unlocked)),
            // Not a reply to `Status`: treat the session as gone.
            _ => Err(AgentFailure::Lost),
        }
    }

    fn connect_or_start(&self) -> Result<Client, CmdError> {
        self.launcher.connect_or_start(&self.ctx.dir).map_err(|e| match e {
            // Checked here, where the path is known, not from the text.
            AgentFailure::StartFailed(_) if !self.launcher.exe.is_file() => {
                CmdError::AgentStartFailed { reason: StartFailure::CliMissing }
            }
            e => e.into(),
        })
    }
}

/// A row of [`BrowserSupportDto`].
fn support_row(browser: &str, state: BrowserSupportState, error: Option<String>) -> BrowserSupportRowDto {
    BrowserSupportRowDto { browser: browser.to_owned(), state, error }
}

/// `name` as a new vault's local alias if registering the vault at `path`
/// under it would be accepted (a valid alias no other vault has), else none
///.
fn free_alias(state: &LocalState, path: &Path, name: &str) -> Option<String> {
    // A random id stands for the new vault: only the alias and the count matter.
    let id: [u8; 16] = umay_crypto::rng::array().ok()?;
    onboarding::name_alias(state, id, path, name)
}

/// `svg` as a `data:` URL for an `<img>` (plan Decision 3): every byte
/// outside `[A-Za-z0-9 ./=:-]` percent-encoded. Zeroed on drop: the SVG
/// encodes the Secret Key.
fn svg_data_url(svg: &str) -> Zeroizing<String> {
    const PREFIX: &str = "data:image/svg+xml,";
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    // Sized up front so the buffer never reallocates (and leaves no copy).
    let mut out = Zeroizing::new(String::with_capacity(PREFIX.len() + 3 * svg.len()));
    out.push_str(PREFIX);
    for b in svg.bytes() {
        if b.is_ascii_alphanumeric() || b" ./=:-".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
    out
}

/// Reads an import source. Refused before reading: anything but a regular
/// file ([`CmdError::ImportMalformed`]: a named pipe would block the worker,
/// a device may never end), and from its size ([`CmdError::TooLarge`]: a
/// disk image picked by mistake is not read) a file larger than the import
/// parsers' limit, unless it starts like an Umay file (a backup), which may
/// be up to [`transfer::MAX_SOURCE`]. Then read with the limit (a file that
/// grew).
fn read_import_source(path: &Path) -> Result<Zeroizing<Vec<u8>>, CmdError> {
    // Non-blocking open that checks the handle: opening a named pipe by path
    // would block.
    // Windows refuses to open a directory at all (access denied) instead of
    // returning a handle the check could refuse: ask the path in that case.
    let mut file = umay_sys::fs::open_regular_nonblocking(path).map_err(|e| {
        let not_a_file =
            e.kind() == std::io::ErrorKind::InvalidInput || std::fs::metadata(path).is_ok_and(|m| !m.is_file());
        if not_a_file { CmdError::ImportMalformed } else { CmdError::Internal }
    })?;
    let meta = file.metadata().map_err(|_| CmdError::Internal)?;
    let len = meta.len();
    if len > u64::try_from(umay_import::MAX_FILE).unwrap_or(u64::MAX) {
        let mut magic = Vec::with_capacity(umay_vault::format::MAGIC.len());
        (&mut file)
            .take(u64::try_from(umay_vault::format::MAGIC.len()).unwrap_or(u64::MAX))
            .read_to_end(&mut magic)
            .map_err(|_| CmdError::Internal)?;
        if magic != umay_vault::format::MAGIC || len > u64::try_from(transfer::MAX_SOURCE).unwrap_or(u64::MAX) {
            return Err(CmdError::TooLarge);
        }
        file.rewind().map_err(|_| CmdError::Internal)?;
    }
    Ok(transfer::read_opened_source(file)?)
}

/// An error opening an Umay backup. A file the backup password cannot open
/// for any other reason (not a backup, a newer version) is
/// [`CmdError::ImportMalformed`]: never [`CmdError::WrongPassword`], which
/// is about the master password.
fn backup_error(e: AppError) -> CmdError {
    match e {
        AppError::Open(_) => CmdError::ImportMalformed,
        e => e.into(),
    }
}

/// A write's notices for the web view.
fn notices(n: Vec<umay_vault::session::Notice>) -> Vec<NoticeDto> {
    n.into_iter().map(NoticeDto::from).collect()
}

/// Bytes the estimate in [`check_size`] may be short of the stored body:
/// the vault writes its own clock into `modified_at` (and, on create,
/// `created_at`) and its own device id into `last_device`, whose CBOR
/// encodings can be a few bytes longer than the estimate's. Everything else
/// the vault stores is in the estimate.
const ITEM_SIZE_SLACK: usize = 64;

/// The item as the vault will store it after replacing `current`'s data with
/// `data`, without history (the vault drops history entries until the item
/// fits). Mirrors `Vault::update_item` and its revision bump in
/// `umay-vault/src/vault.rs`, which are not public: a changed login password
/// goes to the front of the password history (at most
/// [`MAX_PASSWORD_HISTORY`] entries), the old revision id to the front of
/// the ancestors (at most [`MAX_ANCESTORS`]).
fn updated_estimate(current: &Item, data: &ItemData, now: i64) -> Item {
    let mut data = data.clone();
    if let (Some(KindBody::Login(old)), Some(KindBody::Login(new))) = (&current.data.body, &mut data.body)
        && let Some(old_pw) = &old.password
        && new.password.as_ref() != Some(old_pw)
    {
        new.password_history.insert(0, (now, old_pw.clone()));
        new.password_history.truncate(MAX_PASSWORD_HISTORY);
    }
    let mut ancestors = current.ancestors.clone();
    ancestors.insert(0, current.rev_id);
    ancestors.truncate(MAX_ANCESTORS);
    Item {
        kind: current.kind,
        // A new random id of the same length.
        rev_id: current.rev_id,
        ancestors,
        created_at: current.created_at,
        modified_at: now,
        state: current.state,
        trashed_at: current.trashed_at,
        data,
        history: Vec::new(),
        conflict_of: current.conflict_of,
        last_device: Some(current.last_device.unwrap_or_default()),
        extra: current.extra.clone(),
    }
}

/// A new item as `Vault::create_item` stores it.
fn created_estimate(kind: ItemKind, data: &ItemData, now: i64) -> Item {
    Item {
        kind,
        rev_id: [0; 16],
        ancestors: Vec::new(),
        created_at: now,
        modified_at: now,
        state: ItemState::Active,
        trashed_at: None,
        data: data.clone(),
        history: Vec::new(),
        conflict_of: None,
        last_device: Some([0; 16]),
        extra: Extra::new(),
    }
}

/// [`CmdError::TooLarge`] if `item`, encoded as the vault encodes it, does
/// not fit [`MAX_ITEM_BODY`] with [`ITEM_SIZE_SLACK`] to spare.
///
/// The agent answers an oversized item with the generic `Refused` (the vault
/// only finds out when it saves; the vault stays unlocked). Checking before
/// writing gives the UI its own `TooLarge` without matching agent text.
fn check_size(item: &Item) -> Result<(), CmdError> {
    let encoded = umay_vault::cbor::encode(&item.encode());
    if encoded.len() > MAX_ITEM_BODY - ITEM_SIZE_SLACK {
        return Err(CmdError::TooLarge);
    }
    Ok(())
}

/// Unix seconds now, for the size estimate only.
fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Pause before the retry after `Busy`.
const BUSY_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Runs `f`, and once more, [`BUSY_RETRY_DELAY`] later, if the agent
/// answered `Busy` (§7). The agent sends `Busy` before reading the request
/// (see [`Core::vault_call`]), so the repeat cannot do anything twice.
fn retry_busy<T>(f: impl Fn() -> Result<T, AgentFailure>) -> Result<T, AgentFailure> {
    match f() {
        Err(AgentFailure::Agent { code: ErrorCode::Busy, .. }) => {
            std::thread::sleep(BUSY_RETRY_DELAY);
            f()
        }
        r => r,
    }
}

fn summaries(reply: Response) -> Result<Vec<SummaryDto>, CmdError> {
    match reply {
        Response::Summaries(list) => Ok(list.iter().map(SummaryDto::from).collect()),
        _ => Err(CmdError::Internal),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    fn agent(code: ErrorCode) -> AgentFailure {
        AgentFailure::Agent { code, message: String::new() }
    }

    /// Calls `retry_busy` with replies taken from `replies` in turn; returns
    /// the result and the number of calls.
    fn run(replies: &[Result<u8, ErrorCode>]) -> (Result<u8, CmdError>, usize) {
        let calls = Cell::new(0);
        let r = retry_busy(|| {
            let n = calls.get();
            calls.set(n + 1);
            replies[n].map_err(agent)
        });
        (r.map_err(CmdError::from), calls.get())
    }

    #[test]
    fn svg_data_url_encodes_all_but_the_safe_set() {
        let url = svg_data_url("<svg a=\"b\" d=\"M4 4h1v1h-1z\"/>#%ü");
        assert_eq!(&*url, "data:image/svg+xml,%3Csvg a=%22b%22 d=%22M4 4h1v1h-1z%22/%3E%23%25%C3%BC");
        let all: String = (0x20u8..0x7f).map(char::from).collect();
        let encoded = svg_data_url(&all);
        let body = &encoded["data:image/svg+xml,".len()..];
        for c in body.chars().filter(|c| *c != '%') {
            assert!(c.is_ascii_alphanumeric() || " ./=:-".contains(c), "{c}");
        }
    }

    #[test]
    fn backup_open_errors_are_never_the_master_password() {
        use umay_vault::OpenError;
        assert_eq!(backup_error(AppError::BackupOpen), CmdError::BackupNotOpened);
        for e in [OpenError::WrongFileKind, OpenError::NotAVault, OpenError::UnsupportedVersion] {
            assert_eq!(backup_error(AppError::Open(e)), CmdError::ImportMalformed);
        }
    }

    #[test]
    fn busy_is_retried_once() {
        assert_eq!(run(&[Ok(1)]), (Ok(1), 1));
        assert_eq!(run(&[Err(ErrorCode::Busy), Ok(2)]), (Ok(2), 2));
        assert_eq!(run(&[Err(ErrorCode::Busy), Err(ErrorCode::Busy), Ok(3)]), (Err(CmdError::Busy), 2));
        assert_eq!(run(&[Err(ErrorCode::NotUnlocked), Ok(4)]), (Err(CmdError::Locked), 1));
    }
}
