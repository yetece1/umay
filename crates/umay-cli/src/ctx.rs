//! Shared command context: state directory, secret storage, prompts, and the
//! unlock / save procedure with rollback checks and conflict-copy merging.

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use umay_app::Context;
use umay_crypto::{MasterPassword, SecretKey};
use umay_sys::secret_store::Backend;
use umay_vault::local::{KnownVault, LocalState, Profile, hex};
use umay_vault::session::{self, Credentials, Notices, OpenVault, RollbackInfo, RollbackPolicy};

use crate::cli::{Global, StoreChoice};
use crate::error::{CliError, Result, exit};
use crate::prompt::Prompter;

/// Writes a warning or notice to stderr.
pub fn note(msg: &str) {
    let _ = writeln!(std::io::stderr(), "umay: {msg}");
}

/// Current time, unix seconds.
pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Everything a command needs.
pub struct Ctx {
    pub global: Global,
    pub app: Context,
    pub prompt: Prompter,
}

/// An unlocked vault and what this device knows about it.
pub type Session = OpenVault;

impl Ctx {
    pub fn new(global: Global) -> Result<Self> {
        let app = Context::new(global.state_dir.as_deref(), global.secret_store != StoreChoice::Auto)?;
        let prompt = Prompter::new(global.password_stdin);
        Ok(Self { global, app, prompt })
    }

    /// Current local state without writing anything.
    pub fn state(&self) -> Result<LocalState> {
        Ok(self.app.state()?)
    }

    /// Read-modify-write of the local state under its lock. The closure may
    /// fail with a [`CliError`] (the app-level version takes `AppError`).
    pub fn update_state<T>(&self, f: impl FnOnce(&mut LocalState) -> Result<T>) -> Result<T> {
        LocalState::update(&self.app.dir, f)
    }

    pub fn require_profile(state: &LocalState) -> Result<Profile> {
        Ok(Context::require_profile(state)?)
    }

    // ----- Secret Key -----

    pub fn load_secret_key(&self, profile: &Profile) -> Result<(SecretKey, Backend)> {
        Ok(self.app.load_secret_key(profile)?)
    }

    // ----- master password -----

    pub fn ask_password(&mut self, label: &str) -> Result<MasterPassword> {
        let s = self.prompt.secret(label)?;
        Ok(MasterPassword::new(&s)?)
    }

    /// Asks for a new master password and refuses weak ones.
    ///
    /// The Secret Key protects a stolen vault file on its own; the master
    /// password is what stands between an attacker who also has the Secret Key
    /// (a lost Recovery Kit, a compromised device) and the vault.
    /// `hints` are words an attacker would try first (vault name, alias).
    pub fn ask_new_password(&mut self, label: &str, hints: &[&str]) -> Result<MasterPassword> {
        self.ask_strong_password(label, hints, umay_app::password::MIN_MASTER_SCORE, "master password")
    }

    /// Asks for a new password (typed twice) with at least `min_score`.
    pub fn ask_strong_password(
        &mut self,
        label: &str,
        hints: &[&str],
        min_score: u8,
        what: &str,
    ) -> Result<MasterPassword> {
        let s = self.prompt.new_secret(label)?;
        match umay_app::password::check_password_strength(&s, hints, min_score) {
            Ok(()) => {}
            Err(Some(st)) => {
                let mut msg = format!("this {what} is too easy to guess (strength {}/4, needs {min_score}).", st.score);
                for extra in st.warning.iter().chain(&st.suggestions) {
                    msg.push(' ');
                    msg.push_str(extra);
                }
                msg.push_str(" `umay generate --words 6` makes a strong passphrase.");
                return Err(CliError::with_code(exit::REFUSED, msg));
            }
            Err(None) => {
                return Err(CliError::with_code(
                    exit::REFUSED,
                    format!("the strength of this {what} could not be estimated; please choose another"),
                ));
            }
        }
        Ok(MasterPassword::new(&s)?)
    }

    // ----- vault selection -----

    /// The vault named by `sel`, else by `--vault`, else the device default.
    pub fn select_vault(&self, state: &LocalState, sel: Option<&str>) -> Result<KnownVault> {
        Ok(self.app.select_vault(state, sel.or(self.global.vault.as_deref()))?)
    }

    // ----- unlock -----

    /// Asks for the master password and opens the selected vault, then runs
    /// the rollback check (§10.3) and merges sync conflict copies (§10.1).
    pub fn unlock(&mut self) -> Result<Session> {
        self.unlock_vault(None)
    }

    /// As [`Self::unlock`] for the vault named by `sel`, else by `--vault`,
    /// else the device default.
    pub fn unlock_vault(&mut self, sel: Option<&str>) -> Result<Session> {
        let state = self.state()?;
        let profile = Self::require_profile(&state)?;
        let known = self.select_vault(&state, sel)?;
        let file = session::read_vault_file(&known)?;
        let (sk, _) = self.load_secret_key(&profile)?;
        let password = self.ask_password("Master password")?;
        let policy = if self.global.accept_rollback { RollbackPolicy::Accept } else { RollbackPolicy::Refuse };
        let creds = Credentials::Password { password: &password, secret_key: &sk };
        // Keys are derived once; the rollback question comes after.
        let unchecked = Session::unlock_bytes(known, state.device_id, &file, creds)?;
        drop(password);
        let policy = match unchecked.suspected_rollback() {
            Some(info) if policy == RollbackPolicy::Refuse => {
                warn_rollback(&info);
                if !self.prompt.confirm("Open this older version anyway and accept it as current?")? {
                    return Err(CliError::with_code(
                        exit::REFUSED,
                        "refusing to open an older vault; pass --accept-rollback if this is intended",
                    ));
                }
                RollbackPolicy::Accept
            }
            _ => policy,
        };
        let (session, notices) = unchecked.finish(&self.app.dir, policy, now())?;
        print_notices(&notices);
        Ok(session)
    }

    /// Opens the selected vault for item commands: through the agent when it
    /// runs (unlocking it there if needed), otherwise in this process.
    ///
    /// Nothing is started: without a running agent this is direct mode.
    pub fn open_session(&mut self) -> Result<crate::session::Session> {
        use umay_agent::client::ClientError;
        use umay_agent::proto::{ErrorCode, Request, Response};
        if !self.global.no_agent
            && let Some(mut client) = crate::agent::connect(self)?
        {
            let state = self.state()?;
            Self::require_profile(&state)?;
            let known = self.select_vault(&state, None)?;
            match client.call(&Request::Info { vault_id: known.vault_id }) {
                Ok(Response::Info(_)) => {}
                Err(ClientError::Agent { code: code @ (ErrorCode::NotUnlocked | ErrorCode::Locked), message }) => {
                    if code == ErrorCode::Locked {
                        note(&message);
                    }
                    crate::agent::unlock_in_agent(self, &mut client, &known, None)?;
                }
                Ok(_) => return Err(CliError::new("unexpected reply from the agent")),
                Err(e) => return Err(crate::agent::client_error(e)),
            }
            return Ok(crate::session::Session::Remote { client, vault_id: known.vault_id });
        }
        let open = self.unlock()?;
        Ok(crate::session::Session::Local { open: Box::new(open), dir: self.app.dir.clone() })
    }

    /// Writes the vault (§9) and records the new high-water mark.
    pub fn save(&self, s: &mut Session) -> Result<()> {
        print_notices(&s.save(&self.app.dir, now())?);
        Ok(())
    }
}

/// Prints session notices to stderr.
pub fn print_notices(n: &Notices) {
    for x in &n.0 {
        note(&x.to_string());
    }
}

/// The suspected-rollback warning (§10.3).
pub fn warn_rollback(info: &RollbackInfo) {
    note(&format!(
        "WARNING: this vault file is OLDER than what this device has seen \
         (revision {}, last seen {}). It was written by device {} at {}. \
         Someone may have replaced it with an old copy, or you restored a backup.",
        info.found,
        info.seen,
        &hex(&info.written_by)[..8],
        crate::time::format_utc(info.written_at),
    ));
}
