//! Command-line syntax.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Umay: an end-to-end encrypted, local-first password manager.
///
/// Umay has not been independently audited.
#[derive(Debug, Parser)]
#[command(name = "umay", version = concat!(env!("CARGO_PKG_VERSION"), " (experimental)"), propagate_version = true, max_term_width = 100)]
pub struct Cli {
    #[command(flatten)]
    pub global: Global,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Args)]
pub struct Global {
    /// Vault to use: alias, path, or vault id prefix (default: the device default).
    #[arg(long, global = true, env = "UMAY_VAULT")]
    pub vault: Option<String>,

    /// Read the master password, then every other prompt, one line each from stdin.
    #[arg(long, global = true)]
    pub password_stdin: bool,

    /// Open the vault even if it is older than what this device has seen.
    #[arg(long, global = true)]
    pub accept_rollback: bool,

    /// Device-local state directory.
    #[arg(long, global = true, env = "UMAY_STATE_DIR", hide_env_values = true)]
    pub state_dir: Option<PathBuf>,

    /// Do not use the local agent: open the vault in this process (asks for
    /// the master password).
    #[arg(long, global = true, env = "UMAY_NO_AGENT", value_parser = clap::builder::FalseyValueParser::new())]
    pub no_agent: bool,

    /// Where to keep the Secret Key: the system keyring, or an owner-only file.
    #[arg(long, global = true, env = "UMAY_SECRET_STORE", value_enum, default_value_t = StoreChoice::Auto)]
    pub secret_store: StoreChoice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StoreChoice {
    /// System keyring; asks before falling back to a file if there is none.
    Auto,
    /// Owner-only file in the state directory (only as safe as your account).
    File,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create a new vault (and, on first use, your profile and Secret Key).
    Init(InitArgs),
    /// Set up this device for an existing vault with your Secret Key.
    Enroll(EnrollArgs),
    /// Show the Recovery Kit (Secret Key) again. Asks for the master password.
    RecoveryKit,
    /// Change the master password of the vault.
    Passwd,
    /// Manage the vaults this device knows.
    #[command(subcommand)]
    Vault(VaultCommand),
    /// Manage this device's profile (Secret Key and settings).
    #[command(subcommand)]
    Profile(ProfileCommand),
    /// Generate a password or passphrase (printed to stdout; nothing is stored).
    #[command(alias = "gen")]
    Generate(GenerateArgs),
    /// Estimate how hard a password is to guess. Nothing is stored or sent.
    Strength,
    /// Show device, profile and vault status.
    Status,
    /// Unlock the vault in the local agent, so other commands need no password.
    ///
    /// Starts the agent if it is not running. The agent locks after the idle
    /// time without use, and on `umay lock`.
    Unlock {
        /// Idle time before the agent locks, e.g. 10m, 90s, 2h (1 minute to 24 hours).
        #[arg(long, value_parser = crate::agent::parse_idle)]
        idle: Option<std::time::Duration>,
    },
    /// Lock the vault in the local agent.
    Lock {
        /// Lock every vault, not only the selected one.
        #[arg(long)]
        all: bool,
    },
    /// The local agent.
    #[command(subcommand)]
    Agent(AgentCommand),
    /// Internal: the local agent process.
    #[command(name = "__agent", hide = true)]
    AgentProcess {
        /// Idle lock in seconds for vaults without an auto-lock setting
        /// (default 600; tests pass short values).
        #[arg(long)]
        idle_secs: Option<u64>,
    },

    /// Add an item.
    Add(AddArgs),
    /// List items.
    #[command(alias = "ls")]
    List(ListArgs),
    /// Search titles, usernames, URLs and tags.
    Search {
        /// Text to look for (case-insensitive).
        query: String,
    },
    /// Show an item. Secret fields are masked unless --reveal is given.
    Show {
        /// Item id prefix or exact title.
        item: String,
        /// Print secret fields in clear text.
        #[arg(long)]
        reveal: bool,
    },
    /// Print one field of an item to stdout (default: the password), for scripts.
    Get {
        /// Item id prefix or exact title.
        item: String,
        /// Field name: password, username, url, notes, title, body, number, cvv,
        /// pin, totp, or the name of a custom field.
        field: Option<String>,
        #[command(flatten)]
        copy: CopyArgs,
    },
    /// Change an item.
    Edit(EditArgs),
    /// Move an item to the trash.
    Trash {
        /// Item id prefix or exact title.
        item: String,
    },
    /// Restore an item from the trash.
    Restore {
        /// Item id prefix or exact title.
        item: String,
    },
    /// Delete an item permanently (history included).
    Rm {
        /// Item id prefix or exact title.
        item: String,
        /// Do not ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Print the current TOTP code of an item (seconds left go to stderr).
    Totp {
        /// Item id prefix or exact title.
        item: String,
        /// Also print the previous and next codes (for a slightly wrong clock).
        #[arg(long, conflicts_with = "copy")]
        window: bool,
        #[command(flatten)]
        copy: CopyArgs,
    },
    /// Internal: the browser native messaging host, for tests and wrapper
    /// scripts (browsers start `umay` with their own arguments instead).
    #[command(name = "__native-host", hide = true)]
    NativeHost {
        /// The arguments a browser passes to the host.
        #[arg(num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<std::ffi::OsString>,
    },
    /// Internal: holds a copied secret and clears it later.
    #[command(name = umay_app::clipboard::HOLD_COMMAND, hide = true)]
    ClipboardHold {
        /// Seconds until the clipboard is cleared.
        secs: u64,
    },
    /// Check a password against Have I Been Pwned (k-anonymity; uses the network).
    ///
    /// Without ITEM, asks for the password to check. Exit status 6 if found.
    Breach {
        /// Item id prefix or exact title.
        item: Option<String>,
    },
    /// Report weak and reused passwords; --breach also checks them online.
    Audit {
        /// Also check every password against Have I Been Pwned (uses the network).
        #[arg(long)]
        breach: bool,
    },
    /// System clock checks (TOTP depends on the clock).
    #[command(subcommand)]
    Clock(ClockCommand),
    /// Import items from Bitwarden, KeePass, Chrome, Firefox or an Umay backup.
    Import(ImportArgs),
    /// Export an encrypted backup, or (with --plaintext) a Bitwarden file.
    #[command(subcommand)]
    Export(ExportCommand),
    /// Pair and manage browsers that use the Umay extension.
    #[command(subcommand)]
    Browser(BrowserCommand),
    /// Merge another copy of this vault (e.g. a sync conflict copy).
    Merge {
        /// The other copy.
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum BrowserCommand {
    /// Let the browsers found on this computer start Umay (writes their
    /// native messaging host manifests; needs no vault).
    Install,
    /// Undo `umay browser install`.
    Uninstall,
    /// Confirm the browser that is waiting to connect (needs the running agent).
    Pair,
    /// List paired browsers.
    List,
    /// Remove a paired browser.
    Remove {
        /// Id (or a prefix of at least 4 hex characters) from `umay browser list`.
        id: String,
    },
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Path of the new vault file, e.g. inside your sync folder.
    pub path: PathBuf,
    /// Local alias for selecting this vault with --vault.
    #[arg(long)]
    pub alias: Option<String>,
    /// Vault name (stored encrypted inside the vault).
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(Debug, Args)]
pub struct EnrollArgs {
    /// Path of the existing vault file.
    pub path: PathBuf,
    /// Local alias for selecting this vault with --vault.
    #[arg(long)]
    pub alias: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// Show whether the agent runs and what it has unlocked.
    Status,
    /// Lock everything and stop the agent.
    Stop,
}

#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// Remove this device's profile and its Secret Key. Refused while any
    /// vault is registered (`umay vault forget` first). No vault file is touched.
    Remove {
        /// Do not ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// List known vaults.
    List,
    /// Register another existing vault of your profile on this device.
    Add {
        /// Path of the vault file.
        path: PathBuf,
        /// Local alias.
        #[arg(long)]
        alias: Option<String>,
    },
    /// Make a vault the default.
    Default {
        /// Alias, path or vault id prefix.
        vault: String,
    },
    /// Forget a vault on this device. The file is not touched.
    Forget {
        /// Alias, path or vault id prefix.
        vault: String,
    },
    /// Change the vault settings (synced to every device). Asks for the
    /// master password, also when the agent holds the vault.
    #[command(group(clap::ArgGroup::new("setting").required(true).multiple(true)))]
    Set {
        /// Alias, path or vault id prefix (default: --vault, else the device default).
        vault: Option<String>,
        /// Lock the desktop agent and app after this idle time, e.g. 10m, 90s, 2h
        /// (1 minute to 24 hours), or `default` (10m).
        #[arg(long, group = "setting", value_name = "DURATION", value_parser = crate::agent::parse_idle_setting)]
        idle: Option<SettingArg<std::time::Duration>>,
        /// Clear copied secrets after this many seconds (1 to 3600), or `default` (30).
        #[arg(long, group = "setting", value_name = "SECS", value_parser = crate::agent::parse_clipboard_setting)]
        clipboard_clear: Option<SettingArg<u64>>,
    },
}

/// A setting value on the command line: a value, or `default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingArg<T> {
    /// Return to the default (no stored value).
    Default,
    /// This value.
    Value(T),
}

impl<T> SettingArg<T> {
    /// The value, `None` for the default.
    pub fn value(self) -> Option<T> {
        match self {
            Self::Default => None,
            Self::Value(v) => Some(v),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Kind {
    Login,
    Note,
    Card,
    Identity,
    Totp,
}

#[derive(Debug, Args)]
pub struct AddArgs {
    /// Item type.
    #[arg(value_enum)]
    pub kind: Kind,
    /// Title (for a TOTP item the issuer is used if omitted).
    #[arg(long, short = 't')]
    pub title: Option<String>,
    #[command(flatten)]
    pub fields: FieldArgs,
}

#[derive(Debug, Args)]
pub struct EditArgs {
    /// Item id prefix or exact title.
    pub item: String,
    /// New title.
    #[arg(long, short = 't')]
    pub title: Option<String>,
    #[command(flatten)]
    pub fields: FieldArgs,
    /// Remove all URLs before adding the given --url values.
    #[arg(long)]
    pub clear_urls: bool,
    /// Remove all tags before adding the given --tag values.
    #[arg(long)]
    pub clear_tags: bool,
}

/// Non-secret fields come from flags; secret fields are prompted for, so
/// they never appear in the process list or shell history.
#[derive(Debug, Clone, Args)]
#[allow(clippy::struct_excessive_bools)] // independent command-line flags
pub struct FieldArgs {
    /// Login: username.
    #[arg(long, short = 'u')]
    pub username: Option<String>,
    /// Login: URL (repeatable).
    #[arg(long)]
    pub url: Vec<String>,
    /// Tag (repeatable).
    #[arg(long)]
    pub tag: Vec<String>,
    /// Mark as favourite (true/false).
    #[arg(long)]
    pub favourite: Option<bool>,
    /// Login: prompt for the password.
    #[arg(long, short = 'p', conflicts_with = "generate")]
    pub password: bool,
    /// Login: generate a random password (20 characters, all classes).
    #[arg(long, short = 'g')]
    pub generate: bool,
    /// Prompt for notes (one line).
    #[arg(long)]
    pub notes: bool,
    /// Note: prompt for the body (one line).
    #[arg(long)]
    pub body: bool,
    /// Card: cardholder name.
    #[arg(long)]
    pub cardholder: Option<String>,
    /// Card: expiry as MM/YYYY.
    #[arg(long)]
    pub expiry: Option<String>,
    /// Card: prompt for number, CVV and PIN.
    #[arg(long)]
    pub card_secrets: bool,
    /// Login or TOTP item: prompt for a TOTP secret (Base32) or otpauth:// URI.
    #[arg(long)]
    pub totp: bool,
    /// Login: remove the TOTP secret.
    #[arg(long)]
    pub clear_totp: bool,
    /// Identity: field=value (repeatable). Fields: given, family, full, email,
    /// phone, address, city, postal, region, country, birth.
    #[arg(long = "field", value_name = "NAME=VALUE")]
    pub identity: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Show only trashed items.
    #[arg(long)]
    pub trash: bool,
    /// Only this kind.
    #[arg(long, value_enum)]
    pub kind: Option<Kind>,
}

#[cfg(test)]
mod tests {
    #[test]
    fn command_definition_is_consistent() {
        use clap::CommandFactory;
        super::Cli::command().debug_assert();
    }
}

/// `--copy` instead of printing.
#[derive(Debug, Clone, Copy, Args)]
pub struct CopyArgs {
    /// Copy to the clipboard instead of printing; cleared automatically.
    #[arg(long, short = 'c')]
    pub copy: bool,
    /// Seconds before the clipboard is cleared (default: the vault setting, 30).
    #[arg(long, value_name = "SECS", requires = "copy", value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub clear_after: Option<u64>,
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)] // independent command-line flags
pub struct GenerateArgs {
    /// Passphrase: number of words (3..=20) from the EFF list; switches to passphrase mode.
    #[arg(long, short = 'w')]
    pub words: Option<usize>,
    /// Password length (4..=128).
    #[arg(long, short = 'l', default_value_t = 20, conflicts_with = "words")]
    pub length: usize,
    /// No lower-case letters.
    #[arg(long)]
    pub no_lower: bool,
    /// No upper-case letters.
    #[arg(long)]
    pub no_upper: bool,
    /// No digits.
    #[arg(long)]
    pub no_digits: bool,
    /// No symbols.
    #[arg(long)]
    pub no_symbols: bool,
    /// Leave out look-alike characters (I l 1 | O 0 o).
    #[arg(long)]
    pub avoid_ambiguous: bool,
    /// Passphrase: separator between words.
    #[arg(long, default_value = "-", requires = "words")]
    pub separator: String,
    /// Passphrase: capitalize each word.
    #[arg(long, requires = "words")]
    pub capitalize: bool,
    /// Passphrase: add one random digit.
    #[arg(long, requires = "words")]
    pub number: bool,
    #[command(flatten)]
    pub copy: CopyArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ImportFormat {
    /// Bitwarden unencrypted JSON export.
    BitwardenJson,
    /// Bitwarden CSV export.
    BitwardenCsv,
    /// Chrome, Chromium or Edge password CSV.
    Chrome,
    /// Firefox password CSV.
    Firefox,
    /// KeePass 2 XML export (KeePass or KeePassXC).
    KeepassXml,
    /// KeePassXC CSV export.
    KeepassxcCsv,
    /// Umay encrypted backup (asks for the backup password).
    UmayBackup,
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// The file to import.
    pub file: PathBuf,
    /// Format (detected from the contents if omitted).
    #[arg(long, value_enum)]
    pub format: Option<ImportFormat>,
    /// Add this tag to every imported item.
    #[arg(long)]
    pub tag: Option<String>,
    /// Show what would be imported without changing the vault.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Subcommand)]
pub enum ExportCommand {
    /// Encrypted backup: opens with its own password, without the Secret Key.
    Backup {
        /// Output file (must not exist).
        out: PathBuf,
    },
    /// Bitwarden JSON, NOT encrypted.
    BitwardenJson {
        /// Output file (must not exist; not in a synced folder).
        out: PathBuf,
        /// Confirm that the file will contain every secret in clear text.
        #[arg(long)]
        plaintext: bool,
        /// Do not ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Bitwarden CSV (logins and notes only), NOT encrypted.
    BitwardenCsv {
        /// Output file (must not exist; not in a synced folder).
        out: PathBuf,
        /// Confirm that the file will contain every secret in clear text.
        #[arg(long)]
        plaintext: bool,
        /// Do not ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClockCommand {
    /// Compare this device's clock with an HTTPS server's (uses the network).
    Check,
}
