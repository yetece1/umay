//! The vault operations item commands use, whether the vault is open in this
//! process (direct mode) or in the local agent.

use std::path::PathBuf;

use umay_agent::client::{Client, ClientError};
use umay_agent::ops::{self, OpsError};
use umay_agent::proto::{AuditEntry, ErrorCode, Request, Response, Summary, VaultId, VaultInfo, WriteOp, WriteResult};
use umay_vault::local::hex;
use umay_vault::model::{Item, ItemId, ItemKind, ItemState};
use umay_vault::session::OpenVault;
use zeroize::Zeroizing;

use crate::ctx::{note, now};
use crate::error::{CliError, Result, exit};

/// An open vault session.
pub enum Session {
    /// Opened in this process.
    Local {
        /// The vault (boxed: much larger than the agent variant).
        open: Box<OpenVault>,
        /// State directory.
        dir: PathBuf,
    },
    /// Held by the local agent.
    Remote {
        /// Agent connection factory.
        client: Client,
        /// Which vault.
        vault_id: VaultId,
    },
}

fn unexpected() -> CliError {
    CliError::new("unexpected reply from the agent")
}

fn ambiguous(sel: &str, many: &[(ItemId, Zeroizing<String>)]) -> CliError {
    let list: Vec<String> = many.iter().map(|(id, t)| format!("  {} {}", &hex(&id.0)[..8], t.as_str())).collect();
    CliError::with_code(exit::NOT_FOUND, format!("\"{sel}\" matches several items; use the id:\n{}", list.join("\n")))
}

impl From<OpsError> for CliError {
    fn from(e: OpsError) -> Self {
        match e {
            OpsError::NotFound => Self::with_code(exit::NOT_FOUND, "no such item"),
            OpsError::Session(s) => s.into(),
            OpsError::Vault(v) => v.into(),
            other => Self::new(other.to_string()),
        }
    }
}

impl Session {
    fn call(client: &mut Client, r: &Request) -> Result<Response> {
        client.call(r).map_err(crate::agent::client_error)
    }

    /// Vault settings and metadata.
    pub fn info(&mut self) -> Result<VaultInfo> {
        match self {
            Self::Local { open, .. } => Ok(ops::info(open)),
            Self::Remote { client, vault_id } => match Self::call(client, &Request::Info { vault_id: *vault_id })? {
                Response::Info(i) => Ok(i),
                _ => Err(unexpected()),
            },
        }
    }

    fn summaries(&mut self, local: impl FnOnce(&OpenVault) -> Vec<Summary>, r: &Request) -> Result<Vec<Summary>> {
        match self {
            Self::Local { open, .. } => Ok(local(open)),
            Self::Remote { client, .. } => match Self::call(client, r)? {
                Response::Summaries(s) => Ok(s),
                _ => Err(unexpected()),
            },
        }
    }

    fn vault_id(&self) -> VaultId {
        match self {
            Self::Local { open, .. } => open.known.vault_id,
            Self::Remote { vault_id, .. } => *vault_id,
        }
    }

    /// Items in `state`, optionally of one kind, sorted by title.
    pub fn list(&mut self, state: ItemState, kind: Option<ItemKind>) -> Result<Vec<Summary>> {
        let r = Request::List { vault_id: self.vault_id(), state, kind };
        self.summaries(|o| ops::list(o, state, kind), &r)
    }

    /// Active items matching `query`, sorted by title.
    pub fn search(&mut self, query: &str) -> Result<Vec<Summary>> {
        let r = Request::Search { vault_id: self.vault_id(), query: query.to_owned().into() };
        self.summaries(|o| ops::search(o, query), &r)
    }

    /// One item by id prefix or exact title, with the user-facing errors.
    pub fn resolve(&mut self, sel: &str, include_trash: bool) -> Result<ItemId> {
        let not_found = || CliError::with_code(exit::NOT_FOUND, format!("no item matches \"{sel}\""));
        match self {
            Self::Local { open, .. } => ops::resolve(open, sel, include_trash).map_err(|e| match e {
                OpsError::NotFound => not_found(),
                OpsError::Ambiguous(many) => ambiguous(sel, &many),
                other => other.into(),
            }),
            Self::Remote { client, vault_id } => {
                let r = Request::Resolve { vault_id: *vault_id, selector: sel.to_owned().into(), include_trash };
                match client.call(&r) {
                    Ok(Response::Resolved(id)) => Ok(id),
                    Ok(Response::Ambiguous(many)) => Err(ambiguous(sel, &many)),
                    Ok(_) => Err(unexpected()),
                    Err(ClientError::Agent { code: ErrorCode::NotFound, .. }) => Err(not_found()),
                    Err(e) => Err(crate::agent::client_error(e)),
                }
            }
        }
    }

    /// One item with its secrets, and its revision.
    pub fn get(&mut self, id: ItemId) -> Result<(Item, u64)> {
        match self {
            Self::Local { open, .. } => Ok(ops::get(open, id)?),
            Self::Remote { client, vault_id } => {
                match Self::call(client, &Request::GetItem { vault_id: *vault_id, id })? {
                    Response::Item { item, revision } => Ok((*item, revision)),
                    _ => Err(unexpected()),
                }
            }
        }
    }

    /// Applies `ops` together and saves once; prints the save notices.
    pub fn write(&mut self, ops_: Vec<WriteOp>) -> Result<WriteResult> {
        let r = match self {
            Self::Local { open, dir } => ops::write(open, dir, ops_, now())?,
            Self::Remote { client, vault_id } => {
                match client.call(&Request::Write { vault_id: *vault_id, ops: ops_ }) {
                    Ok(Response::Written(w)) => w,
                    Ok(_) => return Err(unexpected()),
                    Err(ClientError::Lost) => {
                        return Err(CliError::with_code(
                            exit::OUTCOME_UNKNOWN,
                            "the agent stopped before confirming the change; it may or may not be saved. \
                         Check with `umay list` before trying again",
                        ));
                    }
                    Err(e) => return Err(crate::agent::client_error(e)),
                }
            }
        };
        for n in &r.notices {
            note(&n.to_string());
        }
        Ok(r)
    }

    /// Weak and reused passwords.
    pub fn audit(&mut self) -> Result<Vec<AuditEntry>> {
        match self {
            Self::Local { open, .. } => Ok(ops::audit(open)),
            Self::Remote { client, vault_id } => match Self::call(client, &Request::Audit { vault_id: *vault_id })? {
                Response::Audit(a) => Ok(a),
                _ => Err(unexpected()),
            },
        }
    }
}
