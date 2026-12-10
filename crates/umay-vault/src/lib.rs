//! The Umay vault: file format, item model, merge and storage.
//!
//! Implements `docs/VAULT_FORMAT.md` version 1. Start with [`Vault::create`]
//! and [`Vault::open`]; write with [`Vault::save`].
//!
//! **Umay has not been independently audited.**

#![forbid(unsafe_code)]

pub mod cbor;
mod error;
pub mod format;
pub mod local;
pub mod merge;
pub mod model;
pub mod padding;
pub mod rollback;
pub mod session;
pub mod store;
mod vault;

pub use crate::error::{OPEN_FAILED_MESSAGE, OpenError, VaultError};
pub use crate::vault::{MAX_ITEM_BODY, PendingWrite, Unlock, Vault, WriteContext};
