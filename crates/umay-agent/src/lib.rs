//! The Umay local agent: keeps vaults unlocked for a desktop session and
//! performs vault operations for clients over an owner-only local channel
//! (`THREAT_MODEL.md` §8.4).
//!
//! - [`proto`]: request and response types and their strict-CBOR mapping.
//! - [`frame`]: length-prefixed framing with a hard size limit.
//! - [`ops`]: the vault operations behind each request, shared with the CLI.
//! - [`pairing`]: pairing a browser extension with a confirmed code.
//! - [`server`]: the agent process. [`client`]: talking to it.
//!
//! **Umay has not been independently audited.**

#![forbid(unsafe_code)]

pub mod build;
pub mod client;
pub mod extsig;
pub mod frame;
pub mod ops;
pub mod pairing;
pub mod proto;
pub mod server;
pub mod urlmatch;
