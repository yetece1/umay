//! Browser native messaging: the framing codec, the JSON message schema and
//! the compiled-in extension ids. Pure and side-effect free; the host loop
//! lives in `umay-cli`. Everything the browser sends is untrusted input.

pub mod frame;
pub mod ids;
pub mod install;
pub mod manifest;
pub mod msg;
