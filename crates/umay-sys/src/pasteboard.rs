//! macOS clipboard hint `org.nspasteboard.TransientType` (`THREAT_MODEL.md`
//! §9.3, <http://nspasteboard.org>).
//!
//! The clipboard library sets `org.nspasteboard.ConcealedType` but has no
//! option for `TransientType`, which asks clipboard managers not to record
//! the value at all. [`mark_transient`] adds it to what was just written, the
//! same way the library adds `ConcealedType` (an empty string of that type).

use core::fmt;

use objc2::rc::Retained;
use objc2::{ClassType, msg_send};
use objc2_app_kit::NSPasteboard;
use objc2_foundation::ns_string;

/// Why the hint could not be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteboardError {
    /// There is no general pasteboard (e.g. a daemon without a GUI session).
    Unavailable,
    /// The pasteboard refused the extra type.
    Refused,
}

impl fmt::Display for PasteboardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "no pasteboard available",
            Self::Refused => "the pasteboard refused the transient hint",
        })
    }
}

impl std::error::Error for PasteboardError {}

/// Adds `org.nspasteboard.TransientType` to the general pasteboard's current
/// contents. Call right after writing the value.
///
/// # Errors
///
/// [`PasteboardError::Unavailable`] if there is no general pasteboard,
/// [`PasteboardError::Refused`] if it does not accept the type.
pub fn mark_transient() -> Result<(), PasteboardError> {
    // The pool drains the autoreleased objects created here at once, also on
    // threads without a run loop (e.g. the clipboard helper or the agent).
    objc2::rc::autoreleasepool(|_| {
        // `+[NSPasteboard generalPasteboard]` is documented as non-null but
        // returns nil in some daemon contexts; the safe binding would panic then.
        // SAFETY: `generalPasteboard` is a class method that takes no arguments
        // and returns an autoreleased `NSPasteboard` or nil, which matches the
        // `Option<Retained<NSPasteboard>>` return type.
        let pb: Option<Retained<NSPasteboard>> = unsafe { msg_send![NSPasteboard::class(), generalPasteboard] };
        let pb = pb.ok_or(PasteboardError::Unavailable)?;
        if pb.setString_forType(ns_string!(""), ns_string!("org.nspasteboard.TransientType")) {
            Ok(())
        } else {
            Err(PasteboardError::Refused)
        }
    })
}
