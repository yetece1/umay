//! File dialogs, Rust side only.
//!
//! The web view never names a path: the core opens the native dialog itself
//! (on the command's blocking thread, never the main thread), keeps the
//! answer in [`Core`](crate::core::Core) and tells the web view only the
//! path's display text. No dialog permission is granted to the web view.

use std::path::{Path, PathBuf};

/// A native file dialog. Both calls block until the user answers and must not
/// be made on the main thread.
pub trait FileDialogs: Send + Sync {
    /// A save dialog proposing `default_name` in `default_dir` (the platform
    /// default if `None`). `None` means the user cancelled.
    fn save(&self, title: &str, default_dir: Option<&Path>, default_name: &str) -> Option<PathBuf>;

    /// An open dialog for one file; with `umay_filter` a `*.umay` filter is
    /// offered next to "all files". `None` means the user cancelled.
    fn open(&self, title: &str, umay_filter: bool) -> Option<PathBuf>;

    /// The user's documents folder, where a save dialog for a document (the
    /// Recovery Kit text) starts. `None` (the default) leaves the choice to
    /// the platform dialog.
    fn documents_dir(&self) -> Option<PathBuf> {
        None
    }
}

/// The dialogs of a [`Core`](crate::core::Core) that has none yet (before the
/// app is built, and in tests that do not script any): every dialog counts as
/// cancelled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoDialogs;

impl FileDialogs for NoDialogs {
    fn save(&self, _title: &str, _default_dir: Option<&Path>, _default_name: &str) -> Option<PathBuf> {
        None
    }

    fn open(&self, _title: &str, _umay_filter: bool) -> Option<PathBuf> {
        None
    }
}
