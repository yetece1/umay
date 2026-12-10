//! Where files may be written: the sync-folder check for plaintext exports
//! and Recovery Kit text files.

use std::path::Path;

use umay_vault::local::LocalState;

use crate::AppError;

/// Files whose presence marks a folder as owned by a sync client or cloud
/// drive.
const SYNC_MARKERS: [&str; 6] =
    [".stfolder", ".dropbox", ".dropbox.cache", ".owncloudsync.log", ".nextcloudsync.log", ".sync"];
/// Folder names sync clients and cloud drives create.
const SYNC_DIR_NAMES: [&str; 6] =
    ["Dropbox", "OneDrive", "Google Drive", "iCloud Drive", "Mobile Documents", "Nextcloud"];

/// Refuses targets that look synced: inside the folder of any registered
/// vault, or under a folder that a sync client marks as its own (a marker
/// file, a well-known folder name, or a Nextcloud `.sync_*` database).
///
/// Best effort: a sync folder without markers is not recognised.
///
/// # Errors
/// [`AppError::PathRefused`]; [`AppError::InvalidPath`] if `target` has no
/// parent directory, [`AppError::Io`] if that directory cannot be resolved.
pub fn check_not_synced(state: &LocalState, target: &Path) -> Result<(), AppError> {
    let dir = target.parent().ok_or(AppError::InvalidPath)?;
    let dir = std::fs::canonicalize(dir)?;
    for v in &state.vaults {
        if let Some(vdir) = v.path.parent().and_then(|p| std::fs::canonicalize(p).ok())
            && dir.starts_with(&vdir)
        {
            return Err(AppError::PathRefused { synced_folder: v.path.clone(), vault: true });
        }
    }
    for a in dir.ancestors() {
        let marker = SYNC_MARKERS.iter().any(|m| a.join(m).exists());
        let named = a.file_name().and_then(|n| n.to_str()).is_some_and(|n| SYNC_DIR_NAMES.contains(&n));
        let nextcloud_db = std::fs::read_dir(a)
            .is_ok_and(|mut it| it.any(|e| e.is_ok_and(|e| e.file_name().to_string_lossy().starts_with(".sync_"))));
        if marker || named || nextcloud_db {
            return Err(AppError::PathRefused { synced_folder: a.to_path_buf(), vault: false });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use umay_vault::local::LocalState;

    fn state_with_vault(vault: &std::path::Path) -> LocalState {
        let mut s = LocalState::new().unwrap();
        s.register_vault([7; 16], vault.to_path_buf(), None).unwrap();
        s
    }

    #[test]
    fn refuses_the_folder_of_a_known_vault() {
        let t = TempDir::new("paths-vault");
        let sync = t.0.join("sync");
        std::fs::create_dir_all(sync.join("deep")).unwrap();
        let vault = sync.join("personal.umay");
        let s = state_with_vault(&vault);
        for target in [sync.join("leak.json"), sync.join("deep").join("leak.json")] {
            match check_not_synced(&s, &target).unwrap_err() {
                AppError::PathRefused { synced_folder, vault: true } => assert_eq!(synced_folder, vault),
                e => panic!("{e:?}"),
            }
        }
    }

    #[test]
    fn refuses_a_folder_a_sync_client_marks() {
        let t = TempDir::new("paths-marker");
        let st = t.0.join("st");
        std::fs::create_dir_all(st.join("deep")).unwrap();
        std::fs::write(st.join(".stfolder"), "").unwrap();
        let s = LocalState::new().unwrap();
        match check_not_synced(&s, &st.join("deep").join("leak.json")).unwrap_err() {
            AppError::PathRefused { synced_folder, vault: false } => {
                assert_eq!(synced_folder, std::fs::canonicalize(&st).unwrap());
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn refuses_named_sync_folders_and_nextcloud_databases() {
        let t = TempDir::new("paths-named");
        let dropbox = t.0.join("Dropbox");
        std::fs::create_dir_all(&dropbox).unwrap();
        let nc = t.0.join("nc");
        std::fs::create_dir_all(&nc).unwrap();
        std::fs::write(nc.join(".sync_abc.db"), "").unwrap();
        let s = LocalState::new().unwrap();
        for dir in [dropbox, nc] {
            assert!(
                matches!(check_not_synced(&s, &dir.join("x.json")), Err(AppError::PathRefused { vault: false, .. })),
                "{}",
                dir.display()
            );
        }
    }

    #[test]
    fn allows_an_ordinary_folder() {
        let t = TempDir::new("paths-ok");
        let other = t.0.join("docs");
        std::fs::create_dir_all(&other).unwrap();
        let s = state_with_vault(&t.0.join("sync").join("personal.umay"));
        check_not_synced(&s, &other.join("export.json")).unwrap();
    }

    #[test]
    fn missing_directory_is_an_error() {
        let t = TempDir::new("paths-missing");
        let s = LocalState::new().unwrap();
        assert!(matches!(check_not_synced(&s, &t.0.join("nope").join("x.json")), Err(AppError::Io(_))));
    }
}
