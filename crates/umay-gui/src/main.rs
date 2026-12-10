//! `umay-gui`: the Umay desktop app. Builds the one window, registers the
//! app's commands, runs the lock watcher and the tray, and locks every vault
//! when the window closes or the app exits.
//!
//! **Umay has not been independently audited.**

// `unsafe_code` is forbidden here as everywhere (workspace lints): the Tauri
// macros this binary uses (`generate_handler!`, `generate_context!` in the
// library) expand to safe code and compile under `forbid`.
// No console window behind the app on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn main() -> std::process::ExitCode {
    desktop::main()
}

/// Mobile targets build an empty stub (see `Cargo.toml`).
#[cfg(any(target_os = "android", target_os = "ios"))]
fn main() {}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod desktop {
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, PoisonError};

    use tauri::menu::{Menu, MenuEvent, MenuItem};
    use tauri::tray::{TrayIcon, TrayIconBuilder};
    use tauri::webview::NewWindowResponse;
    use tauri::{AppHandle, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder, WindowEvent, Wry};
    use tauri_plugin_dialog::DialogExt;
    use umay_gui::core::{Core, cli_exe_path};
    use umay_gui::dialogs::FileDialogs;
    use umay_gui::dto::{
        AddVaultReq, AppStatus, Arg, AuditRowDto, BreachChecked, BreachDto, BrowserSupportDto, ChangePasswordReq,
        Copied, CopyGeneratedReq, CreateReq, CreateVaultReq, Created, CreatedDto, DeviceSettingsDto, DeviceSettingsReq,
        EnrollReq, ExportBackupReq, ExportPlainReq, ExportedDto, FieldReq, GenerateReq, GeneratedDto, ImportReq,
        ImportedDto, ItemReq, ItemView, KitPasswordReq, ListReq, OpenedDto, PairOutcomeDto, PairedBrowserDto,
        PasswordReq, PendingPairingDto, PickExportReq, PickReq, PickedDto, PlainExportedDto, PreviewDto, PreviewReq,
        Revealed, SaveKitReq, Saved, SavedKitDto, SearchReq, SecretStoreDto, SettingsDto, ShownKitDto, StateReq,
        StrengthDto, StrengthReq, SummaryDto, TotpCodeDto, TypedCode, UnlockOutcome, UnlockReq, UpdateReq, UrlReq,
        VaultDto, VaultLookReq, VaultReq, VaultSettingsReq,
    };
    use umay_gui::error::CmdError;
    use umay_gui::locale::{Lang, dialog_labels, tray_labels};
    use umay_gui::watch::{WATCH_EVERY, WatchHandle, spawn_lock_watch};

    /// The only window; `capabilities/main.json` grants the commands to it.
    const MAIN: &str = "main";

    /// Same rule and text as the CLI's `guard_test_kdf`.
    const TEST_KDF_REFUSAL: &str =
        "this build uses the insecure test key-derivation floor and must not be used for real vaults";

    fn note(msg: &str) {
        let _ = writeln!(std::io::stderr(), "umay-gui: {msg}");
    }

    /// A panic message can quote data, so the hook prints only where the
    /// panic happened, never its payload (as in the CLI).
    fn install_panic_hook() {
        std::panic::set_hook(Box::new(|info| {
            let at = info.location().map(|l| format!(" at {}:{}", l.file(), l.line())).unwrap_or_default();
            note(&format!("internal error{at}; please report it (no secrets are shown)"));
        }));
    }

    fn harden() {
        // First thing, before any secret is handled (THREAT_MODEL §9.1).
        let hardening = umay_sys::harden_process();
        for (what, st) in [
            ("disable core dumps", hardening.core_dumps),
            ("mark the process non-dumpable", hardening.non_dumpable),
            ("exclude Umay from crash reports", hardening.crash_reports),
            ("apply process mitigation policies", hardening.mitigations),
            ("keep standard handles from child processes", hardening.std_handles),
        ] {
            if let umay_sys::Status::Failed(code) = st {
                note(&format!("warning: could not {what} (OS error {code})"));
            }
        }
    }

    /// The `umay` executable next to the app. If it is missing the app still
    /// starts: unlocking then reports `AgentStartFailed { CliMissing }`.
    fn cli_exe() -> Option<PathBuf> {
        cli_exe_path().ok().or_else(|| {
            let exe = std::env::current_exe().ok()?;
            Some(exe.parent()?.join(format!("umay{}", std::env::consts::EXE_SUFFIX)))
        })
    }

    /// Where the Secret Key is kept, as the CLI's `UMAY_SECRET_STORE`:
    /// `auto` (the system keyring; the owner-only file only with consent) or
    /// `file` (the owner-only file, chosen explicitly). `None` for any other
    /// value.
    fn file_store_from_env() -> Option<bool> {
        match std::env::var("UMAY_SECRET_STORE").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("" | "auto") => Some(false),
            Ok("file") => Some(true),
            _ => None,
        }
    }

    pub fn main() -> ExitCode {
        harden();
        install_panic_hook();
        if umay_app::insecure_test_build() && std::env::var_os("UMAY_INSECURE_TEST_KDF").is_none_or(|v| v != "1") {
            note(TEST_KDF_REFUSAL);
            return ExitCode::FAILURE;
        }
        // Same state directory as the CLI; `UMAY_STATE_DIR` for tests.
        let state_dir = std::env::var_os("UMAY_STATE_DIR").filter(|d| !d.is_empty()).map(PathBuf::from);
        let Some(cli) = cli_exe() else {
            note("cannot find the app's own executable");
            return ExitCode::FAILURE;
        };
        let Some(file_store) = file_store_from_env() else {
            note("UMAY_SECRET_STORE must be `auto` or `file`");
            return ExitCode::FAILURE;
        };
        let app_handle: Arc<OnceLock<AppHandle>> = Arc::new(OnceLock::new());
        let core = match Core::new(state_dir.as_deref(), cli, file_store) {
            Ok(c) => Arc::new(c.with_dialogs(Box::new(TauriDialogs { app: Arc::clone(&app_handle) }))),
            Err(e) => {
                note(&format!("cannot open the state directory ({e})"));
                return ExitCode::FAILURE;
            }
        };
        let app = tauri::Builder::default()
            // Registered for its Rust API only: the capability grants the web
            // view no `dialog:` permission, and the isolation hook drops
            // plugin messages.
            .plugin(tauri_plugin_dialog::init())
            .manage(Arc::clone(&core))
            .manage(Ui::default())
            .setup(move |app| {
                let _ = app_handle.set(app.handle().clone());
                setup(app, core)
            })
            .on_window_event(|window, event| {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    on_close_requested(window, api);
                }
            })
            .invoke_handler(invoke_handler())
            .build(umay_gui::context());
        match app {
            Ok(app) => {
                app.run(|app, event| {
                    if let RunEvent::ExitRequested { .. } = event {
                        lock_for_exit(app);
                    }
                });
                ExitCode::SUCCESS
            }
            Err(e) => {
                note(&format!("cannot start ({e})"));
                ExitCode::FAILURE
            }
        }
    }

    /// Every command of the app. `build.rs` `COMMANDS` and
    /// `capabilities/main.json` list the same names.
    fn invoke_handler() -> impl Fn(tauri::ipc::Invoke<Wry>) -> bool + Send + Sync + 'static {
        tauri::generate_handler![
            app_status,
            unlock,
            lock,
            stop_other_agent,
            set_ui_language,
            select_vault,
            list_items,
            search_items,
            item_view,
            reveal_field,
            copy_field,
            totp_code,
            open_item_url,
            create_item,
            update_item,
            change_item_state,
            generate_password,
            password_strength,
            copy_generated,
            keep_alive,
            audit,
            breach_item,
            breach_all,
            change_password,
            get_settings,
            set_vault_settings,
            set_device_settings,
            set_vault_look,
            pick_new_vault_path,
            pick_existing_vault_path,
            secret_store_status,
            create_vault,
            enroll_device,
            add_vault,
            forget_vault,
            remove_profile,
            show_recovery_kit,
            save_recovery_kit_text,
            confirm_recovery_kit,
            pick_import_file,
            preview_import,
            import_items,
            pick_export_file,
            export_backup,
            export_plaintext,
            pending_pairing,
            confirm_pairing,
            reject_pairing,
            paired_browsers,
            remove_paired_browser,
            browser_support,
            install_browser_support,
            uninstall_browser_support
        ]
    }

    fn setup(app: &mut tauri::App, core: Arc<Core>) -> Result<(), Box<dyn std::error::Error>> {
        WebviewWindowBuilder::new(app, MAIN, WebviewUrl::App("index.html".into()))
            .title("Umay")
            .inner_size(960.0, 680.0)
            .min_inner_size(560.0, 440.0)
            // Excluded from screen capture on Windows and macOS (D4; no-op on
            // Linux) unless the device setting turns it off; if the setting
            // cannot be read, exclusion stays on.
            .content_protected(core.device_settings().map_or(true, |d| d.capture_exclusion))
            .on_navigation(umay_gui::is_app_url)
            .on_new_window(|_, _| NewWindowResponse::Deny)
            .on_download(|_, _| false)
            .build()?;
        // Without a tray (no StatusNotifier host, say) the app still works;
        // closing the window locks and quits.
        match build_tray(app.handle()) {
            Ok(tray) => {
                let _ = app.state::<Ui>().tray.set(tray);
            }
            Err(e) => note(&format!("no tray icon ({e})")),
        }
        let handle = app.handle().clone();
        // `spawn_lock_watch` reads the agent's status once, synchronously,
        // before it returns: by design, so a lock right after setup is seen as
        // a transition. If the agent hangs, startup is delayed until that
        // request times out.
        let watch = spawn_lock_watch(core, WATCH_EVERY, move || {
            handle.state::<Ui>().set_unlocked(false);
            reload(&handle);
        });
        app.manage(Watcher { _watch: watch });
        Ok(())
    }

    /// Closing the window locks and quits, unless the device setting keeps
    /// the app unlocked in the tray: then (with a tray to bring it back) the
    /// window is only hidden, and the held Recovery Kit is dropped (a hidden
    /// kit screen does not keep the Secret Key held). Quitting from the tray
    /// always locks.
    fn on_close_requested(window: &tauri::Window, api: &tauri::CloseRequestApi) {
        let app = window.app_handle();
        let core = app.state::<Arc<Core>>();
        let keep = core.device_settings().is_ok_and(|d| d.keep_in_tray);
        if keep && app.state::<Ui>().tray.get().is_some() {
            api.prevent_close();
            core.clear_kit_hold();
            let _ = window.hide();
        } else {
            lock_for_exit(app);
        }
    }

    /// Keeps the lock watcher alive as long as the app.
    struct Watcher {
        _watch: WatchHandle,
    }

    /// Tray handles and the language and lock state they show.
    #[derive(Default)]
    struct Ui {
        lang: Mutex<Option<Lang>>,
        unlocked: AtomicBool,
        /// Set by the first exit path (window close, `ExitRequested`, tray
        /// Quit) so one exit sends one `Lock`, not two or three.
        locked_for_exit: AtomicBool,
        tray: OnceLock<Tray>,
    }

    struct Tray {
        show: MenuItem<Wry>,
        lock: MenuItem<Wry>,
        quit: MenuItem<Wry>,
        icon: TrayIcon<Wry>,
    }

    impl Ui {
        fn lang(&self) -> Lang {
            self.lang.lock().unwrap_or_else(PoisonError::into_inner).unwrap_or(Lang::En)
        }

        fn set_lang(&self, lang: Lang) {
            *self.lang.lock().unwrap_or_else(PoisonError::into_inner) = Some(lang);
            self.refresh();
        }

        fn set_unlocked(&self, unlocked: bool) {
            self.unlocked.store(unlocked, Ordering::SeqCst);
            self.refresh();
        }

        fn tooltip(&self) -> String {
            let labels = tray_labels(self.lang());
            if self.unlocked.load(Ordering::SeqCst) { labels.tooltip_unlocked } else { labels.tooltip_locked }
        }

        fn refresh(&self) {
            let Some(t) = self.tray.get() else { return };
            let labels = tray_labels(self.lang());
            let _ = t.show.set_text(labels.show);
            let _ = t.lock.set_text(labels.lock);
            let _ = t.quit.set_text(labels.quit);
            let _ = t.icon.set_tooltip(Some(self.tooltip()));
        }
    }

    fn build_tray(app: &AppHandle) -> tauri::Result<Tray> {
        let labels = tray_labels(Lang::En);
        let show = MenuItem::with_id(app, "show", labels.show, true, None::<&str>)?;
        let lock = MenuItem::with_id(app, "lock", labels.lock, true, None::<&str>)?;
        let quit = MenuItem::with_id(app, "quit", labels.quit, true, None::<&str>)?;
        let menu = Menu::with_items(app, &[&show, &lock, &quit])?;
        let mut builder = TrayIconBuilder::with_id("umay")
            .menu(&menu)
            .tooltip(labels.tooltip_locked)
            .on_menu_event(|app, event| on_tray_menu(app, &event));
        if let Some(icon) = app.default_window_icon() {
            builder = builder.icon(icon.clone());
        }
        let icon = builder.build(app)?;
        Ok(Tray { show, lock, quit, icon })
    }

    fn on_tray_menu(app: &AppHandle, event: &MenuEvent) {
        match event.id().as_ref() {
            "show" => {
                if let Some(w) = app.get_webview_window(MAIN) {
                    let _ = w.unminimize();
                    let _ = w.show();
                    let _ = w.set_focus();
                }
            }
            "lock" => {
                // Off the event loop: the agent may be slow to answer.
                let app = app.clone();
                tauri::async_runtime::spawn_blocking(move || {
                    lock_quietly(&app);
                    reload(&app);
                });
            }
            "quit" => {
                lock_for_exit(app);
                app.exit(0);
            }
            _ => {}
        }
    }

    /// Locks every vault in the agent. Failures (agent gone) do not stop a
    /// close or exit: nothing is left unlocked to protect.
    fn lock_quietly(app: &AppHandle) {
        // `lock_all` also drops the picked path and any held Recovery Kit.
        let _ = app.state::<Arc<Core>>().lock_all();
        app.state::<Ui>().set_unlocked(false);
    }

    /// The exit paths all end up here: close -> `ExitRequested`, and tray Quit
    /// -> `exit(0)` -> `ExitRequested`. Only the first one locks; every path
    /// still locks at least once, so the exit stays fail-safe.
    fn lock_for_exit(app: &AppHandle) {
        // Even when an earlier exit path already locked.
        app.state::<Arc<Core>>().clear_holds();
        if !app.state::<Ui>().locked_for_exit.swap(true, Ordering::SeqCst) {
            lock_quietly(app);
        }
    }

    /// Reloads the web view from Rust, so no vault data survives in its JS
    /// heap.
    fn reload(app: &AppHandle) {
        if let Some(w) = app.get_webview_window(MAIN) {
            let _ = w.reload();
        }
    }

    /// Runs `f` on the blocking pool: Argon2 (in the agent) and socket waits
    /// must not stall the event loop.
    async fn blocking<T: Send + 'static>(
        f: impl FnOnce() -> Result<T, CmdError> + Send + 'static,
    ) -> Result<T, CmdError> {
        tauri::async_runtime::spawn_blocking(f).await.map_err(|_| CmdError::Internal)?
    }

    #[tauri::command]
    async fn app_status(core: State<'_, Arc<Core>>) -> Result<AppStatus, CmdError> {
        let core = Arc::clone(&core);
        blocking(move || core.app_status()).await
    }

    #[tauri::command]
    async fn unlock(
        core: State<'_, Arc<Core>>,
        ui: State<'_, Ui>,
        req: Arg<UnlockReq>,
    ) -> Result<UnlockOutcome, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        let outcome = blocking(move || core.unlock(req)).await?;
        if matches!(outcome, UnlockOutcome::Unlocked { .. }) {
            ui.set_unlocked(true);
        }
        Ok(outcome)
    }

    #[tauri::command]
    async fn lock(core: State<'_, Arc<Core>>, ui: State<'_, Ui>) -> Result<(), CmdError> {
        let core = Arc::clone(&core);
        blocking(move || core.lock_all()).await?;
        ui.set_unlocked(false);
        Ok(())
    }

    #[tauri::command]
    async fn stop_other_agent(core: State<'_, Arc<Core>>) -> Result<(), CmdError> {
        let core = Arc::clone(&core);
        blocking(move || core.stop_other_agent()).await
    }

    // The browse commands talk to the agent over a socket: off the event loop.

    #[tauri::command]
    async fn select_vault(core: State<'_, Arc<Core>>, req: Arg<VaultReq>) -> Result<bool, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.select_vault(req)).await
    }

    #[tauri::command]
    async fn list_items(core: State<'_, Arc<Core>>, req: Arg<ListReq>) -> Result<Vec<SummaryDto>, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.list_items(req)).await
    }

    #[tauri::command]
    async fn search_items(core: State<'_, Arc<Core>>, req: Arg<SearchReq>) -> Result<Vec<SummaryDto>, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.search_items(req)).await
    }

    #[tauri::command]
    async fn item_view(core: State<'_, Arc<Core>>, req: Arg<ItemReq>) -> Result<ItemView, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.item_view(req)).await
    }

    #[tauri::command]
    async fn reveal_field(core: State<'_, Arc<Core>>, req: Arg<FieldReq>) -> Result<Revealed, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.reveal_field(req)).await
    }

    #[tauri::command]
    async fn copy_field(core: State<'_, Arc<Core>>, req: Arg<FieldReq>) -> Result<Copied, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.copy_field(req)).await
    }

    #[tauri::command]
    async fn totp_code(core: State<'_, Arc<Core>>, req: Arg<ItemReq>) -> Result<TotpCodeDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.totp_code(req)).await
    }

    #[tauri::command]
    async fn open_item_url(core: State<'_, Arc<Core>>, req: Arg<UrlReq>) -> Result<(), CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.open_item_url(req)).await
    }

    #[tauri::command]
    async fn create_item(core: State<'_, Arc<Core>>, req: Arg<CreateReq>) -> Result<Created, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.create_item(req)).await
    }

    #[tauri::command]
    async fn update_item(core: State<'_, Arc<Core>>, req: Arg<UpdateReq>) -> Result<Saved, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.update_item(req)).await
    }

    #[tauri::command]
    async fn change_item_state(core: State<'_, Arc<Core>>, req: Arg<StateReq>) -> Result<Saved, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.change_item_state(req)).await
    }

    #[tauri::command]
    async fn generate_password(core: State<'_, Arc<Core>>, req: Arg<GenerateReq>) -> Result<GeneratedDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.generate_password(req)).await
    }

    #[tauri::command]
    async fn password_strength(core: State<'_, Arc<Core>>, req: Arg<StrengthReq>) -> Result<StrengthDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.password_strength(req)).await
    }

    #[tauri::command]
    async fn copy_generated(core: State<'_, Arc<Core>>, req: Arg<CopyGeneratedReq>) -> Result<Copied, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.copy_generated(req)).await
    }

    #[tauri::command]
    async fn keep_alive(core: State<'_, Arc<Core>>, req: Arg<VaultReq>) -> Result<(), CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.keep_alive(req)).await
    }

    // Tools and settings. The breach checks wait on the network and
    // the direct-mode commands run Argon2: off the event loop.

    #[tauri::command]
    async fn audit(core: State<'_, Arc<Core>>, req: Arg<VaultReq>) -> Result<Vec<AuditRowDto>, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.audit(req)).await
    }

    #[tauri::command]
    async fn breach_item(core: State<'_, Arc<Core>>, req: Arg<ItemReq>) -> Result<BreachDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.breach_item(req)).await
    }

    #[tauri::command]
    async fn breach_all(core: State<'_, Arc<Core>>, req: Arg<PasswordReq>) -> Result<BreachChecked, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.breach_all(req)).await
    }

    #[tauri::command]
    async fn change_password(core: State<'_, Arc<Core>>, req: Arg<ChangePasswordReq>) -> Result<Saved, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.change_password(req)).await
    }

    #[tauri::command]
    async fn get_settings(core: State<'_, Arc<Core>>, req: Arg<VaultReq>) -> Result<SettingsDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.get_settings(req)).await
    }

    #[tauri::command]
    async fn set_vault_settings(core: State<'_, Arc<Core>>, req: Arg<VaultSettingsReq>) -> Result<Saved, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.set_vault_settings(req)).await
    }

    #[tauri::command]
    async fn set_device_settings(
        app: AppHandle,
        core: State<'_, Arc<Core>>,
        req: Arg<DeviceSettingsReq>,
    ) -> Result<DeviceSettingsDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        let dto = blocking(move || core.set_device_settings(req)).await?;
        // Applied at once, not only at the next start.
        if let Some(w) = app.get_webview_window(MAIN) {
            let _ = w.set_content_protected(dto.capture_exclusion);
        }
        Ok(dto)
    }

    #[tauri::command]
    async fn set_vault_look(core: State<'_, Arc<Core>>, req: Arg<VaultLookReq>) -> Result<VaultDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.set_vault_look(req)).await
    }

    // Native dialogs block until the user answers: on the blocking pool, so
    // neither the event loop nor the agent connection waits on a person.

    #[tauri::command]
    async fn pick_new_vault_path(core: State<'_, Arc<Core>>, req: Arg<PickReq>) -> Result<Option<PickedDto>, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.pick_new_vault_path(req)).await
    }

    #[tauri::command]
    async fn pick_existing_vault_path(
        core: State<'_, Arc<Core>>,
        req: Arg<PickReq>,
    ) -> Result<Option<PickedDto>, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.pick_existing_vault_path(req)).await
    }

    // Onboarding and vault management. Calibration and Argon2 (here
    // and in the agent), the keyring probe and the agent's socket: off the
    // event loop. A successful create, enroll or add leaves the vault
    // unlocked, so the tray follows.

    #[tauri::command]
    async fn secret_store_status(core: State<'_, Arc<Core>>) -> Result<SecretStoreDto, CmdError> {
        let core = Arc::clone(&core);
        blocking(move || core.secret_store_status()).await
    }

    #[tauri::command]
    async fn create_vault(
        core: State<'_, Arc<Core>>,
        ui: State<'_, Ui>,
        req: Arg<CreateVaultReq>,
    ) -> Result<CreatedDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        let created = blocking(move || core.create_vault(req)).await?;
        ui.set_unlocked(true);
        Ok(created)
    }

    #[tauri::command]
    async fn enroll_device(
        core: State<'_, Arc<Core>>,
        ui: State<'_, Ui>,
        req: Arg<EnrollReq>,
    ) -> Result<OpenedDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        let opened = blocking(move || core.enroll_device(req)).await?;
        ui.set_unlocked(true);
        Ok(opened)
    }

    #[tauri::command]
    async fn add_vault(
        core: State<'_, Arc<Core>>,
        ui: State<'_, Ui>,
        req: Arg<AddVaultReq>,
    ) -> Result<OpenedDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        let opened = blocking(move || core.add_vault(req)).await?;
        ui.set_unlocked(true);
        Ok(opened)
    }

    #[tauri::command]
    async fn forget_vault(core: State<'_, Arc<Core>>, req: Arg<VaultReq>) -> Result<(), CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.forget_vault(req)).await
    }

    #[tauri::command]
    async fn remove_profile(core: State<'_, Arc<Core>>) -> Result<(), CmdError> {
        let core = Arc::clone(&core);
        blocking(move || core.remove_profile()).await
    }

    // The Recovery Kit. Showing it opens the vault directly (an
    // Argon2 derivation) and may unlock it in the agent; saving opens a
    // native dialog: all off the event loop.

    #[tauri::command]
    async fn show_recovery_kit(
        core: State<'_, Arc<Core>>,
        ui: State<'_, Ui>,
        req: Arg<KitPasswordReq>,
    ) -> Result<ShownKitDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        let shown = blocking(move || core.show_recovery_kit(req)).await?;
        if shown.unlocked {
            ui.set_unlocked(true);
        }
        Ok(shown)
    }

    #[tauri::command]
    async fn save_recovery_kit_text(core: State<'_, Arc<Core>>, req: Arg<SaveKitReq>) -> Result<SavedKitDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.save_recovery_kit_text(req)).await
    }

    #[tauri::command]
    async fn confirm_recovery_kit(core: State<'_, Arc<Core>>) -> Result<(), CmdError> {
        let core = Arc::clone(&core);
        blocking(move || core.confirm_recovery_kit()).await
    }

    // Import. The dialog blocks; reading and parsing a file of up
    // to 64 MiB, Argon2 for the master and backup passwords and the write:
    // all off the event loop.

    #[tauri::command]
    async fn pick_import_file(core: State<'_, Arc<Core>>, req: Arg<PickReq>) -> Result<Option<PickedDto>, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.pick_import_file(req)).await
    }

    #[tauri::command]
    async fn preview_import(core: State<'_, Arc<Core>>, req: Arg<PreviewReq>) -> Result<PreviewDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.preview_import(req)).await
    }

    #[tauri::command]
    async fn import_items(core: State<'_, Arc<Core>>, req: Arg<ImportReq>) -> Result<ImportedDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.import_items(req)).await
    }

    // Export. The dialog blocks; Argon2 for the master
    // password, the backup's calibration (about a second) and the write: all
    // off the event loop.

    #[tauri::command]
    async fn pick_export_file(
        core: State<'_, Arc<Core>>,
        req: Arg<PickExportReq>,
    ) -> Result<Option<PickedDto>, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.pick_export_file(req)).await
    }

    #[tauri::command]
    async fn export_backup(core: State<'_, Arc<Core>>, req: Arg<ExportBackupReq>) -> Result<ExportedDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.export_backup(req)).await
    }

    #[tauri::command]
    async fn export_plaintext(
        core: State<'_, Arc<Core>>,
        req: Arg<ExportPlainReq>,
    ) -> Result<PlainExportedDto, CmdError> {
        let req = req.parse("req")?;
        let core = Arc::clone(&core);
        blocking(move || core.export_plaintext(req)).await
    }

    // Browser pairing and browser support. Pairing talks to the agent
    // over a socket and needs no unlocked vault; browser support writes files
    // (and on Windows the registry): all off the event loop.

    #[tauri::command]
    async fn pending_pairing(core: State<'_, Arc<Core>>) -> Result<Option<PendingPairingDto>, CmdError> {
        let core = Arc::clone(&core);
        blocking(move || core.pending_pairing()).await
    }

    // `code` is the argument's key on the wire, next to the usual `core`.
    #[allow(clippy::similar_names)]
    #[tauri::command]
    async fn confirm_pairing(
        core: State<'_, Arc<Core>>,
        token: Arg<String>,
        code: Arg<TypedCode>,
    ) -> Result<PairOutcomeDto, CmdError> {
        let token = token.parse("token")?;
        let code = code.parse("code")?;
        let core = Arc::clone(&core);
        blocking(move || core.confirm_pairing(&token, &code.0)).await
    }

    #[tauri::command]
    async fn reject_pairing(core: State<'_, Arc<Core>>, token: Arg<String>) -> Result<(), CmdError> {
        let token = token.parse("token")?;
        let core = Arc::clone(&core);
        blocking(move || core.reject_pairing(&token)).await
    }

    #[tauri::command]
    async fn paired_browsers(core: State<'_, Arc<Core>>) -> Result<Vec<PairedBrowserDto>, CmdError> {
        let core = Arc::clone(&core);
        blocking(move || core.paired_browsers()).await
    }

    #[tauri::command]
    async fn remove_paired_browser(core: State<'_, Arc<Core>>, id: Arg<String>) -> Result<(), CmdError> {
        let id = id.parse("id")?;
        let core = Arc::clone(&core);
        blocking(move || core.remove_paired_browser(&id)).await
    }

    #[tauri::command]
    async fn browser_support(core: State<'_, Arc<Core>>) -> Result<BrowserSupportDto, CmdError> {
        let core = Arc::clone(&core);
        blocking(move || core.browser_support()).await
    }

    #[tauri::command]
    async fn install_browser_support(core: State<'_, Arc<Core>>) -> Result<BrowserSupportDto, CmdError> {
        let core = Arc::clone(&core);
        blocking(move || core.install_browser_support()).await
    }

    #[tauri::command]
    async fn uninstall_browser_support(core: State<'_, Arc<Core>>) -> Result<BrowserSupportDto, CmdError> {
        let core = Arc::clone(&core);
        blocking(move || core.uninstall_browser_support()).await
    }

    /// The platform's native dialogs through the Rust side of the dialog
    /// plugin. The handle is set once the app is built; until then every
    /// dialog counts as cancelled.
    struct TauriDialogs {
        app: Arc<OnceLock<AppHandle>>,
    }

    impl FileDialogs for TauriDialogs {
        fn save(&self, title: &str, default_dir: Option<&Path>, default_name: &str) -> Option<PathBuf> {
            let app = self.app.get()?;
            let mut dialog = app.dialog().file().set_title(title).set_file_name(default_name);
            if let Some(dir) = default_dir {
                dialog = dialog.set_directory(dir);
            }
            dialog.blocking_save_file()?.into_path().ok()
        }

        fn open(&self, title: &str, umay_filter: bool) -> Option<PathBuf> {
            let app = self.app.get()?;
            let mut dialog = app.dialog().file().set_title(title);
            if umay_filter {
                // The same language the tray follows; English until the UI reports one.
                let lang = app.try_state::<Ui>().map_or(Lang::En, |ui| ui.lang());
                let labels = dialog_labels(lang);
                dialog = dialog.add_filter(labels.vault, &["umay"]).add_filter(labels.all, &["*"]);
            }
            dialog.blocking_pick_file()?.into_path().ok()
        }

        fn documents_dir(&self) -> Option<PathBuf> {
            self.app.get()?.path().document_dir().ok()
        }
    }

    // A synchronous command: it runs on the main thread, where tray menus live.
    #[allow(clippy::needless_pass_by_value)] // Tauri hands command arguments over by value.
    #[tauri::command]
    fn set_ui_language(ui: State<'_, Ui>, lang: Arg<Lang>) -> Result<(), CmdError> {
        ui.set_lang(lang.parse("lang")?);
        Ok(())
    }
}
