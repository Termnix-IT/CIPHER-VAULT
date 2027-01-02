//! CIPHER VAULT on Tauri. It shows the React screen from `apps/web`, and the vault commands run
//! the Rust core in `crates/vault-core`. It replaced the Electron app (removed after v0.9.0; the
//! TypeScript files the comments name are in `apps/electron` at the git tag v0.9.0). The desktop
//! adds what the Electron main process did: the expiring clipboard, locking on screen lock and
//! sleep, one app per vault folder and manual updates.
//!
//! The `e2e` feature exists for automated checks only. It keeps the WebView2 debugging port
//! available, replaces the clipboard with a fake one and reports events on stdout. Never distribute it.

#![cfg_attr(not(feature = "e2e"), windows_subsystem = "windows")]

mod autostart;
mod backup_download;
mod clipboard;
mod data_directory;
mod drop_typing;
mod electron_guard;
// The e2e build has no browser, save dialog or WebView2 policy check, and so not all of their texts.
#[cfg_attr(feature = "e2e", allow(dead_code))]
mod errors;
mod external_url;
mod global_hotkey;
#[cfg_attr(feature = "e2e", allow(dead_code))]
mod i18n;
mod os_events;
mod password_drag;
mod recovery_kit;
mod single_instance;
mod tray;
mod updates;
#[cfg_attr(feature = "e2e", allow(dead_code))]
mod webview_hardening;
mod window_prefs;
mod windows_hello;
// Left out of the e2e build, so that build cannot reach the real clipboard at all.
#[cfg(not(feature = "e2e"))]
mod windows_clipboard;

use cipher_vault_core::{LockReason, Vault};
use clipboard::ExpiringClipboard;
use drop_typing::Refusal;
use errors::DesktopError;
use global_hotkey::{Hotkey, HotkeyListener};
use i18n::{CurrentLanguage, Language, LanguageSetting};
use os_events::{OsEvent, PowerGuard};
use password_drag::{Field, Outcome, PasswordDrag};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};
use tray::{Tray, TrayCommand, TrayState};
use std::time::{Duration, Instant};
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, LogicalSize, Manager, PhysicalPosition, RunEvent, State, Url, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};
use updates::Updates;
use window_prefs::{CompactBounds, WindowPrefs};
use windows_hello::{Availability as HelloAvailability, HelloError, HelloPort};
use zeroize::Zeroize;

type Shared = Arc<Vault>;
type SharedDesktop = Arc<Desktop>;
type WindowSettings = Arc<Mutex<WindowPreferences>>;

/// How often the idle limit and the copy deadline are checked, even when the screen hangs.
const WATCHDOG_INTERVAL: Duration = Duration::from_millis(500);
/// How long quitting waits for a switch to stop, as the Electron app waits before it exits.
const QUIT_WAIT: Duration = Duration::from_millis(1500);
/// How long the exit retries clearing a copy while another app holds the clipboard open.
const CLEAR_WAIT: Duration = Duration::from_millis(1000);
/// How long a window in the tray may stay hidden without an icon to bring it back.
const TRAY_MISSING_WAIT: Duration = Duration::from_secs(10);

/// Tells the screen that the vault's state changed, so it reads the state at once instead of at its
/// next poll. A hidden window polls slowly or not at all, and must not keep an entry after a lock.
const STATE_CHANGED: &str = "window.dispatchEvent(new Event('cipher-vault-state'))";

/// What the Electron main process kept around the services: the clipboard, the OS state and quitting,
/// and now the tray icon, which outlives the window while the app stays in the tray.
struct Desktop {
    vault: Shared,
    clipboard: ExpiringClipboard,
    drag: PasswordDrag,
    hello: Box<dyn HelloPort>,
    hello_busy: AtomicBool,
    language: CurrentLanguage,
    power: PowerGuard,
    quitting: AtomicBool,
    /// The state last shown by the tray icon and announced to the screen.
    reported_unlocked: AtomicBool,
    /// Whether this run has said that the window went to the tray.
    tray_noticed: AtomicBool,
    tray: Mutex<Option<Tray>>,
    app: OnceLock<AppHandle>,
    /// Whether the window is hidden in the tray (or was started there at sign-in).
    hidden: AtomicBool,
    /// Since when the tray has had no icon while the window is hidden.
    tray_missing_since: Mutex<Option<Instant>>,
}

impl Desktop {
    fn new(vault: Shared, prefs: &WindowPrefs) -> Self {
        let drag = PasswordDrag::default();
        drag.set_enabled(prefs.drag_password);
        Self {
            vault,
            clipboard: ExpiringClipboard::new(clipboard_port()),
            drag,
            hello: windows_hello::port(),
            hello_busy: AtomicBool::new(false),
            language: CurrentLanguage::new(prefs.language.language()),
            power: PowerGuard::default(),
            quitting: AtomicBool::new(false),
            reported_unlocked: AtomicBool::new(false),
            tray_noticed: AtomicBool::new(false),
            tray: Mutex::new(None),
            app: OnceLock::new(),
            hidden: AtomicBool::new(false),
            tray_missing_since: Mutex::new(None),
        }
    }

    /// Lock first: the key must be gone even if the clipboard is busy. The report comes before the
    /// lock, so the watchdog's clearing can never be reported ahead of it.
    fn lock_and_clear(&self, reason: LockReason) {
        trace(&format!("vault-locked {}", reason.as_str()));
        self.vault.lock_for(reason);
        self.hello.cancel();
        self.drag.cancel();
        self.clipboard.clear_owned();
        self.report_state();
    }

    fn handle_os_event(&self, event: OsEvent) {
        self.power.observe(event);
        self.lock_and_clear(event.lock_reason());
        // Windows is signing out, shutting down or restarting, or an installer asked the app to
        // close: the tray must not keep the app running, so it quits as "アプリを終了" does.
        if event == OsEvent::EndSession {
            self.request_exit("end-session");
        }
    }

    /// Quits the app completely: Tauri ends the event loop, and the exit steps in `quit` run.
    fn request_exit(&self, source: &str) {
        trace(&format!("quit-requested {source}"));
        // From here on, closing the window quits rather than going to the tray.
        self.quitting.store(true, Ordering::SeqCst);
        self.hello.cancel();
        self.drag.cancel();
        if let Some(app) = self.app.get() {
            app.exit(0);
        }
    }

    /// Follows any lock or unlock, whatever caused it: the tray icon changes and the screen is told.
    /// Only a change is passed on, so the half-second watchdog costs nothing while nothing happens.
    fn report_state(&self) {
        let unlocked = self.vault.is_unlocked();
        if self.reported_unlocked.swap(unlocked, Ordering::SeqCst) == unlocked {
            return;
        }
        self.hello.cancel();
        trace(&format!("tray-state {}", if unlocked { "unlocked" } else { "locked" }));
        self.refresh_tray();
        // A screen that was not told keeps what it shows, so the next watch tells it again.
        let told = self.app.get().and_then(|app| app.get_webview_window("main")).is_some_and(|window| window.eval(STATE_CHANGED).is_ok());
        if !told {
            self.reported_unlocked.store(!unlocked, Ordering::SeqCst);
        }
    }

    fn refresh_tray(&self) {
        if let Ok(tray) = self.tray.lock()
            && let Some(tray) = tray.as_ref()
        {
            tray.refresh_state();
        }
    }

    fn tray_available(&self) -> bool {
        self.tray.lock().is_ok_and(|tray| tray.as_ref().is_some_and(Tray::available))
    }

    /// A window hidden in the tray needs the icon to come back. When the icon has been missing for a
    /// while (the taskbar did not come back, or the tray's thread ended), the window is shown again.
    fn watch_tray(&self) {
        let missing = self.hidden.load(Ordering::SeqCst) && !self.quitting.load(Ordering::SeqCst) && !self.tray_available();
        let Ok(mut since) = self.tray_missing_since.lock() else { return };
        if !missing {
            *since = None;
            return;
        }
        let started = *since.get_or_insert_with(Instant::now);
        if started.elapsed() < TRAY_MISSING_WAIT {
            return;
        }
        *since = None;
        drop(since);
        trace("tray-missing");
        if let Some(app) = self.app.get() {
            let main = app.clone();
            let _ = app.run_on_main_thread(move || {
                if let Some(window) = main.get_webview_window("main") {
                    show_window(&window, &main.state::<SharedDesktop>());
                }
            });
        }
    }

    /// assertAvailable in desktop-main.ts. The core calls it where the Electron handlers did.
    fn assert_available(&self) -> cipher_vault_core::error::Result<()> {
        if self.quitting.load(Ordering::SeqCst) {
            return Err(DesktopError::Quitting.vault_error(503));
        }
        let result = self.power.check(os_events::session_is_locked());
        // A lock found here had no notification, so nothing has locked the vault yet. Only the key
        // is destroyed here: a copy in progress calls this while holding the clipboard lease, so
        // clearing is left to that copy's failure path and to the watchdog.
        if result.is_err() {
            if self.vault.is_unlocked() {
                self.vault.lock_for(LockReason::ScreenLock);
                trace("vault-locked screen-lock");
            }
            self.hello.cancel();
        }
        result.map_err(|error| error.vault_error(423))
    }

    /// The key and the copy expire here even if the page hangs, so expiry never depends on polling.
    /// Any lock, however it happened, clears this app's copy, as onVaultState does in Electron.
    /// This runs on its own thread, so a window in the tray, whose page the WebView slows down or
    /// pauses, still locks on time.
    fn watch(&self) {
        self.vault.expire();
        if self.vault.is_unlocked() {
            self.clipboard.tick();
        } else {
            self.clipboard.clear_owned();
        }
        self.report_state();
        self.watch_tray();
    }

    fn quit(&self) {
        self.quitting.store(true, Ordering::SeqCst);
        self.lock_and_clear(LockReason::WindowClosed);
        // Another app may hold the clipboard open for a moment, and the watchdog will not be there
        // to try again after the exit.
        let deadline = Instant::now() + CLEAR_WAIT;
        while !self.clipboard.clear_owned() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        // The lock cancels a switch at its next check; it then reopens the vault before it returns.
        let deadline = Instant::now() + QUIT_WAIT;
        while self.vault.is_switching() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        // Taken out before it is dropped: dropping waits for the tray thread, which may itself be
        // reporting a lock and need this mutex.
        let tray = self.tray.lock().ok().and_then(|mut tray| tray.take());
        if tray.is_some() {
            drop(tray);
            trace("tray-removed");
        }
        trace("exit-complete");
    }

    fn delete_retired_hello_keys(&self) {
        for key in self.vault.take_retired_quick_keys() {
            self.hello.delete(&key);
        }
    }

    fn hello_visible(&self) -> cipher_vault_core::error::Result<()> {
        if self.hidden.load(Ordering::SeqCst) { Err(HelloError::Unavailable.into()) } else { Ok(()) }
    }

    fn with_hello_prompt<T>(&self, action: impl FnOnce() -> cipher_vault_core::error::Result<T>) -> cipher_vault_core::error::Result<T> {
        if self.hello_busy.swap(true, Ordering::SeqCst) {
            return Err(HelloError::Busy.into());
        }
        struct Release<'a>(&'a AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) { self.0.store(false, Ordering::SeqCst); }
        }
        let _release = Release(&self.hello_busy);
        self.hello_visible()?;
        action()
    }
}

/// Reports events to the automated checks. Prints nothing in a normal build.
pub(crate) fn trace(_event: &str) {
    #[cfg(feature = "e2e")]
    {
        use std::io::Write;
        let mut output = std::io::stdout();
        let _ = writeln!(output, "e2e-event {_event}");
        let _ = output.flush();
    }
}

/// Runs a vault call off the async runtime, since unlocking derives a key for about a second. The
/// screen translates the returned code and parameters.
async fn run(vault: State<'_, Shared>, action: impl FnOnce(&Vault) -> cipher_vault_core::error::Result<Value> + Send + 'static) -> Result<Value, Value> {
    let vault = Arc::clone(&vault);
    tauri::async_runtime::spawn_blocking(move || action(&vault))
        .await
        .map_err(|_| DesktopError::OperationFailed.to_json())?
        .map_err(|error| error.to_json())
}

// The arguments follow the Electron preload. They stay JSON values that the core checks itself, so
// a missing or malformed argument gets the same answer as in the Electron app.
#[tauri::command]
async fn vault_status(vault: State<'_, Shared>) -> Result<Value, Value> {
    run(vault, |vault| vault.status()).await
}

#[tauri::command]
async fn vault_activity(vault: State<'_, Shared>, session_id: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.record_activity(session_id.as_ref())).await
}

#[tauri::command]
async fn vault_setup(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    let payload = RecoveryPayload(payload);
    run(vault, move |vault| {
        let result = vault.setup(session_id.as_ref(), payload.as_ref());
        desktop.delete_retired_hello_keys();
        result
    }).await
}

#[tauri::command]
async fn vault_unlock(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    let payload = RecoveryPayload(payload);
    run(vault, move |vault| {
        let status = vault.unlock(session_id.as_ref(), payload.as_ref())?;
        desktop.hello.cancel();
        desktop.report_state();
        Ok(status)
    }).await
}

struct RecoveryPayload(Option<Value>);

impl Drop for RecoveryPayload {
    fn drop(&mut self) {
        if let Some(value) = &mut self.0 {
            cipher_vault_core::input::wipe_texts(value);
        }
    }
}

impl RecoveryPayload {
    fn as_ref(&self) -> Option<&Value> {
        self.0.as_ref()
    }
}

#[tauri::command]
async fn hello_status(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    run(vault, move |_| Ok(desktop.hello.availability().status())).await
}

#[tauri::command]
async fn hello_enable(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, window: WebviewWindow, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    let payload = RecoveryPayload(payload);
    run(vault, move |vault| {
        let result = desktop.with_hello_prompt(|| {
            if desktop.hello.availability() != HelloAvailability::Available {
                return Err(HelloError::Unavailable.into());
            }
            let enrollment = vault.prepare_quick_unlock(session_id.as_ref(), payload.as_ref())?;
            drop(payload);
            let hwnd = window.hwnd().map_err(|_| HelloError::Unavailable)?.0 as isize;
            let name = enrollment.key_name().to_owned();
            desktop.hello_visible()?;
            let signature = desktop.hello.create_and_sign(hwnd, &name, enrollment.challenge())?;
            let result = desktop.hello_visible().and_then(|_| vault.confirm_quick_unlock(enrollment, signature));
            if result.is_err() {
                desktop.hello.delete(&name);
            }
            result
        });
        desktop.delete_retired_hello_keys();
        result
    }).await
}

#[tauri::command]
async fn hello_unlock(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, window: WebviewWindow, session_id: Option<Value>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    run(vault, move |vault| desktop.with_hello_prompt(|| {
        let intent = vault.begin_quick_unlock(session_id.as_ref())?;
        let hwnd = window.hwnd().map_err(|_| HelloError::Unavailable)?.0 as isize;
        desktop.hello_visible()?;
        let signed = desktop.hello.sign(hwnd, intent.key_name(), intent.challenge());
        desktop.hello_visible()?;
        let signature = match signed {
            Err(HelloError::KeyMissing) => {
                vault.quick_unlock_key_lost(&intent)?;
                return Err(HelloError::KeyMissing.into());
            }
            result => result?,
        };
        let result = vault.finish_quick_unlock(intent, signature);
        desktop.report_state();
        result
    })).await
}

#[tauri::command]
async fn hello_set_max_age(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    let payload = RecoveryPayload(payload);
    run(vault, move |vault| desktop.with_hello_prompt(|| vault.set_quick_unlock_max_age(session_id.as_ref(), payload.as_ref()))).await
}

#[tauri::command]
async fn hello_disable(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    let payload = RecoveryPayload(payload);
    run(vault, move |vault| {
        let result = desktop.with_hello_prompt(|| vault.disable_quick_unlock(session_id.as_ref(), payload.as_ref()));
        desktop.delete_retired_hello_keys();
        result
    }).await
}

#[tauri::command]
async fn recovery_key_prepare(vault: State<'_, Shared>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let payload = RecoveryPayload(payload);
    run(vault, move |vault| vault.prepare_recovery_key(session_id.as_ref(), payload.as_ref())).await
}

#[tauri::command]
async fn recovery_key_confirm(vault: State<'_, Shared>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let payload = RecoveryPayload(payload);
    run(vault, move |vault| vault.confirm_recovery_key(session_id.as_ref(), payload.as_ref())).await
}

#[tauri::command]
async fn recovery_key_cancel(vault: State<'_, Shared>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.cancel_recovery_key(session_id.as_ref(), payload.as_ref())).await
}

#[tauri::command]
async fn recovery_key_save(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, window: WebviewWindow, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    run(vault, move |vault| {
        vault.save_recovery_key(session_id.as_ref(), payload.as_ref(), |kit, current| {
            recovery_kit::save(&window, vault.data_directory(), desktop.language.get().texts(), kit, current)
        })
    }).await
}

#[tauri::command]
async fn recovery_key_disable(vault: State<'_, Shared>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let payload = RecoveryPayload(payload);
    run(vault, move |vault| vault.disable_recovery_key(session_id.as_ref(), payload.as_ref())).await
}

#[tauri::command]
async fn vault_recover(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    let payload = RecoveryPayload(payload);
    run(vault, move |vault| {
        let result = vault.recover(session_id.as_ref(), payload.as_ref());
        desktop.delete_retired_hello_keys();
        result
    }).await
}

#[tauri::command]
async fn vault_lock(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, session_id: Option<Value>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    run(vault, move |vault| {
        trace("vault-locked manual");
        let status = vault.lock(session_id.as_ref())?;
        desktop.hello.cancel();
        desktop.drag.cancel();
        desktop.clipboard.clear_owned();
        desktop.report_state();
        Ok(status)
    })
    .await
}

/// clipboard:writeText. The text is wiped from this copy of the request once it is written.
#[tauri::command]
async fn clipboard_write(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, session_id: Option<Value>, mut value: Option<Value>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    run(vault, move |vault| {
        let result = vault.copy_text(session_id.as_ref(), value.as_ref(), |text, current| {
            desktop.clipboard.copy(text, current).map_err(|mut error| {
                // Clipboard callback failures have always reached the IPC boundary as 500.
                error.status = 500;
                error
            })
        });
        if let Some(Value::String(text)) = &mut value {
            text.zeroize();
        }
        result
    })
    .await
}

/// Migration, rekey, reset to an empty v2 vault, and recovery of a switch that stopped.
#[tauri::command]
async fn vault_maintenance(vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let desktop = Arc::clone(&desktop);
    let payload = RecoveryPayload(payload);
    run(vault, move |vault| {
        desktop.hello.cancel();
        let result = vault.run_maintenance(session_id.as_ref(), payload.as_ref());
        desktop.delete_retired_hello_keys();
        result
    }).await
}

#[tauri::command]
async fn entries_list(vault: State<'_, Shared>, session_id: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.list_entries(session_id.as_ref())).await
}

#[tauri::command]
async fn entries_get(vault: State<'_, Shared>, session_id: Option<Value>, id: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.get_entry(session_id.as_ref(), id.as_ref())).await
}

#[tauri::command]
async fn entries_create(vault: State<'_, Shared>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.create_entry(session_id.as_ref(), payload.as_ref())).await
}

#[tauri::command]
async fn entries_update(vault: State<'_, Shared>, session_id: Option<Value>, id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.update_entry(session_id.as_ref(), id.as_ref(), payload.as_ref())).await
}

#[tauri::command]
async fn entries_delete(vault: State<'_, Shared>, session_id: Option<Value>, id: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.delete_entry(session_id.as_ref(), id.as_ref())).await
}

#[tauri::command]
async fn entries_set_group(vault: State<'_, Shared>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.set_entries_group(session_id.as_ref(), payload.as_ref())).await
}

#[tauri::command]
async fn entry_icon_set(vault: State<'_, Shared>, session_id: Option<Value>, id: Option<Value>, icon: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.set_entry_icon(session_id.as_ref(), id.as_ref(), icon.as_ref())).await
}

/// The auto-lock time the user chose. The core keeps it beside the vault and applies it at once.
#[tauri::command]
async fn settings_auto_lock_set(vault: State<'_, Shared>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.set_auto_lock(session_id.as_ref(), payload.as_ref())).await
}

struct WindowPreferences {
    directory: PathBuf,
    prefs: WindowPrefs,
    listener: Option<HotkeyListener>,
    registration_error: Option<DesktopError>,
    autostart: autostart::Autostart,
}

impl WindowPreferences {
    fn start(directory: PathBuf, prefs: WindowPrefs, app: &AppHandle, autostart: autostart::Autostart) -> Self {
        let app = app.clone();
        let listener = HotkeyListener::start(Box::new(move || queue_summon(&app))).ok();
        let registration_error = match (&listener, prefs.global_shortcut) {
            (Some(listener), Some(hotkey)) => listener.set(Some(hotkey)).err(),
            (None, _) => Some(DesktopError::ShortcutRegistrationFailed),
            _ => None,
        };
        Self { directory, prefs, listener, registration_error, autostart }
    }

    fn desktop_status(&self) -> Value {
        json!({ "closeToTray": self.prefs.close_to_tray, "trayNotice": self.prefs.tray_notice, "dragPassword": self.prefs.drag_password, "autostart": self.autostart.status() })
    }

    /// Sign-in start is changed first, since the registry may refuse; a settings file that cannot be
    /// saved then puts the entry back as it was.
    fn set_desktop(&mut self, close_to_tray: bool, tray_notice: bool, start_at_sign_in: bool) -> Result<Value, DesktopError> {
        // The entry as it was, so a failure puts back even an entry left by another copy of the app.
        let before = self.autostart.snapshot();
        self.autostart.set(start_at_sign_in)?;
        let previous = (self.prefs.close_to_tray, self.prefs.tray_notice);
        (self.prefs.close_to_tray, self.prefs.tray_notice) = (close_to_tray, tray_notice);
        if let Err(error) = self.prefs.save(&self.directory) {
            (self.prefs.close_to_tray, self.prefs.tray_notice) = previous;
            let _ = self.autostart.restore(before);
            return Err(error);
        }
        Ok(self.desktop_status())
    }

    fn set_password_drag(&mut self, enabled: bool) -> Result<Value, DesktopError> {
        let previous = std::mem::replace(&mut self.prefs.drag_password, enabled);
        if let Err(error) = self.prefs.save(&self.directory) {
            self.prefs.drag_password = previous;
            return Err(error);
        }
        Ok(self.desktop_status())
    }

    fn set_language(&mut self, language: LanguageSetting) -> Result<Value, DesktopError> {
        let previous = std::mem::replace(&mut self.prefs.language, language);
        if let Err(error) = self.prefs.save(&self.directory) {
            self.prefs.language = previous;
            return Err(error);
        }
        Ok(language.status())
    }

    fn shortcut_status(&self) -> Value {
        let shortcut = self.prefs.global_shortcut;
        let registered = self.listener.as_ref().zip(shortcut).is_some_and(|(listener, hotkey)| listener.registered(hotkey));
        let error = self.registration_error.or_else(|| (shortcut.is_some() && !registered).then_some(DesktopError::ShortcutRegistrationFailed));
        json!({
            "shortcut": shortcut.map(|hotkey| hotkey.to_string()),
            "summonCompact": self.prefs.summon_compact,
            "registered": registered,
            "error": error.map(DesktopError::code),
        })
    }

    fn set_shortcut(&mut self, shortcut: Option<Hotkey>, summon_compact: bool) -> Result<Value, DesktopError> {
        if let Some(listener) = &self.listener {
            listener.set(shortcut)?;
            self.registration_error = None;
        } else if shortcut.is_some() {
            return Err(DesktopError::ShortcutRegistrationFailed);
        }
        let previous = (self.prefs.global_shortcut, self.prefs.summon_compact);
        self.prefs.global_shortcut = shortcut;
        self.prefs.summon_compact = summon_compact;
        if let Err(error) = self.prefs.save(&self.directory) {
            // Not saved, so the key that was in use comes back; the status then reads what is registered.
            (self.prefs.global_shortcut, self.prefs.summon_compact) = previous;
            if let Some(Err(restore)) = self.listener.as_ref().map(|listener| listener.set(previous.0)) {
                self.registration_error = Some(restore);
            }
            return Err(error);
        }
        Ok(self.shortcut_status())
    }
}

#[tauri::command]
fn settings_global_shortcut_get(settings: State<'_, WindowSettings>) -> Result<Value, Value> {
    let settings = settings.lock().map_err(|_| DesktopError::ShortcutRegistrationFailed.to_json())?;
    Ok(settings.shortcut_status())
}

#[tauri::command]
async fn settings_global_shortcut_set(
    vault: State<'_, Shared>, settings: State<'_, WindowSettings>, session_id: Option<Value>, payload: Option<Value>,
) -> Result<Value, Value> {
    let settings = Arc::clone(&settings);
    run(vault, move |vault| {
        let mut settings = settings.lock().map_err(|_| DesktopError::SettingsSaveFailed.vault_error(500))?;
        vault.require_session(session_id.as_ref())?;
        let payload = payload.as_ref().ok_or_else(|| DesktopError::ShortcutSettingsInvalid.vault_error(400))?;
        let shortcut = match payload.get("shortcut") {
            Some(Value::Null) => None,
            Some(Value::String(text)) => Some(Hotkey::parse(text).map_err(|error| error.vault_error(400))?),
            _ => return Err(DesktopError::ShortcutInvalid.vault_error(400)),
        };
        let summon_compact = payload.get("summonCompact").and_then(Value::as_bool)
            .ok_or_else(|| DesktopError::ShortcutSettingsInvalid.vault_error(400))?;
        settings.set_shortcut(shortcut, summon_compact).map_err(|error| error.vault_error(500))
    }).await
}

/// The tray and sign-in settings. Reading needs no session: they hold nothing from the vault.
#[tauri::command]
fn settings_desktop_get(settings: State<'_, WindowSettings>) -> Result<Value, Value> {
    let settings = settings.lock().map_err(|_| DesktopError::SettingsSaveFailed.to_json())?;
    Ok(settings.desktop_status())
}

/// Changing them needs the open vault's session, as the other settings do.
#[tauri::command]
async fn settings_desktop_set(
    vault: State<'_, Shared>, settings: State<'_, WindowSettings>, session_id: Option<Value>, payload: Option<Value>,
) -> Result<Value, Value> {
    let settings = Arc::clone(&settings);
    run(vault, move |vault| {
        let mut settings = settings.lock().map_err(|_| DesktopError::SettingsSaveFailed.vault_error(500))?;
        vault.require_session(session_id.as_ref())?;
        let flag = |name| payload.as_ref().and_then(|payload| payload.get(name)).and_then(Value::as_bool);
        let (Some(close_to_tray), Some(tray_notice), Some(autostart)) = (flag("closeToTray"), flag("trayNotice"), flag("autostart")) else {
            return Err(DesktopError::DesktopSettingsInvalid.vault_error(400));
        };
        settings.set_desktop(close_to_tray, tray_notice, autostart).map_err(|error| error.vault_error(500))
    }).await
}

/// Whether a login's password can be dragged. Only the open vault's session may change it, and
/// turning it off ends a drag in progress.
#[tauri::command]
async fn settings_password_drag_set(
    vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, settings: State<'_, WindowSettings>, session_id: Option<Value>, enabled: Option<Value>,
) -> Result<Value, Value> {
    let (desktop, settings) = (Arc::clone(&desktop), Arc::clone(&settings));
    run(vault, move |vault| {
        let mut settings = settings.lock().map_err(|_| DesktopError::SettingsSaveFailed.vault_error(500))?;
        vault.require_session(session_id.as_ref())?;
        let enabled = enabled.as_ref().and_then(Value::as_bool).ok_or_else(|| DesktopError::DesktopSettingsInvalid.vault_error(400))?;
        let status = settings.set_password_drag(enabled).map_err(|error| error.vault_error(500))?;
        desktop.drag.set_enabled(enabled);
        trace(&format!("password-drag-enabled {enabled}"));
        Ok(status)
    }).await
}

/// The display language. Reading and changing it need no session: the lock screen is translated too,
/// and the choice holds nothing from the vault.
#[tauri::command]
fn language_get(settings: State<'_, WindowSettings>) -> Result<Value, Value> {
    let settings = settings.lock().map_err(|_| DesktopError::SettingsSaveFailed.to_json())?;
    Ok(settings.prefs.language.status())
}

#[tauri::command]
async fn language_set(
    vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, settings: State<'_, WindowSettings>, setting: Option<Value>,
) -> Result<Value, Value> {
    let (desktop, settings) = (Arc::clone(&desktop), Arc::clone(&settings));
    run(vault, move |_| {
        let mut settings = settings.lock().map_err(|_| DesktopError::SettingsSaveFailed.vault_error(500))?;
        let setting = setting.as_ref().and_then(Value::as_str).and_then(LanguageSetting::parse).ok_or_else(|| DesktopError::LanguageInvalid.vault_error(400))?;
        let status = settings.set_language(setting).map_err(|error| error.vault_error(500))?;
        desktop.language.set(setting.language());
        desktop.refresh_tray();
        trace(&format!("language {}", setting.language().code()));
        Ok(status)
    }).await
}

/// "アプリを終了": quits completely, unlike the close button with the tray on. Like the close button,
/// it needs no session, as it only takes things away.
#[tauri::command]
fn app_quit(desktop: State<'_, SharedDesktop>) {
    desktop.request_exit("screen");
}

#[tauri::command]
async fn entry_favorite_set(vault: State<'_, Shared>, session_id: Option<Value>, id: Option<Value>, favorite: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.set_entry_favorite(session_id.as_ref(), id.as_ref(), favorite.as_ref())).await
}

/// Records that the user copied from or opened an entry, for the list of recently used entries.
#[tauri::command]
async fn entry_use_record(vault: State<'_, Shared>, session_id: Option<Value>, id: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.record_entry_use(session_id.as_ref(), id.as_ref())).await
}

/// Opens the URL stored in an entry. The screen names only the entry, so it cannot have any other
/// address opened, and only web addresses are handed to the browser (external_url.rs).
#[tauri::command]
async fn entry_url_open(vault: State<'_, Shared>, session_id: Option<Value>, id: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| {
        vault.open_entry_url(session_id.as_ref(), id.as_ref(), |text, current| {
            let url = external_url::launchable(text).ok_or_else(|| DesktopError::UrlRefused.vault_error(400))?;
            current()?;
            external_url::open(&url).map_err(|error| error.vault_error(500))
        })
    })
    .await
}

/// Drags a login's password. It is refused until the user allows it in the settings.
#[tauri::command]
async fn entry_password_drag(
    window: WebviewWindow, vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, session_id: Option<Value>, id: Option<Value>,
) -> Result<Value, Value> {
    drag_entry(Field::Password, window, vault, desktop, session_id, id).await
}

/// Drags a login's ID. It needs no setting, as it is no secret.
#[tauri::command]
async fn entry_login_id_drag(
    window: WebviewWindow, vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, session_id: Option<Value>, id: Option<Value>,
) -> Result<Value, Value> {
    drag_entry(Field::LoginId, window, vault, desktop, session_id, id).await
}

/// Drags a value as `password_drag.rs` describes, and types it where no drop is taken, as
/// `drop_typing.rs` does. Returns once it is over, with whether the text went to another window.
async fn drag_entry(
    field: Field, window: WebviewWindow, vault: State<'_, Shared>, desktop: State<'_, SharedDesktop>, session_id: Option<Value>, id: Option<Value>,
) -> Result<Value, Value> {
    let event = match field {
        Field::LoginId => "login-id-drag",
        Field::Password => "password-drag",
    };
    let desktop = Arc::clone(&desktop);
    let handle = window.hwnd().map_err(|_| DesktopError::DragFailed.to_json())?.0 as isize;
    run(vault, move |vault| {
        desktop.drag.require_enabled(field).map_err(|error| error.vault_error(403))?;
        let ticket = desktop.drag.ticket();
        // Asked after the ticket: hiding the window from here on cancels it.
        if desktop.hidden.load(Ordering::SeqCst) {
            return Err(DesktopError::DragFailed.vault_error(409));
        }
        let value = match field {
            Field::LoginId => vault.login_id(session_id.as_ref(), id.as_ref())?,
            Field::Password => vault.login_password(session_id.as_ref(), id.as_ref())?,
        };
        let current = Arc::clone(&desktop.vault);
        let session = Box::new(move |action: &mut dyn FnMut()| {
            current.require_session(session_id.as_ref()).is_ok() && current.while_unlocked(session_id.as_ref(), action).is_ok()
        });
        let dragged = desktop.drag.begin(field, ticket, &value, session).map_err(|error| error.vault_error(409))?;
        drop(value);
        trace(&format!("{event}-started"));
        let (done, result) = std::sync::mpsc::channel();
        let text = Arc::clone(&dragged);
        // The label names the field; it never shows the value.
        let texts = desktop.language.get().texts();
        let label = match field {
            Field::LoginId => texts.login_id.to_string(),
            Field::Password => format!("{}  ••••••", texts.password),
        };
        let started = window.run_on_main_thread(move || {
            let _ = done.send(password_drag::run(windows::Win32::Foundation::HWND(handle as _), &text, &label));
        });
        let outcome = started.ok().and_then(|()| result.recv().ok());
        let typed = match outcome {
            Some(Ok(Outcome::Refused(spot))) => Some(drop_typing::enter(windows::Win32::Foundation::HWND(handle as _), spot, &dragged)),
            _ => None,
        };
        desktop.drag.finish(&dragged);
        let failed = |error: DesktopError| {
            trace(&format!("{event}-failed {}", error.code()));
            Err(error.vault_error(409))
        };
        let taken = match (outcome, typed) {
            (_, Some(Ok(()))) => true,
            (_, Some(Err(Refusal::Ended))) | (Some(Ok(Outcome::Cancelled)), _) => false,
            (_, Some(Err(Refusal::NoField))) => return failed(DesktopError::DragNoField),
            (_, Some(Err(Refusal::Elevated))) => return failed(DesktopError::DragElevated),
            (_, Some(Err(Refusal::Untypable))) => return failed(DesktopError::DragUntypable),
            (Some(Ok(Outcome::Taken)), _) => true,
            _ => return failed(DesktopError::DragFailed),
        };
        trace(&format!("{event}-ended {taken}"));
        Ok(json!(taken))
    })
    .await
}

#[tauri::command]
async fn password_generate(vault: State<'_, Shared>, session_id: Option<Value>, options: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.generate_password(session_id.as_ref(), options.as_ref())).await
}

#[tauri::command]
async fn backup_export(vault: State<'_, Shared>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    let payload = RecoveryPayload(payload);
    run(vault, move |vault| vault.export_backup(session_id.as_ref(), payload.as_ref())).await
}

#[tauri::command]
async fn backup_restore(vault: State<'_, Shared>, session_id: Option<Value>, payload: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.restore_backup(session_id.as_ref(), payload.as_ref())).await
}

#[tauri::command]
async fn vault_audit(vault: State<'_, Shared>, session_id: Option<Value>) -> Result<Value, Value> {
    run(vault, move |vault| vault.audit_vault(session_id.as_ref())).await
}

#[tauri::command]
fn update_state(updates: State<'_, Updates>) -> Value {
    updates.state()
}

#[tauri::command]
async fn update_check(app: AppHandle, updates: State<'_, Updates>, desktop: State<'_, SharedDesktop>) -> Result<(), Value> {
    updates.check(&app, Arc::clone(&desktop)).await;
    Ok(())
}

#[tauri::command]
async fn update_download(updates: State<'_, Updates>) -> Result<(), Value> {
    updates.download().await;
    Ok(())
}

#[tauri::command]
async fn update_install(updates: State<'_, Updates>, desktop: State<'_, SharedDesktop>, has_unsaved_changes: Option<Value>) -> Result<Option<bool>, Value> {
    let desktop = Arc::clone(&desktop);
    updates.install(&desktop, has_unsaved_changes).await.map_err(DesktopError::to_json)
}

#[tauri::command]
fn update_open_releases() -> Result<(), Value> {
    updates::open_release_page().map_err(DesktopError::to_json)
}

/// The compact layout's size in logical pixels: one column for finding an entry and copying from it.
/// The reasons are in docs/設計.md (コンパクト表示).
const COMPACT_WIDTH: f64 = 400.0;
const COMPACT_HEIGHT: (f64, f64) = (480.0, 720.0);
const COMPACT_MIN: (f64, f64) = (360.0, 400.0);
const COMPACT_MAX: (f64, f64) = (520.0, 4000.0);

/// The size the window had before the compact layout, to return to it. None while not compact.
#[derive(Default)]
struct WindowLayout {
    normal: Mutex<Option<NormalWindow>>,
}

#[derive(Clone, Copy)]
struct NormalWindow {
    width: f64,
    height: f64,
    maximized: bool,
}

/// The first compact size keeps the normal height within the original range.
fn compact_size(height: Option<f64>) -> (f64, f64) {
    (COMPACT_WIDTH, height.unwrap_or(640.0).clamp(COMPACT_HEIGHT.0, COMPACT_HEIGHT.1))
}

#[derive(Clone, Copy)]
struct WorkArea {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    scale: f64,
}

impl From<tauri::Monitor> for WorkArea {
    fn from(monitor: tauri::Monitor) -> Self {
        let area = monitor.work_area();
        Self { x: area.position.x, y: area.position.y, width: area.size.width, height: area.size.height, scale: monitor.scale_factor() }
    }
}

impl WorkArea {
    fn contains_center(self, bounds: CompactBounds, frame: (f64, f64)) -> bool {
        let x = f64::from(bounds.x) + (bounds.width + frame.0) * self.scale / 2.0 - f64::from(self.x);
        let y = f64::from(bounds.y) + (bounds.height + frame.1) * self.scale / 2.0 - f64::from(self.y);
        (0.0..f64::from(self.width)).contains(&x) && (0.0..f64::from(self.height)).contains(&y)
    }

    fn move_inside(self, mut bounds: CompactBounds, frame: (f64, f64)) -> CompactBounds {
        let dx = (f64::from(self.width) - ((bounds.width + frame.0) * self.scale).round()).max(0.0);
        let dy = (f64::from(self.height) - ((bounds.height + frame.1) * self.scale).round()).max(0.0);
        bounds.x = f64::from(bounds.x).clamp(f64::from(self.x), f64::from(self.x) + dx) as i32;
        bounds.y = f64::from(bounds.y).clamp(f64::from(self.y), f64::from(self.y) + dy) as i32;
        bounds
    }
}

/// A saved window returns to a connected monitor even after a DPI or work area change.
fn compact_placement(
    saved: Option<CompactBounds>, fallback: CompactBounds, frame: (f64, f64), monitors: &[WorkArea], current: Option<WorkArea>,
) -> CompactBounds {
    if let Some(mut bounds) = saved
        && let Some(area) = monitors.iter().find(|area| area.contains_center(bounds, frame))
    {
        let max_width = (f64::from(area.width) / area.scale - frame.0).clamp(COMPACT_MIN.0, COMPACT_MAX.0);
        let max_height = (f64::from(area.height) / area.scale - frame.1).clamp(COMPACT_MIN.1, COMPACT_MAX.1);
        bounds.width = bounds.width.clamp(COMPACT_MIN.0, max_width);
        bounds.height = bounds.height.clamp(COMPACT_MIN.1, max_height);
        return area.move_inside(bounds, frame);
    }
    current.map_or(fallback, |area| area.move_inside(fallback, frame))
}

fn current_compact_bounds(window: &WebviewWindow) -> Option<CompactBounds> {
    let position = window.outer_position().ok()?;
    let size = window.inner_size().ok()?.to_logical::<f64>(window.scale_factor().ok()?);
    (size.width > 0.0 && size.height > 0.0).then_some(CompactBounds {
        x: position.x, y: position.y, width: size.width, height: size.height,
    })
}

fn save_compact_bounds(settings: &WindowSettings, bounds: Option<CompactBounds>) {
    if let Some(bounds) = bounds
        && let Ok(mut settings) = settings.lock()
    {
        settings.prefs.compact_bounds = Some(bounds);
        let _ = settings.prefs.save(&settings.directory);
    }
}

/// Switches the window between the normal and the compact layout. The screen can choose only
/// between the two, never a size or a place of its own.
#[tauri::command]
fn window_set_compact(
    window: WebviewWindow, layout: State<'_, WindowLayout>, settings: State<'_, WindowSettings>, compact: Option<Value>,
) -> Result<(), Value> {
    let compact = compact.as_ref().and_then(Value::as_bool).ok_or_else(|| DesktopError::WindowDisplayInvalid.to_json())?;
    let failed = |_| DesktopError::WindowResizeFailed.to_json();
    let mut normal = layout.normal.lock().map_err(|_| DesktopError::WindowResizeFailed.to_json())?;
    if compact {
        if normal.is_none() {
            let maximized = window.is_maximized().map_err(failed)?;
            let size = window.inner_size().map_err(failed)?.to_logical::<f64>(window.scale_factor().map_err(failed)?);
            // A maximized window has no size of its own to come back to, so it returns maximized.
            let (width, height) = if maximized { WINDOW_DEFAULT } else { (size.width, size.height) };
            let previous = NormalWindow { width, height, maximized };
            if maximized {
                window.unmaximize().map_err(failed)?;
            }
            let position = window.outer_position().map_err(failed)?;
            let (width, height) = compact_size((!maximized).then_some(size.height));
            let fallback = CompactBounds { x: position.x, y: position.y, width, height };
            let frame = window.outer_size().ok().zip(window.inner_size().ok()).zip(window.scale_factor().ok()).map_or((0.0, 0.0), |((outer, inner), scale)| {
                let extra_width = outer.width.saturating_sub(inner.width);
                let extra_height = outer.height.saturating_sub(inner.height);
                (f64::from(extra_width) / scale, f64::from(extra_height) / scale)
            });
            let saved = settings.lock().ok().and_then(|settings| settings.prefs.compact_bounds);
            let monitors = window.available_monitors().unwrap_or_default().into_iter().map(WorkArea::from).collect::<Vec<_>>();
            let current = window.current_monitor().ok().flatten().map(WorkArea::from);
            let bounds = compact_placement(saved, fallback, frame, &monitors, current);
            window.set_min_size(Some(LogicalSize::new(COMPACT_MIN.0, COMPACT_MIN.1))).map_err(failed)?;
            window.set_max_size(Some(LogicalSize::new(COMPACT_MAX.0, COMPACT_MAX.1))).map_err(failed)?;
            if (bounds.x, bounds.y) != (position.x, position.y) {
                window.set_position(PhysicalPosition::new(bounds.x, bounds.y)).map_err(failed)?;
            }
            window.set_size(LogicalSize::new(bounds.width, bounds.height)).map_err(failed)?;
            // A maximized narrow column would lose its point, so the compact window cannot be maximized.
            window.set_maximizable(false).map_err(failed)?;
            // Kept only once the window is compact, so a failed change can be asked for again.
            *normal = Some(previous);
        }
    } else if let Some(previous) = *normal {
        let bounds = current_compact_bounds(&window);
        window.set_max_size(None::<LogicalSize<f64>>).map_err(failed)?;
        window.set_maximizable(true).map_err(failed)?;
        if window.is_maximized().map_err(failed)? {
            window.unmaximize().map_err(failed)?;
        }
        // The size first, so the larger minimum never resizes the window on its own.
        window.set_size(LogicalSize::new(previous.width.max(WINDOW_MIN.0), previous.height.max(WINDOW_MIN.1))).map_err(failed)?;
        window.set_min_size(Some(LogicalSize::new(WINDOW_MIN.0, WINDOW_MIN.1))).map_err(failed)?;
        if previous.maximized {
            window.maximize().map_err(failed)?;
        }
        // Forgotten only once the window is back, so a failed change can be asked for again.
        *normal = None;
        save_compact_bounds(&settings, bounds);
    }
    Ok(())
}

/// Run in the page before the window goes to the tray: its content stops being drawn at once, so
/// whatever it showed can never be the first thing drawn when the window comes back (styles.css).
/// The event lets the page drop a return from the tray that it has not finished drawing (App.tsx).
const CONCEAL: &str = "document.documentElement.setAttribute('data-concealed', ''); window.dispatchEvent(new Event('cipher-vault-concealed'))";
/// Run after the window comes back. The page reads the vault's state, and only then draws again.
const SHOWN: &str = "window.dispatchEvent(new Event('cipher-vault-shown'))";
const OPEN_SETTINGS: &str = "window.dispatchEvent(new Event('cipher-vault-open-settings'))";

/// WebView2 keeps drawing a hidden window unless told otherwise. Not drawing saves the CPU while the
/// app waits in the tray and makes the page report itself hidden, so its own polling pauses.
fn set_webview_visible(window: &WebviewWindow, visible: bool) {
    let _ = window.with_webview(move |webview| {
        let _ = unsafe { webview.controller().SetIsVisible(visible) };
    });
}

/// The close button, Alt+F4 and the taskbar's "close window" with the tray on. The vault stays as
/// it is: hiding is not a lock, and the idle limit and the OS events keep working (`Desktop::watch`).
fn hide_to_tray(window: &WebviewWindow, desktop: &Desktop, notice: bool) {
    // First of all: no drag starts or goes on from here.
    desktop.hidden.store(true, Ordering::SeqCst);
    desktop.drag.cancel();
    desktop.hello.cancel();
    let _ = window.eval(CONCEAL);
    let _ = window.hide();
    set_webview_visible(window, false);
    trace("window-hidden");
    if notice
        && !desktop.tray_noticed.swap(true, Ordering::SeqCst)
        && let Ok(tray) = desktop.tray.lock()
        && let Some(tray) = tray.as_ref()
    {
        tray.show_notice();
        trace("tray-notice");
    }
}

/// Brings the window back from the tray, the taskbar or behind other windows. Showing it is not
/// activity: the idle limit counts on, and an overdue one locks before anything is drawn.
fn show_window(window: &WebviewWindow, desktop: &Desktop) {
    desktop.vault.expire();
    desktop.report_state();
    let hidden = !matches!(window.is_visible(), Ok(true));
    if hidden {
        // Concealed already when it went to the tray; asked again before the WebView draws anything.
        let _ = window.eval(CONCEAL);
        set_webview_visible(window, true);
        let _ = window.show();
    }
    let _ = window.unminimize();
    let _ = window.set_focus();
    desktop.hidden.store(false, Ordering::SeqCst);
    if hidden {
        let _ = window.eval(SHOWN);
        trace("window-shown");
    }
}

fn summon(window: &WebviewWindow, compact: bool) {
    if matches!(window.is_visible(), Ok(true)) && matches!(window.is_minimized(), Ok(false)) && matches!(window.is_focused(), Ok(true)) {
        let _ = window.minimize();
        trace("summon-hidden");
    } else {
        show_window(window, &window.state::<SharedDesktop>());
        let _ = window.eval(format!("window.dispatchEvent(new CustomEvent('cipher-vault-summon', {{ detail: {{ compact: {compact} }} }}))"));
        trace("summoned");
    }
}

fn queue_summon(app: &AppHandle) {
    let main = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(window) = main.get_webview_window("main") {
            let settings = main.state::<WindowSettings>();
            let compact = settings.lock().map_or(true, |settings| settings.prefs.summon_compact);
            summon(&window, compact);
        }
    });
}

/// What the tray's menu, its double click and a second launch ask for. Lock and quit act at once,
/// whether or not the window is shown; the window is shown on the main thread, as Tauri requires.
fn on_tray_command(app: &AppHandle, command: TrayCommand) {
    trace(&format!("tray-command {}", command.name()));
    let desktop = Arc::clone(app.state::<SharedDesktop>().inner());
    match command {
        TrayCommand::Lock => desktop.lock_and_clear(LockReason::Manual),
        TrayCommand::Quit => desktop.request_exit("tray"),
        TrayCommand::Open | TrayCommand::Settings => {
            let main = app.clone();
            let _ = app.run_on_main_thread(move || {
                if let Some(window) = main.get_webview_window("main") {
                    show_window(&window, &desktop);
                    // The screen opens the settings only while the vault is open (App.tsx), so the
                    // lock screen stays in front of them; the menu item is disabled while locked.
                    if command == TrayCommand::Settings {
                        let _ = window.eval(OPEN_SETTINGS);
                    }
                }
            });
        }
    }
}

/// Lets the shell check choose a tray menu item without the real menu: the file holds the item's name.
#[cfg(feature = "e2e")]
fn watch_tray_file(app: &AppHandle) {
    let marker = std::env::var_os("CIPHER_VAULT_E2E_TRAY_FILE").map(PathBuf::from).filter(|path| path.is_absolute());
    if let Some(marker) = marker {
        let app = app.clone();
        std::thread::spawn(move || {
            while !app.state::<SharedDesktop>().quitting.load(Ordering::SeqCst) {
                if let Ok(text) = std::fs::read_to_string(&marker)
                    && std::fs::remove_file(&marker).is_ok()
                    && let Some(command) = TrayCommand::parse(text.trim())
                {
                    on_tray_command(&app, command);
                }
                std::thread::sleep(WATCHDOG_INTERVAL);
            }
        });
    }
}

/// Lets the shell check request a press without reserving a real key.
#[cfg(feature = "e2e")]
fn watch_summon_file(app: &AppHandle) {
    let marker = std::env::var_os("CIPHER_VAULT_E2E_SUMMON_FILE").map(PathBuf::from).filter(|path| path.is_absolute());
    if let Some(marker) = marker {
        let app = app.clone();
        std::thread::spawn(move || {
            while !app.state::<SharedDesktop>().quitting.load(Ordering::SeqCst) {
                if std::fs::remove_file(&marker).is_ok() {
                    queue_summon(&app);
                }
                std::thread::sleep(WATCHDOG_INTERVAL);
            }
        });
    }
}

/// Keeps the window above other windows, or stops doing so. It is not saved: each start is normal.
#[tauri::command]
fn window_set_always_on_top(window: WebviewWindow, on_top: Option<Value>) -> Result<(), Value> {
    let on_top = on_top.as_ref().and_then(Value::as_bool).ok_or_else(|| DesktopError::WindowDisplayInvalid.to_json())?;
    window.set_always_on_top(on_top).map_err(|_| DesktopError::AlwaysOnTopFailed.to_json())?;
    trace(&format!("always-on-top {}", window.is_always_on_top().unwrap_or(!on_top)));
    Ok(())
}

/// The window's size in logical pixels; the reasons are in docs/設計.md (ウィンドウの大きさ).
/// The minimum leaves the detail pane 440px beside the list at its default 280px.
const WINDOW_DEFAULT: (f64, f64) = (960.0, 680.0);
const WINDOW_MIN: (f64, f64) = (720.0, 560.0);

/// The first size: the default, made smaller to fit a work area (the screen less the taskbar) that
/// cannot hold it, but never under the minimum. There is no maximum, so maximizing and snapping fill the screen.
fn initial_window_size(work_area: Option<(f64, f64)>) -> (f64, f64) {
    let (width, height) = work_area.unwrap_or(WINDOW_DEFAULT);
    (WINDOW_DEFAULT.0.min(width).max(WINDOW_MIN.0), WINDOW_DEFAULT.1.min(height).max(WINDOW_MIN.1))
}

/// The bundled screen only. Tauri serves it as http://tauri.localhost on Windows.
pub(crate) fn is_application_url(url: &Url) -> bool {
    matches!((url.scheme(), url.host_str()), ("http", Some("tauri.localhost")) | ("tauri", Some("localhost")))
}

/// The automated checks reach the page through WebView2's debugging port. The arguments are set
/// here rather than through WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS, which WebView2 does not apply
/// on every machine (it was ignored on the CI runner). WebView2 requires a separate profile for
/// different browser arguments, so the check passes a temporary one.
#[cfg(feature = "e2e")]
fn with_debugging_port<'a, R: tauri::Runtime, M: tauri::Manager<R>>(builder: WebviewWindowBuilder<'a, R, M>) -> WebviewWindowBuilder<'a, R, M> {
    let port = std::env::var("CIPHER_VAULT_E2E_DEBUG_PORT").ok().and_then(|value| value.parse::<u16>().ok());
    let profile = std::env::var_os("CIPHER_VAULT_E2E_PROFILE").map(std::path::PathBuf::from).filter(|path| path.is_absolute());
    let (Some(port), Some(profile)) = (port, profile) else {
        fail_startup("", "Set CIPHER_VAULT_E2E_DEBUG_PORT and an absolute CIPHER_VAULT_E2E_PROFILE for the e2e build.");
    };
    // wry's own defaults are replaced by these, so they are repeated.
    builder.data_directory(profile).additional_browser_args(&format!(
        "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --remote-debugging-port={port} --remote-allow-origins=*"
    ))
}

/// The installer restarts the app after an update with this process's arguments but not its
/// environment, so the update check passes the e2e build's settings as arguments as well.
#[cfg(feature = "e2e")]
fn apply_e2e_arguments() {
    const NAMES: [&str; 6] = [
        "CIPHER_VAULT_DATA_DIR", "CIPHER_VAULT_E2E_DEBUG_PORT", "CIPHER_VAULT_E2E_PROFILE", "CIPHER_VAULT_E2E_DOWNLOADS", "CIPHER_VAULT_E2E_SUMMON_FILE",
        "CIPHER_VAULT_E2E_TRAY_FILE",
    ];
    for argument in std::env::args().skip(1) {
        if let Some((name, value)) = argument.strip_prefix("--e2e-env=").and_then(|setting| setting.split_once('='))
            && NAMES.contains(&name)
        {
            // SAFETY: no other thread exists yet.
            unsafe { std::env::set_var(name, value) };
        }
    }
}

/// The released build has no console, so the reason is shown in a dialog as well. `message` is in the
/// display language; `detail` is for whoever looks into it and stays in English.
fn fail_startup(message: &str, detail: &str) -> ! {
    let message = [message, detail].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join("\n\n");
    eprintln!("{message}");
    #[cfg(not(feature = "e2e"))]
    {
        let _ = rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title(data_directory::RELEASED_PRODUCT)
            .set_description(&message)
            .set_buttons(rfd::MessageButtons::Ok)
            .show();
    }
    std::process::exit(2);
}

fn clipboard_port() -> Box<dyn clipboard::ClipboardPort> {
    #[cfg(feature = "e2e")]
    return Box::new(clipboard::fake::FakeClipboard::default());
    #[cfg(not(feature = "e2e"))]
    return Box::new(windows_clipboard::WindowsClipboard);
}

fn main() {
    #[cfg(feature = "e2e")]
    apply_e2e_arguments();
    // Until the folder is known, the settings in it cannot be read.
    let texts = Language::system().texts();
    #[cfg(not(feature = "e2e"))]
    {
        // SAFETY: no other thread exists yet.
        unsafe { webview_hardening::remove_webview2_overrides() };
        if webview_hardening::webview2_policy_override_exists() {
            fail_startup(texts.webview_policy, "");
        }
    }

    let context = tauri::generate_context!();
    let product_name = context.config().product_name.clone().unwrap_or_else(|| data_directory::RELEASED_PRODUCT.to_string());
    let location = data_directory::resolve(&product_name).unwrap_or_else(|detail| fail_startup(texts.folder_failed, &detail));
    if location.shared_with_electron && electron_guard::electron_is_running(&product_name) {
        trace("electron-running");
        fail_startup(texts.electron_running, "");
    }
    let directory = location.path;
    let prefs = WindowPrefs::load(&directory);
    let texts = prefs.language.language().texts();
    // Started by Windows at sign-in: the app waits in the tray, locked, without showing the window.
    let started_at_sign_in = std::env::args().skip(1).any(|argument| argument == autostart::ARGUMENT);
    // Before the vault opens, so a second copy never touches it. A start at sign-in leaves an app
    // that already runs as it is; any other start brings its window back.
    let _instance = match single_instance::claim(&directory, !started_at_sign_in) {
        Ok(Some(instance)) => instance,
        Ok(None) => {
            trace("already-running");
            std::process::exit(0);
        }
        Err(detail) => fail_startup(texts.instance_failed, &detail),
    };
    let autostart = autostart::Autostart::new(&product_name, location.default_folder, directory.clone());
    let folder_key = single_instance::folder_key(&directory);
    let vault: Shared = Arc::new(Vault::open(&directory).unwrap_or_else(|error| fail_startup(texts.vault_failed, error.kind.code())));
    let desktop: SharedDesktop = Arc::new(Desktop::new(Arc::clone(&vault), &prefs));
    // The vault keeps only a weak link back, so the two do not keep each other alive.
    let checker = Arc::downgrade(&desktop);
    vault.set_availability(Box::new(move || checker.upgrade().map_or(Ok(()), |desktop| desktop.assert_available())));
    let hello_cleanup = Arc::clone(&desktop);
    tauri::async_runtime::spawn_blocking(move || hello_cleanup.delete_retired_hello_keys());

    let listener = Arc::clone(&desktop);
    match os_events::start(Box::new(move |event| listener.handle_os_event(event))) {
        Ok(window) => trace(&format!("os-window {window}")),
        // Running without these notifications would silently lose a protection.
        Err(detail) => fail_startup(texts.lock_watch_failed, &detail),
    }
    let watchdog = Arc::clone(&desktop);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(WATCHDOG_INTERVAL);
            watchdog.watch();
        }
    });

    let app = tauri::Builder::default()
        .manage(vault)
        .manage(Arc::clone(&desktop))
        .manage(WindowLayout::default())
        // Its commands for the screen are granted to no window; see updates.rs.
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            vault_status,
            vault_activity,
            vault_setup,
            vault_unlock,
            hello_status,
            hello_unlock,
            hello_enable,
            hello_set_max_age,
            hello_disable,
            vault_lock,
            vault_maintenance,
            recovery_key_prepare,
            recovery_key_confirm,
            recovery_key_cancel,
            recovery_key_save,
            recovery_key_disable,
            vault_recover,
            entries_list,
            entries_get,
            entries_create,
            entries_update,
            entries_delete,
            entries_set_group,
            entry_icon_set,
            entry_favorite_set,
            entry_use_record,
            entry_url_open,
            entry_login_id_drag,
            entry_password_drag,
            settings_auto_lock_set,
            settings_global_shortcut_get,
            settings_global_shortcut_set,
            settings_desktop_get,
            settings_desktop_set,
            settings_password_drag_set,
            language_get,
            language_set,
            app_quit,
            password_generate,
            backup_export,
            backup_restore,
            vault_audit,
            clipboard_write,
            update_state,
            update_check,
            update_download,
            update_install,
            update_open_releases,
            window_set_compact,
            window_set_always_on_top
        ])
        .setup(move |app| {
            let supported = updates::supported(app.handle());
            trace(&format!("update-support {supported}"));
            app.manage(Updates::new(app.package_info().version.to_string(), supported));
            let work_area = app.primary_monitor().ok().flatten().map(|monitor| {
                let area = monitor.work_area().size.to_logical::<f64>(monitor.scale_factor());
                (area.width, area.height)
            });
            let (width, height) = initial_window_size(work_area);
            let builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title(single_instance::WINDOW_TITLE)
                .inner_size(width, height)
                .min_inner_size(WINDOW_MIN.0, WINDOW_MIN.1)
                .center()
                // The screen draws the title bar: the menus with the window buttons, as the Electron app had.
                .decorations(false)
                .shadow(true)
                .initialization_script(include_str!("desktop-api.js").replace("__INITIAL_LANGUAGE__", prefs.language.language().code()))
                .on_navigation(is_application_url)
                .on_new_window(|_url, _features| NewWindowResponse::Deny)
                .on_download(backup_download::handle)
                .disable_drag_drop_handler()
                .visible(!started_at_sign_in);
            #[cfg(feature = "e2e")]
            let builder = with_debugging_port(builder);
            let window = builder.build()?;
            if started_at_sign_in {
                set_webview_visible(&window, false);
                app.state::<SharedDesktop>().hidden.store(true, Ordering::SeqCst);
                trace("started-in-tray");
            }
            app.manage(Arc::new(Mutex::new(WindowPreferences::start(directory, prefs, app.handle(), autostart))));
            #[cfg(feature = "e2e")]
            watch_summon_file(app.handle());
            let desktop = Arc::clone(app.state::<SharedDesktop>().inner());
            let _ = desktop.app.set(app.handle().clone());
            let reader = Arc::clone(&desktop);
            let read_state = move || TrayState { unlocked: reader.vault.is_unlocked(), language: reader.language.get() };
            let handle = app.handle().clone();
            match Tray::start(&folder_key, Box::new(read_state), Box::new(move |command| on_tray_command(&handle, command))) {
                Ok(tray) => {
                    trace(&format!("tray-window {}", tray.window()));
                    if let Ok(mut slot) = desktop.tray.lock() {
                        *slot = Some(tray);
                    }
                }
                // Without the tray the app works as before the tray: closing the window quits.
                Err(message) => {
                    eprintln!("{message}");
                    trace("tray-failed");
                }
            }
            #[cfg(feature = "e2e")]
            watch_tray_file(app.handle());
            let closed = Arc::clone(&desktop);
            let closing = window.clone();
            // The Electron app locks when its window closes; the process may outlive the window.
            window.on_window_event(move |event| {
                match event {
                    WindowEvent::CloseRequested { api, .. } => {
                        if closing.state::<WindowLayout>().normal.lock().is_ok_and(|normal| normal.is_some()) {
                            save_compact_bounds(&closing.state::<WindowSettings>(), current_compact_bounds(&closing));
                        }
                        // Every way to close the window (its button, Alt+F4, the taskbar) arrives here.
                        // Quitting, or with the tray off or missing, the window closes and the app ends.
                        let (to_tray, notice) = closing.state::<WindowSettings>().lock().map_or((false, false), |settings| (settings.prefs.close_to_tray, settings.prefs.tray_notice));
                        // Without an icon to come back through, the window closes as it did before the tray.
                        let has_tray = closed.tray_available();
                        if to_tray && has_tray && !closed.quitting.load(Ordering::SeqCst) {
                            api.prevent_close();
                            hide_to_tray(&closing, &closed, notice);
                        }
                    }
                    WindowEvent::Destroyed => closed.lock_and_clear(LockReason::WindowClosed),
                    _ => {}
                }
            });
            window.with_webview(move |webview| {
                let gone = move || {
                    desktop.lock_and_clear(LockReason::RendererGone);
                    trace("renderer-gone");
                };
                match webview_hardening::apply_settings(&webview, gone) {
                    Ok(settings) => trace(&format!("webview-settings {settings}")),
                    // These settings protect secrets, so the window must not stay open without them.
                    Err(_) => fail_startup(texts.webview_settings, ""),
                }
            })?;
            Ok(())
        })
        .build(context)
        .unwrap_or_else(|_| fail_startup(texts.window_failed, ""));

    app.run(move |app, event| {
        if let RunEvent::Exit = event {
            let listener = app.state::<WindowSettings>().lock().ok().and_then(|mut settings| settings.listener.take());
            drop(listener);
            desktop.quit();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_window_fits_the_work_area_down_to_the_minimum() {
        assert_eq!(initial_window_size(None), (960.0, 680.0));
        assert_eq!(initial_window_size(Some((1920.0, 1032.0))), (960.0, 680.0));
        // 1366x768 at 100% and at 125%, and 1920x1080 at 150%, each less the 48px taskbar.
        assert_eq!(initial_window_size(Some((1366.0, 720.0))), (960.0, 680.0));
        assert_eq!(initial_window_size(Some((1092.8, 566.4))), (960.0, 566.4));
        assert_eq!(initial_window_size(Some((1280.0, 672.0))), (960.0, 672.0));
        assert_eq!(initial_window_size(Some((640.0, 400.0))), (720.0, 560.0));
    }

    #[test]
    fn the_compact_window_keeps_its_height_within_range() {
        assert_eq!(compact_size(None), (400.0, 640.0));
        assert_eq!(compact_size(Some(680.0)), (400.0, 680.0));
        assert_eq!(compact_size(Some(1032.0)), (400.0, 720.0));
        assert_eq!(compact_size(Some(300.0)), (400.0, 480.0));
        assert!(COMPACT_MIN.0 <= COMPACT_WIDTH && COMPACT_MIN.1 <= COMPACT_HEIGHT.0);
    }

    #[test]
    fn a_disconnected_compact_monitor_uses_the_current_work_area() {
        let primary = WorkArea { x: 0, y: 40, width: 1280, height: 860, scale: 1.0 };
        let fallback = CompactBounds { x: 1100, y: -20, width: 400.0, height: 640.0 };
        let saved = CompactBounds { x: -1400, y: 100, ..fallback };
        let expected = CompactBounds { x: 870, y: 40, ..fallback };
        assert_eq!(compact_placement(Some(saved), fallback, (10.0, 10.0), &[primary], Some(primary)), expected);
        assert_eq!(compact_placement(None, fallback, (10.0, 10.0), &[primary], None), fallback);
    }

    #[test]
    fn compact_bounds_restore_on_a_scaled_monitor_with_negative_coordinates() {
        let primary = WorkArea { x: 0, y: 0, width: 1920, height: 1040, scale: 1.0 };
        let secondary = WorkArea { x: -1500, y: -200, width: 1500, height: 1050, scale: 1.5 };
        let monitors = [primary, secondary];
        let fallback = CompactBounds { x: 70, y: 80, width: 400.0, height: 640.0 };
        let saved = CompactBounds { x: -1200, y: -170, width: 590.0, height: 900.0 };
        let expected = CompactBounds { x: -1200, y: -200, width: 520.0, height: 690.0 };
        assert_eq!(compact_placement(Some(saved), fallback, (10.0, 10.0), &monitors, Some(primary)), expected);
        let small = CompactBounds { width: 50.0, height: 40.0, ..saved };
        let minimum = CompactBounds { width: 360.0, height: 400.0, ..small };
        assert_eq!(compact_placement(Some(small), fallback, (0.0, 0.0), &monitors, Some(primary)), minimum);
        let fitting = CompactBounds { width: 430.0, height: 610.0, ..saved };
        assert_eq!(compact_placement(Some(fitting), fallback, (0.0, 0.0), &monitors, Some(primary)), fitting);
        let off_secondary = CompactBounds { x: -250, width: 400.0, ..fitting };
        assert_eq!(compact_placement(Some(off_secondary), fallback, (0.0, 0.0), &monitors, Some(primary)), fallback);
    }

    #[test]
    fn only_the_bundled_screen_is_an_application_url() {
        for allowed in ["http://tauri.localhost/index.html", "http://tauri.localhost/assets/a.js#x", "tauri://localhost/index.html"] {
            assert!(is_application_url(&Url::parse(allowed).unwrap()), "{allowed}");
        }
        for refused in [
            "https://tauri.localhost/",
            "http://tauri.localhost.example.test/",
            "http://ipc.localhost/vault_status",
            "https://example.test/",
            "file:///C:/index.html",
            "data:text/html,x",
        ] {
            assert!(!is_application_url(&Url::parse(refused).unwrap()), "{refused}");
        }
    }
}
