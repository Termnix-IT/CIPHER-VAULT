//! The icon in the notification area (タスクトレイ). It shows whether the vault is locked, opens the
//! window on a double click or Enter, and offers a native menu: open, lock, settings and quit.
//! Like os_events.rs and global_hotkey.rs, a hidden window on its own thread receives the messages.
//! It is a top-level window, because Windows announces a restarted taskbar ("TaskbarCreated") only
//! to top-level windows, and the icon must then be added again.
//!
//! The menu returns the chosen item to the code that opened it (TPM_RETURNCMD) instead of sending
//! WM_COMMAND, so no other program can choose an item by sending the window a message. Another
//! program can only make the window appear (see `summon_running`), which it could do anyway.

use crate::i18n::Language;
use std::cell::{Cell, OnceCell, RefCell};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::thread::{self, JoinHandle};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{GetDpiForSystem, GetSystemMetricsForDpi};
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_INFO, NIIF_NOSOUND, NIIF_RESPECT_QUIET_TIME, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION,
    NIN_BALLOONUSERCLICK, NIN_SELECT, NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow,
    DispatchMessageW, FindWindowW, GetMessageW, GetSystemMetrics, GetWindowThreadProcessId, HICON, HMENU, HWND_DESKTOP, LR_DEFAULTCOLOR, MF_GRAYED, MF_SEPARATOR,
    MF_STRING, MSG, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SM_CXSMICON, SM_MENUDROPALIGNMENT, SetForegroundWindow,
    SetMenuDefaultItem, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTALIGN, TPM_RIGHTBUTTON, TrackPopupMenuEx, WINDOW_EX_STYLE,
    WM_APP, WM_CANCELMODE, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY, WM_DISPLAYCHANGE, WM_LBUTTONDBLCLK, WM_NULL, WNDCLASSW, WS_OVERLAPPED,
};
use windows::core::{HSTRING, PCWSTR, w};

const CLASS: PCWSTR = w!("CipherVaultTray");
const ICON_ID: u32 = 1;
/// The icon's own messages: mouse and keyboard events on it, in the NOTIFYICON_VERSION_4 form.
pub const CALLBACK: u32 = WM_APP + 1;
const SET_STATE: u32 = WM_APP + 2;
const SHOW_NOTICE: u32 = WM_APP + 3;
/// From a second launch on the same folder: it only brings the window back.
const SUMMON: u32 = WM_APP + 4;
/// Enter or Space on the icon (NIN_SELECT | NINF_KEY).
const NIN_KEYSELECT: u32 = NIN_SELECT | 1;

const LOCKED_ICON: &[u8] = include_bytes!("../../../build/tray-locked.ico");
const UNLOCKED_ICON: &[u8] = include_bytes!("../../../build/tray-unlocked.ico");

pub const NOTICE_TITLE: &str = "CIPHER VAULT";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayCommand {
    Open,
    Lock,
    Settings,
    Quit,
}

impl TrayCommand {
    pub fn name(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Lock => "lock",
            Self::Settings => "settings",
            Self::Quit => "quit",
        }
    }

    /// Only the shell check names an item this way (main.rs, `watch_tray_file`).
    #[cfg_attr(not(feature = "e2e"), allow(dead_code))]
    pub fn parse(text: &str) -> Option<Self> {
        [Self::Open, Self::Lock, Self::Settings, Self::Quit].into_iter().find(|command| command.name() == text)
    }
}

pub struct MenuItem {
    pub command: TrayCommand,
    pub label: &'static str,
    pub enabled: bool,
}

/// The menu for the current state. Locking and the settings need an open vault; the settings are
/// never reached from the lock screen, so this cannot get around the master password.
pub fn menu_items(language: Language, unlocked: bool) -> [MenuItem; 4] {
    let texts = language.texts();
    [
        MenuItem { command: TrayCommand::Open, label: texts.tray_open, enabled: true },
        MenuItem { command: TrayCommand::Lock, label: texts.tray_lock, enabled: unlocked },
        MenuItem { command: TrayCommand::Settings, label: texts.tray_settings, enabled: unlocked },
        MenuItem { command: TrayCommand::Quit, label: texts.tray_quit, enabled: true },
    ]
}

/// The tooltip names only the app and the state, never anything from the vault.
pub fn tooltip(language: Language, unlocked: bool) -> &'static str {
    if unlocked { language.texts().tray_unlocked } else { language.texts().tray_locked }
}

/// The hidden window's title. It carries the folder's key, so a second launch finds the app that
/// runs on the same folder and not one running on a test folder.
pub fn window_title(folder_key: &str) -> String {
    format!("CIPHER VAULT tray {folder_key}")
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Run(TrayCommand),
    Menu,
}

/// With NOTIFYICON_VERSION_4 the event is in the low word of lParam. A single click does nothing,
/// so a click meant for another icon never opens the window.
fn action_for(event: u32) -> Option<Action> {
    match event {
        WM_LBUTTONDBLCLK | NIN_KEYSELECT | NIN_BALLOONUSERCLICK => Some(Action::Run(TrayCommand::Open)),
        WM_CONTEXTMENU => Some(Action::Menu),
        _ => None,
    }
}

/// The frame of an .ico file for a size: the same size, else the next larger, else the largest.
fn icon_frame(ico: &[u8], size: u32) -> Option<&[u8]> {
    let count = usize::from(u16::from_le_bytes(ico.get(4..6)?.try_into().ok()?));
    let mut frames = (0..count)
        .filter_map(|index| {
            let entry = ico.get(6 + index * 16..6 + (index + 1) * 16)?;
            let width = if entry[0] == 0 { 256 } else { u32::from(entry[0]) };
            let length = u32::from_le_bytes(entry[8..12].try_into().ok()?) as usize;
            let offset = u32::from_le_bytes(entry[12..16].try_into().ok()?) as usize;
            Some((width, ico.get(offset..offset.checked_add(length)?)?))
        })
        .collect::<Vec<_>>();
    frames.sort_by_key(|(width, _)| *width);
    frames.iter().find(|(width, _)| *width >= size).or(frames.last()).map(|(_, frame)| *frame)
}

fn copy_text<const N: usize>(text: &str) -> [u16; N] {
    let mut buffer = [0u16; N];
    for (slot, unit) in buffer.iter_mut().take(N - 1).zip(text.encode_utf16()) {
        *slot = unit;
    }
    buffer
}

struct Icons {
    locked: HICON,
    unlocked: HICON,
}

impl Icons {
    /// The small icon size at the display scale Windows started the session with (16px at 100%).
    fn load() -> Self {
        let size = unsafe { GetSystemMetricsForDpi(SM_CXSMICON, GetDpiForSystem()) }.clamp(16, 256);
        let load = |ico| {
            icon_frame(ico, size as u32)
                .and_then(|frame| unsafe { CreateIconFromResourceEx(frame, true, 0x0003_0000, size, size, LR_DEFAULTCOLOR) }.ok())
                .unwrap_or_default()
        };
        Self { locked: load(LOCKED_ICON), unlocked: load(UNLOCKED_ICON) }
    }

    fn get(&self, unlocked: bool) -> HICON {
        if unlocked { self.unlocked } else { self.locked }
    }
}

impl Drop for Icons {
    fn drop(&mut self) {
        for icon in [self.locked, self.unlocked] {
            if !icon.is_invalid() {
                let _ = unsafe { DestroyIcon(icon) };
            }
        }
    }
}

/// What the icon follows. The tooltip is in the display language.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TrayState {
    pub unlocked: bool,
    pub language: Language,
}

type Handler = Box<dyn Fn(TrayCommand) + Send + Sync>;
type StateReader = Box<dyn Fn() -> TrayState + Send + Sync>;

struct TrayThread {
    /// Whether the icon is in the notification area now, shared with `Tray::available`.
    shown: Arc<AtomicBool>,
    state: Cell<TrayState>,
    icons: RefCell<Icons>,
    taskbar_created: u32,
    read_state: StateReader,
    on_command: Handler,
}

thread_local! {
    static TRAY: OnceCell<TrayThread> = const { OnceCell::new() };
}

/// Any program on the desktop can send this window messages. Only the app's own exit (`Drop`) may
/// remove the icon, so a WM_CLOSE or WM_DESTROY from elsewhere cannot leave a hidden window without
/// its way back.
static CLOSING: AtomicBool = AtomicBool::new(false);

fn data(window: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW { cbSize: size_of::<NOTIFYICONDATAW>() as u32, hWnd: window, uID: ICON_ID, ..Default::default() }
}

/// Adds the icon. It fails while the taskbar is not there yet (an early start at sign-in); the icon
/// is then added when the taskbar announces itself.
fn add(window: HWND, tray: &TrayThread) -> bool {
    let mut icon = data(window);
    icon.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    icon.uCallbackMessage = CALLBACK;
    icon.hIcon = tray.icons.borrow().get(tray.state.get().unlocked);
    icon.szTip = copy_text(tooltip(tray.state.get().language, tray.state.get().unlocked));
    let added = unsafe { Shell_NotifyIconW(NIM_ADD, &icon) }.as_bool();
    tray.shown.store(added, Ordering::SeqCst);
    if added {
        icon.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        let _ = unsafe { Shell_NotifyIconW(NIM_SETVERSION, &icon) };
    }
    added
}

fn update(window: HWND, tray: &TrayThread) {
    let mut icon = data(window);
    icon.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    icon.hIcon = tray.icons.borrow().get(tray.state.get().unlocked);
    icon.szTip = copy_text(tooltip(tray.state.get().language, tray.state.get().unlocked));
    if !unsafe { Shell_NotifyIconW(NIM_MODIFY, &icon) }.as_bool() {
        add(window, tray);
    }
}

fn notice(window: HWND, tray: &TrayThread) {
    let mut icon = data(window);
    icon.uFlags = NIF_INFO;
    icon.szInfo = copy_text((tray.read_state)().language.texts().tray_notice);
    icon.szInfoTitle = copy_text(NOTICE_TITLE);
    icon.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND | NIIF_RESPECT_QUIET_TIME;
    let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &icon) };
}

/// Reads the vault's own state, so no other program can make the icon show the wrong one.
fn refresh(window: HWND, tray: &TrayThread) -> TrayState {
    let state = (tray.read_state)();
    if tray.state.replace(state) != state {
        update(window, tray);
    }
    state
}

fn show_menu(window: HWND, tray: &TrayThread, x: i32, y: i32) {
    // Read now rather than trusting the last report, which may be up to half a second old.
    let state = refresh(window, tray);
    let items = menu_items(state.language, state.unlocked);
    let chosen = unsafe {
        let Ok(menu) = CreatePopupMenu() else { return };
        for (index, item) in items.iter().enumerate() {
            if item.command == TrayCommand::Quit {
                let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            }
            let flags = if item.enabled { MF_STRING } else { MF_STRING | MF_GRAYED };
            let _ = AppendMenuW(menu, flags, index + 1, &HSTRING::from(item.label));
        }
        let _ = SetMenuDefaultItem(menu, 1, 0);
        // Without the foreground, the menu would stay open after a click elsewhere.
        let _ = SetForegroundWindow(window);
        let alignment = if GetSystemMetrics(SM_MENUDROPALIGNMENT) != 0 { TPM_RIGHTALIGN } else { TPM_LEFTALIGN };
        let flags = TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | alignment;
        let chosen = TrackPopupMenuEx(menu, flags.0, x, y, window, None).0;
        // The documented way to let the menu close properly on the next click elsewhere.
        let _ = PostMessageW(Some(window), WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(HMENU(menu.0));
        chosen
    };
    if let Some(item) = usize::try_from(chosen).ok().and_then(|id| id.checked_sub(1)).and_then(|index| items.get(index))
        && item.enabled
    {
        (tray.on_command)(item.command);
    }
}

unsafe extern "system" fn window_procedure(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let handled = TRAY.with(|tray| {
        let tray = tray.get()?;
        match message {
            CALLBACK => match action_for(u32::from(lparam.0 as u16)) {
                Some(Action::Run(command)) => (tray.on_command)(command),
                // The anchor point is in wParam: the x coordinate in the low word, y in the high word.
                Some(Action::Menu) => show_menu(window, tray, i32::from(wparam.0 as i16), i32::from((wparam.0 >> 16) as i16)),
                None => {}
            },
            SET_STATE => {
                refresh(window, tray);
            }
            SHOW_NOTICE => notice(window, tray),
            SUMMON => (tray.on_command)(TrayCommand::Open),
            WM_DISPLAYCHANGE => {
                *tray.icons.borrow_mut() = Icons::load();
                update(window, tray);
            }
            WM_CLOSE if CLOSING.load(Ordering::SeqCst) => {
                tray.shown.store(false, Ordering::SeqCst);
                let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &data(window)) };
                let _ = unsafe { DestroyWindow(window) };
            }
            WM_DESTROY if CLOSING.load(Ordering::SeqCst) => unsafe { PostQuitMessage(0) },
            WM_CLOSE | WM_DESTROY => {}
            _ if message == tray.taskbar_created => {
                *tray.icons.borrow_mut() = Icons::load();
                add(window, tray);
            }
            _ => return None,
        }
        Some(LRESULT(0))
    });
    handled.unwrap_or_else(|| unsafe { DefWindowProcW(window, message, wparam, lparam) })
}

/// Owns the thread that owns the icon. Dropping it removes the icon and ends the thread.
pub struct Tray {
    window: isize,
    thread: Option<JoinHandle<()>>,
    shown: Arc<AtomicBool>,
    ended: std::sync::mpsc::Receiver<()>,
}

/// How long the exit waits for the tray's thread. A notification area that stops answering must not
/// hold the app, or Windows' shutdown, any longer; the process then ends with the thread still there.
const STOP_WAIT: Duration = Duration::from_secs(2);

impl Tray {
    pub fn start(folder_key: &str, read_state: StateReader, on_command: Handler) -> Result<Self, String> {
        let title = HSTRING::from(window_title(folder_key));
        let (ready, result) = std::sync::mpsc::channel();
        let (end, ended) = std::sync::mpsc::channel();
        let shown = Arc::new(AtomicBool::new(false));
        let shared = Arc::clone(&shown);
        let thread = thread::Builder::new()
            .name("tray".into())
            .spawn(move || unsafe {
                let Ok(module) = GetModuleHandleW(None) else {
                    let _ = ready.send(Err("The tray window could not be created".to_string()));
                    return;
                };
                let class = WNDCLASSW { lpfnWndProc: Some(window_procedure), hInstance: module.into(), lpszClassName: CLASS, ..Default::default() };
                RegisterClassW(&class);
                let window =
                    match CreateWindowExW(WINDOW_EX_STYLE(0), CLASS, &title, WS_OVERLAPPED, 0, 0, 0, 0, Some(HWND_DESKTOP), None, Some(class.hInstance), None) {
                        Ok(window) => window,
                        Err(_) => {
                            let _ = ready.send(Err("The tray window could not be created".to_string()));
                            return;
                        }
                    };
                let current = read_state();
                let state = TrayThread {
                    shown: Arc::clone(&shared),
                    state: Cell::new(current),
                    icons: RefCell::new(Icons::load()),
                    taskbar_created: RegisterWindowMessageW(w!("TaskbarCreated")),
                    read_state,
                    on_command,
                };
                TRAY.with(|tray| {
                    let _ = tray.set(state);
                    if let Some(tray) = tray.get() {
                        add(window, tray);
                    }
                });
                let _ = ready.send(Ok(window.0 as isize));
                let mut message = MSG::default();
                while GetMessageW(&mut message, None, 0, 0).0 > 0 {
                    DispatchMessageW(&message);
                }
                // However the loop ended, the window is no longer a way back to the app.
                shared.store(false, Ordering::SeqCst);
                let _ = end.send(());
            })
            .map_err(|_| "The tray thread could not start".to_string())?;
        let window = result.recv().map_err(|_| "The tray thread stopped".to_string())??;
        Ok(Self { window, thread: Some(thread), shown, ended })
    }

    /// Whether the icon is there to bring the window back. It is not while the taskbar is missing
    /// (Explorer restarting, or not started yet at sign-in) or after the tray's thread has ended.
    pub fn available(&self) -> bool {
        self.shown.load(Ordering::SeqCst)
    }

    pub fn window(&self) -> isize {
        self.window
    }

    fn hwnd(&self) -> HWND {
        HWND(self.window as _)
    }

    /// Asks the tray to show the vault's state and the language, which its thread reads itself. It returns at once.
    pub fn refresh_state(&self) {
        let _ = unsafe { PostMessageW(Some(self.hwnd()), SET_STATE, WPARAM(0), LPARAM(0)) };
    }

    pub fn show_notice(&self) {
        let _ = unsafe { PostMessageW(Some(self.hwnd()), SHOW_NOTICE, WPARAM(0), LPARAM(0)) };
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        CLOSING.store(true, Ordering::SeqCst);
        unsafe {
            // A menu left open would hold the tray's thread, and with it the app's exit, until a click.
            let _ = PostMessageW(Some(self.hwnd()), WM_CANCELMODE, WPARAM(0), LPARAM(0));
            // A failure means the window is already gone, and its thread with it.
            let _ = PostMessageW(Some(self.hwnd()), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
        if self.ended.recv_timeout(STOP_WAIT).is_ok()
            && let Some(thread) = self.thread.take()
        {
            let _ = thread.join();
        }
    }
}

/// Asks the app already running on this folder to show its window, as a second launch does.
/// Nothing else can be asked this way. Returns false when no such app has its tray running.
pub fn summon_running(folder_key: &str) -> bool {
    unsafe {
        let Ok(window) = FindWindowW(CLASS, &HSTRING::from(window_title(folder_key))) else {
            return false;
        };
        let mut process = 0;
        GetWindowThreadProcessId(window, Some(&mut process));
        // The user just started this copy, so it may hand the foreground to the running one.
        let _ = AllowSetForegroundWindow(process);
        PostMessageW(Some(window), SUMMON, WPARAM(0), LPARAM(0)).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locking_and_the_settings_need_an_open_vault() {
        let enabled = |unlocked| menu_items(Language::Ja, unlocked).map(|item| (item.command, item.enabled));
        assert_eq!(enabled(true), [(TrayCommand::Open, true), (TrayCommand::Lock, true), (TrayCommand::Settings, true), (TrayCommand::Quit, true)]);
        assert_eq!(enabled(false), [(TrayCommand::Open, true), (TrayCommand::Lock, false), (TrayCommand::Settings, false), (TrayCommand::Quit, true)]);
        for item in menu_items(Language::En, true) {
            assert_eq!(TrayCommand::parse(item.command.name()), Some(item.command));
        }
        assert_eq!(TrayCommand::parse("unlock"), None);
    }

    #[test]
    fn the_tooltip_names_only_the_app_and_the_state() {
        assert_eq!(tooltip(Language::Ja, false), "CIPHER VAULT（ロック中）");
        assert_eq!(tooltip(Language::Ja, true), "CIPHER VAULT（解錠中）");
        assert_eq!(tooltip(Language::En, false), "CIPHER VAULT (locked)");
        assert_eq!(tooltip(Language::En, true), "CIPHER VAULT (unlocked)");
        // The shell cuts a tooltip at 127 characters and a notice at 255.
        for language in [Language::Ja, Language::En] {
            assert!(tooltip(language, true).encode_utf16().count() < 128);
            assert!(language.texts().tray_notice.encode_utf16().count() < 256);
        }
        assert!(NOTICE_TITLE.encode_utf16().count() < 64);
        assert_eq!(&copy_text::<4>("abcdef")[..], &[97, 98, 99, 0]);
    }

    #[test]
    fn a_double_click_or_enter_opens_and_a_right_click_shows_the_menu() {
        assert_eq!(action_for(WM_LBUTTONDBLCLK), Some(Action::Run(TrayCommand::Open)));
        assert_eq!(action_for(NIN_KEYSELECT), Some(Action::Run(TrayCommand::Open)));
        assert_eq!(action_for(NIN_BALLOONUSERCLICK), Some(Action::Run(TrayCommand::Open)));
        assert_eq!(action_for(WM_CONTEXTMENU), Some(Action::Menu));
        // A single click (NIN_SELECT) and plain mouse movement do nothing.
        assert_eq!(action_for(NIN_SELECT), None);
        assert_eq!(action_for(0x0200), None);
    }

    #[test]
    fn each_display_scale_gets_a_frame_drawn_at_its_size() {
        for ico in [LOCKED_ICON, UNLOCKED_ICON] {
            for (size, expected) in [(16, 16), (20, 20), (24, 24), (28, 28), (32, 32), (36, 40), (40, 40), (48, 48), (64, 64), (96, 64)] {
                let frame = icon_frame(ico, size).unwrap();
                assert_eq!(&frame[..8], b"\x89PNG\r\n\x1a\n", "frames are PNG");
                // The PNG header holds the width at bytes 16..20.
                assert_eq!(u32::from_be_bytes(frame[16..20].try_into().unwrap()), expected, "{size}");
            }
        }
        assert_eq!(icon_frame(&[0, 0, 1, 0, 1, 0, 16], 16), None, "a truncated directory");
    }

    #[test]
    fn the_window_title_keeps_test_folders_apart() {
        assert_eq!(window_title("ab12"), "CIPHER VAULT tray ab12");
        assert!(!summon_running("no-such-folder-key"));
    }
}
