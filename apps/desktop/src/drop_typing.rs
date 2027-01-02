//! Entering a dragged login ID or password where no drop is taken. Most plain Windows input fields never register
//! as a drop target, so OLE has nobody to hand the text to. When the button is released over such a
//! field, it is clicked as a person would, and the text is sent as keystrokes.
//!
//! UI Automation only tells what is under the pointer: a field, something that is surely none (a button,
//! a list, a page), or a window that describes nothing, as some toolkits and games draw. The last is
//! typed into as well, since the user chose the spot. Nothing is typed unless the window that was
//! released on has the keyboard, and it happens in one piece while the vault cannot lock.

use crate::password_drag::{DraggedText, Spot, escape_was_pressed};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM, POINT, RPC_E_CHANGED_MODE, WPARAM};
use windows::Win32::Security::{GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};
use windows::Win32::UI::Accessibility::{
    CUIAutomation8, IUIAutomation2, IUIAutomationElement, IUIAutomationTreeWalker, IUIAutomationValuePattern, UIA_CONTROLTYPE_ID, UIA_ComboBoxControlTypeId,
    UIA_CustomControlTypeId, UIA_DocumentControlTypeId, UIA_EditControlTypeId, UIA_MenuBarControlTypeId, UIA_PaneControlTypeId, UIA_ScrollBarControlTypeId,
    UIA_TextControlTypeId, UIA_TitleBarControlTypeId, UIA_ValuePatternId, UIA_WindowControlTypeId,
};
use windows::Win32::UI::Input::Ime::ImmGetDefaultIMEWnd;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSE_EVENT_FLAGS,
    MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK,
    MOUSEINPUT, SendInput, VK_CONTROL, VK_LBUTTON, VK_LWIN, VK_MENU, VK_RBUTTON, VK_RWIN, VK_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GA_ROOT, GUITHREADINFO, GetAncestor, GetClassNameW, GetCursorPos, GetForegroundWindow, GetGUIThreadInfo, GetSystemMetrics, GetWindowThreadProcessId, IDC_IBEAM,
    LoadCursorW, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_SWAPBUTTON, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SetCursor, SetForegroundWindow,
    SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_IME_CONTROL, WindowFromPoint,
};

/// An app that does not answer must hold up neither the drag nor the typing.
const ANSWER_LIMIT_MS: u32 = 500;
/// How long the clicked field may take to get the keyboard, and held keys to be let go.
const READY_LIMIT: Duration = Duration::from_secs(1);
/// How long after the release the text may still be typed. Later, the user has moved on.
const TOTAL_LIMIT: Duration = Duration::from_secs(4);
/// A window's frame has fewer parts than this.
const FRAME_PARTS: usize = 8;
const READY_INTERVAL: Duration = Duration::from_millis(20);
/// How long a window that describes nothing gets to move its own cursor to the clicked field. Without
/// it, the first characters can land in the field that had the cursor before.
const SETTLE: Duration = Duration::from_millis(200);
/// The pointer is looked up only once it rests, so that windows it merely crosses are left alone.
const WATCH_INTERVAL: Duration = Duration::from_millis(80);
/// A window's message queue holds 10,000 messages, and each character takes several.
const MAX_UNITS: usize = 1000;

/// Why nothing was typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Nothing under the pointer takes text, or it did not get the keyboard.
    NoField,
    /// The app runs with more rights than this one, so Windows drops the keystrokes.
    Elevated,
    /// A line break or Tab would act as the key of that name: send the form, or move to the next field.
    Untypable,
    /// The drag was called off in the meantime, such as by a lock.
    Ended,
    /// Windows took only some of the keystrokes, or none.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    /// Says that it takes text.
    Editable,
    /// Says nothing about itself.
    Unknown,
}

/// What UI Automation says about the element under the pointer.
#[derive(Clone, Copy, Debug)]
struct Seen {
    kind: UIA_CONTROLTYPE_ID,
    enabled: bool,
    focusable: bool,
    /// None when it has no value to read or change.
    read_only: Option<bool>,
    /// Whether it has parts of its own, apart from a window's frame.
    parts: bool,
}

#[allow(non_upper_case_globals)] // The names are Windows' own.
fn classify(seen: Seen) -> Option<Field> {
    if !seen.enabled {
        return None;
    }
    match (seen.kind, seen.read_only) {
        (UIA_EditControlTypeId, None | Some(false)) | (UIA_ComboBoxControlTypeId | UIA_DocumentControlTypeId, Some(false)) => Some(Field::Editable),
        // A console is a document without a value. A web page has one, which is read-only.
        (UIA_DocumentControlTypeId, None) if seen.focusable => Some(Field::Unknown),
        // With parts, the window does describe itself, and this spot is none of its fields.
        (UIA_PaneControlTypeId | UIA_WindowControlTypeId | UIA_CustomControlTypeId, None | Some(false)) if !seen.parts => Some(Field::Unknown),
        _ => None,
    }
}

fn typable(text: &[u16]) -> bool {
    !text.is_empty() && text.len() <= MAX_UNITS && !char::decode_utf16(text.iter().copied()).any(|unit| unit.map_or(true, char::is_control))
}

/// COM on a thread of this module's own.
struct Com(bool);

impl Com {
    fn start() -> Option<Self> {
        let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        (result.is_ok() || result == RPC_E_CHANGED_MODE).then_some(Self(result.is_ok()))
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

/// Tells "there is none", which comes as an empty error, from a failed question, which gives None.
fn answered<T>(result: windows::core::Result<T>) -> Option<Option<T>> {
    match result {
        Ok(value) => Some(Some(value)),
        Err(error) if error.code().is_ok() => Some(None),
        Err(_) => None,
    }
}

struct Screen {
    automation: IUIAutomation2,
    walker: IUIAutomationTreeWalker,
    own_window: HWND,
    // Dropped last: the interfaces above go first.
    _com: Com,
}

impl Screen {
    fn open(own_window: HWND) -> Option<Self> {
        let com = Com::start()?;
        unsafe {
            let automation: IUIAutomation2 = CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER).ok()?;
            automation.SetConnectionTimeout(ANSWER_LIMIT_MS).ok()?;
            automation.SetTransactionTimeout(ANSWER_LIMIT_MS).ok()?;
            let walker = automation.ControlViewWalker().ok()?;
            Some(Self { automation, walker, own_window, _com: com })
        }
    }

    /// None when the app did not answer, which must not pass for having no parts.
    fn has_parts(&self, element: &IUIAutomationElement) -> Option<bool> {
        #[allow(non_upper_case_globals)]
        fn frame(kind: UIA_CONTROLTYPE_ID) -> bool {
            matches!(kind, UIA_TitleBarControlTypeId | UIA_MenuBarControlTypeId | UIA_ScrollBarControlTypeId)
        }
        unsafe {
            let mut part = answered(self.walker.GetFirstChildElement(element))?;
            for _ in 0..FRAME_PARTS {
                let Some(current) = part else { return Some(false) };
                if !frame(current.CurrentControlType().ok()?) {
                    return Some(true);
                }
                part = answered(self.walker.GetNextSiblingElement(&current))?;
            }
        }
        Some(true)
    }

    fn field(&self, element: &IUIAutomationElement) -> Option<Field> {
        unsafe {
            let read_only = match answered(element.GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId))? {
                Some(value) => Some(value.CurrentIsReadOnly().ok()?.as_bool()),
                None => None,
            };
            classify(Seen {
                kind: element.CurrentControlType().ok()?,
                enabled: element.CurrentIsEnabled().ok()?.as_bool(),
                focusable: element.CurrentIsKeyboardFocusable().ok()?.as_bool(),
                read_only,
                parts: self.has_parts(element)?,
            })
        }
    }

    /// The window and the field at the point, if text can be typed there.
    fn at(&self, point: POINT) -> Option<(HWND, Field)> {
        unsafe {
            let root = GetAncestor(WindowFromPoint(point), GA_ROOT);
            if root.is_invalid() || root == self.own_window {
                return None;
            }
            let element = self.automation.ElementFromPoint(point).ok()?;
            // The pointer may be on the text that a field shows.
            let element = if element.CurrentControlType() == Ok(UIA_TextControlTypeId) { self.walker.GetParentElement(&element).ok()? } else { element };
            let field = self.field(&element)?;
            (field == Field::Editable || !is_shell(root)).then_some((root, field))
        }
    }

    /// Whether the window released on has the keyboard, and in it the field under the point.
    fn focused(&self, root: HWND, field: Field, point: POINT) -> bool {
        unsafe {
            if GetForegroundWindow() != root {
                return false;
            }
            if field == Field::Unknown {
                return focused_window().is_some_and(|focused| GetAncestor(focused, GA_ROOT) == root);
            }
            let Ok(element) = self.automation.GetFocusedElement() else { return false };
            let Ok(bounds) = element.CurrentBoundingRectangle() else { return false };
            self.field(&element) == Some(Field::Editable) && (bounds.left..bounds.right).contains(&point.x) && (bounds.top..bounds.bottom).contains(&point.y)
        }
    }
}

/// The window that has the keyboard, in whichever app.
fn focused_window() -> Option<HWND> {
    let mut info = GUITHREADINFO { cbSize: size_of::<GUITHREADINFO>() as u32, ..Default::default() };
    unsafe { GetGUIThreadInfo(0, &mut info) }.ok()?;
    (!info.hwndFocus.is_invalid()).then_some(info.hwndFocus)
}

/// Turns the focused field's input method off, such as Japanese input. It would take some of the
/// characters for conversion and enter them late or not at all. It is left off: the characters are still
/// on their way when this app is done. False when it may still be on.
fn input_method_off(focused: HWND) -> bool {
    // From imm.h. The windows crate does not have them.
    const IMC_GETOPENSTATUS: usize = 5;
    const IMC_SETOPENSTATUS: usize = 6;
    let input_method = unsafe { ImmGetDefaultIMEWnd(focused) };
    if input_method.is_invalid() {
        return true;
    }
    let ask = |what| {
        let mut answer = 0;
        let sent = unsafe { SendMessageTimeoutW(input_method, WM_IME_CONTROL, WPARAM(what), LPARAM(0), SMTO_ABORTIFHUNG, ANSWER_LIMIT_MS, Some(&mut answer)) };
        (sent.0 != 0).then_some(answer)
    };
    match ask(IMC_GETOPENSTATUS) {
        Some(0) => true,
        _ => ask(IMC_SETOPENSTATUS).is_some() && ask(IMC_GETOPENSTATUS) == Some(0),
    }
}

fn class_of(window: HWND) -> String {
    let mut name = [0; 64];
    let length = unsafe { GetClassNameW(window, &mut name) };
    String::from_utf16_lossy(&name[..length.max(0) as usize])
}

/// The desktop and the taskbar. Keys typed there pick or open things.
fn is_shell(window: HWND) -> bool {
    matches!(class_of(window).as_str(), "Progman" | "WorkerW" | "Shell_TrayWnd" | "Shell_SecondaryTrayWnd")
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn integrity(process: HANDLE) -> Option<u32> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(process, TOKEN_QUERY, &mut token).ok()?;
        let token = Handle(token);
        // The label and its SID, which has one sub-authority. Words keep the structure aligned.
        let mut buffer = [0_u64; 16];
        let mut length = 0;
        GetTokenInformation(token.0, TokenIntegrityLevel, Some(buffer.as_mut_ptr().cast()), size_of_val(&buffer) as u32, &mut length).ok()?;
        let sid = (*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        Some(*GetSidSubAuthority(sid, u32::from(*GetSidSubAuthorityCount(sid)).checked_sub(1)?))
    }
}

/// Windows drops keystrokes for an app with more rights, without saying so. One whose rights cannot be
/// read counts as such.
fn outranks_this_app(window: HWND) -> bool {
    unsafe {
        let mut id = 0;
        GetWindowThreadProcessId(window, Some(&mut id));
        let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, id) else { return true };
        let process = Handle(process);
        match (integrity(process.0), integrity(GetCurrentProcess())) {
            (Some(theirs), Some(ours)) => theirs > ours,
            _ => true,
        }
    }
}

/// One try at typing the text.
struct Attempt<'a> {
    dragged: &'a DraggedText,
    limit: Instant,
}

impl Attempt<'_> {
    /// Whether to go on. Escape still calls it off, as the drag's own watch for it has ended.
    fn check(&self) -> Result<(), Refusal> {
        if escape_was_pressed() {
            self.dragged.end();
        }
        if !self.dragged.while_live(&mut || {}) {
            return Err(Refusal::Ended);
        }
        if Instant::now() >= self.limit { Err(Refusal::NoField) } else { Ok(()) }
    }

    fn wait_until(&self, ready: impl Fn() -> bool) -> Result<(), Refusal> {
        let limit = Instant::now() + READY_LIMIT;
        loop {
            let ready = ready();
            self.check()?;
            // The time first: an answer that came too late does not count.
            if Instant::now() >= limit {
                return Err(Refusal::NoField);
            }
            if ready {
                return Ok(());
            }
            std::thread::sleep(READY_INTERVAL);
        }
    }
}

/// A held Ctrl or Alt would turn the click or the characters into something else.
fn hands_off() -> bool {
    [VK_CONTROL, VK_SHIFT, VK_MENU, VK_LWIN, VK_RWIN, VK_LBUTTON, VK_RBUTTON].iter().all(|key| unsafe { GetAsyncKeyState(i32::from(key.0)) } >= 0)
}

/// A pixel in the units of an absolute mouse move, which span the whole desktop. Windows rounds down.
fn absolute(pixel: i32, origin: i32, length: i32) -> i32 {
    let (offset, length) = (i64::from(pixel) - i64::from(origin), i64::from(length.max(1)));
    ((offset * 65536 + length - 1) / length) as i32
}

/// Clicks the point in one piece, wherever the pointer has gone since the release.
fn click(point: POINT) -> bool {
    let metric = |index| unsafe { GetSystemMetrics(index) };
    let (down, up) = if metric(SM_SWAPBUTTON) != 0 { (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP) } else { (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP) };
    let (dx, dy) = (absolute(point.x, metric(SM_XVIRTUALSCREEN), metric(SM_CXVIRTUALSCREEN)), absolute(point.y, metric(SM_YVIRTUALSCREEN), metric(SM_CYVIRTUALSCREEN)));
    let mouse = |flags: MOUSE_EVENT_FLAGS| INPUT { r#type: INPUT_MOUSE, Anonymous: INPUT_0 { mi: MOUSEINPUT { dx, dy, dwFlags: flags, ..Default::default() } } };
    let place = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    let inputs = [mouse(place), mouse(place | down), mouse(place | up)];
    unsafe { SendInput(&inputs, size_of::<INPUT>() as i32) as usize == inputs.len() }
}

/// Windows lets a process do this only if the last input was its own. The mouse was pressed in the
/// WebView's process, so an input that does nothing goes first.
fn bring_up(window: HWND) {
    let nothing = INPUT { r#type: INPUT_MOUSE, ..Default::default() };
    unsafe {
        SendInput(&[nothing], size_of::<INPUT>() as i32);
        let _ = SetForegroundWindow(window);
    }
}

/// The keystrokes of a text, erased when dropped.
struct Keystrokes(Vec<INPUT>);

impl Keystrokes {
    fn of(text: &[u16]) -> Self {
        // Sized at once: growing would leave copies behind.
        let mut inputs = Vec::with_capacity(text.len() * 2);
        for unit in text {
            for flags in [KEYBD_EVENT_FLAGS(0), KEYEVENTF_KEYUP] {
                inputs.push(INPUT { r#type: INPUT_KEYBOARD, Anonymous: INPUT_0 { ki: KEYBDINPUT { wScan: *unit, dwFlags: KEYEVENTF_UNICODE | flags, ..Default::default() } } });
            }
        }
        Self(inputs)
    }

    /// Windows puts them in the queue together, so no key of the user's lands in between.
    fn send(&self) -> bool {
        unsafe { SendInput(&self.0, size_of::<INPUT>() as i32) as usize == self.0.len() }
    }
}

impl Drop for Keystrokes {
    fn drop(&mut self) {
        for input in &mut self.0 {
            // Volatile, so that it is not left out for being unused.
            unsafe { std::ptr::write_volatile(input, INPUT::default()) };
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

/// Types the text into the field at the spot. Runs on a thread of its own, as COM and the waiting must
/// not be the window's.
pub fn enter(own_window: HWND, spot: Spot, dragged: &DraggedText) -> Result<(), Refusal> {
    let own_window = own_window.0 as isize;
    std::thread::scope(|scope| scope.spawn(move || enter_here(HWND(own_window as _), spot, dragged)).join()).unwrap_or(Err(Refusal::Failed))
}

fn enter_here(own_window: HWND, Spot { point, window, released }: Spot, dragged: &DraggedText) -> Result<(), Refusal> {
    let attempt = Attempt { dragged, limit: released + TOTAL_LIMIT };
    let screen = Screen::open(own_window).ok_or(Refusal::Failed)?;
    let (root, field) = screen.at(point).ok_or(Refusal::NoField)?;
    // Another window may have come up over the one that was released on.
    if root.0 as isize != window {
        return Err(Refusal::NoField);
    }
    if outranks_this_app(root) {
        return Err(Refusal::Elevated);
    }
    // The text ends with a NUL for the clipboard format.
    if !dragged.read(|text| typable(&text[..text.len() - 1])).ok_or(Refusal::Ended)? {
        return Err(Refusal::Untypable);
    }
    attempt.wait_until(hands_off)?;
    // Brought up first: some windows take the click that activates them for nothing else, and the text
    // would go to the field that had the cursor before.
    bring_up(root);
    attempt.wait_until(|| unsafe { GetForegroundWindow() } == root)?;
    if unsafe { GetAncestor(WindowFromPoint(point), GA_ROOT) } != root {
        return Err(Refusal::NoField);
    }
    let mut clicked = false;
    if !dragged.while_live(&mut || clicked = click(point)) {
        return Err(Refusal::Ended);
    }
    if !clicked {
        return Err(Refusal::Failed);
    }
    if field == Field::Unknown {
        std::thread::sleep(SETTLE);
    }
    attempt.wait_until(|| screen.focused(root, field, point))?;
    let keyboard = focused_window().filter(|focused| unsafe { GetAncestor(*focused, GA_ROOT) } == root).ok_or(Refusal::NoField)?;
    if !input_method_off(keyboard) {
        return Err(Refusal::NoField);
    }
    attempt.wait_until(|| screen.focused(root, field, point))?;
    let sent = dragged.read(|text| {
        // The last look, right before the keys go out: they follow the keyboard, not the point. Waiting
        // for the session may have taken a while.
        if escape_was_pressed() {
            return Err(Refusal::Ended);
        }
        if Instant::now() >= attempt.limit || unsafe { GetForegroundWindow() } != root || focused_window() != Some(keyboard) {
            return Err(Refusal::NoField);
        }
        if Keystrokes::of(&text[..text.len() - 1]).send() { Ok(()) } else { Err(Refusal::Failed) }
    });
    sent.unwrap_or(Err(Refusal::Ended))
}

/// Looks up what is under the resting pointer during a drag, so that the pointer can show that a release
/// there types the text, rather than that it is refused.
#[derive(Default)]
pub struct Watch {
    over: AtomicBool,
    /// Whether an app takes drops where the pointer is. Then there is nothing to look up.
    taken: AtomicBool,
    /// The last point where text can be typed, packed. Zero is none.
    found: AtomicU64,
}

fn pack(point: POINT) -> u64 {
    // The low bit tells a point from none; no screen is that wide.
    (u64::from(point.x as u32) << 33) | (u64::from(point.y as u32 & 0x7fff_ffff) << 1) | 1
}

impl Watch {
    pub fn end(&self) {
        self.over.store(true, Ordering::SeqCst);
    }

    pub fn set_taken(&self, taken: bool) {
        self.taken.store(taken, Ordering::SeqCst);
    }

    fn types_at(&self, point: POINT) -> bool {
        self.found.load(Ordering::SeqCst) == pack(point)
    }

    /// Shows the text cursor where a release types the text, and tells whether it did. Windows would
    /// show there that nothing can be dropped.
    pub fn show_cursor(&self) -> bool {
        let mut point = POINT::default();
        unsafe {
            if self.taken.load(Ordering::SeqCst) || GetCursorPos(&mut point).is_err() || !self.types_at(point) {
                return false;
            }
            let Ok(cursor) = LoadCursorW(None, IDC_IBEAM) else { return false };
            SetCursor(Some(cursor));
        }
        true
    }

    /// Ends by itself once the drag is over. It is never waited for, as an app may be slow to answer.
    pub fn run(&self, own_window: HWND) {
        let Some(screen) = Screen::open(own_window) else { return };
        let (mut last, mut looked_up) = (None, None);
        while !self.over.load(Ordering::SeqCst) {
            let mut point = POINT::default();
            let known = unsafe { GetCursorPos(&mut point) }.is_ok().then_some(point);
            if known.is_some() && known == last && known != looked_up && !self.taken.load(Ordering::SeqCst) {
                looked_up = known;
                let found = if screen.at(point).is_some() { pack(point) } else { 0 };
                self.found.store(found, Ordering::SeqCst);
            }
            last = known;
            std::thread::sleep(WATCH_INTERVAL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::Accessibility::{UIA_ButtonControlTypeId, UIA_ListItemControlTypeId};

    fn seen(kind: UIA_CONTROLTYPE_ID, read_only: Option<bool>) -> Seen {
        Seen { kind, enabled: true, focusable: true, read_only, parts: false }
    }

    #[test]
    fn a_field_that_takes_text_is_typed_into() {
        assert_eq!(classify(seen(UIA_EditControlTypeId, Some(false))), Some(Field::Editable));
        assert_eq!(classify(seen(UIA_EditControlTypeId, None)), Some(Field::Editable));
        assert_eq!(classify(seen(UIA_ComboBoxControlTypeId, Some(false))), Some(Field::Editable));
        assert_eq!(classify(seen(UIA_DocumentControlTypeId, Some(false))), Some(Field::Editable));
        assert_eq!(classify(seen(UIA_EditControlTypeId, Some(true))), None, "a read-only field");
        assert_eq!(classify(Seen { enabled: false, ..seen(UIA_EditControlTypeId, Some(false)) }), None, "a disabled field");
    }

    #[test]
    fn what_is_surely_no_field_is_left_alone() {
        for kind in [UIA_ButtonControlTypeId, UIA_ListItemControlTypeId, UIA_TextControlTypeId, UIA_TitleBarControlTypeId, UIA_ComboBoxControlTypeId] {
            assert_eq!(classify(seen(kind, None)), None, "{kind:?}");
        }
        assert_eq!(classify(seen(UIA_DocumentControlTypeId, Some(true))), None, "a web page");
        assert_eq!(classify(Seen { parts: true, ..seen(UIA_WindowControlTypeId, None) }), None, "the space between a window's controls");
    }

    #[test]
    fn a_window_that_describes_nothing_is_typed_into() {
        for kind in [UIA_PaneControlTypeId, UIA_WindowControlTypeId, UIA_CustomControlTypeId, UIA_DocumentControlTypeId] {
            assert_eq!(classify(seen(kind, None)), Some(Field::Unknown), "{kind:?}");
        }
    }

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn a_password_with_a_control_character_is_not_typed() {
        assert!(typable(&units("pass ワード 𠮷!")));
        for text in ["", "a\nb", "a\r", "\tb", "a\u{1b}", "a\u{85}"] {
            assert!(!typable(&units(text)), "{text:?}");
        }
        assert!(!typable(&[0xd842]), "half of a character");
        assert!(typable(&vec![0x61; MAX_UNITS]) && !typable(&vec![0x61; MAX_UNITS + 1]));
    }

    #[test]
    fn each_unit_is_pressed_and_let_go_as_a_character() {
        let keys = Keystrokes::of(&units("a𠮷"));
        let sent: Vec<(u16, u16, bool)> = keys.0.iter().map(|input| {
            assert_eq!(input.r#type, INPUT_KEYBOARD);
            let key = unsafe { input.Anonymous.ki };
            assert!(key.dwFlags.contains(KEYEVENTF_UNICODE));
            (key.wVk.0, key.wScan, key.dwFlags.contains(KEYEVENTF_KEYUP))
        }).collect();
        assert_eq!(sent, [(0, 0x61, false), (0, 0x61, true), (0, 0xd842, false), (0, 0xd842, true), (0, 0xdfb7, false), (0, 0xdfb7, true)]);
    }

    #[test]
    fn a_click_lands_on_the_pixel_that_was_released_on() {
        for (origin, length) in [(0, 1920), (-1920, 4480), (0, 2560), (-3840, 7680)] {
            for pixel in [origin, origin + 1, origin + length / 3, origin + length - 1] {
                let landed = i64::from(absolute(pixel, origin, length)) * i64::from(length) / 65536 + i64::from(origin);
                assert_eq!(landed, i64::from(pixel), "{pixel} in {origin}+{length}");
            }
        }
    }

    #[test]
    fn only_the_point_that_was_looked_up_counts() {
        let watch = Watch::default();
        assert!(!watch.types_at(POINT::default()), "nothing was looked up yet");
        for point in [POINT { x: 0, y: 0 }, POINT { x: -5, y: 7 }, POINT { x: 3000, y: -40 }] {
            watch.found.store(pack(point), Ordering::SeqCst);
            assert!(watch.types_at(point));
            assert!(!watch.types_at(POINT { x: point.x + 1, ..point }) && !watch.types_at(POINT { y: point.y + 1, ..point }));
        }
    }

    #[test]
    fn this_process_does_not_outrank_itself() {
        assert!(integrity(unsafe { GetCurrentProcess() }).is_some());
    }
}
