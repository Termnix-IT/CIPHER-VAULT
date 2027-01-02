//! Dragging a login's ID, or its password, still masked, into another app's field. The password's drag is
//! off until the user turns it on in the settings. The screen names only the entry: the value is read
//! from the vault here and handed to the window under the pointer by OLE.
//!
//! An HTML drag cannot be called off by the page once it has started, so it could outlive a lock. Here
//! the app owns the data object and the drag source: a lock erases the text at once, every later read
//! is refused, and the drag is cancelled. What a window has already read cannot be taken back.
//!
//! Where no window takes the drop, the caller types the text instead (drop_typing.rs).

use crate::drop_typing::Watch;
use crate::errors::DesktopError;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    COLORREF, DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, DV_E_FORMATETC, DV_E_TYMED, E_FAIL, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY,
    GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, OLE_E_ADVISENOTSUPPORTED, POINT, RECT, S_OK, SIZE, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection, CreateFontW, DEFAULT_CHARSET, DIB_RGB_COLORS, DT_CALCRECT, DT_CENTER, DT_SINGLELINE,
    DT_VCENTER, DeleteDC, DeleteObject, DrawTextW, GdiFlush, HBITMAP, HGDIOBJ, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, DATADIR_GET, DVASPECT_CONTENT, FORMATETC, IAdviseSink, IDataObject, IDataObject_Impl, IEnumFORMATETC, IEnumSTATDATA,
    STGMEDIUM, TYMED_HGLOBAL, TYMED_ISTREAM,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::Win32::System::Ole::{
    CF_UNICODETEXT, CLIPBOARD_FORMAT, DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_NONE, DoDragDrop, IDropSource, IDropSource_Impl, OleDuplicateData, OleInitialize,
    OleUninitialize, ReleaseStgMedium,
};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::System::SystemServices::{MK_LBUTTON, MK_RBUTTON, MODIFIERKEYS_FLAGS};
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, VK_ESCAPE, VK_LBUTTON, VK_RBUTTON,
};
use windows::Win32::UI::Shell::{CLSID_DragDropHelper, IDragSourceHelper, SHCreateStdEnumFmtEtc, SHDRAGIMAGE};
use windows::Win32::UI::WindowsAndMessaging::{
    GA_ROOT, GUITHREADINFO, GetAncestor, GetCursorPos, GetGUIThreadInfo, GetSystemMetrics, KillTimer, PostMessageW, SM_SWAPBUTTON, SetTimer, WM_MOUSEMOVE,
    WindowFromPoint,
};
use windows::core::{BOOL, HRESULT, Ref, implement, w};
use zeroize::Zeroizing;

/// A drag lasts no longer than a copy stays on the clipboard.
const MAX_DURATION: Duration = Duration::from_secs(30);

/// How soon a drag held still notices Escape or the end of its session.
const CHECK_INTERVAL: Duration = Duration::from_millis(50);

/// Runs the action if the vault is still open in the session that began the drag, and tells whether it
/// was. A lock waits for the action, so once the vault is locked no text leaves.
pub type WhileCurrent = Box<dyn Fn(&mut dyn FnMut()) -> bool + Send + Sync>;

/// The text of one drag. It leaves this struct only into memory handed to the window that asks for it.
pub struct DraggedText {
    text: Mutex<Option<Zeroizing<Vec<u16>>>>,
    session: WhileCurrent,
    deadline: Instant,
    ended: AtomicBool,
}

impl DraggedText {
    fn new(text: &str, session: WhileCurrent) -> Self {
        let text = Zeroizing::new(text.encode_utf16().chain([0]).collect());
        Self { text: Mutex::new(Some(text)), session, deadline: Instant::now() + MAX_DURATION, ended: AtomicBool::new(false) }
    }

    fn live(&self) -> bool {
        self.while_live(&mut || {})
    }

    /// Runs the action while the text may still leave, and tells whether it did.
    pub fn while_live(&self, action: &mut dyn FnMut()) -> bool {
        let current = || !self.ended.load(Ordering::SeqCst) && Instant::now() < self.deadline;
        let mut ran = false;
        // Asked again once the session is held: waiting for it may have taken a while.
        current()
            && (self.session)(&mut || {
                if current() {
                    action();
                    ran = true;
                }
            })
            && ran
    }

    /// Erases the text. Nothing is readable from here on, even by a window that keeps the data object.
    pub fn end(&self) {
        self.ended.store(true, Ordering::SeqCst);
        // A poisoned lock must not keep the text.
        drop(self.text.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take());
    }

    pub fn read<T>(&self, use_text: impl FnOnce(&[u16]) -> T) -> Option<T> {
        let (mut use_text, mut result) = (Some(use_text), None);
        self.while_live(&mut || {
            if let Ok(text) = self.text.lock()
                && let Some(text) = text.as_ref()
                && let Some(use_text) = use_text.take()
            {
                result = Some(use_text(text));
            }
        });
        if result.is_none() {
            self.end();
        }
        result
    }
}

/// What of a login is dragged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    LoginId,
    Password,
}

/// The one drag that may run, that of a password only while the setting is on. Locking, quitting and
/// hiding the window call `cancel`.
#[derive(Default)]
pub struct PasswordDrag {
    enabled: AtomicBool,
    current: Mutex<Option<Arc<DraggedText>>>,
    /// How often drags were called off, so that a drag still being prepared is called off as well.
    cancels: AtomicU64,
}

impl PasswordDrag {
    /// Follows the setting. Turning it off also ends a drag in progress.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
        if !enabled {
            self.cancel();
        }
    }

    pub fn require_enabled(&self, field: Field) -> Result<(), DesktopError> {
        if field == Field::LoginId || self.enabled.load(Ordering::SeqCst) { Ok(()) } else { Err(DesktopError::DragDisabled) }
    }

    /// Taken before the value is read. `begin` refuses it when a cancel came in between.
    pub fn ticket(&self) -> u64 {
        self.cancels.load(Ordering::SeqCst)
    }

    pub fn begin(&self, field: Field, ticket: u64, text: &str, session: WhileCurrent) -> Result<Arc<DraggedText>, DesktopError> {
        let mut current = self.current.lock().map_err(|_| DesktopError::DragFailed)?;
        // Asked again under the lock: a drag begun after the setting went off would not be cancelled.
        self.require_enabled(field)?;
        // The window that takes the text reads it up to the first NUL, so a part of it would be entered.
        if ticket != self.ticket() || text.contains('\0') {
            return Err(DesktopError::DragFailed);
        }
        if current.is_some() {
            return Err(DesktopError::DragBusy);
        }
        let dragged = Arc::new(DraggedText::new(text, session));
        *current = Some(Arc::clone(&dragged));
        Ok(dragged)
    }

    pub fn finish(&self, dragged: &Arc<DraggedText>) {
        dragged.end();
        if let Ok(mut current) = self.current.lock()
            && current.as_ref().is_some_and(|active| Arc::ptr_eq(active, dragged))
        {
            *current = None;
        }
    }

    /// Erases the text at once. `check_until` sees it and ends the drag itself.
    pub fn cancel(&self) {
        let current = {
            let current = self.current.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            self.cancels.fetch_add(1, Ordering::SeqCst);
            current.clone()
        };
        if let Some(dragged) = current {
            dragged.end();
        }
    }
}

/// OLE asks the source whether to go on only when the mouse or keyboard does something, so a drag held
/// still would stay until the next movement. A mouse message to the window that OLE captures the mouse
/// with makes it ask now. It stays within this app, so it works on a locked screen too.
fn wake(dragging_thread: u32) {
    let mut info = GUITHREADINFO { cbSize: size_of::<GUITHREADINFO>() as u32, ..Default::default() };
    unsafe {
        if GetGUIThreadInfo(dragging_thread, &mut info).is_ok() && !info.hwndCapture.is_invalid() {
            let _ = PostMessageW(Some(info.hwndCapture), WM_MOUSEMOVE, WPARAM(0), LPARAM(0));
        }
    }
}

/// What OLE is told at each step, apart from where the pointer is.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Continue,
    Drop,
    Cancel,
}

fn step(live: bool, escape: bool, keys: MODIFIERKEYS_FLAGS, over_own_window: impl FnOnce() -> bool) -> Step {
    if !live || escape || keys.contains(MK_RBUTTON) {
        return Step::Cancel;
    }
    if keys.contains(MK_LBUTTON) {
        return Step::Continue;
    }
    // Dropped on this app, a password would be shown in the search field or a form.
    if over_own_window() { Step::Cancel } else { Step::Drop }
}

#[implement(IDropSource)]
struct Source {
    dragged: Arc<DraggedText>,
    own_window: HWND,
    watch: Arc<Watch>,
    /// Whether the window under the pointer offers to take the text.
    offered: Cell<bool>,
    /// Where the button was released with no window offering to take the text.
    refused_at: Rc<Cell<Option<Spot>>>,
}

impl IDropSource_Impl for Source_Impl {
    fn QueryContinueDrag(&self, escape: BOOL, keys: MODIFIERKEYS_FLAGS) -> HRESULT {
        match step(self.dragged.live(), escape.as_bool(), keys, || pointer_is_over(self.own_window)) {
            Step::Continue => S_OK,
            Step::Drop => {
                self.refused_at.set(if self.offered.get() { None } else { Spot::under_pointer() });
                DRAGDROP_S_DROP
            }
            Step::Cancel => {
                self.dragged.end();
                DRAGDROP_S_CANCEL
            }
        }
    }

    fn GiveFeedback(&self, effect: DROPEFFECT) -> HRESULT {
        let offered = effect != DROPEFFECT_NONE;
        self.offered.set(offered);
        self.watch.set_taken(offered);
        if self.watch.show_cursor() { S_OK } else { DRAGDROP_S_USEDEFAULTCURSORS }
    }
}

fn pointer() -> Option<POINT> {
    let mut point = POINT::default();
    unsafe { GetCursorPos(&mut point) }.is_ok().then_some(point)
}

fn pointer_is_over(window: HWND) -> bool {
    // Where the pointer is must be known for a drop to go anywhere.
    let Some(point) = pointer() else { return true };
    unsafe { GetAncestor(WindowFromPoint(point), GA_ROOT) == window }
}

/// Offers the text in one format. The other formats are the shell's own, for drawing the drag image.
#[implement(IDataObject)]
struct Data {
    dragged: Arc<DraggedText>,
    image_formats: RefCell<Vec<(FORMATETC, STGMEDIUM)>>,
}

fn text_format() -> FORMATETC {
    FORMATETC { cfFormat: CF_UNICODETEXT.0, ptd: std::ptr::null_mut(), dwAspect: DVASPECT_CONTENT.0, lindex: -1, tymed: TYMED_HGLOBAL.0 as u32 }
}

fn global_text(text: &[u16]) -> windows::core::Result<STGMEDIUM> {
    unsafe {
        let memory = GlobalAlloc(GMEM_MOVEABLE, size_of_val(text)).map_err(|_| E_OUTOFMEMORY)?;
        let target = GlobalLock(memory).cast::<u16>();
        if target.is_null() {
            let _ = GlobalFree(Some(memory));
            return Err(E_OUTOFMEMORY.into());
        }
        std::ptr::copy_nonoverlapping(text.as_ptr(), target, text.len());
        let _ = GlobalUnlock(memory);
        let mut medium = STGMEDIUM { tymed: TYMED_HGLOBAL.0 as u32, ..Default::default() };
        medium.u.hGlobal = memory;
        Ok(medium)
    }
}

/// A second reference to what the shell stored, for the window that draws the drag image.
fn duplicate(format: &FORMATETC, medium: &STGMEDIUM) -> windows::core::Result<STGMEDIUM> {
    unsafe {
        let mut copy = STGMEDIUM { tymed: medium.tymed, ..Default::default() };
        if medium.tymed == TYMED_HGLOBAL.0 as u32 {
            let handle = OleDuplicateData(HANDLE(medium.u.hGlobal.0), CLIPBOARD_FORMAT(format.cfFormat), GMEM_MOVEABLE);
            if handle.is_invalid() {
                return Err(E_OUTOFMEMORY.into());
            }
            copy.u.hGlobal = HGLOBAL(handle.0);
        } else if medium.tymed == TYMED_ISTREAM.0 as u32 {
            copy.u.pstm = std::mem::ManuallyDrop::new((*medium.u.pstm).clone());
        } else {
            return Err(DV_E_TYMED.into());
        }
        Ok(copy)
    }
}

impl IDataObject_Impl for Data_Impl {
    fn GetData(&self, format: *const FORMATETC) -> windows::core::Result<STGMEDIUM> {
        let Some(format) = (unsafe { format.as_ref() }) else { return Err(E_INVALIDARG.into()) };
        if format.cfFormat == CF_UNICODETEXT.0 {
            if format.tymed & TYMED_HGLOBAL.0 as u32 == 0 || format.dwAspect != DVASPECT_CONTENT.0 {
                return Err(DV_E_TYMED.into());
            }
            return self.dragged.read(global_text).unwrap_or_else(|| Err(DV_E_FORMATETC.into()));
        }
        // A COM call may come back in while one is at work here, and a panic must not cross into OLE.
        let stored = self.image_formats.try_borrow().map_err(|_| E_FAIL)?;
        let (found, medium) = stored.iter().find(|(stored, _)| stored.cfFormat == format.cfFormat && stored.tymed & format.tymed != 0).ok_or(DV_E_FORMATETC)?;
        duplicate(found, medium)
    }

    fn GetDataHere(&self, _format: *const FORMATETC, _medium: *mut STGMEDIUM) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn QueryGetData(&self, format: *const FORMATETC) -> HRESULT {
        let Some(format) = (unsafe { format.as_ref() }) else { return E_INVALIDARG };
        let offered = if format.cfFormat == CF_UNICODETEXT.0 {
            format.tymed & TYMED_HGLOBAL.0 as u32 != 0 && self.dragged.live()
        } else {
            self.image_formats.try_borrow().is_ok_and(|stored| stored.iter().any(|(stored, _)| stored.cfFormat == format.cfFormat && stored.tymed & format.tymed != 0))
        };
        if offered { S_OK } else { DV_E_FORMATETC }
    }

    fn GetCanonicalFormatEtc(&self, _format: *const FORMATETC, canonical: *mut FORMATETC) -> HRESULT {
        if let Some(canonical) = unsafe { canonical.as_mut() } {
            canonical.ptd = std::ptr::null_mut();
        }
        E_NOTIMPL
    }

    /// The shell stores the drag image here. Nothing may replace the text.
    fn SetData(&self, format: *const FORMATETC, medium: *const STGMEDIUM, release: BOOL) -> windows::core::Result<()> {
        let (Some(format), Some(medium)) = (unsafe { format.as_ref() }, unsafe { medium.as_ref() }) else { return Err(E_INVALIDARG.into()) };
        if format.cfFormat == CF_UNICODETEXT.0 {
            return Err(DV_E_FORMATETC.into());
        }
        // Checked before anything is taken over: on an error the medium stays the caller's.
        if medium.tymed != TYMED_HGLOBAL.0 as u32 && medium.tymed != TYMED_ISTREAM.0 as u32 {
            return Err(DV_E_TYMED.into());
        }
        let kept = if release.as_bool() { medium.clone() } else { duplicate(format, medium)? };
        let Ok(mut stored) = self.image_formats.try_borrow_mut() else {
            if !release.as_bool() {
                unsafe { ReleaseStgMedium(&mut { kept }) };
            }
            return Err(E_FAIL.into());
        };
        let old = stored.iter().position(|(stored, _)| stored.cfFormat == format.cfFormat).map(|index| stored.remove(index));
        stored.push((FORMATETC { ptd: std::ptr::null_mut(), ..*format }, kept));
        drop(stored);
        // Released last: releasing may call back in.
        if let Some((_, mut old)) = old {
            unsafe { ReleaseStgMedium(&mut old) };
        }
        Ok(())
    }

    fn EnumFormatEtc(&self, direction: u32) -> windows::core::Result<IEnumFORMATETC> {
        if direction != DATADIR_GET.0 as u32 {
            return Err(E_NOTIMPL.into());
        }
        let formats: Vec<FORMATETC> = std::iter::once(text_format()).chain(self.image_formats.try_borrow().map_err(|_| E_FAIL)?.iter().map(|(format, _)| *format)).collect();
        unsafe { SHCreateStdEnumFmtEtc(&formats) }
    }

    fn DAdvise(&self, _format: *const FORMATETC, _flags: u32, _sink: Ref<IAdviseSink>) -> windows::core::Result<u32> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn DUnadvise(&self, _connection: u32) -> windows::core::Result<()> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn EnumDAdvise(&self) -> windows::core::Result<IEnumSTATDATA> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }
}

impl Drop for Data {
    fn drop(&mut self) {
        for (_, mut medium) in self.image_formats.get_mut().drain(..) {
            unsafe { ReleaseStgMedium(&mut medium) };
        }
    }
}

/// The label drawn beside the pointer: the field's name and a mask, never the value.
fn label_bitmap(label: &str, dpi: u32) -> Option<(HBITMAP, SIZE)> {
    let scale = |value: i32| value * dpi as i32 / 96;
    unsafe {
        let dc = CreateCompatibleDC(None);
        if dc.is_invalid() {
            return None;
        }
        let font = CreateFontW(-scale(12), 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, Default::default(), Default::default(), Default::default(), 0, w!("Yu Gothic UI"));
        let old_font = SelectObject(dc, font.into());
        let mut text: Vec<u16> = label.encode_utf16().collect();
        let mut bounds = RECT::default();
        DrawTextW(dc, &mut text, &mut bounds, DT_CALCRECT | DT_SINGLELINE);
        let size = SIZE { cx: bounds.right + scale(20), cy: bounds.bottom + scale(10) };
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32, biWidth: size.cx, biHeight: -size.cy, biPlanes: 1, biBitCount: 32, biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut();
        let bitmap = CreateDIBSection(Some(dc), &info, DIB_RGB_COLORS, &mut bits, None, 0);
        let drawn = bitmap.ok().filter(|_| !bits.is_null()).inspect(|bitmap| {
            let pixels = std::slice::from_raw_parts_mut(bits.cast::<u32>(), (size.cx * size.cy) as usize);
            pixels.fill(0x0022_272e);
            let old_bitmap = SelectObject(dc, (*bitmap).into());
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, COLORREF(0x00e8_e4e0));
            bounds = RECT { left: 0, top: 0, right: size.cx, bottom: size.cy };
            DrawTextW(dc, &mut text, &mut bounds, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            let _ = GdiFlush();
            // GDI leaves the alpha of what it draws at zero, which the shell would show as nothing.
            for pixel in pixels {
                *pixel |= 0xff00_0000;
            }
            SelectObject(dc, old_bitmap);
        });
        SelectObject(dc, old_font);
        let _ = DeleteObject(HGDIOBJ(font.0));
        let _ = DeleteDC(dc);
        drawn.map(|bitmap| (bitmap, size))
    }
}

/// Without the image the drag works the same, with only Windows' own cursor.
fn attach_image(data: &IDataObject, label: &str, window: HWND) {
    unsafe {
        let Ok(helper) = CoCreateInstance::<_, IDragSourceHelper>(&CLSID_DragDropHelper, None, CLSCTX_INPROC_SERVER) else { return };
        let Some((bitmap, size)) = label_bitmap(label, GetDpiForWindow(window).max(96)) else { return };
        let image = SHDRAGIMAGE { sizeDragImage: size, ptOffset: POINT { x: 12, y: 12 }, hbmpDragImage: bitmap, crColorKey: COLORREF(0xffff_ffff) };
        // The helper owns the bitmap once it has accepted it.
        if helper.InitializeFromBitmap(&image, data).is_err() {
            let _ = DeleteObject(HGDIOBJ(bitmap.0));
        }
    }
}

/// The button that drags, when the user swapped them in Windows.
fn primary_button_is_down() -> bool {
    let button = if unsafe { GetSystemMetrics(SM_SWAPBUTTON) } != 0 { VK_RBUTTON } else { VK_LBUTTON };
    unsafe { GetAsyncKeyState(i32::from(button.0)) < 0 }
}

/// Whether Escape is down, or was pressed since the last call.
pub fn escape_was_pressed() -> bool {
    unsafe { GetAsyncKeyState(i32::from(VK_ESCAPE.0)) != 0 }
}

/// OLE looks for Escape among the messages of the thread that drags, but the keyboard belongs to the
/// WebView's own process, so it never sees one. This ends the drag for it, and also when the session
/// or the time runs out while the mouse is held still.
fn check_until(over: &AtomicBool, dragged: &DraggedText, dragging_thread: u32) {
    while !over.load(Ordering::SeqCst) {
        if escape_was_pressed() || !dragged.live() {
            dragged.end();
            wake(dragging_thread);
        }
        std::thread::sleep(CHECK_INTERVAL);
    }
}

thread_local! {
    static WATCH: RefCell<Option<Arc<Watch>>> = const { RefCell::new(None) };
}

/// Sets the cursor of a pointer that rests. OLE asks for it only when the mouse moves, and what is under
/// the pointer is known only after it has come to rest. The loop that runs the drag serves the timer.
struct CursorTimer(usize);

impl CursorTimer {
    fn start(watch: &Arc<Watch>) -> Self {
        WATCH.set(Some(Arc::clone(watch)));
        Self(unsafe { SetTimer(None, 0, CHECK_INTERVAL.as_millis() as u32, Some(Self::tick)) })
    }

    unsafe extern "system" fn tick(_window: HWND, _message: u32, _timer: usize, _time: u32) {
        WATCH.with_borrow(|watch| watch.as_ref().map(|watch| watch.show_cursor()));
    }
}

impl Drop for CursorTimer {
    fn drop(&mut self) {
        let _ = unsafe { KillTimer(None, self.0) };
        WATCH.set(None);
    }
}

struct Ole;

impl Ole {
    fn start() -> Option<Self> {
        // Made only on success: dropping it uninitializes.
        unsafe { OleInitialize(None) }.is_ok().then(|| Self)
    }
}

impl Drop for Ole {
    fn drop(&mut self) {
        unsafe { OleUninitialize() };
    }
}

/// Where the button was released, and the window that was there at that moment.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Spot {
    pub point: POINT,
    /// A handle as a number, which may go to another thread.
    pub window: isize,
    pub released: Instant,
}

impl Spot {
    fn under_pointer() -> Option<Self> {
        let point = pointer()?;
        Some(Self { point, window: unsafe { GetAncestor(WindowFromPoint(point), GA_ROOT) }.0 as isize, released: Instant::now() })
    }
}

/// How a drag ended.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Outcome {
    /// Another window took the text.
    Taken,
    /// The button was released here, over another app that takes no drop.
    Refused(Spot),
    Cancelled,
}

/// Runs the drag on the window's own thread and returns once the button is released or it is cancelled.
/// The caller erases the text afterwards.
pub fn run(window: HWND, dragged: &Arc<DraggedText>, label: &str) -> windows::core::Result<Outcome> {
    let _ole = Ole::start().ok_or(E_FAIL)?;
    // The request came through the page, so the button may be up again already. A drag started now
    // would drop at once on whatever is under the pointer.
    if !primary_button_is_down() || !dragged.live() {
        return Ok(Outcome::Cancelled);
    }
    let data: IDataObject = Data { dragged: Arc::clone(dragged), image_formats: RefCell::new(Vec::new()) }.into();
    let (watch, refused_at) = (Arc::new(Watch::default()), Rc::new(Cell::new(None)));
    let source: IDropSource = Source { dragged: Arc::clone(dragged), own_window: window, watch: Arc::clone(&watch), offered: Cell::new(false), refused_at: Rc::clone(&refused_at) }.into();
    attach_image(&data, label, window);
    let mut effect = DROPEFFECT_NONE;
    // A press from before the drag must not cancel it.
    escape_was_pressed();
    let over = AtomicBool::new(false);
    let dragging_thread = unsafe { GetCurrentThreadId() };
    let (watching, own_window) = (Arc::clone(&watch), window.0 as isize);
    std::thread::spawn(move || watching.run(HWND(own_window as _)));
    let _cursor = CursorTimer::start(&watch);
    let result = std::thread::scope(|scope| {
        scope.spawn(|| check_until(&over, dragged, dragging_thread));
        let result = unsafe { DoDragDrop(&data, &source, DROPEFFECT_COPY, &mut effect) };
        over.store(true, Ordering::SeqCst);
        result
    });
    watch.end();
    // A drop and a cancel are both success codes.
    result.ok()?;
    // An app that offered to take the text and then did not may have entered it all the same, so it is
    // not typed there.
    Ok(match refused_at.get() {
        _ if result == DRAGDROP_S_DROP && effect != DROPEFFECT_NONE => Outcome::Taken,
        Some(spot) => Outcome::Refused(spot),
        None => Outcome::Cancelled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELD: MODIFIERKEYS_FLAGS = MK_LBUTTON;
    const RELEASED: MODIFIERKEYS_FLAGS = MODIFIERKEYS_FLAGS(0);

    fn started() -> PasswordDrag {
        let drag = PasswordDrag::default();
        drag.set_enabled(true);
        drag
    }

    /// The session of a vault that stays open.
    fn open() -> WhileCurrent {
        Box::new(|action| {
            action();
            true
        })
    }

    fn begin(drag: &PasswordDrag, text: &str, session: WhileCurrent) -> Result<Arc<DraggedText>, DesktopError> {
        drag.begin(Field::Password, drag.ticket(), text, session)
    }

    fn text_of(dragged: &DraggedText) -> Option<String> {
        dragged.read(|text| String::from_utf16(text).unwrap())
    }

    #[test]
    fn nothing_is_dragged_until_the_setting_is_on() {
        let drag = PasswordDrag::default();
        assert_eq!(drag.require_enabled(Field::Password), Err(DesktopError::DragDisabled));
        assert_eq!(begin(&drag, "secret", open()).err(), Some(DesktopError::DragDisabled));
        drag.set_enabled(true);
        assert_eq!(drag.require_enabled(Field::Password), Ok(()));
        let dragged = begin(&drag, "secret", open()).unwrap();
        assert_eq!(text_of(&dragged).as_deref(), Some("secret\0"));
        drag.set_enabled(false);
        assert_eq!(text_of(&dragged), None, "turning it off erases the text of a drag in progress");
    }

    #[test]
    fn a_login_id_is_dragged_without_the_setting() {
        let drag = PasswordDrag::default();
        assert_eq!(drag.require_enabled(Field::LoginId), Ok(()));
        let dragged = drag.begin(Field::LoginId, drag.ticket(), "user", open()).unwrap();
        assert_eq!(text_of(&dragged).as_deref(), Some("user\0"));
        drag.cancel();
        assert_eq!(text_of(&dragged), None, "a lock ends it like any other");
    }

    #[test]
    fn one_drag_runs_at_a_time() {
        let drag = started();
        let first = begin(&drag, "first", open()).unwrap();
        assert_eq!(begin(&drag, "second", open()).err(), Some(DesktopError::DragBusy));
        assert_eq!(text_of(&first).as_deref(), Some("first\0"), "a refused drag leaves the running one as it is");
        drag.finish(&first);
        assert_eq!(text_of(&first), None, "nothing is left to read once the drag is over");
        let second = begin(&drag, "second", open()).unwrap();
        // The end of an older drag must not end the one that runs now.
        drag.finish(&first);
        assert_eq!(begin(&drag, "third", open()).err(), Some(DesktopError::DragBusy));
        assert_eq!(text_of(&second).as_deref(), Some("second\0"));
    }

    #[test]
    fn a_cancelled_drag_can_no_longer_be_read_or_dropped() {
        let drag = started();
        let dragged = begin(&drag, "secret", open()).unwrap();
        drag.cancel();
        assert!(!dragged.live());
        assert_eq!(text_of(&dragged), None);
        assert_eq!(step(dragged.live(), false, HELD, || false), Step::Cancel);
        assert_eq!(step(dragged.live(), false, RELEASED, || false), Step::Cancel);
    }

    #[test]
    fn a_drag_being_prepared_is_cancelled_too() {
        let drag = started();
        let ticket = drag.ticket();
        drag.cancel();
        assert_eq!(drag.begin(Field::Password, ticket, "secret", open()).err(), Some(DesktopError::DragFailed));
        assert!(begin(&drag, "secret", open()).is_ok(), "the next drag is not affected");
    }

    #[test]
    fn a_password_that_would_be_cut_short_is_not_dragged() {
        assert_eq!(begin(&started(), "front\0back", open()).err(), Some(DesktopError::DragFailed));
    }

    #[test]
    fn the_end_of_the_session_erases_the_text_at_the_next_read() {
        let session = Arc::new(AtomicBool::new(true));
        let current = Arc::clone(&session);
        let dragged = begin(&started(), "secret", Box::new(move |action| { let open = current.load(Ordering::SeqCst); if open { action(); } open })).unwrap();
        assert!(text_of(&dragged).is_some());
        session.store(false, Ordering::SeqCst);
        assert_eq!(text_of(&dragged), None);
        session.store(true, Ordering::SeqCst);
        assert_eq!(text_of(&dragged), None, "a new session does not bring the text back");
        assert!(dragged.text.lock().unwrap().is_none(), "the text itself is gone");
    }

    #[test]
    fn a_drag_ends_at_its_time_limit() {
        let mut dragged = DraggedText::new("secret", open());
        assert!(dragged.live());
        dragged.deadline = Instant::now();
        assert!(!dragged.live());
        assert_eq!(text_of(&dragged), None);
    }

    #[test]
    fn a_drag_that_ends_while_waiting_for_the_session_gives_no_text() {
        let drag = Arc::new(started());
        let meanwhile = Arc::clone(&drag);
        let dragged = begin(&drag, "secret", Box::new(move |action| { meanwhile.cancel(); action(); true })).unwrap();
        assert_eq!(text_of(&dragged), None);
    }

    #[test]
    fn only_a_release_over_another_window_drops() {
        assert_eq!(step(true, false, HELD, || panic!("not asked while the button is held")), Step::Continue);
        assert_eq!(step(true, false, RELEASED, || false), Step::Drop);
        assert_eq!(step(true, false, RELEASED, || true), Step::Cancel, "this app's own window");
        assert_eq!(step(true, true, HELD, || false), Step::Cancel, "Escape");
        assert_eq!(step(true, false, HELD | MK_RBUTTON, || false), Step::Cancel, "the right button");
        assert_eq!(step(false, false, HELD, || false), Step::Cancel, "a lock");
    }

    #[test]
    fn the_data_object_offers_the_text_only_while_the_drag_is_live() {
        let drag = started();
        let dragged = begin(&drag, "pass ワード", open()).unwrap();
        let data: IDataObject = Data { dragged: Arc::clone(&dragged), image_formats: RefCell::new(Vec::new()) }.into();
        unsafe {
            assert_eq!(data.QueryGetData(&text_format()), S_OK);
            let mut medium = data.GetData(&text_format()).unwrap();
            let memory = GlobalLock(medium.u.hGlobal).cast::<u16>();
            let handed: Vec<u16> = (0..).map(|index| *memory.add(index)).take_while(|unit| *unit != 0).collect();
            let _ = GlobalUnlock(medium.u.hGlobal);
            ReleaseStgMedium(&mut medium);
            assert_eq!(String::from_utf16(&handed).unwrap(), "pass ワード");
            // A window under the pointer cannot replace the text that another one will take.
            let mut other = global_text(&[0x41, 0]).unwrap();
            assert!(data.SetData(&text_format(), &other, false).is_err());
            ReleaseStgMedium(&mut other);
            drag.cancel();
            assert_eq!(data.QueryGetData(&text_format()), DV_E_FORMATETC);
            assert!(data.GetData(&text_format()).is_err(), "a window that keeps the object gets nothing more");
        }
    }
}
