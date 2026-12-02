//! Starting the app when the user signs in to Windows. The entry is the usual per-user one under
//! HKCU\Software\Microsoft\Windows\CurrentVersion\Run, and the registry itself is the setting, so
//! removing the entry elsewhere turns it off here too. The app started this way stays in the tray
//! with the vault locked: a new process never holds a key.
//!
//! Only the app on the released data folder may register itself, because the entry cannot carry a
//! test folder (CIPHER_VAULT_DATA_DIR) and would start the app on the real vault. The e2e build
//! writes a file in its test folder instead, so the checks never touch the real entry.

use crate::errors::DesktopError;
use serde_json::{Value, json};
use std::path::PathBuf;

/// The argument the entry passes. The app then starts in the tray without showing its window.
pub const ARGUMENT: &str = "--autostart";

pub struct Autostart {
    store: Store,
    command: Option<String>,
}

// The e2e build only ever uses its file.
#[cfg_attr(feature = "e2e", allow(dead_code))]
enum Store {
    /// Released data folder: the Run entry named after the product.
    Registry { name: String },
    /// A test or development folder: not available.
    Unavailable,
    #[cfg(feature = "e2e")]
    File(PathBuf),
}

/// The entry's command line: the program, quoted because the path has spaces, and the argument.
pub fn command_line(program: &std::path::Path) -> String {
    format!("\"{}\" {ARGUMENT}", program.display())
}

/// Task Manager and Settings > Apps > Startup keep their own switch beside the Run entry: 12 bytes,
/// the first of which is even when the entry may run and odd when the user turned it off there.
pub fn approved(value: Option<&[u8]>) -> bool {
    value.and_then(|bytes| bytes.first()).is_none_or(|first| first % 2 == 0)
}

impl Autostart {
    pub fn new(product_name: &str, released_folder: bool, #[cfg_attr(not(feature = "e2e"), allow(unused_variables))] data_directory: PathBuf) -> Self {
        let command = std::env::current_exe().ok().map(|program| command_line(&program));
        #[cfg(feature = "e2e")]
        let store = {
            let _ = (product_name, released_folder);
            Store::File(data_directory.join("autostart-e2e.txt"))
        };
        #[cfg(not(feature = "e2e"))]
        let store = if released_folder { Store::Registry { name: product_name.to_string() } } else { Store::Unavailable };
        Self { store, command }
    }

    pub fn available(&self) -> bool {
        self.command.is_some() && !matches!(self.store, Store::Unavailable)
    }

    fn read(&self) -> Option<String> {
        match &self.store {
            Store::Registry { name } => registry::read_run(name),
            Store::Unavailable => None,
            #[cfg(feature = "e2e")]
            Store::File(path) => std::fs::read_to_string(path).ok(),
        }
    }

    /// On only when the entry starts this very program; an entry left by a copy elsewhere is off.
    pub fn enabled(&self) -> bool {
        let (Some(entry), Some(command)) = (self.read(), &self.command) else { return false };
        entry.trim().eq_ignore_ascii_case(command)
    }

    /// Whether Windows will honour the entry. The app never changes that switch: it is the user's.
    pub fn blocked(&self) -> bool {
        match &self.store {
            Store::Registry { name } => !approved(registry::read_approval(name).as_deref()),
            _ => false,
        }
    }

    /// The entry exactly as it is now, for `restore`.
    pub fn snapshot(&self) -> Option<String> {
        self.read()
    }

    /// Puts back an entry read by `snapshot`, or removes the entry when there was none.
    pub fn restore(&self, entry: Option<String>) -> Result<(), DesktopError> {
        if self.read() == entry {
            return Ok(());
        }
        let result = match (&self.store, entry) {
            (Store::Registry { name }, Some(entry)) => registry::write_run(name, &entry),
            (Store::Registry { name }, None) => registry::delete_run(name),
            (Store::Unavailable, _) => Ok(()),
            #[cfg(feature = "e2e")]
            (Store::File(path), Some(entry)) => std::fs::write(path, entry).map_err(|_| ()),
            #[cfg(feature = "e2e")]
            (Store::File(path), None) => std::fs::remove_file(path).map_err(|_| ()),
        };
        result.map_err(|_| DesktopError::AutostartFailed)
    }

    pub fn set(&self, enabled: bool) -> Result<(), DesktopError> {
        if enabled == self.enabled() {
            return Ok(());
        }
        let command = self.command.as_deref().filter(|_| self.available()).ok_or(DesktopError::AutostartFailed)?;
        let result = match &self.store {
            Store::Registry { name } => {
                if enabled { registry::write_run(name, command) } else { registry::delete_run(name) }
            }
            Store::Unavailable => Err(()),
            #[cfg(feature = "e2e")]
            Store::File(path) => if enabled { std::fs::write(path, command) } else { std::fs::remove_file(path) }.map_err(|_| ()),
        };
        result.map_err(|_| DesktopError::AutostartFailed)
    }

    pub fn status(&self) -> Value {
        let available = self.available();
        json!({ "available": available, "enabled": available && self.enabled(), "blocked": available && self.blocked() })
    }
}

mod registry {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_BINARY, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW};
    use windows::core::{HSTRING, w};

    const RUN: windows::core::PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Run");
    const APPROVED: windows::core::PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run");
    const MAX_BYTES: u32 = 4096;

    fn read(key: windows::core::PCWSTR, name: &str, flags: windows::Win32::System::Registry::REG_ROUTINE_FLAGS) -> Option<Vec<u8>> {
        let mut buffer = vec![0u8; MAX_BYTES as usize];
        let mut size = MAX_BYTES;
        let status = unsafe { RegGetValueW(HKEY_CURRENT_USER, key, &HSTRING::from(name), flags, None, Some(buffer.as_mut_ptr().cast()), Some(&mut size)) };
        (status == ERROR_SUCCESS).then(|| {
            buffer.truncate(size as usize);
            buffer
        })
    }

    pub fn read_run(name: &str) -> Option<String> {
        let bytes = read(RUN, name, RRF_RT_REG_SZ)?;
        let units = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).take_while(|&unit| unit != 0).collect::<Vec<_>>();
        String::from_utf16(&units).ok()
    }

    pub fn read_approval(name: &str) -> Option<Vec<u8>> {
        read(APPROVED, name, RRF_RT_REG_BINARY)
    }

    pub fn write_run(name: &str, command: &str) -> Result<(), ()> {
        let data = command.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        let status = unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, RUN, &HSTRING::from(name), REG_SZ.0, Some(data.as_ptr().cast()), data.len() as u32) };
        if status == ERROR_SUCCESS { Ok(()) } else { Err(()) }
    }

    pub fn delete_run(name: &str) -> Result<(), ()> {
        let status = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, &HSTRING::from(name)) };
        if status == ERROR_SUCCESS { Ok(()) } else { Err(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entry_starts_this_program_in_the_tray() {
        assert_eq!(command_line(std::path::Path::new(r"C:\Users\someone\AppData\Local\CIPHER VAULT\CIPHER VAULT.exe")),
            r#""C:\Users\someone\AppData\Local\CIPHER VAULT\CIPHER VAULT.exe" --autostart"#);
    }

    #[test]
    fn the_startup_switch_of_windows_is_read_from_its_first_byte() {
        assert!(approved(None), "no switch yet: Windows runs the entry");
        assert!(approved(Some(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])));
        assert!(!approved(Some(&[3, 0, 0, 0, 0x10, 0x20, 0, 0, 0, 0, 0, 0])), "turned off in Task Manager");
        assert!(approved(Some(&[])));
    }

    #[cfg(not(feature = "e2e"))]
    #[test]
    fn a_test_folder_cannot_register_the_app() {
        let autostart = Autostart::new("CIPHER VAULT", false, std::env::temp_dir());
        assert!(!autostart.available());
        assert_eq!(autostart.status(), json!({ "available": false, "enabled": false, "blocked": false }));
        assert_eq!(autostart.set(true), Err(DesktopError::AutostartFailed));
        assert_eq!(autostart.set(false), Ok(()), "turning off what is off changes nothing");
    }
}
