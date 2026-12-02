//! The save dialog and the only desktop file written with the printable recovery key.

use crate::{errors::DesktopError, i18n::Texts};
use cipher_vault_core::{error::Result, recovery_key::RecoveryKit};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use tauri::WebviewWindow;
use windows::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};

pub fn save(window: &WebviewWindow, directory: &Path, texts: &Texts, kit: &RecoveryKit, current: &dyn Fn() -> Result<()>) -> Result<Value> {
    let name = format!("CIPHER-VAULT-recovery-key-{}.txt", kit.key_id);
    let Some(path) = choose(window, texts, &name) else { return Ok(json!({ "saved": false })) };
    current()?;
    let target = target_path(&path, directory)?;
    write_kit(&target, texts.recovery_kit(kit).as_bytes(), current)?;
    Ok(json!({ "saved": true }))
}

#[cfg(not(feature = "e2e"))]
fn choose(window: &WebviewWindow, texts: &Texts, name: &str) -> Option<PathBuf> {
    // Called by run on a blocking worker. rfd initializes its COM apartment here, leaving the
    // owning window's thread free to process messages, including a lock while the dialog is open.
    rfd::FileDialog::new().set_parent(window).set_title(texts.recovery_dialog).add_filter(texts.recovery_files, &["txt"]).set_file_name(name).save_file()
}

#[cfg(feature = "e2e")]
fn choose(_window: &WebviewWindow, _texts: &Texts, name: &str) -> Option<PathBuf> {
    let folder = std::env::var_os("CIPHER_VAULT_E2E_DOWNLOADS").map(PathBuf::from).filter(|path| path.is_absolute())?;
    Some(folder.join(name))
}

fn target_path(path: &Path, directory: &Path) -> Result<PathBuf> {
    let invalid = || DesktopError::RecoveryKeySaveLocation.vault_error(400);
    if !path.is_absolute() {
        return Err(invalid());
    }
    let name = path.file_name().ok_or_else(invalid)?;
    let parent = path.parent().and_then(|parent| parent.canonicalize().ok()).filter(|parent| parent.is_dir()).ok_or_else(invalid)?;
    let data = directory.canonicalize().map_err(|_| invalid())?;
    let data: Vec<u16> = data.as_os_str().encode_wide().collect();
    if parent.ancestors().any(|folder| {
        let folder: Vec<u16> = folder.as_os_str().encode_wide().collect();
        unsafe { CompareStringOrdinal(&folder, &data, true) == CSTR_EQUAL }
    }) {
        return Err(invalid());
    }
    Ok(parent.join(name))
}

fn write_kit(target: &Path, bytes: &[u8], current: &dyn Fn() -> Result<()>) -> Result<()> {
    let failed = || DesktopError::RecoveryKeySaveFailed.vault_error(500);
    let parent = target.parent().ok_or_else(failed)?;
    let temporary = parent.join(format!(".recovery-key.{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&temporary).map_err(|_| failed())?;
    let written = file.write_all(bytes).and_then(|_| file.sync_all());
    drop(file);
    let result = written.map_err(|_| failed()).and_then(|_| current().map_err(|_| failed())).and_then(|_| fs::rename(&temporary, target).map_err(|_| failed()));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Language;
    use cipher_vault_core::error::changed;
    use zeroize::Zeroizing;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("cipher-vault-kit-test-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn kit() -> RecoveryKit {
        RecoveryKit { key_id: "3F2A91C0".into(), date: "2026-12-03".into(), lines: Zeroizing::new(std::array::from_fn(|_| "XXXXX-XXXXX-XXXXX".into())) }
    }

    #[test]
    fn the_location_is_absolute_and_outside_the_resolved_data_directory() {
        let root = Scratch::new();
        let data = root.0.join("data");
        let outside = root.0.join("data-other");
        fs::create_dir_all(data.join("nested")).unwrap();
        fs::create_dir(&outside).unwrap();
        for refused in [
            PathBuf::from("relative.txt"), data.join("key.txt"), data.join("nested/key.txt"),
            outside.join("../data/key.txt"), root.0.join("DATA/key.txt"),
        ] {
            assert_eq!(target_path(&refused, &data).unwrap_err(), DesktopError::RecoveryKeySaveLocation.vault_error(400));
        }
        assert_eq!(target_path(&outside.join("key.txt"), &data).unwrap(), outside.canonicalize().unwrap().join("key.txt"));
    }

    #[test]
    fn both_languages_write_a_bom_and_crlf_with_the_numbered_key_and_instructions() {
        let root = Scratch::new();
        let target = root.0.join("kit.txt");
        for (language, title, labels, link) in [
            (Language::Ja, "CIPHER VAULT リカバリーキー", "キーID: 3F2A91C0\r\n作成日: 2026-12-03", "「マスターパスワードを忘れた場合」"),
            (Language::En, "CIPHER VAULT recovery key", "Key ID: 3F2A91C0\r\nCreated: 2026-12-03", "“Forgot your master password?”"),
        ] {
            let contents = language.texts().recovery_kit(&kit());
            assert!(contents.starts_with(&format!("\u{feff}{title}\r\n{labels}\r\n\r\n")));
            assert!(contents.contains("1: XXXXX-XXXXX-XXXXX\r\n2: XXXXX-XXXXX-XXXXX\r\n3: XXXXX-XXXXX-XXXXX\r\n4: XXXXX-XXXXX-XXXXX\r\n\r\n"));
            assert!(contents.contains(link));
            write_kit(&target, contents.as_bytes(), &|| Ok(())).unwrap();
            let bytes = fs::read(&target).unwrap();
            assert!(bytes == contents.as_bytes());
            assert_eq!(&bytes[..3], &[0xef, 0xbb, 0xbf]);
            assert!(bytes.iter().enumerate().all(|(index, &byte)| byte != b'\n' || bytes.get(index.wrapping_sub(1)) == Some(&b'\r')));
        }
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    }

    #[test]
    fn an_expired_session_before_rename_removes_the_temp_and_keeps_the_old_file() {
        let root = Scratch::new();
        let target = root.0.join("kit.txt");
        fs::write(&target, b"old").unwrap();
        assert_eq!(write_kit(&target, b"new", &|| Err(changed())).unwrap_err(), DesktopError::RecoveryKeySaveFailed.vault_error(500));
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    }
}
