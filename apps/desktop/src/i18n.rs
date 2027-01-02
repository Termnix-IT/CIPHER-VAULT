//! The texts Windows shows for this app: the tray, the save dialog, the drag image and the startup
//! errors. The screen's own texts are in `apps/web/src/lib/i18n`, and the core has none.

use cipher_vault_core::recovery_key::RecoveryKit;
use serde_json::{Value, json};
use std::fmt::Write;
use std::sync::atomic::{AtomicU8, Ordering};
use windows::Win32::Globalization::GetUserDefaultUILanguage;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    Ja,
    En,
}

impl Language {
    pub fn code(self) -> &'static str {
        match self {
            Self::Ja => "ja",
            Self::En => "en",
        }
    }

    /// The language Windows itself is shown in: Japanese, or English for any other.
    pub fn system() -> Self {
        Self::from_windows(unsafe { GetUserDefaultUILanguage() })
    }

    /// The low ten bits of a LANGID are the language; the rest is the region.
    fn from_windows(id: u16) -> Self {
        const LANG_JAPANESE: u16 = 0x11;
        if id & 0x3ff == LANG_JAPANESE { Self::Ja } else { Self::En }
    }

    pub fn texts(self) -> &'static Texts {
        match self {
            Self::Ja => &JA,
            Self::En => &EN,
        }
    }
}

/// What the user chose in the settings. It is kept in `window-prefs.json`, so it applies while locked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LanguageSetting {
    #[default]
    Auto,
    Fixed(Language),
}

impl LanguageSetting {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(Self::Auto),
            "ja" => Some(Self::Fixed(Language::Ja)),
            "en" => Some(Self::Fixed(Language::En)),
            _ => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fixed(language) => language.code(),
        }
    }

    pub fn language(self) -> Language {
        match self {
            Self::Auto => Language::system(),
            Self::Fixed(language) => language,
        }
    }

    pub fn status(self) -> Value {
        json!({ "setting": self.code(), "language": self.language().code(), "system": Language::system().code() })
    }
}

/// The language in use now, read by the tray's thread and by the dialogs.
pub struct CurrentLanguage(AtomicU8);

impl CurrentLanguage {
    pub fn new(language: Language) -> Self {
        Self(AtomicU8::new(language as u8))
    }

    pub fn get(&self) -> Language {
        if self.0.load(Ordering::SeqCst) == Language::Ja as u8 { Language::Ja } else { Language::En }
    }

    pub fn set(&self, language: Language) {
        self.0.store(language as u8, Ordering::SeqCst);
    }
}

pub struct Texts {
    pub tray_open: &'static str,
    pub tray_lock: &'static str,
    pub tray_settings: &'static str,
    pub tray_quit: &'static str,
    pub tray_locked: &'static str,
    pub tray_unlocked: &'static str,
    pub tray_notice: &'static str,
    pub backup_dialog: &'static str,
    pub backup_files: &'static str,
    pub recovery_dialog: &'static str,
    pub recovery_files: &'static str,
    recovery_title: &'static str,
    recovery_key_id: &'static str,
    recovery_date: &'static str,
    recovery_instructions: [&'static str; 3],
    pub login_id: &'static str,
    pub password: &'static str,
    pub electron_running: &'static str,
    pub folder_failed: &'static str,
    pub vault_failed: &'static str,
    pub instance_failed: &'static str,
    pub lock_watch_failed: &'static str,
    pub webview_policy: &'static str,
    pub webview_settings: &'static str,
    pub window_failed: &'static str,
}

impl Texts {
    /// Build the file in one buffer so no intermediate string holds the printed key.
    pub fn recovery_kit(&self, kit: &RecoveryKit) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(1024));
        write!(*text, "\u{feff}{}\r\n{}: {}\r\n{}: {}\r\n\r\n", self.recovery_title, self.recovery_key_id, kit.key_id, self.recovery_date, kit.date).expect("writing to a String");
        for (index, line) in kit.lines.iter().enumerate() {
            write!(*text, "{}: {}\r\n", index + 1, line).expect("writing to a String");
        }
        text.push_str("\r\n");
        for instruction in self.recovery_instructions {
            text.push_str(instruction);
            text.push_str("\r\n");
        }
        text
    }
}

static JA: Texts = Texts {
    tray_open: "CIPHER VAULTを開く",
    tray_lock: "ロックする",
    tray_settings: "設定…",
    tray_quit: "アプリを終了",
    tray_locked: "CIPHER VAULT（ロック中）",
    tray_unlocked: "CIPHER VAULT（解錠中）",
    tray_notice: "タスクトレイで動作しています。終了するときは、アイコンを右クリックして「アプリを終了」を選んでください。",
    backup_dialog: "バックアップの保存先",
    backup_files: "CIPHER VAULT バックアップ",
    recovery_dialog: "リカバリーキーの保存先",
    recovery_files: "テキストファイル",
    recovery_title: "CIPHER VAULT リカバリーキー",
    recovery_key_id: "キーID",
    recovery_date: "作成日",
    recovery_instructions: [
        "マスターパスワードを忘れたときに、ロック画面の「マスターパスワードを忘れた場合」からこのキーを入力してください。",
        "このキーと保管庫のファイルがあれば、誰でも保管庫を開けます。このファイルを、保管庫のあるパソコンとは別の安全な場所へ移してください。",
        "マスターパスワードを変更するか保管庫を空にすると、このキーは変更後の保管庫では使えなくなります。",
    ],
    login_id: "ログインID",
    password: "パスワード",
    electron_running: "Electron版のCIPHER VAULTが起動しています。同じ保管庫を同時に開かないよう、Electron版を終了してから起動してください。",
    folder_failed: "保管庫のフォルダを開けないため、起動できません。",
    vault_failed: "保管庫の保存先を開けません。フォルダのアクセス権があるか、ほかのアプリが使っていないか、復旧が必要でないかを確認してください。",
    instance_failed: "ほかに起動しているCIPHER VAULTがあるかを確認できないため、起動できません。",
    lock_watch_failed: "画面ロックやスリープの通知を受け取れないため、起動できません。",
    webview_policy: "WebView2のポリシーがこのアプリのブラウザ設定を上書きしているため、起動できません。",
    webview_settings: "WebView2のセキュリティ設定を適用できないため、起動できません。",
    window_failed: "ウィンドウを表示できないため、起動できません。",
};

static EN: Texts = Texts {
    tray_open: "Open CIPHER VAULT",
    tray_lock: "Lock",
    tray_settings: "Settings…",
    tray_quit: "Quit app",
    tray_locked: "CIPHER VAULT (locked)",
    tray_unlocked: "CIPHER VAULT (unlocked)",
    tray_notice: "CIPHER VAULT is running in the tray. To quit, right-click the icon and choose “Quit app”.",
    backup_dialog: "Save the backup",
    backup_files: "CIPHER VAULT backup",
    recovery_dialog: "Save the recovery key",
    recovery_files: "Text files",
    recovery_title: "CIPHER VAULT recovery key",
    recovery_key_id: "Key ID",
    recovery_date: "Created",
    recovery_instructions: [
        "If you forget your master password, choose “Forgot your master password?” on the lock screen and enter this key.",
        "Anyone with this key and the vault file can open your vault. Move this file to a safe place away from the computer where your vault is stored.",
        "If you change your master password or empty the vault, this key will no longer work with the changed vault.",
    ],
    login_id: "Login ID",
    password: "Password",
    electron_running: "The Electron version of CIPHER VAULT is running. Quit it first, so the same vault isn't open twice.",
    folder_failed: "CIPHER VAULT can't start because the vault's folder couldn't be opened.",
    vault_failed: "Couldn't open the vault's folder. Check that you have access, that no other app is using it, and whether it needs recovery.",
    instance_failed: "CIPHER VAULT can't start because it couldn't check whether another copy is running.",
    lock_watch_failed: "CIPHER VAULT can't start because it can't be told when the screen locks or the PC sleeps.",
    webview_policy: "CIPHER VAULT can't start because a WebView2 policy overrides its browser settings.",
    webview_settings: "CIPHER VAULT can't start because the WebView2 security settings couldn't be applied.",
    window_failed: "CIPHER VAULT can't start because its window couldn't be shown.",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_in_japanese_is_japanese_and_any_other_is_english() {
        // ja-JP, en-US, en-GB, zh-CN, ko-KR, the neutral languages and none.
        for (id, language) in [(0x0411, Language::Ja), (0x0011, Language::Ja), (0x0409, Language::En), (0x0809, Language::En), (0x0804, Language::En), (0x0412, Language::En), (0, Language::En)] {
            assert_eq!(Language::from_windows(id), language, "{id:#06x}");
        }
    }

    #[test]
    fn a_fixed_setting_wins_over_the_language_of_windows() {
        for code in ["auto", "ja", "en"] {
            assert_eq!(LanguageSetting::parse(code).unwrap().code(), code);
        }
        for invalid in ["", "JA", "fr", "ja-JP"] {
            assert_eq!(LanguageSetting::parse(invalid), None, "{invalid}");
        }
        assert_eq!(LanguageSetting::Fixed(Language::Ja).language(), Language::Ja);
        assert_eq!(LanguageSetting::Fixed(Language::En).language(), Language::En);
        assert_eq!(LanguageSetting::default().language(), Language::system());
        let status = LanguageSetting::Fixed(Language::En).status();
        assert_eq!(status, json!({ "setting": "en", "language": "en", "system": Language::system().code() }));
    }

    #[test]
    fn the_current_language_follows_a_change() {
        let current = CurrentLanguage::new(Language::En);
        assert_eq!(current.get(), Language::En);
        current.set(Language::Ja);
        assert_eq!(current.get(), Language::Ja);
    }
}
