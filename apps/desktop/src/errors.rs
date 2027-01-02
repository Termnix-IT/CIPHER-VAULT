use cipher_vault_core::error::{ErrorKind, VaultError};
use serde_json::Value;

macro_rules! desktop_errors {
    ($($(#[$attr:meta])* $kind:ident => $code:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum DesktopError { $($(#[$attr])* $kind),+ }

        impl DesktopError {
            #[cfg(test)]
            pub const CODES: &[&str] = &[$($code),+];

            pub fn code(self) -> &'static str {
                match self { $(Self::$kind => $code),+ }
            }
        }
    };
}

desktop_errors! {
    AlwaysOnTopFailed => "alwaysOnTopFailed",
    AutostartFailed => "autostartFailed",
    BrowserOpenFailed => "browserOpenFailed",
    ChangedDuringCopy => "changedDuringCopy",
    ClipboardBusy => "clipboardBusy",
    ClipboardWriteFailed => "clipboardWriteFailed",
    DesktopSettingsInvalid => "desktopSettingsInvalid",
    DragBusy => "dragBusy",
    DragDisabled => "dragDisabled",
    DragElevated => "dragElevated",
    DragFailed => "dragFailed",
    DragNoField => "dragNoField",
    DragUntypable => "dragUntypable",
    HelloBusy => "helloBusy",
    HelloCancelled => "helloCancelled",
    HelloFailed => "helloFailed",
    HelloKeyMissing => "helloKeyMissing",
    HelloUnavailable => "helloUnavailable",
    InvalidUpdateRequest => "invalidUpdateRequest",
    LanguageInvalid => "languageInvalid",
    #[allow(dead_code)] // desktop-api.js raises it, before anything is sent.
    MalformedText => "malformedText",
    OperationFailed => "operationFailed",
    OsSessionUnavailable => "osSessionUnavailable",
    Quitting => "quitting",
    RecoveryKeySaveFailed => "recoveryKeySaveFailed",
    RecoveryKeySaveLocation => "recoveryKeySaveLocation",
    ReleasePageOpenFailed => "releasePageOpenFailed",
    SettingsSaveFailed => "settingsSaveFailed",
    ShortcutInUse => "shortcutInUse",
    ShortcutInvalid => "shortcutInvalid",
    ShortcutRegistrationFailed => "shortcutRegistrationFailed",
    ShortcutReserved => "shortcutReserved",
    ShortcutSettingsInvalid => "shortcutSettingsInvalid",
    UpdateFailed => "updateFailed",
    UrlRefused => "urlRefused",
    WindowDisplayInvalid => "windowDisplayInvalid",
    WindowResizeFailed => "windowResizeFailed",
}

impl DesktopError {
    pub fn vault_error(self, status: u16) -> VaultError {
        VaultError::new(status, ErrorKind::Host(self.code()))
    }

    pub fn to_json(self) -> Value {
        self.vault_error(500).to_json()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_lists_every_desktop_code_once() {
        let manifest: Value = serde_json::from_str(include_str!("../../../packages/shared/src/error-codes.json")).unwrap();
        let listed = manifest["desktop"].as_array().unwrap().iter().map(|value| value.as_str().unwrap()).collect::<Vec<_>>();
        assert!(listed.windows(2).all(|pair| pair[0] < pair[1]), "desktop must be sorted and unique");
        let mut codes = DesktopError::CODES.to_vec();
        codes.sort_unstable();
        assert_eq!(listed, codes);
    }
}
