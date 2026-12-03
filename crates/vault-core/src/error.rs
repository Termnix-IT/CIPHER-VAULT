//! Status and stable codes for the screen's error translations.

use serde_json::{Value, json};
use std::fmt;

macro_rules! fields {
    ($($field:ident => $code:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Field { $($field),+ }

        impl Field {
            pub const CODES: &[&str] = &[$($code),+];

            pub fn code(self) -> &'static str {
                match self { $(Self::$field => $code),+ }
            }
        }
    };
}

fields! {
    ApiKey => "apiKey",
    BackupFile => "backupFile",
    BackupPassphrase => "backupPassphrase",
    CardNumber => "cardNumber",
    Cardholder => "cardholder",
    ClipboardText => "clipboardText",
    EntryId => "entryId",
    ExtraSecretLabel => "extraSecretLabel",
    ExtraSecretValue => "extraSecretValue",
    Group => "group",
    KeyId => "keyId",
    LoginId => "loginId",
    LoginPassword => "loginPassword",
    MasterPassword => "masterPassword",
    Name => "name",
    Notes => "notes",
    Password => "password",
    SecurityCode => "securityCode",
    ServiceName => "serviceName",
    Tag => "tag",
    TradingPassword => "tradingPassword",
    Url => "url",
}

macro_rules! error_kinds {
    (
        $($kind:ident => $code:literal,)*
        ;
        $($with_params:ident { $($param:ident: $ty:ty),+ } => $param_code:literal, $params:expr;)*
    ) => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum ErrorKind {
            $($kind,)*
            $($with_params { $($param: $ty),+ },)*
            Host(&'static str),
        }

        impl ErrorKind {
            // The host owns the inventory of codes it supplies through callbacks.
            pub const CODES: &[&str] = &[$($code,)* $($param_code,)*];

            pub fn code(&self) -> &'static str {
                match self {
                    $(Self::$kind => $code,)*
                    $(Self::$with_params { .. } => $param_code,)*
                    Self::Host(code) => code,
                }
            }

            fn params(&self) -> Option<Value> {
                match self {
                    $(Self::$with_params { $($param),+ } => Some($params),)*
                    $(Self::$kind)|* | Self::Host(_) => None,
                }
            }
        }
    };
}

error_kinds! {
    AuditBusy => "auditBusy",
    AutoLockDurationInvalid => "autoLockDurationInvalid",
    BackupBusy => "backupBusy",
    BackupCapacityExceeded => "backupCapacityExceeded",
    BackupEncryptionFailed => "backupEncryptionFailed",
    BackupEntriesInvalid => "backupEntriesInvalid",
    BackupEntryLimit => "backupEntryLimit",
    BackupPassphraseLengthInvalid => "backupPassphraseLengthInvalid",
    BackupUnsupported => "backupUnsupported",
    BackupWrongPassphrase => "backupWrongPassphrase",
    Changed => "changed",
    ContextFailed => "contextFailed",
    EmptyVaultConfirmationRequired => "emptyVaultConfirmationRequired",
    EntryIdInvalid => "entryIdInvalid",
    EntryInvalid => "entryInvalid",
    EntryLimit => "entryLimit",
    EntryNotFound => "entryNotFound",
    EntrySelectionLimit => "entrySelectionLimit",
    EntrySelectionNotArray => "entrySelectionNotArray",
    EntrySelectionRequired => "entrySelectionRequired",
    EntryTypeImmutable => "entryTypeImmutable",
    EntryUrlMissing => "entryUrlMissing",
    FavoriteInvalid => "favoriteInvalid",
    GeneratedPasswordLengthInvalid => "generatedPasswordLengthInvalid",
    GroupNameRequired => "groupNameRequired",
    IconImageTooLarge => "iconImageTooLarge",
    IconInvalid => "iconInvalid",
    IconSaveFailed => "iconSaveFailed",
    InputNotObject => "inputNotObject",
    ItemInvalid => "itemInvalid",
    KeyDerivationFailed => "keyDerivationFailed",
    KeyLimit => "keyLimit",
    LegacyEntryTypeUnsupported => "legacyEntryTypeUnsupported",
    Locked => "locked",
    LoginIdRequired => "loginIdRequired",
    MaintenanceAuthenticationFailed => "maintenanceAuthenticationFailed",
    MaintenanceBusy => "maintenanceBusy",
    MaintenanceCapacityExceeded => "maintenanceCapacityExceeded",
    MaintenanceFailed => "maintenanceFailed",
    MaintenanceInputInvalid => "maintenanceInputInvalid",
    MaintenanceRequestInvalid => "maintenanceRequestInvalid",
    MaintenanceRequiresVault => "maintenanceRequiresVault",
    MaintenanceUnavailable => "maintenanceUnavailable",
    MasterPasswordTooShort => "masterPasswordTooShort",
    NewMasterPasswordMismatch => "newMasterPasswordMismatch",
    PasswordCharacterTypeNotBoolean => "passwordCharacterTypeNotBoolean",
    PasswordCharacterTypeRequired => "passwordCharacterTypeRequired",
    PasswordGenerationFailed => "passwordGenerationFailed",
    PasswordNotDraggable => "passwordNotDraggable",
    PasswordRequired => "passwordRequired",
    QuickUnlockFailed => "quickUnlockFailed",
    QuickUnlockMaxAgeInvalid => "quickUnlockMaxAgeInvalid",
    QuickUnlockNotEnabled => "quickUnlockNotEnabled",
    QuickUnlockSaveFailed => "quickUnlockSaveFailed",
    QuickUnlockUnavailable => "quickUnlockUnavailable",
    RandomUnavailable => "randomUnavailable",
    RecoveryConfirmationMismatch => "recoveryConfirmationMismatch",
    RecoveryKeyExpired => "recoveryKeyExpired",
    RecoveryKeyFormatInvalid => "recoveryKeyFormatInvalid",
    RecoveryKeyMismatch => "recoveryKeyMismatch",
    RecoveryKeyNotEnabled => "recoveryKeyNotEnabled",
    RecoveryKeyRejected => "recoveryKeyRejected",
    RecoveryRequired => "recoveryRequired",
    RequestTooLarge => "requestTooLarge",
    ResetConfirmationRequired => "resetConfirmationRequired",
    RestoreRequiresEmptyVault => "restoreRequiresEmptyVault",
    ServiceNameRequired => "serviceNameRequired",
    SessionIdInvalid => "sessionIdInvalid",
    SettingsSaveFailed => "settingsSaveFailed",
    SwitchCancelled => "switchCancelled",
    SwitchInProgress => "switchInProgress",
    SwitchPending => "switchPending",
    TagLimit => "tagLimit",
    TagsNotArray => "tagsNotArray",
    TooManyImageIcons => "tooManyImageIcons",
    UnlockBusy => "unlockBusy",
    UnsupportedInputFields => "unsupportedInputFields",
    VaultAlreadySetUp => "vaultAlreadySetUp",
    VaultAuthenticationFailed => "vaultAuthenticationFailed",
    VaultChangedDuringAudit => "vaultChangedDuringAudit",
    VaultCopyFailed => "vaultCopyFailed",
    VaultCreationFailed => "vaultCreationFailed",
    VaultNotSetUp => "vaultNotSetUp",
    VaultOpenFailed => "vaultOpenFailed",
    WriteConflict => "writeConflict",
    WrongMasterPassword => "wrongMasterPassword",
    ;
    GroupNameReserved { name: &'static str } => "groupNameReserved", json!({ "name": name });
    NameUnavailable { label: String } => "nameUnavailable", json!({ "label": label });
    NotText { field: Field } => "notText", json!({ "field": field.code() });
    RecoveryKeyLineInvalid { line: usize } => "recoveryKeyLineInvalid", json!({ "line": line });
    TextTooLong { field: Field, max_bytes: usize } => "textTooLong", json!({ "field": field.code(), "maxBytes": max_bytes });
    TooManyAttempts { seconds: u64 } => "tooManyAttempts", json!({ "seconds": seconds });
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultError {
    pub status: u16,
    pub kind: ErrorKind,
}

pub type Result<T> = std::result::Result<T, VaultError>;

impl VaultError {
    pub fn new(status: u16, kind: ErrorKind) -> Self {
        Self { status, kind }
    }

    pub fn bad_request(kind: ErrorKind) -> Self {
        Self::new(400, kind)
    }

    pub fn too_large(kind: ErrorKind) -> Self {
        Self::new(413, kind)
    }

    pub fn conflict(kind: ErrorKind) -> Self {
        Self::new(409, kind)
    }

    pub fn to_json(&self) -> Value {
        let mut value = json!({ "status": self.status, "code": self.kind.code() });
        if let Some(params) = self.kind.params() {
            value["params"] = params;
        }
        value
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.kind.code())
    }
}

impl std::error::Error for VaultError {}

pub fn locked() -> VaultError {
    VaultError::new(423, ErrorKind::Locked)
}

pub fn changed() -> VaultError {
    VaultError::conflict(ErrorKind::Changed)
}

pub fn not_found() -> VaultError {
    VaultError::new(404, ErrorKind::EntryNotFound)
}

pub fn context_failed() -> VaultError {
    VaultError::new(503, ErrorKind::ContextFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_lists_every_core_and_field_code_once() {
        let manifest: Value = serde_json::from_str(include_str!("../../../packages/shared/src/error-codes.json")).unwrap();
        for (key, codes) in [("core", ErrorKind::CODES), ("fields", Field::CODES)] {
            let listed = manifest[key].as_array().unwrap().iter().map(|value| value.as_str().unwrap()).collect::<Vec<_>>();
            assert!(listed.windows(2).all(|pair| pair[0] < pair[1]), "{key} must be sorted and unique");
            let mut codes = codes.to_vec();
            codes.sort_unstable();
            assert_eq!(listed, codes, "{key}");
        }
    }

    #[test]
    fn wire_errors_carry_only_the_code_status_and_expected_params() {
        let cases = [
            (locked(), json!({ "status": 423, "code": "locked" })),
            (VaultError::new(503, ErrorKind::Host("syntheticHostCode")), json!({ "status": 503, "code": "syntheticHostCode" })),
            (VaultError::bad_request(ErrorKind::NotText { field: Field::MasterPassword }), json!({ "status": 400, "code": "notText", "params": { "field": "masterPassword" } })),
            (VaultError::too_large(ErrorKind::TextTooLong { field: Field::Password, max_bytes: 65536 }), json!({ "status": 413, "code": "textTooLong", "params": { "field": "password", "maxBytes": 65536 } })),
            (VaultError::new(429, ErrorKind::TooManyAttempts { seconds: 2 }), json!({ "status": 429, "code": "tooManyAttempts", "params": { "seconds": 2 } })),
            (VaultError::bad_request(ErrorKind::NameUnavailable { label: "label".into() }), json!({ "status": 400, "code": "nameUnavailable", "params": { "label": "label" } })),
            (VaultError::bad_request(ErrorKind::GroupNameReserved { name: crate::input::UNGROUPED_GROUP_NAME }), json!({ "status": 400, "code": "groupNameReserved", "params": { "name": crate::input::UNGROUPED_GROUP_NAME } })),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_json(), expected);
            assert_eq!(error.to_string(), expected["code"].as_str().unwrap());
        }
    }
}
