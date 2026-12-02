//! The v2 SQLite file, following apps/api/src/db/v2-schema.ts and v2-store.ts. Each entry is its
//! own envelope. A nonce is reserved durably before it is used and never released, so a key never
//! encrypts twice with one nonce, even after a crash between reserving and saving.

use crate::crypto;
use crate::files;
use crate::input::{self, MAX_ENTRIES};
use crate::selection::is_vault_uuid;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Map, Value};
use std::path::Path;

pub const APPLICATION_ID: i64 = 0x4356_3200;
const LOGIN_SCHEMA_VERSION: i64 = 1;
const ITEM_SCHEMA_VERSION: i64 = 2;
const FINANCIAL_SCHEMA_VERSION: i64 = 3;
/// Any entry with a list icon. Releases up to v1.0.1 refuse such a vault instead of misreading it.
const ICON_SCHEMA_VERSION: i64 = 4;
pub(crate) const USAGE_SCHEMA_VERSION: i64 = 5;
pub const KEY_SLOT_SCHEMA_VERSION: i64 = 6;
const MAX_ENCRYPTIONS: i64 = 1 << 20;
const MAX_REVISION: u64 = 0xffff_ffff;
const MAX_ENVELOPE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PLAINTEXT_BYTES: usize = 11 * 1024 * 1024;
const MAX_ID_BYTES: usize = 128;
const NONCE_ATTEMPTS: usize = 8;
const IV_BYTES: usize = 12;
const SLOT_REVISION: u64 = 1;

// The exact text of V2_TABLES in apps/api/src/db/v2-schema.ts, which is part of the format.
const TABLES: [(&str, &str); 3] = [
    ("vault_header", "CREATE TABLE vault_header (\n  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),\n  vault_id TEXT NOT NULL,\n  key_id TEXT NOT NULL UNIQUE,\n  slot_revision INTEGER NOT NULL CHECK (slot_revision BETWEEN 1 AND 4294967295),\n  password_slot TEXT NOT NULL CHECK (length(password_slot) BETWEEN 1 AND 16777216),\n  encryption_count INTEGER NOT NULL CHECK (encryption_count BETWEEN 0 AND 1048576)\n) STRICT"),
    ("vault_entries", "CREATE TABLE vault_entries (\n  entry_id TEXT PRIMARY KEY NOT NULL,\n  revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 4294967295),\n  envelope TEXT CHECK (envelope IS NULL OR length(envelope) BETWEEN 1 AND 16777216)\n) STRICT"),
    ("vault_nonces", "CREATE TABLE vault_nonces (\n  key_id TEXT NOT NULL REFERENCES vault_header(key_id),\n  iv BLOB NOT NULL CHECK (length(iv) = 12),\n  entry_id TEXT NOT NULL,\n  revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 4294967295),\n  PRIMARY KEY (key_id, iv)\n) STRICT"),
];
const KEY_SLOTS: (&str, &str) = ("vault_key_slots", "CREATE TABLE vault_key_slots (\n  slot_id TEXT PRIMARY KEY NOT NULL,\n  kind TEXT NOT NULL UNIQUE,\n  key_id TEXT NOT NULL REFERENCES vault_header(key_id),\n  envelope TEXT NOT NULL CHECK (length(envelope) BETWEEN 1 AND 4096)\n) STRICT");

#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    Conflict,
    KeyLimit,
    EntryLimit,
    RecoverySlotChanged,
    /// The session or storage changed during the operation. The caller reports the current reason.
    Cancelled,
    /// The file is not what the writer left, so nothing more should trust it.
    Invalid,
}

impl From<rusqlite::Error> for StoreError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Invalid
    }
}

pub type StoreResult<T> = std::result::Result<T, StoreError>;
pub type Active<'a> = &'a dyn Fn() -> StoreResult<()>;

#[derive(PartialEq, Eq)]
pub struct PasswordSlot {
    pub envelope: String,
    pub revision: u32,
}

impl PasswordSlot {
    pub(crate) fn unwrap(&self, password: &[u8], vault_id: &str, key_id: &str) -> Result<crypto::Secret, crypto::CryptoError> {
        crypto::unwrap_v2_root(&self.envelope, password, vault_id, key_id, self.revision.into())
    }
}

pub(crate) struct RecoverySlot {
    pub id: String,
    pub envelope: String,
}

fn require(condition: bool) -> StoreResult<()> {
    if condition { Ok(()) } else { Err(StoreError::Invalid) }
}

/// decodeBase64 with the app's limits: canonical text only.
fn base64_bytes(value: &Value, max: usize, exact: Option<usize>) -> StoreResult<Vec<u8>> {
    let text = value.as_str().ok_or(StoreError::Invalid)?;
    require(text.len() <= 4 * max.div_ceil(3) && text.len() % 4 == 0)?;
    let bytes = crypto::decode_base64(text, exact).map_err(|_| StoreError::Invalid)?;
    require(bytes.len() <= max)?;
    Ok(bytes)
}

fn exact<'a>(value: &'a Value, fields: &[&str]) -> StoreResult<&'a Map<String, Value>> {
    let object = value.as_object().ok_or(StoreError::Invalid)?;
    require(object.len() == fields.len() && fields.iter().all(|field| object.contains_key(*field)))?;
    Ok(object)
}

fn revision_of(value: &Value) -> StoreResult<u64> {
    value.as_u64().filter(|revision| (1..=MAX_REVISION).contains(revision)).ok_or(StoreError::Invalid)
}

fn valid_entry_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_BYTES && !id.contains('\0')
}

/// parsePasswordSlotEnvelope, returning its vault, key and slot revision.
fn slot_context(slot: &str) -> StoreResult<(String, String, u64)> {
    require(slot.len() <= MAX_ENVELOPE_BYTES)?;
    let value: Value = serde_json::from_str(slot).map_err(|_| StoreError::Invalid)?;
    let envelope = exact(&value, &["cryptoVersion", "cipher", "vaultId", "keyId", "slotId", "slotRevision", "kdf", "iv", "tag", "data"])?;
    require(envelope["cryptoVersion"] == 2 && envelope["cipher"] == "aes-256-gcm" && envelope["slotId"] == "password")?;
    let (vault_id, key_id) = (envelope["vaultId"].as_str().unwrap_or_default(), envelope["keyId"].as_str().unwrap_or_default());
    require(is_vault_uuid(vault_id) && is_vault_uuid(key_id))?;
    let kdf = exact(&envelope["kdf"], &["profile", "salt"])?;
    require(kdf["profile"] == "scrypt-n17-r8-p1-k32")?;
    base64_bytes(&kdf["salt"], 16, Some(16))?;
    base64_bytes(&envelope["iv"], 12, Some(12))?;
    base64_bytes(&envelope["tag"], 16, Some(16))?;
    base64_bytes(&envelope["data"], 32, Some(32))?;
    Ok((vault_id.into(), key_id.into(), revision_of(&envelope["slotRevision"])?))
}

fn schema_version_for(entry: &Value) -> i64 {
    if entry.get("favorite").is_some() || entry.get("lastUsedAt").is_some() {
        return USAGE_SCHEMA_VERSION;
    }
    if entry.get("icon").is_some() {
        return ICON_SCHEMA_VERSION;
    }
    match entry["type"].as_str() {
        Some("financial") => FINANCIAL_SCHEMA_VERSION,
        Some(_) => ITEM_SCHEMA_VERSION,
        None => LOGIN_SCHEMA_VERSION,
    }
}

fn sql_revision(revision: u64) -> StoreResult<i64> {
    i64::try_from(revision).map_err(|_| StoreError::Invalid)
}

fn fresh_iv() -> StoreResult<[u8; IV_BYTES]> {
    let mut iv = [0u8; IV_BYTES];
    getrandom::fill(&mut iv).map_err(|_| StoreError::Invalid)?;
    Ok(iv)
}

pub struct V2Store {
    connection: Connection,
    vault_id: String,
    key_id: String,
}

impl V2Store {
    /// openV2Store in writer mode: the strict checks run once more under the write lock, after the
    /// writer's settings are confirmed. None means the file is not a v2 vault this app wrote.
    pub fn open(path: &Path, vault_id: &str, key_id: &str) -> Option<Self> {
        let mut connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX).ok()?;
        let configured = (|| -> rusqlite::Result<bool> {
            connection.pragma_update(None, "synchronous", "EXTRA")?;
            connection.pragma_update(None, "foreign_keys", true)?;
            connection.pragma_update(None, "secure_delete", true)?;
            connection.pragma_update(None, "trusted_schema", false)?;
            let synchronous: i64 = connection.pragma_query_value(None, "synchronous", |row| row.get(0))?;
            let foreign_keys: i64 = connection.pragma_query_value(None, "foreign_keys", |row| row.get(0))?;
            Ok(synchronous == 3 && foreign_keys == 1)
        })();
        if !configured.ok()? {
            return None;
        }
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate).ok()?;
        inspect(&transaction, vault_id, key_id).ok()?;
        transaction.commit().ok()?;
        Some(Self { connection, vault_id: vault_id.into(), key_id: key_id.into() })
    }

    /// openV2Store without writer mode, for checks that must not take the write lock: another
    /// connection of the same switch may hold it.
    pub fn open_read_only(path: &Path, vault_id: &str, key_id: &str) -> Option<Self> {
        let mut connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).ok()?;
        let transaction = connection.transaction().ok()?;
        inspect(&transaction, vault_id, key_id).ok()?;
        transaction.commit().ok()?;
        Some(Self { connection, vault_id: vault_id.into(), key_id: key_id.into() })
    }

    /// createV2Store: a new file holding only the header. The parent directory must exist, and an
    /// existing file, even an empty one, is never overwritten.
    pub fn create(path: &Path, slot: &str, vault_id: &str, key_id: &str) -> StoreResult<Self> {
        let (slot_vault, slot_key, revision) = slot_context(slot)?;
        require(slot_vault == vault_id && slot_key == key_id && revision == SLOT_REVISION)?;
        std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|_| StoreError::Invalid)?;
        let mut connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        connection.pragma_update(None, "synchronous", "EXTRA")?;
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.pragma_update(None, "secure_delete", true)?;
        connection.pragma_update(None, "trusted_schema", false)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (_, sql) in TABLES {
            transaction.execute_batch(sql)?;
        }
        transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
        transaction.pragma_update(None, "user_version", LOGIN_SCHEMA_VERSION)?;
        transaction.execute("INSERT INTO vault_header VALUES (1, ?1, ?2, ?3, ?4, 0)", params![vault_id, key_id, SLOT_REVISION as i64, slot])?;
        inspect(&transaction, vault_id, key_id)?;
        transaction.commit()?;
        Ok(Self { connection, vault_id: vault_id.into(), key_id: key_id.into() })
    }

    /// getUsage: how many nonces this key has used, which is also how many seals it made.
    pub fn encryption_count(&self) -> StoreResult<i64> {
        self.header(&self.connection)
    }

    /// The stored envelope of a current entry, to prove that another key cannot open it.
    pub fn envelope(&self, id: &str) -> StoreResult<Option<String>> {
        Ok(self.connection.query_row("SELECT envelope FROM vault_entries WHERE entry_id = ?1", [id], |row| row.get::<_, Option<String>>(0)).optional()?.flatten())
    }

    pub fn password_slot(&self) -> StoreResult<PasswordSlot> {
        header(&self.connection, &self.vault_id, &self.key_id).map(|(_, slot)| slot)
    }

    pub(crate) fn unwrap_password(&self, password: &[u8]) -> Result<crypto::Secret, crypto::CryptoError> {
        self.password_slot().map_err(|_| crypto::CryptoError::Format)?.unwrap(password, &self.vault_id, &self.key_id)
    }

    pub(crate) fn recovery_slot(&self) -> StoreResult<Option<RecoverySlot>> {
        recovery_slot(&self.connection, &self.vault_id, &self.key_id, self.schema_version()?)
    }

    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// readHeader: the encryption count, after confirming the header still names this vault.
    fn header(&self, connection: &Connection) -> StoreResult<i64> {
        header(connection, &self.vault_id, &self.key_id).map(|(count, _)| count)
    }

    /// listEntryContexts: the ids and revisions of the entries that are not deleted.
    pub fn entries(&self) -> StoreResult<Vec<(String, u64)>> {
        entry_contexts(&self.connection)
    }

    /// The stored revision of a current entry.
    pub fn revision(&self, id: &str) -> StoreResult<Option<u64>> {
        let revision: Option<i64> = self.connection.query_row("SELECT revision FROM vault_entries WHERE entry_id = ?1 AND envelope IS NOT NULL", [id], |row| row.get(0)).optional()?;
        revision.map(|revision| revision_of(&Value::from(revision))).transpose()
    }

    pub fn read(&self, root: &[u8], id: &str) -> StoreResult<Option<(Value, u64)>> {
        read_entry(&self.connection, &self.vault_id, &self.key_id, root, id)
    }

    pub(crate) fn set_recovery_slot<E: From<StoreError>>(&mut self, expected: Option<&str>, replacement: Option<&RecoverySlot>, finish: impl FnOnce(Transaction<'_>) -> Result<(), E>) -> Result<(), E> {
        let transaction = self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(StoreError::from)?;
        let (vault_id, key_id) = (&self.vault_id, &self.key_id);
        header(&transaction, vault_id, key_id)?;
        let version = schema_version(&transaction)?;
        check_recovery_slot(&transaction, vault_id, key_id, version, expected)?;
        if version < KEY_SLOT_SCHEMA_VERSION {
            require(replacement.is_some())?;
            transaction.execute_batch(KEY_SLOTS.1).map_err(StoreError::from)?;
            transaction.pragma_update(None, "user_version", KEY_SLOT_SCHEMA_VERSION).map_err(StoreError::from)?;
        }
        transaction.execute("DELETE FROM vault_key_slots", []).map_err(StoreError::from)?;
        if let Some(slot) = replacement {
            transaction.execute("INSERT INTO vault_key_slots VALUES (?1, 'recovery', ?2, ?3)", params![slot.id, key_id, slot.envelope]).map_err(StoreError::from)?;
        }
        inspect(&transaction, vault_id, key_id)?;
        finish(transaction)
    }

    pub(crate) fn replace_password_slot<E: From<StoreError>>(&mut self, expected: &PasswordSlot, recovery_id: &str, envelope: &str, root: &[u8], finish: impl FnOnce(Transaction<'_>) -> Result<(), E>) -> Result<(), E> {
        let transaction = self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(StoreError::from)?;
        let (vault_id, key_id) = (&self.vault_id, &self.key_id);
        let (_, slot) = header(&transaction, vault_id, key_id)?;
        if &slot != expected {
            return Err(StoreError::Conflict.into());
        }
        let revision = slot.revision.checked_add(1).ok_or(StoreError::Invalid)?;
        check_recovery_slot(&transaction, vault_id, key_id, schema_version(&transaction)?, Some(recovery_id))?;
        for (id, _) in entry_contexts(&transaction)? {
            let (mut entry, _) = read_entry(&transaction, vault_id, key_id, root, &id)?.ok_or(StoreError::Invalid)?;
            input::wipe_texts(&mut entry);
        }
        transaction.execute("UPDATE vault_header SET password_slot = ?1, slot_revision = ?2 WHERE singleton = 1", params![envelope, revision]).map_err(StoreError::from)?;
        inspect(&transaction, vault_id, key_id)?;
        finish(transaction)
    }

    /// The revision a write must carry, and room for a new entry.
    fn can_write(connection: &Connection, id: &str, revision: u64) -> StoreResult<()> {
        let current: Option<(i64, bool)> = connection.query_row("SELECT revision, envelope IS NULL FROM vault_entries WHERE entry_id = ?1", [id], |row| Ok((row.get(0)?, row.get(1)?))).optional()?;
        let expected = match current {
            Some((stored, _)) => revision_of(&Value::from(stored))? + 1,
            None => 1,
        };
        if revision != expected {
            return Err(StoreError::Conflict);
        }
        require(revision <= MAX_REVISION)?;
        if current.is_none_or(|(_, deleted)| deleted) {
            let count: i64 = connection.query_row("SELECT COUNT(*) FROM vault_entries WHERE envelope IS NOT NULL", [], |row| row.get(0))?;
            if count >= MAX_ENTRIES as i64 {
                return Err(StoreError::EntryLimit);
            }
        }
        Ok(())
    }

    /// True once the nonce is committed. A used nonce is never released, which is why a failed
    /// write still consumes one.
    fn reserve(&mut self, id: &str, revision: u64, iv: &[u8]) -> StoreResult<bool> {
        let (vault_id, key_id) = (self.vault_id.clone(), self.key_id.clone());
        let transaction = self.connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (count, _) = header(&transaction, &vault_id, &key_id)?;
        Self::can_write(&transaction, id, revision)?;
        if transaction.query_row("SELECT 1 FROM vault_nonces WHERE key_id = ?1 AND iv = ?2", params![key_id, iv], |_| Ok(())).optional()?.is_some() {
            return Ok(false);
        }
        if count >= MAX_ENCRYPTIONS {
            return Err(StoreError::KeyLimit);
        }
        transaction.execute("INSERT INTO vault_nonces VALUES (?1, ?2, ?3, ?4)", params![key_id, iv, id, sql_revision(revision)?])?;
        transaction.execute("UPDATE vault_header SET encryption_count = encryption_count + 1 WHERE singleton = 1", [])?;
        transaction.commit()?;
        Ok(true)
    }

    fn immediate<T>(&mut self, active: Active<'_>, action: impl FnOnce(&Transaction<'_>) -> StoreResult<T>) -> StoreResult<T> {
        let transaction = self.connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Checked while holding the write lock, so a lock or switch before this point cannot be missed.
        active()?;
        let result = action(&transaction)?;
        active()?;
        transaction.commit()?;
        Ok(result)
    }

    /// writeEntry: validate, reserve a nonce, seal, then save with the same checks once more.
    pub fn write(&mut self, root: &[u8], entry: &Value, id: &str, revision: u64, active: Active<'_>) -> StoreResult<()> {
        active()?;
        require(valid_entry_id(id))?;
        Self::can_write(&self.connection, id, revision)?;
        if self.header(&self.connection)? >= MAX_ENCRYPTIONS {
            return Err(StoreError::KeyLimit);
        }
        input::validate_stored_entry(entry, id).map_err(|_| StoreError::Invalid)?;
        let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(entry).map_err(|_| StoreError::Invalid)?);
        require(plaintext.len() <= MAX_PLAINTEXT_BYTES)?;
        let mut reserved = None;
        for _ in 0..NONCE_ATTEMPTS {
            active()?;
            let candidate = fresh_iv()?;
            if self.reserve(id, revision, &candidate)? {
                reserved = Some(candidate);
                break;
            }
        }
        let iv = reserved.ok_or(StoreError::Invalid)?;
        active()?;
        let envelope = crypto::seal_v2_entry(root, &iv, &plaintext, &self.vault_id, &self.key_id, id, revision).map_err(|_| StoreError::Invalid)?;
        let (vault_id, key_id) = (self.vault_id.clone(), self.key_id.clone());
        let version = schema_version_for(entry);
        self.immediate(active, |transaction| {
            header(transaction, &vault_id, &key_id)?;
            Self::can_write(transaction, id, revision)?;
            let is_reserved = transaction
                .query_row("SELECT 1 FROM vault_nonces WHERE key_id = ?1 AND iv = ?2 AND entry_id = ?3 AND revision = ?4", params![key_id, &iv[..], id, sql_revision(revision)?], |_| Ok(()))
                .optional()?
                .is_some();
            require(is_reserved)?;
            transaction.execute(
                "INSERT INTO vault_entries (entry_id, revision, envelope) VALUES (?1, ?2, ?3)
                 ON CONFLICT(entry_id) DO UPDATE SET revision = excluded.revision, envelope = excluded.envelope",
                params![id, sql_revision(revision)?, envelope],
            )?;
            // The marker keeps older apps out, so it is raised with the first entry of a kind and never lowered.
            let current: i64 = transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
            if version > current {
                transaction.pragma_update(None, "user_version", version)?;
            }
            Ok(())
        })
    }

    /// restoreEntries: fills an empty vault in one transaction. Every nonce is reserved durably
    /// before its entry is sealed, as in a single write, and the entries are saved only if the
    /// vault is still empty when the write lock is held.
    pub fn restore(&mut self, root: &[u8], entries: &[Value], active: Active<'_>) -> StoreResult<usize> {
        active()?;
        require(entries.len() <= MAX_ENTRIES)?;
        let is_empty = |connection: &Connection| -> StoreResult<()> {
            let found = connection.query_row("SELECT 1 FROM vault_entries WHERE envelope IS NOT NULL LIMIT 1", [], |_| Ok(())).optional()?;
            if found.is_some() { Err(StoreError::Conflict) } else { Ok(()) }
        };
        is_empty(&self.connection)?;
        if self.header(&self.connection)? + entries.len() as i64 > MAX_ENCRYPTIONS {
            return Err(StoreError::KeyLimit);
        }
        let mut snapshots = Vec::with_capacity(entries.len());
        let mut ids = std::collections::HashSet::new();
        let mut bytes = 0;
        for entry in entries {
            let id = entry["id"].as_str().ok_or(StoreError::Invalid)?;
            require(valid_entry_id(id) && ids.insert(id))?;
            // A deleted entry keeps its revision, so a restored one continues after it.
            let stored: Option<i64> = self.connection.query_row("SELECT revision FROM vault_entries WHERE entry_id = ?1", [id], |row| row.get(0)).optional()?;
            let revision = match stored {
                Some(stored) => revision_of(&Value::from(stored))? + 1,
                None => 1,
            };
            let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(entry).map_err(|_| StoreError::Invalid)?);
            bytes += plaintext.len();
            require(bytes <= MAX_PLAINTEXT_BYTES)?;
            input::validate_stored_entry(entry, id).map_err(|_| StoreError::Invalid)?;
            snapshots.push((id, revision, plaintext, schema_version_for(entry)));
        }
        let mut sealed = Vec::with_capacity(snapshots.len());
        for (id, revision, plaintext, _) in &snapshots {
            active()?;
            let mut reserved = None;
            for _ in 0..NONCE_ATTEMPTS {
                let candidate = fresh_iv()?;
                if self.reserve(id, *revision, &candidate)? {
                    reserved = Some(candidate);
                    break;
                }
            }
            let iv = reserved.ok_or(StoreError::Invalid)?;
            let envelope = crypto::seal_v2_entry(root, &iv, plaintext, &self.vault_id, &self.key_id, id, *revision).map_err(|_| StoreError::Invalid)?;
            sealed.push((*id, *revision, iv, envelope));
        }
        active()?;
        let (vault_id, key_id) = (self.vault_id.clone(), self.key_id.clone());
        let version = snapshots.iter().map(|snapshot| snapshot.3).max().unwrap_or(0);
        self.immediate(active, |transaction| {
            is_empty(transaction)?;
            header(transaction, &vault_id, &key_id)?;
            for (id, revision, iv, envelope) in &sealed {
                Self::can_write(transaction, id, *revision)?;
                let is_reserved = transaction
                    .query_row("SELECT 1 FROM vault_nonces WHERE key_id = ?1 AND iv = ?2 AND entry_id = ?3 AND revision = ?4", params![key_id, &iv[..], id, sql_revision(*revision)?], |_| Ok(()))
                    .optional()?
                    .is_some();
                require(is_reserved)?;
                transaction.execute(
                    "INSERT INTO vault_entries (entry_id, revision, envelope) VALUES (?1, ?2, ?3)
                     ON CONFLICT(entry_id) DO UPDATE SET revision = excluded.revision, envelope = excluded.envelope",
                    params![id, sql_revision(*revision)?, envelope],
                )?;
            }
            let current: i64 = transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
            if version > current {
                transaction.pragma_update(None, "user_version", version)?;
            }
            Ok(sealed.len())
        })
    }

    /// deleteEntry: removes the ciphertext and keeps the id and revision as a tombstone, so the
    /// revision never repeats. Its nonces stay used.
    pub fn delete(&mut self, id: &str, revision: u64, active: Active<'_>) -> StoreResult<()> {
        active()?;
        self.immediate(active, |transaction| {
            let current: Option<(i64, bool)> = transaction.query_row("SELECT revision, envelope IS NULL FROM vault_entries WHERE entry_id = ?1", [id], |row| Ok((row.get(0)?, row.get(1)?))).optional()?;
            if !current.is_some_and(|(stored, deleted)| !deleted && u64::try_from(stored).is_ok_and(|stored| stored == revision)) {
                return Err(StoreError::Conflict);
            }
            transaction.execute("UPDATE vault_entries SET envelope = NULL WHERE entry_id = ?1", [id])?;
            Ok(())
        })
    }

    /// The on-disk format marker, which decides whether a compatibility copy is needed.
    pub fn schema_version(&self) -> StoreResult<i64> {
        schema_version(&self.connection)
    }

    /// A copy of the file as it is now, written by SQLite into a new file named `name` beside it.
    /// A file of that name is kept as it is, and `false` tells so.
    pub fn copy_beside(&self, name: &str) -> StoreResult<bool> {
        let database = self.connection.path().filter(|path| !path.is_empty()).ok_or(StoreError::Invalid)?;
        let parent = Path::new(database).parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let directory = files::data_root(parent).map_err(|_| StoreError::Invalid)?;
        let copy = files::safe_path(&directory, &[name], false, true).map_err(|_| StoreError::Invalid)?;
        if copy.try_exists().map_err(|_| StoreError::Invalid)? {
            Self::open_read_only(&copy, &self.vault_id, &self.key_id).ok_or(StoreError::Invalid)?;
            return Ok(false);
        }
        let temporary = directory.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        drop(options.open(&temporary).map_err(|_| StoreError::Invalid)?);
        let result = (|| {
            self.connection.execute("VACUUM INTO ?1", [temporary.to_str().ok_or(StoreError::Invalid)?])?;
            let reader = Self::open_read_only(&temporary, &self.vault_id, &self.key_id).ok_or(StoreError::Invalid)?;
            require(reader.entries()? == self.entries()? && reader.encryption_count()? == self.encryption_count()?
                && reader.password_slot()? == self.password_slot()? && reader.schema_version()? == self.schema_version()?)?;
            drop(reader);
            std::fs::OpenOptions::new().write(true).open(&temporary).and_then(|file| file.sync_all()).map_err(|_| StoreError::Invalid)?;
            if publish_copy(&temporary, &copy).is_ok() {
                return Ok(true);
            }
            // Another writer may have published its copy first. It must be valid too.
            let copy = files::safe_path(&directory, &[name], false, false).map_err(|_| StoreError::Invalid)?;
            Self::open_read_only(&copy, &self.vault_id, &self.key_id).ok_or(StoreError::Invalid)?;
            Ok(false)
        })();
        if !cfg!(windows) || !matches!(&result, Ok(true)) {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }

    #[cfg(test)]
    pub(crate) fn connection(&self) -> &Connection {
        &self.connection
    }
}

#[cfg(windows)]
fn publish_copy(source: &Path, destination: &Path) -> StoreResult<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
    use windows::core::PCWSTR;
    // Preserve the verbatim prefix on Windows so this also works for long vault paths.
    let source = source.canonicalize().map_err(|_| StoreError::Invalid)?;
    let destination = source.with_file_name(destination.file_name().ok_or(StoreError::Invalid)?);
    let wide = |path: &Path| path.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let (source, destination) = (wide(&source), wide(&destination));
    // The default rename on Windows replaces the destination; this move omits that flag.
    unsafe { MoveFileExW(PCWSTR(source.as_ptr()), PCWSTR(destination.as_ptr()), MOVEFILE_WRITE_THROUGH) }.map_err(|_| StoreError::Invalid)
}

#[cfg(not(windows))]
fn publish_copy(source: &Path, destination: &Path) -> StoreResult<()> {
    // A link publishes the finished file atomically without replacing an existing copy.
    std::fs::hard_link(source, destination).map_err(|_| StoreError::Invalid)
}

fn entry_contexts(connection: &Connection) -> StoreResult<Vec<(String, u64)>> {
    let mut statement = connection.prepare("SELECT entry_id, revision FROM vault_entries WHERE envelope IS NOT NULL ORDER BY entry_id LIMIT ?1")?;
    let rows = statement.query_map([MAX_ENTRIES as i64 + 1], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    require(rows.len() <= MAX_ENTRIES)?;
    rows.into_iter()
        .map(|(id, revision)| {
            require(valid_entry_id(&id))?;
            Ok((id, revision_of(&Value::from(revision))?))
        })
        .collect()
}

/// readEntry and openEntry: the entry and its revision, or None when it does not exist or was
/// deleted. An envelope whose nonce was never reserved for its revision did not come from the
/// writer, so it is refused even if it authenticates.
fn read_entry(connection: &Connection, vault_id: &str, key_id: &str, root: &[u8], id: &str) -> StoreResult<Option<(Value, u64)>> {
    let row: Option<(i64, Option<String>)> = connection.query_row("SELECT revision, envelope FROM vault_entries WHERE entry_id = ?1", [id], |row| Ok((row.get(0)?, row.get(1)?))).optional()?;
    let Some((revision, Some(envelope))) = row else {
        return Ok(None);
    };
    let revision = revision_of(&Value::from(revision))?;
    require(envelope.len() <= MAX_ENVELOPE_BYTES)?;
    let parsed: Value = serde_json::from_str(&envelope).map_err(|_| StoreError::Invalid)?;
    let fields = exact(&parsed, &["cryptoVersion", "cipher", "vaultId", "keyId", "entryId", "revision", "iv", "tag", "data"])?;
    require(fields["cryptoVersion"] == 2 && fields["cipher"] == "aes-256-gcm")?;
    require(fields["vaultId"] == vault_id && fields["keyId"] == key_id && fields["entryId"] == id && revision_of(&fields["revision"])? == revision)?;
    let iv = base64_bytes(&fields["iv"], 12, Some(12))?;
    base64_bytes(&fields["tag"], 16, Some(16))?;
    require(!base64_bytes(&fields["data"], MAX_PLAINTEXT_BYTES, None)?.is_empty())?;
    let reserved = connection
        .query_row("SELECT 1 FROM vault_nonces WHERE key_id = ?1 AND iv = ?2 AND entry_id = ?3 AND revision = ?4", params![key_id, iv, id, sql_revision(revision)?], |_| Ok(()))
        .optional()?;
    require(reserved.is_some())?;
    let plaintext = crypto::open_v2_entry(root, &envelope, vault_id, key_id, id, revision).map_err(|_| StoreError::Invalid)?;
    let entry: Value = serde_json::from_slice(&plaintext).map_err(|_| StoreError::Invalid)?;
    input::validate_stored_entry(&entry, id).map_err(|_| StoreError::Invalid)?;
    Ok(Some((entry, revision)))
}

fn schema_version(connection: &Connection) -> StoreResult<i64> {
    let version = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    require((LOGIN_SCHEMA_VERSION..=KEY_SLOT_SCHEMA_VERSION).contains(&version))?;
    Ok(version)
}

fn recovery_slot(connection: &Connection, vault_id: &str, key_id: &str, version: i64) -> StoreResult<Option<RecoverySlot>> {
    if version < KEY_SLOT_SCHEMA_VERSION {
        return Ok(None);
    }
    let mut statement = connection.prepare("SELECT slot_id, kind, key_id, envelope FROM vault_key_slots LIMIT 2")?;
    let mut rows = statement.query([])?;
    let Some(row) = rows.next()? else { return Ok(None) };
    let slot = RecoverySlot { id: row.get(0)?, envelope: row.get(3)? };
    require(row.get::<_, String>(1)? == "recovery" && row.get::<_, String>(2)? == key_id && is_vault_uuid(&slot.id) && slot.envelope.len() <= 4096)?;
    crypto::validate_recovery_envelope(&slot.envelope, vault_id, key_id, &slot.id).map_err(|_| StoreError::Invalid)?;
    require(rows.next()?.is_none())?;
    Ok(Some(slot))
}

fn check_recovery_slot(connection: &Connection, vault_id: &str, key_id: &str, version: i64, expected: Option<&str>) -> StoreResult<()> {
    let current = recovery_slot(connection, vault_id, key_id, version)?;
    if current.as_ref().map(|slot| slot.id.as_str()) == expected { Ok(()) } else { Err(StoreError::RecoverySlotChanged) }
}

/// readHeader: one row naming this vault, its key and slot, with a count in range.
fn header(connection: &Connection, vault_id: &str, key_id: &str) -> StoreResult<(i64, PasswordSlot)> {
    let mut statement = connection.prepare("SELECT singleton, vault_id, key_id, slot_revision, password_slot, encryption_count FROM vault_header LIMIT 2")?;
    let rows = statement
        .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, i64>(3)?, row.get::<_, String>(4)?, row.get::<_, i64>(5)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let [(singleton, stored_vault, stored_key, slot_revision, slot, count)] = rows.as_slice() else {
        return Err(StoreError::Invalid);
    };
    require(*singleton == 1 && stored_vault == vault_id && stored_key == key_id && is_vault_uuid(vault_id) && is_vault_uuid(key_id))?;
    let (slot_vault, slot_key, revision) = slot_context(slot)?;
    let column_revision = u32::try_from(*slot_revision).map_err(|_| StoreError::Invalid)?;
    require(slot_vault == vault_id && slot_key == key_id && revision == u64::from(column_revision) && (0..=MAX_ENCRYPTIONS).contains(count))?;
    Ok((*count, PasswordSlot { envelope: slot.clone(), revision: column_revision }))
}

/// inspectV2Database: the marker, version, journal mode, exact DDL, header and nonce accounting.
pub fn inspect(connection: &Connection, vault_id: &str, key_id: &str) -> StoreResult<()> {
    let application_id: i64 = connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version = schema_version(connection)?;
    let journal: String = connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    require(application_id == APPLICATION_ID && journal == "delete")?;
    let expected: Vec<_> = TABLES.into_iter().chain((version == KEY_SLOT_SCHEMA_VERSION).then_some(KEY_SLOTS)).collect();
    let mut statement = connection.prepare("SELECT type, name, sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' LIMIT ?1")?;
    let objects = statement.query_map([expected.len() as i64 + 1], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, Option<String>>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    require(objects.len() == expected.len() && expected.iter().all(|(table, text)| {
        objects.iter().filter(|(kind, name, sql)| kind == "table" && name == table && sql.as_deref() == Some(*text)).count() == 1
    }))?;
    let (count, _) = header(connection, vault_id, key_id)?;
    recovery_slot(connection, vault_id, key_id, version)?;
    let (nonces, foreign, broken, entries): (i64, i64, i64, i64) = connection.query_row(
        "SELECT (SELECT COUNT(*) FROM vault_nonces), (SELECT COUNT(*) FROM vault_nonces WHERE key_id != ?1),
                (SELECT COUNT(*) FROM pragma_foreign_key_check), (SELECT COUNT(*) FROM vault_entries WHERE envelope IS NOT NULL)",
        [key_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    require(nonces == count && foreign == 0 && broken == 0 && entries <= MAX_ENTRIES as i64)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::files::tests::TemporaryDirectory;
    use serde_json::json;
    use std::path::PathBuf;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/crypto-compatibility.json");

    pub fn fixture() -> Value {
        serde_json::from_str(FIXTURE).unwrap()
    }

    pub fn s(value: &Value) -> &str {
        value.as_str().unwrap()
    }

    /// The fixture's v2 vault laid out as the app's activation leaves it.
    pub fn v2_directory() -> (TemporaryDirectory, PathBuf, Value) {
        let v2 = fixture()["draftV2"].clone();
        let directory = TemporaryDirectory::new();
        let vault_directory = directory.0.join("vaults").join(s(&v2["vaultId"]));
        std::fs::create_dir_all(&vault_directory).unwrap();
        let path = vault_directory.join("vault.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection.pragma_update(None, "application_id", APPLICATION_ID).unwrap();
        connection.pragma_update(None, "user_version", 1).unwrap();
        for (_, sql) in TABLES {
            connection.execute_batch(sql).unwrap();
        }
        let slot = json!({ "cryptoVersion": 2, "cipher": "aes-256-gcm", "vaultId": v2["vaultId"], "keyId": v2["keyId"], "slotId": "password", "slotRevision": v2["slotRevision"],
            "kdf": { "profile": v2["profile"], "salt": v2["salt"] }, "iv": v2["wrapIv"], "tag": v2["wrapTag"], "data": v2["wrappedRoot"] }).to_string();
        let envelope = json!({ "cryptoVersion": 2, "cipher": "aes-256-gcm", "vaultId": v2["vaultId"], "keyId": v2["keyId"], "entryId": v2["entryId"], "revision": v2["revision"],
            "iv": v2["entryIv"], "tag": v2["entryTag"], "data": v2["entryData"] }).to_string();
        connection.execute("INSERT INTO vault_header VALUES (1, ?1, ?2, ?3, ?4, 1)", params![s(&v2["vaultId"]), s(&v2["keyId"]), v2["slotRevision"].as_i64(), slot]).unwrap();
        connection.execute("INSERT INTO vault_entries VALUES (?1, ?2, ?3)", params![s(&v2["entryId"]), v2["revision"].as_i64(), envelope]).unwrap();
        let iv = crypto::decode_base64(s(&v2["entryIv"]), Some(12)).unwrap();
        connection.execute("INSERT INTO vault_nonces VALUES (?1, ?2, ?3, ?4)", params![s(&v2["keyId"]), iv, s(&v2["entryId"]), v2["revision"].as_i64()]).unwrap();
        drop(connection);
        let receipt = format!(r#"{{"format":"CIPHER-VAULT-ACTIVATION","version":1,"vaultId":"{}","keyId":"{}","entryCount":1,"state":"committed"}}"#, s(&v2["vaultId"]), s(&v2["keyId"]));
        std::fs::write(directory.0.join("vault-activation.json"), receipt).unwrap();
        std::fs::write(directory.0.join("vault-current.json"), format!(r#"{{"format":"CIPHER-VAULT-ACTIVE","version":1,"vaultId":"{}"}}"#, s(&v2["vaultId"]))).unwrap();
        (directory, path, v2)
    }

    fn root(v2: &Value) -> crypto::Secret {
        crypto::unwrap_v2_root(&json!({ "cryptoVersion": 2, "cipher": "aes-256-gcm", "vaultId": v2["vaultId"], "keyId": v2["keyId"], "slotId": "password", "slotRevision": v2["slotRevision"],
            "kdf": { "profile": v2["profile"], "salt": v2["salt"] }, "iv": v2["wrapIv"], "tag": v2["wrapTag"], "data": v2["wrappedRoot"] }).to_string(), s(&v2["masterPassword"]).as_bytes(), s(&v2["vaultId"]), s(&v2["keyId"]), 1).unwrap()
    }

    fn available() -> StoreResult<()> {
        Ok(())
    }

    fn entry(id: &str) -> Value {
        json!({ "id": id, "serviceName": "s", "loginId": "i", "password": "p", "notes": "", "url": "", "tags": [], "group": null,
            "createdAt": "2029-01-01T00:00:00.000Z", "updatedAt": "2029-01-01T00:00:00.000Z", "passwordChangedAt": "2029-01-01T00:00:00.000Z" })
    }

    #[test]
    fn the_fixture_reads_and_writes_keep_revisions_nonces_and_tombstones() {
        let (_directory, path, v2) = v2_directory();
        let mut store = V2Store::open(&path, s(&v2["vaultId"]), s(&v2["keyId"])).unwrap();
        let root = root(&v2);
        let expected: Value = serde_json::from_str(s(&v2["entryPlaintext"])).unwrap();
        assert_eq!(store.read(&root, s(&v2["entryId"])).unwrap(), Some((expected, 1)));
        let id = "33333333-3333-4333-8333-333333333333";
        store.write(&root, &entry(id), id, 1, &available).unwrap();
        assert_eq!(store.write(&root, &entry(id), id, 1, &available), Err(StoreError::Conflict), "a stale revision");
        store.write(&root, &entry(id), id, 2, &available).unwrap();
        assert_eq!(store.read(&root, id).unwrap().unwrap().1, 2);
        let count = |store: &V2Store, sql: &str| store.connection().query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
        assert_eq!((count(&store, "SELECT encryption_count FROM vault_header"), count(&store, "SELECT COUNT(*) FROM vault_nonces")), (3, 3));
        assert_eq!(store.delete(id, 1, &available), Err(StoreError::Conflict));
        store.delete(id, 2, &available).unwrap();
        assert_eq!(store.read(&root, id).unwrap(), None);
        assert_eq!(store.entries().unwrap(), vec![(s(&v2["entryId"]).to_string(), 1)]);
        store.write(&root, &entry(id), id, 3, &available).unwrap();
        assert_eq!(store.revision(id).unwrap(), Some(3), "a tombstone keeps the revision going");
        assert_eq!(count(&store, "PRAGMA user_version"), 1);
        let mut key = entry(id);
        for field in ["loginId", "password", "passwordChangedAt"] {
            key.as_object_mut().unwrap().remove(field);
        }
        key["type"] = json!("apiKey");
        key["apiKey"] = json!({ "key": "k", "keyId": "", "expiresOn": null });
        store.write(&root, &key, id, 4, &available).unwrap();
        assert_eq!(count(&store, "PRAGMA user_version"), 2, "the first item raises the marker");
        store.write(&root, &entry(id), id, 5, &available).unwrap();
        assert_eq!(count(&store, "PRAGMA user_version"), 2, "and a later login never lowers it");
    }

    #[test]
    fn a_created_store_reopens_and_counts_its_seals() {
        let directory = TemporaryDirectory::new();
        let path = directory.0.join("vault.sqlite");
        let (vault, key) = ("44444444-4444-4444-8444-444444444444", "55555555-5555-4555-8555-555555555555");
        let root = [7u8; 32];
        let slot = crypto::wrap_v2_root(&root, b"synthetic-created-password", vault, key, 1, &[1u8; 16], &[2u8; 12]).unwrap();
        let mut store = V2Store::create(&path, &slot, vault, key).unwrap();
        let id = "33333333-3333-4333-8333-333333333333";
        store.write(&root, &entry(id), id, 1, &available).unwrap();
        assert_eq!(store.encryption_count().unwrap(), 1);
        drop(store);
        assert!(V2Store::create(&path, &slot, vault, key).is_err(), "an existing file is never replaced");
        let reader = V2Store::open_read_only(&path, vault, key).unwrap();
        assert_eq!(reader.password_slot().unwrap().envelope, slot);
        assert_eq!(reader.read(&root, id).unwrap().unwrap().0, entry(id));
        assert!(reader.envelope(id).unwrap().is_some());
        assert_eq!(*reader.unwrap_password(b"synthetic-created-password").unwrap(), root);
        assert!(V2Store::open(&path, vault, key).is_some(), "the writer accepts the file too");
    }

    #[test]
    fn a_cancelled_write_still_uses_its_nonce_but_saves_nothing() {
        let (_directory, path, v2) = v2_directory();
        let mut store = V2Store::open(&path, s(&v2["vaultId"]), s(&v2["keyId"])).unwrap();
        let root = root(&v2);
        let id = "33333333-3333-4333-8333-333333333333";
        let calls = std::cell::Cell::new(0);
        let cancel_late = || {
            calls.set(calls.get() + 1);
            if calls.get() > 3 { Err(StoreError::Cancelled) } else { Ok(()) }
        };
        assert_eq!(store.write(&root, &entry(id), id, 1, &cancel_late), Err(StoreError::Cancelled));
        assert_eq!(store.read(&root, id).unwrap(), None);
        let nonces: i64 = store.connection().query_row("SELECT COUNT(*) FROM vault_nonces", [], |row| row.get(0)).unwrap();
        assert_eq!(nonces, 2);
        drop(store);
        assert!(V2Store::open(&path, s(&v2["vaultId"]), s(&v2["keyId"])).is_some(), "the counts still agree");
    }

    #[test]
    fn files_that_differ_from_what_the_writer_leaves_are_refused() {
        let changes = [
            "PRAGMA user_version = 6",
            "PRAGMA user_version = 7",
            "PRAGMA journal_mode = WAL",
            "CREATE INDEX extra ON vault_entries (revision)",
            "CREATE TABLE extra (item TEXT)",
            "CREATE TRIGGER extra AFTER INSERT ON vault_entries BEGIN SELECT 1; END",
            "UPDATE vault_header SET encryption_count = 2",
            "DELETE FROM vault_nonces",
            "INSERT INTO vault_header VALUES (2, 'a', 'b', 1, 'x', 0)",
        ];
        for change in changes {
            let (_directory, path, v2) = v2_directory();
            let connection = Connection::open(&path).unwrap();
            let _ = connection.execute_batch(&format!("PRAGMA ignore_check_constraints = ON; {change};"));
            drop(connection);
            assert!(V2Store::open(&path, s(&v2["vaultId"]), s(&v2["keyId"])).is_none(), "{change}");
        }
        let (_directory, path, v2) = v2_directory();
        assert!(V2Store::open(&path, s(&v2["keyId"]), s(&v2["keyId"])).is_none(), "another vault id");
    }

    #[test]
    fn recovery_schema_rejects_extra_objects_and_invalid_rows() {
        for (version, change) in [
            (5, ""),
            (6, "CREATE INDEX extra ON vault_key_slots (key_id)"),
            (6, "CREATE TRIGGER extra AFTER INSERT ON vault_key_slots BEGIN SELECT 1; END"),
            (6, "CREATE TABLE extra (item TEXT)"),
            (6, "UPDATE vault_key_slots SET kind = 'future'"),
            (6, "INSERT INTO vault_key_slots SELECT 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', 'other', key_id, envelope FROM vault_key_slots"),
            (6, "UPDATE vault_key_slots SET slot_id = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'"),
            (6, "UPDATE vault_key_slots SET key_id = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'"),
            (6, "UPDATE vault_key_slots SET envelope = '{}'"),
        ] {
            let (_directory, path, v2) = v2_directory();
            let (vault_id, key_id) = (s(&v2["vaultId"]), s(&v2["keyId"]));
            let slot_id = "cccccccc-cccc-4ccc-8ccc-cccccccccccd";
            let envelope = crypto::wrap_recovery_root(&[1; 32], &[2; 32], vault_id, key_id, slot_id, &[0; 32], &[0; 12]).unwrap();
            let connection = Connection::open(&path).unwrap();
            connection.pragma_update(None, "foreign_keys", false).unwrap();
            connection.execute_batch(KEY_SLOTS.1).unwrap();
            connection.pragma_update(None, "user_version", version).unwrap();
            connection.execute("INSERT INTO vault_key_slots VALUES (?1, 'recovery', ?2, ?3)", params![slot_id, key_id, envelope]).unwrap();
            connection.execute_batch(change).unwrap();
            drop(connection);
            assert!(V2Store::open_read_only(&path, vault_id, key_id).is_none(), "{version} {change}");
        }
    }

    #[test]
    fn a_failed_finish_rolls_back_the_slot_and_its_schema_change() {
        let (_directory, path, v2) = v2_directory();
        let (vault_id, key_id) = (s(&v2["vaultId"]), s(&v2["keyId"]));
        let mut store = V2Store::open(&path, vault_id, key_id).unwrap();
        let id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc".to_string();
        let envelope = crypto::wrap_recovery_root(&[1; 32], &[2; 32], vault_id, key_id, &id, &[0; 32], &[0; 12]).unwrap();
        assert_eq!(store.set_recovery_slot(None, Some(&RecoverySlot { id, envelope }), |transaction| {
            assert_eq!(schema_version(&transaction).unwrap(), KEY_SLOT_SCHEMA_VERSION);
            Err(StoreError::Cancelled)
        }), Err(StoreError::Cancelled));
        assert_eq!(store.schema_version().unwrap(), 1);
        assert!(V2Store::open_read_only(&path, vault_id, key_id).is_some());
    }

    #[test]
    fn an_envelope_without_its_reserved_nonce_is_refused() {
        let (_directory, path, v2) = v2_directory();
        let store = V2Store::open(&path, s(&v2["vaultId"]), s(&v2["keyId"])).unwrap();
        // Keep the counts consistent so only the missing reservation differs.
        store.connection().execute_batch("UPDATE vault_nonces SET revision = 2").unwrap();
        assert_eq!(store.read(&root(&v2), s(&v2["entryId"])), Err(StoreError::Invalid));
    }
}
