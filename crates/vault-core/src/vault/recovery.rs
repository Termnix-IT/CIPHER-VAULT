//! A recovery key wraps the current root a second time. Recovering changes only the password
//! slot, and keeps the vault locked until the user signs in with the new password.

use super::{BEFORE_V6, Busy, Failure, Storage, Vault, random_bytes};
use crate::crypto::{self, CryptoError, Secret};
use crate::error::{ErrorKind, Result, VaultError, changed};
use crate::input;
use crate::recovery_key::{self, Prepared, RecoveryKit, same_key, short_id};
use crate::selection::is_vault_uuid;
use crate::session::Session;
use crate::v2::{KEY_SLOT_SCHEMA_VERSION, PasswordSlot, RecoverySlot, StoreError, V2Store};
use chrono::Local;
use rusqlite::Transaction;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use zeroize::Zeroizing;

fn expired() -> VaultError {
    VaultError::conflict(ErrorKind::RecoveryKeyExpired)
}

fn not_enabled() -> VaultError {
    VaultError::conflict(ErrorKind::RecoveryKeyNotEnabled)
}

fn prepared_id(value: Option<&Value>) -> Result<&str> {
    value.and_then(Value::as_str).filter(|id| is_vault_uuid(id)).ok_or_else(expired)
}

fn pending<'a>(session: &'a Session, id: &str) -> Result<&'a Prepared> {
    session.prepared_recovery.as_ref().filter(|pending| pending.id == id).ok_or_else(expired)
}

fn parse_key(value: Option<&Value>) -> Result<Zeroizing<[u8; 32]>> {
    recovery_key::parse(value.and_then(Value::as_str).ok_or_else(recovery_key::format_invalid)?)
}

impl Vault {
    pub(super) fn authenticate_master(&self, expected: &str, store: &Mutex<V2Store>, password: &str) -> Result<Secret> {
        self.available()?;
        self.assert_maintenance_ready()?;
        self.require_unlocked_vault(Some(expected))?;
        let root = self.key(expected)?;
        let (slot, vault_id, key_id) = {
            let store = store.lock().unwrap();
            let slot = store.password_slot().map_err(|_| self.fail())?;
            (slot, store.vault_id().to_string(), store.key_id().to_string())
        };
        let key = slot.unwrap(password.as_bytes(), &vault_id, &key_id);
        self.available()?;
        self.assert_maintenance_ready()?;
        self.require_unlocked_vault(Some(expected))?;
        match key {
            Ok(key) if same_key(&key, &root) => Ok(root),
            Ok(_) | Err(CryptoError::Authentication) => Err(VaultError::new(401, ErrorKind::WrongMasterPassword)),
            Err(_) => Err(self.fail()),
        }
    }

    fn authenticate_recovery_change(&self, expected: &str, store: &Mutex<V2Store>, password: &str) -> Result<Option<String>> {
        self.authenticate_master(expected, store, password)?;
        Ok(store.lock().unwrap().recovery_slot().map_err(|_| self.fail())?.map(|slot| slot.id))
    }

    fn recovery_slot_cache(&self) -> Result<Arc<Mutex<Option<String>>>> {
        match &*self.storage() {
            Storage::V2 { recovery_slot_id, .. } => Ok(Arc::clone(recovery_slot_id)),
            _ => Err(changed()),
        }
    }

    pub fn prepare_recovery_key(&self, session_id: Option<&Value>, payload: Option<&Value>) -> Result<Value> {
        let (id, key_id, lines) = self.with_session(session_id, |expected| {
            let password = Zeroizing::new(input::parse_master_password(payload, false)?);
            let store = self.store()?;
            self.guard.run(|| self.now().monotonic, || {
                let expected_current_slot = self.authenticate_recovery_change(expected, &store, &password)?;
                let prepared = Prepared {
                    id: Uuid::new_v4().to_string(), slot_id: Uuid::new_v4().to_string(), key: random_bytes()?,
                    expected_current_slot, date: Local::now().format("%Y-%m-%d").to_string(),
                };
                let response = (prepared.id.clone(), short_id(&prepared.slot_id), recovery_key::format_lines(&prepared.key));
                self.session_at(|session, now| {
                    session.require_unlocked(Some(expected), now)?;
                    session.prepared_recovery = Some(prepared);
                    Ok(response)
                })
            })
        })?;
        Ok(json!({ "preparedId": id, "keyId": key_id, "lines": &*lines }))
    }

    pub fn confirm_recovery_key(&self, session_id: Option<&Value>, payload: Option<&Value>) -> Result<Value> {
        self.with_session(session_id, |expected| {
            let input = input::record(payload, &["preparedId", "recoveryKey"])?;
            let key = parse_key(input.get("recoveryKey"))?;
            let id = prepared_id(input.get("preparedId"))?;
            let store = self.store()?;
            let cache = self.recovery_slot_cache()?;
            self.v2_mutation(&store, |store, root, active| {
                let (slot_id, current) = self.session_at(|session, now| {
                    session.require_unlocked(Some(expected), now)?;
                    let prepared = pending(session, id)?;
                    if !same_key(prepared.key.as_ref(), key.as_ref()) {
                        return Err(VaultError::bad_request(ErrorKind::RecoveryKeyMismatch));
                    }
                    Ok((prepared.slot_id.clone(), prepared.expected_current_slot.clone()))
                })?;
                if store.recovery_slot()?.map(|slot| slot.id) != current {
                    return Err(expired().into());
                }
                let (vault_id, key_id) = (store.vault_id(), store.key_id());
                let envelope = crypto::wrap_recovery_root(root, key.as_ref(), vault_id, key_id, &slot_id, random_bytes::<32>()?.as_ref(), random_bytes::<12>()?.as_ref())
                    .map_err(|_| StoreError::Invalid)?;
                let reopened = crypto::unwrap_recovery_root(&envelope, key.as_ref(), vault_id, key_id, &slot_id).map_err(|_| StoreError::Invalid)?;
                if !same_key(&reopened, root) {
                    return Err(StoreError::Invalid.into());
                }
                if store.schema_version()? < KEY_SLOT_SCHEMA_VERSION {
                    active()?;
                    store.copy_beside(BEFORE_V6).map_err(|_| VaultError::new(500, ErrorKind::VaultCopyFailed))?;
                }
                let replacement = RecoverySlot { id: slot_id, envelope };
                store.set_recovery_slot(current.as_deref(), Some(&replacement), |transaction| {
                    self.finish_recovery_change(expected, Some(id), &cache, Some(replacement.id.clone()), transaction)
                })
            })
        })?;
        self.status()
    }

    pub fn cancel_recovery_key(&self, session_id: Option<&Value>, payload: Option<&Value>) -> Result<Value> {
        self.with_session(session_id, |expected| {
            let input = input::record(payload, &["preparedId"])?;
            let id = prepared_id(input.get("preparedId"))?;
            self.session_at(|session, now| {
                session.require_unlocked(Some(expected), now)?;
                if pending(session, id).is_ok() {
                    session.prepared_recovery = None;
                }
                Ok(Value::Null)
            })
        })
    }

    pub fn save_recovery_key(&self, session_id: Option<&Value>, payload: Option<&Value>, save: impl FnOnce(&RecoveryKit, &dyn Fn() -> Result<()>) -> Result<Value>) -> Result<Value> {
        self.with_session(session_id, |expected| {
            let input = input::record(payload, &["preparedId"])?;
            let id = prepared_id(input.get("preparedId"))?;
            self.assert_current()?;
            let kit = self.session_at(|session, now| {
                session.require_unlocked(Some(expected), now)?;
                let prepared = pending(session, id)?;
                Ok(RecoveryKit { key_id: short_id(&prepared.slot_id), date: prepared.date.clone(), lines: recovery_key::format_lines(&prepared.key) })
            })?;
            save(&kit, &|| {
                self.available()?;
                self.assert_current()?;
                self.session_at(|session, now| {
                    session.require_unlocked(Some(expected), now)?;
                    pending(session, id).map(|_| ())
                })
            })
        })
    }

    pub fn disable_recovery_key(&self, session_id: Option<&Value>, payload: Option<&Value>) -> Result<Value> {
        self.with_session(session_id, |expected| {
            let password = Zeroizing::new(input::parse_master_password(payload, false)?);
            let store = self.store()?;
            let cache = self.recovery_slot_cache()?;
            self.guard.run(|| self.now().monotonic, || {
                let current = self.authenticate_recovery_change(expected, &store, &password)?.ok_or_else(not_enabled)?;
                self.v2_mutation(&store, |store, _, _| {
                    store.set_recovery_slot(Some(&current), None, |transaction| self.finish_recovery_change(expected, None, &cache, None, transaction))
                })
            })
        })?;
        self.status()
    }

    fn finish_recovery_change(&self, expected: &str, prepared: Option<&str>, cache: &Mutex<Option<String>>, replacement: Option<String>, transaction: Transaction<'_>) -> std::result::Result<(), Failure> {
        // The context check can itself lock the session. Run it before taking the session mutex,
        // then hold that mutex across the generation check, commit and publication of the status.
        self.available()?;
        self.assert_maintenance_ready()?;
        self.assert_current()?;
        self.session_at(|session, now| {
            session.require_unlocked(Some(expected), now)?;
            if let Some(id) = prepared {
                pending(session, id)?;
            }
            transaction.commit().map_err(StoreError::from)?;
            *cache.lock().unwrap() = replacement;
            session.prepared_recovery = None;
            Ok(())
        })
    }

    pub fn recover(&self, session_id: Option<&Value>, payload: Option<&Value>) -> Result<Value> {
        self.control(session_id, |expected| {
            self.assert_maintenance_ready()?;
            self.assert_current()?;
            let store = self.v2().ok_or_else(|| VaultError::bad_request(ErrorKind::VaultNotSetUp))?;
            let cache = self.recovery_slot_cache()?;
            self.require_locked_generation(expected)?;
            let input = input::record(payload, &["recoveryKey", "newMasterPassword", "confirmNewMasterPassword"])?;
            let key = parse_key(input.get("recoveryKey"))?;
            let password = Zeroizing::new(input::master_password_text(input.get("newMasterPassword"), true)?.to_string());
            let confirm = Zeroizing::new(input::master_password_text(input.get("confirmNewMasterPassword"), false)?.to_string());
            if !same_key(password.as_bytes(), confirm.as_bytes()) {
                return Err(VaultError::bad_request(ErrorKind::NewMasterPasswordMismatch));
            }
            drop(confirm);
            let (slot, password_slot, vault_id, key_id) = {
                let store = store.lock().unwrap();
                let slot = store.recovery_slot().map_err(|_| self.fail())?.ok_or_else(not_enabled)?;
                let password_slot = store.password_slot().map_err(|_| self.fail())?;
                (slot, password_slot, store.vault_id().to_string(), store.key_id().to_string())
            };
            self.guard.run(|| self.now().monotonic, || {
                let settle = || -> Result<()> {
                    self.available()?;
                    self.assert_maintenance_ready()?;
                    self.assert_current()?;
                    self.require_locked_generation(expected)
                };
                settle()?;
                let root = match crypto::unwrap_recovery_root(&slot.envelope, key.as_ref(), &vault_id, &key_id, &slot.id) {
                    Ok(root) => root,
                    Err(CryptoError::Authentication) => {
                        settle()?;
                        return Err(VaultError::new(401, ErrorKind::RecoveryKeyRejected));
                    }
                    Err(_) => return Err(self.fail()),
                };
                settle()?;
                let revision = password_slot.revision.checked_add(1).ok_or_else(|| VaultError::conflict(ErrorKind::WriteConflict))?;
                let envelope = crypto::wrap_v2_root(&root, password.as_bytes(), &vault_id, &key_id, revision.into(), random_bytes::<16>()?.as_ref(), random_bytes::<12>()?.as_ref())
                    .map_err(|_| self.fail())?;
                let replacement = PasswordSlot { envelope, revision };
                let reopened = replacement.unwrap(password.as_bytes(), &vault_id, &key_id).map_err(|_| self.fail())?;
                if !same_key(&root, &reopened) {
                    return Err(self.fail());
                }
                settle()?;
                let _writing = Busy::claim(&self.writing).ok_or_else(|| VaultError::conflict(ErrorKind::WriteConflict))?;
                let result = store.lock().unwrap().replace_password_slot(&password_slot, &slot.id, &replacement.envelope, &root, |transaction| {
                    settle()?;
                    self.session_at(|session, now| {
                        session.require_generation(expected, now)?;
                        if session.state(now).is_unlocked {
                            return Err(changed().into());
                        }
                        self.assert_maintenance_ready()?;
                        self.clear_quick(session)?;
                        transaction.commit().map_err(StoreError::from)?;
                        *cache.lock().unwrap() = Some(slot.id.clone());
                        Ok(())
                    })
                });
                result.map_err(|failure| self.v2_error(failure))
            })?;
            self.status()
        })
    }

    fn require_locked_generation(&self, expected: &str) -> Result<()> {
        self.session_at(|session, now| {
            session.require_generation(expected, now)?;
            if session.state(now).is_unlocked { Err(changed()) } else { Ok(()) }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LockReason, error::locked, maintenance, selection};
    use crate::files::tests::TemporaryDirectory;
    use crate::v2::tests::{s, v2_directory};
    use rusqlite::{Connection, params};
    use std::{fs, path::PathBuf};

    const NEW: &str = "synthetic-new-master";
    const NEXT: &str = "synthetic-next-master";
    const BACKUP: &str = "synthetic-backup-passphrase";

    fn session(vault: &Vault) -> Value {
        vault.status().unwrap()["sessionId"].clone()
    }

    fn fixture(version: i64) -> (TemporaryDirectory, PathBuf, Value, Vault) {
        let (directory, path, vector) = v2_directory();
        Connection::open(&path).unwrap().pragma_update(None, "user_version", version).unwrap();
        let vault = Vault::open(&directory.0).unwrap();
        (directory, path, vector, vault)
    }

    fn unlock(vault: &Vault, password: &str) -> Value {
        vault.unlock(Some(&session(vault)), Some(&json!({ "masterPassword": password }))).unwrap()["sessionId"].clone()
    }

    fn prepare(vault: &Vault, session: &Value, password: &str) -> Value {
        vault.prepare_recovery_key(Some(session), Some(&json!({ "masterPassword": password }))).unwrap()
    }

    fn key_text(prepared: &Value) -> String {
        prepared["lines"].as_array().unwrap().iter().map(s).collect::<Vec<_>>().join("\n")
    }

    fn confirm(vault: &Vault, session: &Value, prepared: &Value) -> Result<Value> {
        vault.confirm_recovery_key(Some(session), Some(&json!({ "preparedId": prepared["preparedId"], "recoveryKey": key_text(prepared) })))
    }

    fn recover(vault: &Vault, key: &str, password: &str) -> Result<Value> {
        vault.recover(Some(&session(vault)), Some(&json!({ "recoveryKey": key, "newMasterPassword": password, "confirmNewMasterPassword": password })))
    }

    fn ciphertext(store: &V2Store, entry: &str) -> (i64, String, Vec<u8>) {
        (store.encryption_count().unwrap(), store.envelope(entry).unwrap().unwrap(), store.connection().query_row("SELECT iv FROM vault_nonces", [], |row| row.get(0)).unwrap())
    }

    #[test]
    fn enabling_from_each_old_version_keeps_a_readable_copy_and_every_entry_byte() {
        for version in 1..=5 {
            let (directory, path, vector, vault) = fixture(version);
            let master = s(&vector["masterPassword"]);
            let entry = s(&vector["entryId"]);
            let session = unlock(&vault, master);
            let store = vault.v2().unwrap();
            let before = ciphertext(&store.lock().unwrap(), entry);
            let prepared = prepare(&vault, &session, master);
            let copy = path.with_file_name(BEFORE_V6);
            assert!(!copy.exists());
            let enabled = json!({ "enabled": true, "keyId": prepared["keyId"] });
            assert_eq!(confirm(&vault, &session, &prepared).unwrap()["recoveryKey"], enabled);
            assert_eq!(ciphertext(&store.lock().unwrap(), entry), before);
            assert_eq!(store.lock().unwrap().schema_version().unwrap(), KEY_SLOT_SCHEMA_VERSION);
            let reader = V2Store::open_read_only(&copy, s(&vector["vaultId"]), s(&vector["keyId"])).unwrap();
            assert_eq!(reader.schema_version().unwrap(), version);
            assert_eq!(ciphertext(&reader, entry), before);
            assert!(reader.unwrap_password(master.as_bytes()).is_ok());
            // Status must still be available while another operation holds the store mutex.
            {
                let _store = store.lock().unwrap();
                assert_eq!(vault.status().unwrap()["recoveryKey"], enabled);
            }
            drop(store);
            drop(vault);
            let reopened = Vault::open(&directory.0).unwrap();
            let locked = reopened.status().unwrap();
            assert_eq!(locked["isUnlocked"], false);
            assert_eq!(locked["recoveryKey"], enabled);
            assert!(reopened.unlock(Some(&locked["sessionId"]), Some(&json!({ "masterPassword": master }))).is_ok());
        }
    }

    #[test]
    fn a_broken_copy_refuses_the_raise_and_a_lock_at_finish_rolls_it_back() {
        let (_directory, path, vector, vault) = fixture(1);
        let master = s(&vector["masterPassword"]);
        let session = unlock(&vault, master);
        let prepared = prepare(&vault, &session, master);
        let copy = path.with_file_name(BEFORE_V6);
        fs::create_dir(&copy).unwrap();
        assert_eq!(confirm(&vault, &session, &prepared).unwrap_err().kind, ErrorKind::VaultCopyFailed);
        fs::remove_dir(&copy).unwrap();
        fs::write(&copy, b"not a database").unwrap();
        assert_eq!(confirm(&vault, &session, &prepared).unwrap_err().kind, ErrorKind::VaultCopyFailed);
        assert_eq!(fs::read(&copy).unwrap(), b"not a database");
        let open = vault.v2().unwrap();
        let mut store = open.lock().unwrap();
        assert_eq!(store.schema_version().unwrap(), 1);
        assert!(store.recovery_slot().unwrap().is_none());

        let id = Uuid::new_v4().to_string();
        let envelope = crypto::wrap_recovery_root(&[1; 32], &[2; 32], store.vault_id(), store.key_id(), &id, &[0; 32], &[0; 12]).unwrap();
        let replacement = RecoverySlot { id, envelope };
        let cache = vault.recovery_slot_cache().unwrap();
        let result = store.set_recovery_slot(None, Some(&replacement), |transaction| {
            vault.lock_for(LockReason::Manual);
            vault.finish_recovery_change(s(&session), Some(s(&prepared["preparedId"])), &cache, Some(replacement.id.clone()), transaction)
        });
        assert_eq!(vault.v2_error(result.err().unwrap()), locked());
        assert_eq!(store.schema_version().unwrap(), 1);
        assert!(V2Store::open_read_only(&path, store.vault_id(), store.key_id()).is_some());
        drop(store);
        assert_eq!(confirm(&vault, &session, &prepared).unwrap_err(), locked());
        assert_eq!(vault.status().unwrap()["recoveryKey"], json!({ "enabled": false }));
    }

    #[test]
    fn reissue_keeps_the_old_slot_until_confirmation_and_disable_expires_pending_keys() {
        let (_directory, _, vector, vault) = fixture(1);
        let master = s(&vector["masterPassword"]);
        let initial = unlock(&vault, master);
        let old = prepare(&vault, &initial, master);
        confirm(&vault, &initial, &old).unwrap();
        let next = prepare(&vault, &initial, master);
        assert_eq!(vault.status().unwrap()["recoveryKey"]["keyId"], old["keyId"]);
        let old_text = key_text(&old);
        let old_key = recovery_key::parse(&old_text).unwrap();
        let store = vault.v2().unwrap();
        {
            let store = store.lock().unwrap();
            let slot = store.recovery_slot().unwrap().unwrap();
            assert!(crypto::unwrap_recovery_root(&slot.envelope, old_key.as_ref(), store.vault_id(), store.key_id(), &slot.id).is_ok());
        }
        let mismatch = json!({ "preparedId": next["preparedId"], "recoveryKey": old_text });
        assert_eq!(vault.confirm_recovery_key(Some(&initial), Some(&mismatch)).unwrap_err().kind, ErrorKind::RecoveryKeyMismatch);
        confirm(&vault, &initial, &next).unwrap();
        assert_eq!(vault.status().unwrap()["recoveryKey"]["keyId"], next["keyId"]);
        vault.lock_for(LockReason::Manual);
        assert_eq!(recover(&vault, &key_text(&old), NEW).unwrap_err().kind, ErrorKind::RecoveryKeyRejected);
        let again = unlock(&vault, master);
        let pending = prepare(&vault, &again, master);
        let status = vault.disable_recovery_key(Some(&again), Some(&json!({ "masterPassword": master }))).unwrap();
        assert_eq!(status["recoveryKey"], json!({ "enabled": false }));
        assert_eq!(confirm(&vault, &again, &pending).unwrap_err(), expired());
        assert!(store.lock().unwrap().recovery_slot().unwrap().is_none());
        assert_eq!(store.lock().unwrap().schema_version().unwrap(), KEY_SLOT_SCHEMA_VERSION);
        vault.lock_for(LockReason::Manual);
        assert_eq!(recover(&vault, &key_text(&next), NEW).unwrap_err(), not_enabled());
    }

    #[test]
    fn a_pending_kit_is_current_only_during_its_own_session() {
        let (_directory, path, vector, vault) = fixture(1);
        let open = unlock(&vault, s(&vector["masterPassword"]));
        let prepared = prepare(&vault, &open, s(&vector["masterPassword"]));
        let id = json!({ "preparedId": prepared["preparedId"] });
        let saved = vault.save_recovery_key(Some(&open), Some(&id), |kit, current| {
            assert!(kit.lines.join("\n") == key_text(&prepared));
            assert_eq!(kit.key_id, prepared["keyId"]);
            current()?;
            // Cancelling while the callback runs also proves the callback holds no session mutex.
            assert_eq!(vault.cancel_recovery_key(Some(&open), Some(&id))?, Value::Null);
            current().map(|()| Value::Null)
        });
        assert_eq!(saved.unwrap_err(), expired());
        assert_eq!(vault.cancel_recovery_key(Some(&open), Some(&id)).unwrap(), Value::Null);
        let prepared = prepare(&vault, &open, s(&vector["masterPassword"]));
        vault.lock_for(LockReason::Manual);
        assert_eq!(confirm(&vault, &open, &prepared).unwrap_err(), locked());
        assert!(!path.with_file_name(BEFORE_V6).exists());
    }

    #[test]
    fn password_and_recovery_failures_share_the_guard_and_bad_text_does_not_count() {
        let (directory, _, vector) = v2_directory();
        let now = crate::session::Stamp::now();
        let vault = Vault::open_with_clock(&directory.0, Box::new(move || now)).unwrap();
        let master = s(&vector["masterPassword"]);
        let open = unlock(&vault, master);
        let prepared = prepare(&vault, &open, master);
        confirm(&vault, &open, &prepared).unwrap();
        vault.lock_for(LockReason::Manual);
        let locked = session(&vault);
        let incorrect = recovery_key::format_lines(&[42; 32]).join("\n");
        for index in 0..5 {
            assert_eq!(recover(&vault, "UUUU", NEW).unwrap_err().kind, ErrorKind::RecoveryKeyFormatInvalid);
            let error = if index % 2 == 0 {
                recover(&vault, &incorrect, NEW).unwrap_err()
            } else {
                vault.unlock(Some(&locked), Some(&json!({ "masterPassword": "wrong" }))).unwrap_err()
            };
            assert_eq!(error, VaultError::new(401, if index % 2 == 0 { ErrorKind::RecoveryKeyRejected } else { ErrorKind::WrongMasterPassword }));
        }
        assert_eq!(vault.unlock(Some(&locked), Some(&json!({ "masterPassword": master }))).unwrap_err().status, 429);
        assert_eq!(recover(&vault, &incorrect, NEW).unwrap_err().status, 429);
    }

    #[test]
    fn recovery_cannot_wrap_the_maximum_password_revision() {
        let (_directory, _, vector, vault) = fixture(1);
        let master = s(&vector["masterPassword"]);
        let open = unlock(&vault, master);
        let prepared = prepare(&vault, &open, master);
        confirm(&vault, &open, &prepared).unwrap();
        let root = vault.key(s(&open)).unwrap();
        vault.lock_for(LockReason::Manual);
        let store = vault.v2().unwrap();
        let envelope = {
            let store = store.lock().unwrap();
            let envelope = crypto::wrap_v2_root(&root, master.as_bytes(), store.vault_id(), store.key_id(), u32::MAX.into(), &[7; 16], &[8; 12]).unwrap();
            store.connection().execute("UPDATE vault_header SET slot_revision = ?1, password_slot = ?2", params![u32::MAX, envelope]).unwrap();
            envelope
        };
        assert_eq!(recover(&vault, &key_text(&prepared), NEW).unwrap_err().kind, ErrorKind::WriteConflict);
        let slot = store.lock().unwrap().password_slot().unwrap();
        assert_eq!(slot.revision, u32::MAX);
        assert_eq!(slot.envelope, envelope);
    }

    #[test]
    fn two_recoveries_keep_ciphertext_and_nonces_and_unlock_reads_the_new_slot() {
        let (_directory, path, vector, vault) = fixture(5);
        let master = s(&vector["masterPassword"]);
        let open = unlock(&vault, master);
        let prepared = prepare(&vault, &open, master);
        confirm(&vault, &open, &prepared).unwrap();
        let text = key_text(&prepared);
        assert_eq!(recover(&vault, &text, NEW).unwrap_err(), changed());
        let store = vault.v2().unwrap();
        let entry = s(&vector["entryId"]);
        let before = ciphertext(&store.lock().unwrap(), entry);
        vault.lock_for(LockReason::Manual);
        let locked = session(&vault);
        let mismatch = json!({ "recoveryKey": text, "newMasterPassword": NEW, "confirmNewMasterPassword": NEXT });
        assert_eq!(vault.recover(Some(&locked), Some(&mismatch)).unwrap_err().kind, ErrorKind::NewMasterPasswordMismatch);
        let recovered = recover(&vault, &text, NEW).unwrap();
        assert_eq!(recovered["isUnlocked"], false);
        assert_eq!(recovered["sessionId"], locked);
        assert_eq!(store.lock().unwrap().password_slot().unwrap().revision, 2);
        assert_eq!(vault.unlock(Some(&locked), Some(&json!({ "masterPassword": master }))).unwrap_err().kind, ErrorKind::WrongMasterPassword);
        let open = unlock(&vault, NEW);
        assert_eq!(vault.list_entries(Some(&open)).unwrap()["items"].as_array().unwrap().len(), 1);
        vault.lock_for(LockReason::Manual);
        recover(&vault, &text, NEXT).unwrap();
        assert_eq!(store.lock().unwrap().password_slot().unwrap().revision, 3);
        assert_eq!(ciphertext(&store.lock().unwrap(), entry), before);
        assert!(path.with_file_name(BEFORE_V6).exists());
        unlock(&vault, NEXT);
    }

    #[test]
    fn tampering_with_an_entry_aborts_recovery_and_leaves_the_password_slot_untouched() {
        let (_directory, _, vector, vault) = fixture(1);
        let master = s(&vector["masterPassword"]);
        let open = unlock(&vault, master);
        let prepared = prepare(&vault, &open, master);
        confirm(&vault, &open, &prepared).unwrap();
        vault.lock_for(LockReason::Manual);
        let store = vault.v2().unwrap();
        let (old, tampered) = {
            let store = store.lock().unwrap();
            let entry = s(&vector["entryId"]);
            let mut envelope: Value = serde_json::from_str(&store.envelope(entry).unwrap().unwrap()).unwrap();
            envelope["tag"] = json!("AAAAAAAAAAAAAAAAAAAAAA==");
            store.connection().execute("UPDATE vault_entries SET envelope = ?1 WHERE entry_id = ?2", params![envelope.to_string(), entry]).unwrap();
            (store.password_slot().unwrap(), ciphertext(&store, entry))
        };
        assert_eq!(recover(&vault, &key_text(&prepared), NEW).unwrap_err(), crate::error::context_failed());
        let store = store.lock().unwrap();
        assert!(store.password_slot().unwrap() == old);
        assert_eq!(ciphertext(&store, s(&vector["entryId"])), tampered);
    }

    fn recovered_fixture() -> (TemporaryDirectory, Value, Vault) {
        let (directory, _, vector, vault) = fixture(1);
        let master = s(&vector["masterPassword"]);
        let open = unlock(&vault, master);
        let prepared = prepare(&vault, &open, master);
        confirm(&vault, &open, &prepared).unwrap();
        vault.lock_for(LockReason::Manual);
        recover(&vault, &key_text(&prepared), NEW).unwrap();
        (directory, vector, vault)
    }

    fn maintenance_payload(operation: &str, reset: bool) -> Value {
        let mut value = json!({
            "operation": operation, "masterPassword": NEW, "newMasterPassword": NEXT, "confirmNewMasterPassword": NEXT,
            "backupPassphrase": BACKUP, "confirmBackupPassphrase": BACKUP,
        });
        if reset {
            value["confirmation"] = json!("RESET_ALL_DATA");
        }
        value
    }

    fn assert_fresh_target(vault: &Vault, source_id: &str, entries: usize) {
        let store = vault.v2().unwrap();
        let store = store.lock().unwrap();
        assert_ne!(store.vault_id(), source_id);
        assert_eq!(store.entries().unwrap().len(), entries);
        assert_eq!(store.password_slot().unwrap().revision, 1);
        assert!(store.schema_version().unwrap() < KEY_SLOT_SCHEMA_VERSION);
        assert!(store.recovery_slot().unwrap().is_none());
    }

    #[test]
    fn rekey_and_reset_make_fresh_vaults_even_when_the_source_was_recovered() {
        for operation in ["rekey", "reset"] {
            let (_directory, vector, vault) = recovered_fixture();
            let open = unlock(&vault, NEW);
            let reset = operation == "reset";
            let status = vault.run_maintenance(Some(&open), Some(&maintenance_payload(operation, reset))).unwrap();
            assert_eq!(status["recoveryKey"], json!({ "enabled": false }));
            assert_fresh_target(&vault, s(&vector["vaultId"]), usize::from(!reset));
            unlock(&vault, NEXT);
        }
    }

    #[test]
    fn an_interrupted_rekey_requires_the_journals_actual_source_revision() {
        let (directory, vector, vault) = recovered_fixture();
        let source = maintenance::selected(&directory.0).unwrap().unwrap();
        assert_eq!(source.slot_revision, 2);
        let root = vault.v2().unwrap().lock().unwrap().unwrap_password(NEW.as_bytes()).unwrap();
        drop(vault);
        let credentials = maintenance::Credentials { master: NEW, new: NEXT, passphrase: BACKUP };
        let journal = directory.0.join(selection::TRANSITION);
        let active = || {
            if journal.exists() { Err(maintenance::Code::Busy.into()) } else { Ok(()) }
        };
        assert!(maintenance::replace(&directory.0, maintenance::Start::Replace { source, reset: false }, &credentials, &root, &|action| action(), &active).is_err());
        let journal_bytes = fs::read(&journal).unwrap();
        let mut edited: Value = serde_json::from_slice(&journal_bytes).unwrap();
        assert_eq!(edited["source"]["slotRevision"], 2);
        assert_eq!(edited["target"]["slotRevision"], 1);
        edited["source"]["slotRevision"] = json!(1);
        fs::write(&journal, edited.to_string()).unwrap();
        let vault = Vault::open(&directory.0).unwrap();
        let payload = maintenance_payload("recover", false);
        assert!(vault.is_recovery_required());
        assert!(vault.run_maintenance(Some(&session(&vault)), Some(&payload)).is_err());
        fs::write(&journal, journal_bytes).unwrap();
        let vault = Vault::open(&directory.0).unwrap();
        assert_eq!(vault.run_maintenance(Some(&session(&vault)), Some(&payload)).unwrap()["recoveryKey"], json!({ "enabled": false }));
        assert!(!journal.exists());
        assert_fresh_target(&vault, s(&vector["vaultId"]), 1);
        unlock(&vault, NEXT);
    }

    #[test]
    fn a_backup_from_a_recovered_vault_restores_entries_without_a_recovery_slot() {
        let (_directory, vector, vault) = recovered_fixture();
        let open = unlock(&vault, NEW);
        let export = vault.export_backup(Some(&open), Some(&json!({ "masterPassword": NEW, "passphrase": BACKUP }))).unwrap();
        let directory = TemporaryDirectory::new();
        let destination = Vault::open(&directory.0).unwrap();
        let status = destination.setup(Some(&session(&destination)), Some(&json!({ "masterPassword": NEXT }))).unwrap();
        let dest_session = Some(&status["sessionId"]);
        let restore = json!({ "passphrase": BACKUP, "content": export["content"] });
        assert_eq!(destination.restore_backup(dest_session, Some(&restore)).unwrap(), json!({ "restoredCount": 1 }));
        let entry = Some(&vector["entryId"]);
        assert_eq!(destination.get_entry(dest_session, entry).unwrap(), vault.get_entry(Some(&open), entry).unwrap());
        assert_fresh_target(&destination, s(&vector["vaultId"]), 1);
    }
}
