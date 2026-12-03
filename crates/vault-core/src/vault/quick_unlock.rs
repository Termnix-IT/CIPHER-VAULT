//! Coordinates the record and the session across desktop prompts. The prompt only receives
//! a key name and challenge, with no vault keys held by either intent.

use super::{Busy, Storage, Vault, random_bytes};
use crate::crypto::Secret;
use crate::error::{ErrorKind, Result, VaultError};
use crate::maintenance::state_files;
use crate::quick_unlock::{self, FILE, Record};
use crate::recovery_key::same_key;
use crate::session::{Session, Stamp};
use crate::{files, input};
use serde_json::{Value, json};
use std::path::Path;
use uuid::Uuid;
use zeroize::Zeroizing;

pub struct QuickEnrollment {
    session_id: String,
    record: Record,
    challenge: [u8; 32],
    master: Stamp,
}

impl QuickEnrollment {
    pub fn key_name(&self) -> &str { &self.record.key_name }
    pub fn challenge(&self) -> &[u8; 32] { &self.challenge }
}

pub struct QuickChallenge {
    session_id: String,
    record: Record,
    challenge: [u8; 32],
}

impl QuickChallenge {
    pub fn key_name(&self) -> &str { &self.record.key_name }
    pub fn challenge(&self) -> &[u8; 32] { &self.challenge }
}

#[derive(Default)]
pub(super) enum QuickState {
    #[default]
    Off,
    On(Record),
    Invalid(Option<Record>),
}

impl QuickState {
    pub(super) fn status(&self, ready: bool) -> Value {
        match self {
            Self::Off => json!({ "state": "off" }),
            Self::Invalid(_) => json!({ "state": "invalid" }),
            Self::On(record) => json!({ "state": "on", "ready": ready, "maxAgeHours": record.max_age_hours }),
        }
    }

    fn record(&self) -> Option<&Record> {
        match self {
            Self::On(record) | Self::Invalid(Some(record)) => Some(record),
            _ => None,
        }
    }

    fn invalidate(&mut self, session: &mut Session) {
        session.quick = None;
        if !matches!(self, Self::Invalid(_)) {
            *self = Self::Invalid(self.record().cloned());
        }
    }
}

fn unavailable() -> VaultError { VaultError::conflict(ErrorKind::QuickUnlockUnavailable) }
fn failed() -> VaultError { VaultError::conflict(ErrorKind::QuickUnlockFailed) }
fn save_failed() -> VaultError { VaultError::new(500, ErrorKind::QuickUnlockSaveFailed) }

fn max_age(value: Option<&Value>) -> Result<Option<u64>> {
    match value {
        Some(Value::Null) => Ok(None),
        Some(value) if value.as_u64().is_some_and(|hours| quick_unlock::valid_max_age(Some(hours))) => Ok(value.as_u64()),
        _ => Err(VaultError::bad_request(ErrorKind::QuickUnlockMaxAgeInvalid)),
    }
}

fn read_record(root: &Path) -> QuickState {
    let read = || -> std::result::Result<_, files::FileCheckFailed> {
        let path = files::safe_path(root, &[FILE], false, true)?;
        if !files::present(&path)? {
            return Ok(QuickState::Off);
        }
        let bytes = files::bounded_read(&path, quick_unlock::MAX_BYTES)?;
        Ok(Record::parse(&bytes).map_or(QuickState::Invalid(None), QuickState::On))
    };
    read().unwrap_or(QuickState::Invalid(None))
}

fn remove_record(root: &Path) -> Result<()> {
    let path = files::safe_path(root, &[FILE], false, true).map_err(|_| save_failed())?;
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(save_failed()),
    }
}

impl Vault {
    pub(super) fn refresh_quick(&self, storage: &Storage, session: &mut Session) {
        let Storage::V2 { vault_id, key_id, .. } = storage else {
            if !matches!(storage, Storage::Running { .. }) {
                session.quick = None;
            }
            return;
        };
        let mut current = self.quick.lock().unwrap();
        let mut loaded = read_record(&self.root);
        if let Some(record) = loaded.record()
            && (&record.vault_id != vault_id || &record.key_id != key_id)
        {
            let record = record.clone();
            loaded = if remove_record(&self.root).is_ok() {
                self.retire_quick_key(record.key_name);
                QuickState::Off
            } else {
                QuickState::Invalid(Some(record))
            };
        }
        if current.record() != loaded.record() || !matches!(loaded, QuickState::On(_)) {
            session.quick = None;
        }
        // A failed switch can reopen the same vault. Keep a known lost key invalid in memory.
        if !matches!(*current, QuickState::Invalid(Some(_))) || current.record() != loaded.record() {
            *current = loaded;
        }
    }

    fn retire_quick_key(&self, name: String) {
        self.retired.lock().unwrap().push(name);
    }

    pub fn take_retired_quick_keys(&self) -> Vec<String> {
        std::mem::take(&mut *self.retired.lock().unwrap())
    }

    // The session mutex is held through the rename and through both in-memory updates.
    fn save_quick(&self, record: &Record) -> Result<()> {
        if state_files::write_state(&self.root, FILE, &record.value(), &|| Ok(()), false).is_err()
            && read_record(&self.root).record() != Some(record)
        {
            return Err(save_failed());
        }
        // write_state already synced the temporary file. If a post-rename sync failed but
        // the replacement is visible, publish it so the caller keeps the key it needs.
        Ok(())
    }

    pub(super) fn clear_quick(&self, session: &mut Session) -> Result<()> {
        remove_record(&self.root)?;
        let previous = std::mem::take(&mut *self.quick.lock().unwrap());
        if let Some(record) = previous.record() {
            self.retire_quick_key(record.key_name.clone());
        }
        session.quick = None;
        Ok(())
    }

    fn check_quick_context(&self) -> Result<()> {
        self.available()?;
        self.assert_maintenance_ready()?;
        self.assert_current()
    }

    fn with_quick_master<T>(&self, session_id: Option<&Value>, password: &str, action: impl FnOnce(&str, Secret) -> Result<T>) -> Result<T> {
        self.with_session(session_id, |expected| {
            self.check_quick_context()?;
            let store = self.store()?;
            self.guard.run(|| self.now().monotonic, || {
                let root = self.authenticate_master(expected, &store, password)?;
                action(expected, root)
            })
        })
    }

    pub fn prepare_quick_unlock(&self, session_id: Option<&Value>, payload: Option<&Value>) -> Result<QuickEnrollment> {
        let input = input::record(payload, &["masterPassword", "maxAgeHours"])?;
        let password = input::master_password_text(input.get("masterPassword"), false)?;
        let hours = max_age(input.get("maxAgeHours"))?;
        self.with_quick_master(session_id, password, |expected, _| {
            let master = self.now();
            let Storage::V2 { vault_id, key_id, .. } = &*self.storage() else { return Err(unavailable()) };
            let challenge = *random_bytes::<32>()?;
            let key_name = format!("{}{}", quick_unlock::KEY_PREFIX, Uuid::new_v4());
            let record = Record::new(vault_id.clone(), key_id.clone(), key_name, &challenge, hours);
            self.check_quick_context()?;
            Ok(QuickEnrollment { session_id: expected.to_string(), record, challenge, master })
        })
    }

    pub fn confirm_quick_unlock(&self, enrollment: QuickEnrollment, signature: Zeroizing<Vec<u8>>) -> Result<Value> {
        let QuickEnrollment { session_id, mut record, challenge, master } = enrollment;
        self.check_quick_context()?;
        let root = self.key(&session_id)?;
        let key = quick_unlock::derive_key(&signature, &challenge).map_err(|_| failed())?;
        drop(signature);
        record.seal_key(&root, &key).map_err(|_| failed())?;
        let reopened = record.open_key(&root).map_err(|_| failed())?;
        let sealed = record.seal_root(&reopened, &root, master).map_err(|_| failed())?;
        if !same_key(&key, &reopened) || !same_key(&sealed.open(&key, &record).map_err(|_| failed())?, &root) {
            return Err(failed());
        }
        drop((root, key, reopened));
        self.check_quick_context()?;
        self.session_at(|session, now| {
            session.require_unlocked(Some(&session_id), now)?;
            self.assert_maintenance_ready()?;
            let mut current = self.quick.lock().unwrap();
            self.save_quick(&record)?;
            if let Some(previous) = current.record() {
                self.retire_quick_key(previous.key_name.clone());
            }
            *current = QuickState::On(record);
            session.quick = (!sealed.expired(now)).then_some(sealed);
            Ok(())
        })?;
        self.status()
    }

    pub fn set_quick_unlock_max_age(&self, session_id: Option<&Value>, payload: Option<&Value>) -> Result<Value> {
        let input = input::record(payload, &["masterPassword", "maxAgeHours"])?;
        let password = input::master_password_text(input.get("masterPassword"), false)?;
        let hours = max_age(input.get("maxAgeHours"))?;
        self.with_quick_master(session_id, password, |expected, root| {
            self.session_at(|session, now| {
                session.require_unlocked(Some(expected), now)?;
                self.assert_maintenance_ready()?;
                let mut current = self.quick.lock().unwrap();
                let QuickState::On(record) = &*current else { return Err(VaultError::conflict(ErrorKind::QuickUnlockNotEnabled)) };
                let mut replacement = record.clone();
                let key = replacement.open_key(&root).map_err(|_| failed())?;
                replacement.max_age_hours = hours;
                replacement.seal_key(&root, &key).map_err(|_| failed())?;
                self.save_quick(&replacement)?;
                *current = QuickState::On(replacement);
                if let Some(sealed) = &mut session.quick {
                    sealed.max_age_hours = hours;
                }
                session.expire(now);
                Ok(())
            })
        })?;
        self.status()
    }

    pub fn disable_quick_unlock(&self, session_id: Option<&Value>, payload: Option<&Value>) -> Result<Value> {
        let input = input::record(payload, &["masterPassword"])?;
        let password = input::master_password_text(input.get("masterPassword"), false)?;
        self.with_quick_master(session_id, password, |expected, _| {
            self.session_at(|session, now| {
                session.require_unlocked(Some(expected), now)?;
                self.assert_maintenance_ready()?;
                self.clear_quick(session)
            })
        })?;
        self.status()
    }

    pub fn begin_quick_unlock(&self, session_id: Option<&Value>) -> Result<QuickChallenge> {
        self.control(session_id, |expected| {
            self.assert_maintenance_ready()?;
            self.assert_current()?;
            self.session_at(|session, now| {
                session.require_generation(expected, now)?;
                let current = self.quick.lock().unwrap();
                let QuickState::On(record) = &*current else { return Err(unavailable()) };
                if session.state(now).is_unlocked || session.quick.is_none() {
                    return Err(unavailable());
                }
                let challenge = record.challenge().map_err(|_| failed())?;
                Ok(QuickChallenge { session_id: expected.to_string(), record: record.clone(), challenge })
            })
        })
    }

    fn with_quick_intent<T>(&self, intent: &QuickChallenge, action: impl FnOnce(&mut Session, Stamp, &mut QuickState) -> Result<T>) -> Result<T> {
        self.check_quick_context()?;
        self.session_at(|session, now| {
            session.require_generation(&intent.session_id, now)?;
            self.assert_maintenance_ready()?;
            let mut current = self.quick.lock().unwrap();
            if session.state(now).is_unlocked || session.quick.is_none()
                || !matches!(&*current, QuickState::On(record) if record == &intent.record)
            {
                return Err(unavailable());
            }
            action(session, now, &mut current)
        })
    }

    pub fn finish_quick_unlock(&self, intent: QuickChallenge, signature: Zeroizing<Vec<u8>>) -> Result<Value> {
        let _busy = Busy::claim(&self.finishing_quick).ok_or_else(unavailable)?;
        let root = self.with_quick_intent(&intent, |session, _, current| {
            let opened = quick_unlock::derive_key(&signature, &intent.challenge)
                .and_then(|key| session.quick.as_ref().ok_or(crate::crypto::CryptoError::Format)?.open(&key, &intent.record));
            opened.map_err(|_| {
                current.invalidate(session);
                failed()
            })
        })?;
        drop(signature);
        let store = self.v2().ok_or_else(unavailable)?;
        let verified = Self::authenticate_entries(&store, &root);
        self.with_quick_intent(&intent, |_, _, _| Ok(()))?;
        self.check_entry_authentication(verified)?;
        self.with_quick_intent(&intent, |session, now, _| {
            session.unlock(root, now);
            Ok(())
        })?;
        self.adopt_icon_file(&store);
        self.status()
    }

    /// The Windows key is gone, as after a PIN reset. An error from a prompt that has already been
    /// superseded cannot affect its replacement.
    pub fn quick_unlock_key_lost(&self, intent: &QuickChallenge) -> Result<()> {
        self.with_quick_intent(intent, |session, _, current| {
            current.invalidate(session);
            Ok(())
        })
    }

    pub(super) fn install_master_unlock(&self, expected: &str, root: Secret, master: Stamp) -> Result<()> {
        self.session_at(|session, now| {
            session.require_generation(expected, now)?;
            self.assert_maintenance_ready()?;
            let mut current = self.quick.lock().unwrap();
            session.quick = None;
            if let QuickState::On(record) = &*current {
                match record.open_key(&root).and_then(|key| record.seal_root(&key, &root, master)) {
                    Ok(sealed) if !sealed.expired(now) => session.quick = Some(sealed),
                    Ok(_) => {}
                    Err(_) => current.invalidate(session),
                }
            }
            session.unlock(root, now);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;
