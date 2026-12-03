//! The on-disk record wraps the Hello-derived key. Only the in-process session can hold a
//! root wrapped by that key.

use crate::crypto::{self, CryptoError, Secret};
use crate::selection::is_vault_uuid;
use crate::session::Stamp;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::time::Duration;

pub(crate) const FILE: &str = "windows-hello.json";
pub(crate) const KEY_PREFIX: &str = "CIPHER VAULT ";
pub(crate) const MAX_BYTES: u64 = 4096;
const KEY_INFO: &str = "CIPHER-VAULT/v2/quick-unlock";
const RECORD_INFO: &str = "CIPHER-VAULT/v2/quick-unlock-record";

pub(crate) fn valid_max_age(hours: Option<u64>) -> bool {
    matches!(hours, None | Some(12 | 24 | 168))
}

pub(crate) fn derive_key(signature: &[u8], challenge: &[u8; 32]) -> Result<Secret, CryptoError> {
    if signature.len() != 256 {
        return Err(CryptoError::Format);
    }
    crypto::derive_purpose_key(signature, challenge, KEY_INFO)
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Record {
    pub vault_id: String,
    pub key_id: String,
    pub key_name: String,
    challenge: String,
    pub max_age_hours: Option<u64>,
    iv: String,
    tag: String,
    data: String,
}

impl Record {
    pub fn parse(bytes: &[u8]) -> Result<Self, CryptoError> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| CryptoError::Format)?;
        let object = value.as_object().ok_or(CryptoError::Format)?;
        // None of the nine keys or validated scalar values contain a colon. Counting separators
        // makes duplicate keys invalid even though Value retains only their last occurrence.
        if object.len() != 9 || value["version"].as_u64() != Some(1) || bytes.iter().filter(|&&byte| byte == b':').count() != 9 {
            return Err(CryptoError::Format);
        }
        let text = |field: &str| value[field].as_str().map(str::to_string).ok_or(CryptoError::Format);
        let max_age_hours = match object.get("maxAgeHours") {
            Some(Value::Null) => None,
            Some(value) => Some(value.as_u64().ok_or(CryptoError::Format)?),
            None => return Err(CryptoError::Format),
        };
        let record = Self {
            vault_id: text("vaultId")?, key_id: text("keyId")?, key_name: text("keyName")?,
            challenge: text("challenge")?, max_age_hours, iv: text("iv")?, tag: text("tag")?, data: text("data")?,
        };
        if !is_vault_uuid(&record.vault_id) || !is_vault_uuid(&record.key_id)
            || !record.key_name.strip_prefix(KEY_PREFIX).is_some_and(is_vault_uuid) || !valid_max_age(record.max_age_hours)
        {
            return Err(CryptoError::Format);
        }
        record.challenge()?;
        crypto::decode_base64(&record.iv, Some(12))?;
        crypto::decode_base64(&record.tag, Some(16))?;
        crypto::decode_base64(&record.data, Some(32))?;
        Ok(record)
    }

    pub fn new(vault_id: String, key_id: String, key_name: String, challenge: &[u8; 32], max_age_hours: Option<u64>) -> Self {
        Self { vault_id, key_id, key_name, challenge: STANDARD.encode(challenge), max_age_hours, iv: String::new(), tag: String::new(), data: String::new() }
    }

    pub fn value(&self) -> Value {
        json!({ "version": 1, "vaultId": self.vault_id, "keyId": self.key_id, "keyName": self.key_name, "challenge": self.challenge,
            "maxAgeHours": self.max_age_hours, "iv": self.iv, "tag": self.tag, "data": self.data })
    }

    pub fn challenge(&self) -> Result<[u8; 32], CryptoError> {
        crypto::decode_base64(&self.challenge, Some(32))?.try_into().map_err(|_| CryptoError::Format)
    }

    fn record_aad(&self) -> Vec<u8> {
        json!(["CIPHER-VAULT", 2, "quick-unlock-record", self.vault_id, self.key_id, self.key_name, self.challenge, self.max_age_hours]).to_string().into_bytes()
    }

    fn root_aad(&self) -> Vec<u8> {
        json!(["CIPHER-VAULT", 2, "quick-unlock-root", self.vault_id, self.key_id, self.key_name, self.challenge]).to_string().into_bytes()
    }

    pub fn seal_key(&mut self, root: &[u8], key: &[u8]) -> Result<(), CryptoError> {
        let wrapping = crypto::derive_v2_purpose_key(root, &self.vault_id, RECORD_INFO)?;
        let (iv, tag, data) = crypto::seal_with_random_iv(&wrapping, key, &self.record_aad())?;
        (self.iv, self.tag, self.data) = (STANDARD.encode(iv), STANDARD.encode(tag), STANDARD.encode(data));
        Ok(())
    }

    pub fn open_key(&self, root: &[u8]) -> Result<Secret, CryptoError> {
        let wrapping = crypto::derive_v2_purpose_key(root, &self.vault_id, RECORD_INFO)?;
        crypto::open(&wrapping, &crypto::decode_base64(&self.iv, Some(12))?, &crypto::decode_base64(&self.tag, Some(16))?,
            &crypto::decode_base64(&self.data, Some(32))?, &self.record_aad())
    }

    pub fn seal_root(&self, key: &[u8], root: &[u8], master: Stamp) -> Result<SealedRoot, CryptoError> {
        let (iv, tag, data) = crypto::seal_with_random_iv(key, root, &self.root_aad())?;
        Ok(SealedRoot { iv, tag, data, master, max_age_hours: self.max_age_hours })
    }
}

pub(crate) struct SealedRoot {
    iv: Vec<u8>,
    tag: Vec<u8>,
    data: Vec<u8>,
    master: Stamp,
    pub max_age_hours: Option<u64>,
}

impl SealedRoot {
    pub fn open(&self, key: &[u8], record: &Record) -> Result<Secret, CryptoError> {
        crypto::open(key, &self.iv, &self.tag, &self.data, &record.root_aad())
    }

    pub fn expired(&self, now: Stamp) -> bool {
        now.monotonic < self.master.monotonic || self.master.elapsed_at(now).is_none_or(|elapsed| {
            self.max_age_hours.is_some_and(|hours| elapsed >= Duration::from_secs(hours * 3600))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{LockReason, Session};
    use uuid::Uuid;
    use zeroize::Zeroizing;

    fn record(hours: Option<u64>) -> Record {
        Record::new(Uuid::new_v4().to_string(), Uuid::new_v4().to_string(), format!("{KEY_PREFIX}{}", Uuid::new_v4()), &[5; 32], hours)
    }

    #[test]
    fn record_and_root_round_trip_and_bind_every_field() {
        let root = [1; 32];
        let key = derive_key(&[2; 256], &[5; 32]).unwrap();
        assert_eq!(key, derive_key(&[2; 256], &[5; 32]).unwrap());
        assert_ne!(key, derive_key(&[2; 256], &[6; 32]).unwrap());
        assert!(derive_key(&[2; 255], &[5; 32]).is_err());
        let mut record = record(Some(24));
        record.seal_key(&root, &key).unwrap();
        let sealed = record.seal_root(&key, &root, Stamp::now()).unwrap();
        assert_eq!(&*record.open_key(&root).unwrap(), &*key);
        assert_eq!(sealed.open(&key, &record).unwrap().as_slice(), &root);
        let value = record.value();
        for (field, replacement) in [
            ("vaultId", json!(Uuid::new_v4().to_string())),
            ("keyId", json!(Uuid::new_v4().to_string())),
            ("keyName", json!(format!("{KEY_PREFIX}{}", Uuid::new_v4()))),
            ("challenge", json!(STANDARD.encode([6; 32]))),
            ("maxAgeHours", json!(168)),
            ("iv", json!(STANDARD.encode([7; 12]))),
            ("tag", json!(STANDARD.encode([7; 16]))),
            ("data", json!(STANDARD.encode([7; 32]))),
        ] {
            let mut tampered = value.clone();
            tampered[field] = replacement;
            let tampered = Record::parse(tampered.to_string().as_bytes()).unwrap();
            assert!(tampered.open_key(&root).is_err(), "{field}");
            let root_bound = matches!(field, "vaultId" | "keyId" | "keyName" | "challenge");
            assert_eq!(sealed.open(&key, &tampered).is_err(), root_bound, "{field}");
        }
        assert!(record.open_key(&[9; 32]).is_err());
        assert!(sealed.open(&[9; 32], &record).is_err());
    }

    #[test]
    fn parsing_requires_all_fields_once_and_the_exact_supported_values() {
        let mut record = record(None);
        record.seal_key(&[1; 32], &[2; 32]).unwrap();
        let value = record.value();
        assert!(Record::parse(serde_json::to_string_pretty(&value).unwrap().as_bytes()).unwrap() == record);
        for field in value.as_object().unwrap().keys() {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(Record::parse(missing.to_string().as_bytes()).is_err(), "{field}");
        }
        let duplicate = format!("{{\"version\":1,{}", &value.to_string()[1..]);
        assert!(Record::parse(duplicate.as_bytes()).is_err());
        for (field, replacement) in [
            ("version", json!(2)), ("version", json!(1.0)), ("extra", Value::Null),
            ("vaultId", json!("00000000-0000-1000-8000-000000000000")),
            ("keyId", json!("00000000-0000-4000-0000-000000000000")),
            ("keyName", json!(format!("{KEY_PREFIX}AAAAAAAA-0000-4000-8000-000000000000"))),
            ("keyName", json!(Uuid::new_v4().to_string())),
            ("challenge", json!(STANDARD.encode([0; 31]))),
            ("challenge", json!(STANDARD.encode([0; 32]).trim_end_matches('='))),
            ("maxAgeHours", json!(1)), ("maxAgeHours", json!("24")), ("maxAgeHours", json!(24.0)),
            ("iv", json!(STANDARD.encode([0; 13]))), ("tag", json!(STANDARD.encode([0; 12]))), ("data", json!(STANDARD.encode([0; 33]))),
        ] {
            let mut invalid = value.clone();
            invalid[field] = replacement;
            assert!(Record::parse(invalid.to_string().as_bytes()).is_err(), "{field}");
        }
    }

    #[test]
    fn both_clocks_expire_quick_unlock_while_locked_and_detect_rollbacks() {
        let master = Stamp::now();
        let later = |monotonic, wall| Stamp { monotonic: master.monotonic + monotonic, wall: master.wall + wall };
        let session = |hours| {
            let mut session = Session::new(master);
            session.unlock(Zeroizing::new(vec![1; 32]), master);
            session.quick = Some(record(hours).seal_root(&[2; 32], &[1; 32], master).unwrap());
            session.lock(LockReason::Manual);
            session
        };
        for hours in [12, 24, 168] {
            let limit = Duration::from_secs(hours * 3600);
            for now in [later(limit, Duration::ZERO), later(Duration::ZERO, limit)] {
                let mut session = session(Some(hours));
                let id = session.id(later(Duration::ZERO, Duration::ZERO));
                let before = limit - Duration::from_secs(1);
                session.expire(later(if now.monotonic > master.monotonic { before } else { Duration::ZERO },
                    if now.wall > master.wall { before } else { Duration::ZERO }));
                assert!(session.quick.is_some());
                assert_eq!(session.id(now), id);
                assert!(session.quick.is_none());
                assert_eq!(session.state(now).lock_reason, Some(LockReason::Manual));
            }
        }
        let day = Duration::from_secs(24 * 3600);
        let year = 365 * day;
        for moved in [later(year - day, year), later(year, year - day)] {
            let mut session = session(None);
            let observed = later(year, year);
            let id = session.id(observed);
            assert!(session.quick.is_some());
            assert_eq!(session.id(moved), id);
            assert!(session.quick.is_none());
        }
    }
}
