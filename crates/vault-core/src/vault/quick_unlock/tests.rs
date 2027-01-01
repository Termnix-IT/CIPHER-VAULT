use super::*;
use crate::error::Field;
use crate::files::tests::TemporaryDirectory;
use crate::session::LockReason;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{fs, path::PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const MASTER: &str = "synthetic-quick-master";
const NEW: &str = "synthetic-new-master";
const BACKUP: &str = "synthetic-quick-backup";
const WRONG: &str = "synthetic-wrong-master";

struct Fixture {
    vault: Vault,
    dir: TemporaryDirectory,
    start: Stamp,
    clock: Arc<Mutex<Stamp>>,
}

impl Fixture {
    fn new() -> Self {
        let dir = TemporaryDirectory::new();
        let start = Stamp::now();
        let clock = Arc::new(Mutex::new(start));
        let reader = Arc::clone(&clock);
        let vault = Vault::open_with_clock(&dir.0, Box::new(move || *reader.lock().unwrap())).unwrap();
        vault.setup(Some(&session(&vault)), Some(&password(MASTER))).unwrap();
        Self { vault, dir, start, clock }
    }

    fn file(&self) -> PathBuf {
        self.dir.0.join(FILE)
    }

    fn advance_to(&self, hours: u64) {
        let offset = Duration::from_secs(hours * 3600);
        *self.clock.lock().unwrap() = Stamp { monotonic: self.start.monotonic + offset, wall: self.start.wall + offset };
    }
}

/// Half a second passes, and the wall clock is set back by `back` meanwhile.
fn set_back(fixture: &Fixture, back: Duration) {
    let mut clock = fixture.clock.lock().unwrap();
    let tick = Duration::from_millis(500);
    *clock = Stamp { monotonic: clock.monotonic + tick, wall: clock.wall + tick - back };
}

fn password(master: &str) -> Value {
    json!({ "masterPassword": master })
}

fn session(vault: &Vault) -> Value {
    vault.status().unwrap()["sessionId"].clone()
}

fn prepare(vault: &Vault, hours: Value) -> QuickEnrollment {
    vault.prepare_quick_unlock(Some(&session(vault)), Some(&json!({ "masterPassword": MASTER, "maxAgeHours": hours }))).unwrap()
}

fn signature(challenge: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(challenge.repeat(8))
}

fn enroll(vault: &Vault, hours: Value) -> String {
    let enrollment = prepare(vault, hours.clone());
    let name = enrollment.key_name().to_string();
    let signature = signature(enrollment.challenge());
    let status = vault.confirm_quick_unlock(enrollment, signature).unwrap();
    assert_eq!(status["windowsHello"], json!({ "state": "on", "ready": true, "maxAgeHours": hours }));
    name
}

fn begin(vault: &Vault) -> QuickChallenge {
    vault.begin_quick_unlock(Some(&session(vault))).unwrap()
}

fn finish(vault: &Vault, intent: QuickChallenge) -> Result<Value> {
    let signature = signature(intent.challenge());
    vault.finish_quick_unlock(intent, signature)
}

fn unlock(vault: &Vault, master: &str) -> Value {
    vault.unlock(Some(&session(vault)), Some(&password(master))).unwrap()
}

fn entry(vault: &Vault, service: &str) -> Value {
    vault.create_entry(Some(&session(vault)), Some(&json!({ "serviceName": service, "loginId": "tester", "password": "synthetic-secret" }))).unwrap()
}

#[test]
fn enrollment_requires_the_current_unlocked_session_and_verified_master() {
    let fixture = Fixture::new();
    let vault = &fixture.vault;
    let request = json!({ "masterPassword": MASTER, "maxAgeHours": 24 });
    let old = json!("stale");
    assert_eq!(vault.prepare_quick_unlock(Some(&old), Some(&request)).err().unwrap(), crate::error::changed());
    let wrong = json!({ "masterPassword": WRONG, "maxAgeHours": 24 });
    assert_eq!(vault.prepare_quick_unlock(Some(&session(vault)), Some(&wrong)).err().unwrap(), VaultError::new(401, ErrorKind::WrongMasterPassword));
    let invalid = json!({ "masterPassword": MASTER, "maxAgeHours": 3 });
    assert_eq!(vault.prepare_quick_unlock(Some(&session(vault)), Some(&invalid)).err().unwrap().kind, ErrorKind::QuickUnlockMaxAgeInvalid);
    let pending = prepare(vault, json!(24));
    assert_eq!(vault.confirm_quick_unlock(pending, Zeroizing::new(vec![0; 255])).unwrap_err(), failed());
    let pending = prepare(vault, json!(24));
    vault.lock_for(LockReason::Manual);
    let signed = signature(pending.challenge());
    assert_eq!(vault.confirm_quick_unlock(pending, signed).unwrap_err(), crate::error::locked());
    assert_eq!(vault.status().unwrap()["windowsHello"], json!({ "state": "off" }));
    assert!(!fixture.file().exists());

    unlock(vault, MASTER);
    let first = enroll(vault, json!(12));
    let previous = fs::read(fixture.file()).unwrap();
    let pending = prepare(vault, json!(24));
    vault.lock_for(LockReason::Manual);
    let signed = signature(pending.challenge());
    assert!(vault.confirm_quick_unlock(pending, signed).is_err());
    assert_eq!(fs::read(fixture.file()).unwrap(), previous);
    unlock(vault, MASTER);
    assert_ne!(enroll(vault, json!(168)), first);
    assert_eq!(vault.take_retired_quick_keys(), [first]);
}

#[test]
fn hello_restores_every_entry_and_needs_a_master_unlock_after_restart() {
    let fixture = Fixture::new();
    let vault = &fixture.vault;
    let entries = [entry(vault, "first"), entry(vault, "second")];
    let name = enroll(vault, json!(24));
    let bytes = fs::read(fixture.file()).unwrap();
    let root = vault.key(session(vault).as_str().unwrap()).unwrap();
    let record = Record::parse(&bytes).unwrap();
    let challenge = record.challenge().unwrap();
    let key = quick_unlock::derive_key(&signature(&challenge), &challenge).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    for secret in [&root, &key] {
        assert!(!bytes.windows(secret.len()).any(|window| window == secret.as_slice()));
        assert!(!text.contains(&STANDARD.encode(secret.as_slice())));
        assert!(!text.contains(&hex::encode(secret.as_slice())));
    }
    assert_eq!(record.open_key(&root).unwrap(), key);
    assert_eq!(vault.begin_quick_unlock(Some(&session(vault))).err().unwrap(), unavailable());
    vault.lock_for(LockReason::Manual);
    assert_eq!(vault.key(session(vault).as_str().unwrap()).unwrap_err(), crate::error::locked());
    assert!(vault.session.lock().unwrap().quick.is_some());
    let intent = begin(vault);
    assert_eq!(intent.key_name(), name);
    let status = finish(vault, intent).unwrap();
    assert_eq!(status["isUnlocked"], true);
    for entry in entries {
        assert_eq!(vault.get_entry(Some(&status["sessionId"]), Some(&entry["id"])).unwrap(), entry);
    }
    let reopened = Vault::open(&fixture.dir.0).unwrap();
    assert_eq!(reopened.status().unwrap()["windowsHello"], json!({ "state": "on", "ready": false, "maxAgeHours": 24 }));
    assert_eq!(reopened.begin_quick_unlock(Some(&session(&reopened))).err().unwrap(), unavailable());
    assert_eq!(unlock(&reopened, MASTER)["windowsHello"]["ready"], true);
}

#[test]
fn every_hello_finish_rechecks_generation_availability_and_expiry() {
    let fixture = Fixture::new();
    let vault = &fixture.vault;
    let away = Arc::new(AtomicBool::new(false));
    let checker = Arc::clone(&away);
    let os_locked = VaultError::new(423, ErrorKind::Host("testLocked"));
    let denied = os_locked.clone();
    assert!(vault.set_availability(Box::new(move || if checker.load(Ordering::SeqCst) { Err(denied.clone()) } else { Ok(()) })));
    enroll(vault, json!(12));
    vault.lock_for(LockReason::Manual);
    let intent = begin(vault);
    vault.lock_for(LockReason::ScreenLock);
    assert_eq!(finish(vault, intent).unwrap_err(), crate::error::changed());
    let intent = begin(vault);
    unlock(vault, MASTER);
    assert_eq!(finish(vault, intent).unwrap_err(), crate::error::changed());
    vault.lock_for(LockReason::Manual);
    let intent = begin(vault);
    away.store(true, Ordering::SeqCst);
    assert_eq!(finish(vault, intent).unwrap_err(), os_locked);
    away.store(false, Ordering::SeqCst);
    fixture.advance_to(11);
    let finishing = Busy::claim(&vault.finishing_quick).unwrap();
    for _ in 0..2 {
        assert_eq!(finish(vault, begin(vault)).unwrap_err(), unavailable());
    }
    drop(finishing);
    assert_eq!(finish(vault, begin(vault)).unwrap()["isUnlocked"], true);
    vault.lock_for(LockReason::Manual);
    let intent = begin(vault);
    fixture.advance_to(12);
    assert_eq!(finish(vault, intent).unwrap_err(), unavailable(), "Hello cannot renew the master stamp");
    assert_eq!(vault.status().unwrap()["windowsHello"]["ready"], false);
    assert_eq!(unlock(vault, MASTER)["windowsHello"]["ready"], true);
}

#[test]
fn hello_checks_entry_authentication_before_installing_the_key() {
    let fixture = Fixture::new();
    let vault = &fixture.vault;
    entry(vault, "first");
    let second = entry(vault, "second");
    enroll(vault, Value::Null);
    vault.lock_for(LockReason::Manual);
    let intent = begin(vault);
    let store = vault.v2().unwrap();
    store.lock().unwrap().connection().execute("UPDATE vault_entries SET envelope = '{}' WHERE entry_id = ?1", [second["id"].as_str().unwrap()]).unwrap();
    assert_eq!(finish(vault, intent).unwrap_err(), crate::error::context_failed());
    assert!(!vault.is_unlocked());
}

#[test]
fn wrong_signature_invalidates_the_record_and_does_not_count_as_a_password_attempt() {
    let fixture = Fixture::new();
    let vault = &fixture.vault;
    let name = enroll(vault, Value::Null);
    vault.lock_for(LockReason::Manual);
    let intent = begin(vault);
    let mut bad = signature(intent.challenge());
    bad[0] ^= 1;
    assert_eq!(vault.finish_quick_unlock(intent, bad).unwrap_err(), failed());
    assert_eq!(vault.status().unwrap()["windowsHello"], json!({ "state": "invalid" }));
    assert!(vault.session.lock().unwrap().quick.is_none());
    for _ in 0..4 {
        assert_eq!(vault.unlock(Some(&session(vault)), Some(&password(WRONG))).unwrap_err(), VaultError::new(401, ErrorKind::WrongMasterPassword));
    }
    assert_eq!(unlock(vault, MASTER)["windowsHello"]["state"], "invalid");
    assert_eq!(vault.disable_quick_unlock(Some(&session(vault)), Some(&password(MASTER))).unwrap()["windowsHello"]["state"], "off");
    assert_eq!(vault.take_retired_quick_keys(), [name]);
    assert!(!fixture.file().exists());
}

#[test]
fn changing_age_keeps_the_key_and_stamp_and_lost_keys_stay_invalid() {
    let fixture = Fixture::new();
    let vault = &fixture.vault;
    let age = json!({ "masterPassword": MASTER, "maxAgeHours": 12 });
    assert_eq!(vault.set_quick_unlock_max_age(Some(&session(vault)), Some(&age)).unwrap_err().kind, ErrorKind::QuickUnlockNotEnabled);
    let name = enroll(vault, Value::Null);
    let old = Record::parse(&fs::read(fixture.file()).unwrap()).unwrap();
    fixture.advance_to(13);
    vault.lock_for(LockReason::Manual);
    finish(vault, begin(vault)).unwrap();
    let status = vault.set_quick_unlock_max_age(Some(&session(vault)), Some(&age)).unwrap();
    assert_eq!(status["windowsHello"], json!({ "state": "on", "ready": false, "maxAgeHours": 12 }));
    let new = Record::parse(&fs::read(fixture.file()).unwrap()).unwrap();
    let root = vault.key(status["sessionId"].as_str().unwrap()).unwrap();
    assert_eq!(old.open_key(&root).unwrap(), new.open_key(&root).unwrap());
    assert_eq!(new.key_name, name);
    assert!(old != new);
    assert_eq!(unlock(vault, MASTER)["windowsHello"]["ready"], true);
    vault.lock_for(LockReason::Manual);
    let intent = begin(vault);
    unlock(vault, MASTER);
    assert!(vault.quick_unlock_key_lost(&intent).is_err());
    assert_eq!(vault.status().unwrap()["windowsHello"]["ready"], true);
    vault.lock_for(LockReason::Manual);
    vault.quick_unlock_key_lost(&begin(vault)).unwrap();
    assert_eq!(unlock(vault, MASTER)["windowsHello"], json!({ "state": "invalid" }));
    assert!(vault.take_retired_quick_keys().is_empty());
    vault.disable_quick_unlock(Some(&session(vault)), Some(&password(MASTER))).unwrap();
    assert_eq!(vault.take_retired_quick_keys(), [name]);
}

#[test]
fn malformed_oversize_and_unauthentic_records_leave_master_unlock_available() {
    let fixture = Fixture::new();
    let name = enroll(&fixture.vault, Value::Null);
    let mut record: Value = serde_json::from_slice(&fs::read(fixture.file()).unwrap()).unwrap();
    record["tag"] = json!(STANDARD.encode([0; 16]));
    fs::write(fixture.file(), record.to_string()).unwrap();
    assert_eq!(fixture.vault.status().unwrap()["windowsHello"]["ready"], true, "status uses the cache");
    let reopened = Vault::open(&fixture.dir.0).unwrap();
    assert_eq!(reopened.status().unwrap()["windowsHello"]["state"], "on");
    assert_eq!(unlock(&reopened, MASTER)["windowsHello"]["state"], "invalid");
    reopened.disable_quick_unlock(Some(&session(&reopened)), Some(&password(MASTER))).unwrap();
    assert_eq!(reopened.take_retired_quick_keys(), [name]);
    for bytes in [b"{}".to_vec(), vec![b' '; 4097]] {
        fs::write(fixture.file(), bytes).unwrap();
        let reopened = Vault::open(&fixture.dir.0).unwrap();
        assert_eq!(reopened.status().unwrap()["windowsHello"]["state"], "invalid");
        assert_eq!(unlock(&reopened, MASTER)["isUnlocked"], true);
        reopened.disable_quick_unlock(Some(&session(&reopened)), Some(&password(MASTER))).unwrap();
        assert!(reopened.take_retired_quick_keys().is_empty());
        assert!(!fixture.file().exists());
    }
}

#[test]
fn a_strict_record_of_another_vault_is_removed_only_with_v2_storage() {
    let source = Fixture::new();
    let name = enroll(&source.vault, Value::Null);
    let directory = TemporaryDirectory::new();
    let file = directory.0.join(FILE);
    fs::copy(source.file(), &file).unwrap();
    let empty = Vault::open(&directory.0).unwrap();
    assert!(empty.status().unwrap().get("windowsHello").is_none());
    assert!(file.exists());
    assert!(empty.take_retired_quick_keys().is_empty());
    assert_eq!(empty.setup(Some(&session(&empty)), Some(&password(MASTER))).unwrap()["windowsHello"]["state"], "off");
    assert!(!file.exists());
    assert_eq!(empty.take_retired_quick_keys(), std::slice::from_ref(&name));
    drop(empty);
    fs::copy(source.file(), &file).unwrap();
    let reopened = Vault::open(&directory.0).unwrap();
    assert_eq!(reopened.status().unwrap()["windowsHello"]["state"], "off");
    assert!(!file.exists());
    assert_eq!(reopened.take_retired_quick_keys(), [name]);
    fs::copy(source.file(), &file).unwrap();
    fs::write(directory.0.join(crate::selection::TRANSITION), "{}").unwrap();
    let recovery = Vault::open(&directory.0).unwrap();
    assert!(recovery.is_recovery_required());
    assert!(file.exists());
    assert!(recovery.take_retired_quick_keys().is_empty());
}

#[test]
fn recovery_removes_the_record_before_replacing_the_password_slot() {
    let fixture = Fixture::new();
    let vault = &fixture.vault;
    let name = enroll(vault, Value::Null);
    let prepared = vault.prepare_recovery_key(Some(&session(vault)), Some(&password(MASTER))).unwrap();
    let key = prepared["lines"].as_array().unwrap().iter().map(|line| line.as_str().unwrap()).collect::<Vec<_>>().join("\n");
    vault.confirm_recovery_key(Some(&session(vault)), Some(&json!({ "preparedId": prepared["preparedId"], "recoveryKey": key }))).unwrap();
    let payload = json!({ "recoveryKey": key, "newMasterPassword": NEW, "confirmNewMasterPassword": NEW });
    vault.lock_for(LockReason::Manual);
    let saved = fixture.dir.0.join("saved-hello.json");
    fs::rename(fixture.file(), &saved).unwrap();
    fs::create_dir(fixture.file()).unwrap();
    assert_eq!(vault.recover(Some(&session(vault)), Some(&payload)).unwrap_err().kind, ErrorKind::QuickUnlockSaveFailed);
    assert!(vault.take_retired_quick_keys().is_empty());
    assert_eq!(unlock(vault, MASTER)["windowsHello"]["ready"], true);
    fs::remove_dir(fixture.file()).unwrap();
    fs::rename(saved, fixture.file()).unwrap();
    vault.lock_for(LockReason::Manual);
    let status = vault.recover(Some(&session(vault)), Some(&payload)).unwrap();
    assert_eq!(status["windowsHello"]["state"], "off");
    assert_eq!(status["isUnlocked"], false);
    assert!(!fixture.file().exists());
    assert_eq!(vault.take_retired_quick_keys(), [name]);
    assert_eq!(unlock(vault, NEW)["windowsHello"]["state"], "off");
}

#[test]
fn hello_unlock_still_requires_the_master_for_export_recovery_keys_rekey_and_reset() {
    for operation in ["rekey", "reset"] {
        let fixture = Fixture::new();
        let vault = &fixture.vault;
        let name = enroll(vault, Value::Null);
        vault.lock_for(LockReason::Manual);
        finish(vault, begin(vault)).unwrap();
        let wrong = VaultError::new(401, ErrorKind::WrongMasterPassword);
        let open = session(vault);
        assert_eq!(vault.export_backup(Some(&open), Some(&json!({ "passphrase": BACKUP }))).unwrap_err().kind, ErrorKind::NotText { field: Field::MasterPassword });
        assert_eq!(vault.export_backup(Some(&open), Some(&json!({ "masterPassword": WRONG, "passphrase": BACKUP }))).unwrap_err(), wrong);
        assert!(vault.export_backup(Some(&open), Some(&json!({ "masterPassword": MASTER, "passphrase": BACKUP }))).unwrap()["content"].is_string());
        assert_eq!(vault.prepare_recovery_key(Some(&open), Some(&password(WRONG))).unwrap_err(), wrong);
        assert_eq!(vault.disable_recovery_key(Some(&open), Some(&password(WRONG))).unwrap_err(), wrong);
        let mut request = json!({ "operation": operation, "masterPassword": WRONG, "newMasterPassword": NEW, "confirmNewMasterPassword": NEW,
            "backupPassphrase": BACKUP, "confirmBackupPassphrase": BACKUP });
        if operation == "reset" {
            request["confirmation"] = json!("RESET_ALL_DATA");
        }
        assert_eq!(vault.run_maintenance(Some(&open), Some(&request)).unwrap_err(), VaultError::new(401, ErrorKind::MaintenanceAuthenticationFailed));
        assert!(fixture.file().exists());
        assert!(vault.take_retired_quick_keys().is_empty());
        finish(vault, begin(vault)).unwrap();
        request["masterPassword"] = json!(MASTER);
        let status = vault.run_maintenance(Some(&session(vault)), Some(&request)).unwrap();
        assert_eq!(status["windowsHello"]["state"], "off");
        assert!(!fixture.file().exists());
        assert_eq!(vault.take_retired_quick_keys(), [name]);
    }
}

#[test]
fn a_clock_correction_keeps_the_vault_open_and_windows_hello_ready() {
    let fixture = Fixture::new();
    let vault = &fixture.vault;
    enroll(vault, Value::Null);
    vault.set_auto_lock(Some(&session(vault)), Some(&json!({ "autoLockMinutes": null }))).unwrap();
    let open = session(vault);
    fixture.advance_to(72);
    vault.expire();
    for _ in 0..3 {
        set_back(&fixture, Duration::from_secs(2));
        vault.expire();
        assert_eq!(session(vault), open, "the same session goes on");
    }
    // While locked, the correction keeps the sealed root as well.
    vault.lock_for(LockReason::Manual);
    set_back(&fixture, Duration::from_secs(2));
    let intent = begin(vault);
    assert_eq!(finish(vault, intent).unwrap()["isUnlocked"], true);

    // A larger step back still locks and asks for the master password.
    set_back(&fixture, Duration::from_secs(6));
    vault.expire();
    let status = vault.status().unwrap();
    assert_eq!((&status["isUnlocked"], &status["lockReason"]), (&json!(false), &json!("clock-change")));
    assert_eq!(status["windowsHello"]["ready"], false);
    assert_eq!(vault.begin_quick_unlock(Some(&session(vault))).err().unwrap().kind, ErrorKind::QuickUnlockUnavailable);
    vault.unlock(Some(&session(vault)), Some(&password(MASTER))).unwrap();
    assert_eq!(vault.status().unwrap()["windowsHello"]["ready"], true);
}

#[test]
fn clock_corrections_do_not_extend_the_idle_time_or_the_master_password_time() {
    let fixture = Fixture::new();
    let vault = &fixture.vault;
    enroll(vault, json!(12));
    vault.set_auto_lock(Some(&session(vault)), Some(&json!({ "autoLockMinutes": 1 }))).unwrap();
    // The monotonic clock stands still, as it may during sleep, so only the wall clock can tell.
    let wall = |seconds: u64| { let mut clock = fixture.clock.lock().unwrap(); clock.wall += Duration::from_secs(seconds); };
    wall(30);
    vault.expire();
    set_back(&fixture, Duration::from_secs(4));
    vault.expire();
    wall(28);
    assert!(vault.is_unlocked(), "58.5 seconds");
    wall(2);
    assert_eq!(vault.status().unwrap()["lockReason"], "idle", "60.5 seconds, though the clock shows 56.5");
    wall(12 * 3600 - 62);
    assert_eq!(vault.status().unwrap()["windowsHello"]["ready"], true);
    wall(2);
    assert_eq!(vault.status().unwrap()["windowsHello"]["ready"], false);
}
