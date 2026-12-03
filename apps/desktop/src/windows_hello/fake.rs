use super::*;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub(super) struct FakeHello {
    file: Option<PathBuf>,
    prompt: SinglePrompt,
}

impl FakeHello {
    pub(super) fn new(file: Option<PathBuf>) -> Self {
        Self { file, prompt: SinglePrompt::default() }
    }

    fn mode(&self) -> String {
        let Some(file) = self.file.as_ref().and_then(|path| std::fs::File::open(path).ok()) else {
            return "notSetUp".to_string();
        };
        let mut text = String::new();
        file.take(64).read_to_string(&mut text).map_or_else(|_| "fail".to_string(), |_| text.trim().to_string())
    }

    fn reply(&self, name: &str, challenge: &[u8; 32], creating: bool) -> Result<Signature, HelloError> {
        let prompt = self.prompt.begin()?;
        match self.mode().as_str() {
            "ok" => {}
            "missing" if creating => {}
            "missing" => return Err(HelloError::KeyMissing),
            "cancel" => return Err(HelloError::Cancelled),
            "notSetUp" | "noTpm" => return Err(HelloError::Unavailable),
            "slow" => {
                let deadline = Instant::now() + Duration::from_secs(60);
                while Instant::now() < deadline {
                    prompt.check()?;
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            _ => return Err(HelloError::Failed),
        }
        prompt.check()?;
        let mut signature = Zeroizing::new(Vec::with_capacity(256));
        for counter in 0u8..8 {
            let mut hash = Sha256::new();
            hash.update(name.as_bytes());
            hash.update(challenge);
            hash.update([counter]);
            signature.extend_from_slice(&hash.finalize());
        }
        Ok(signature)
    }
}

impl HelloPort for FakeHello {
    fn availability(&self) -> Availability {
        match self.mode().as_str() {
            "notSetUp" => Availability::NotSetUp,
            "noTpm" => Availability::NoTpm,
            _ => Availability::Available,
        }
    }

    fn create_and_sign(&self, _: isize, name: &str, challenge: &[u8; 32]) -> Result<Signature, HelloError> {
        self.reply(name, challenge, true)
    }

    fn sign(&self, _: isize, name: &str, challenge: &[u8; 32]) -> Result<Signature, HelloError> {
        self.reply(name, challenge, false)
    }

    fn delete(&self, _: &str) {}

    fn cancel(&self) {
        self.prompt.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_reads_each_mode_signs_deterministically_and_cancels() {
        let file = std::env::temp_dir().join(format!("cipher-vault-hello-{}", uuid::Uuid::new_v4()));
        let fake = FakeHello::new(Some(file.clone()));
        let mode = |mode| std::fs::write(&file, mode).unwrap();
        let challenge = [42; 32];
        assert_eq!(FakeHello::new(None).availability(), Availability::NotSetUp);
        mode("noTpm");
        assert_eq!(fake.availability(), Availability::NoTpm);
        mode("notSetUp");
        assert_eq!(fake.availability(), Availability::NotSetUp);
        assert_eq!(fake.sign(0, "test", &challenge).unwrap_err(), HelloError::Unavailable);
        mode("missing");
        let created = fake.create_and_sign(0, "test", &challenge).unwrap();
        assert_eq!(created.len(), 256);
        assert_eq!(fake.sign(0, "test", &challenge).unwrap_err(), HelloError::KeyMissing);
        mode("ok");
        assert_eq!(*fake.sign(0, "test", &challenge).unwrap(), *created);
        assert_ne!(*fake.sign(0, "test", &[0; 32]).unwrap(), *created);
        mode("cancel");
        assert_eq!(fake.sign(0, "test", &challenge).unwrap_err(), HelloError::Cancelled);
        mode("fail");
        assert_eq!(fake.sign(0, "test", &challenge).unwrap_err(), HelloError::Failed);
        mode("slow");
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| fake.sign(0, "test", &challenge));
            let deadline = Instant::now() + Duration::from_secs(2);
            while fake.prompt.0.lock().unwrap().strong_count() == 0 && Instant::now() < deadline {
                std::thread::yield_now();
            }
            assert_eq!(fake.sign(0, "test", &challenge).unwrap_err(), HelloError::Busy);
            fake.cancel();
            assert_eq!(worker.join().unwrap().unwrap_err(), HelloError::Cancelled);
        });
        std::fs::remove_file(file).unwrap();
    }
}
