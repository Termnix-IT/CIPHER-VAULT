//! Windows Hello owns the signing key. The vault supplies the challenge and decides whether
//! the result still belongs to the session that asked for it.

use crate::errors::DesktopError;
use cipher_vault_core::error::VaultError;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, Weak};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability { Available, NotSetUp, NoTpm }

impl Availability {
    pub fn status(self) -> Value {
        match self {
            Self::Available => json!({ "available": true }),
            Self::NotSetUp => json!({ "available": false, "reason": "notSetUp" }),
            Self::NoTpm => json!({ "available": false, "reason": "noTpm" }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloError { Busy, Cancelled, KeyMissing, Unavailable, Failed }

impl From<HelloError> for VaultError {
    fn from(error: HelloError) -> Self {
        let (kind, status) = match error {
            HelloError::Busy => (DesktopError::HelloBusy, 409),
            HelloError::Cancelled => (DesktopError::HelloCancelled, 409),
            HelloError::KeyMissing => (DesktopError::HelloKeyMissing, 409),
            HelloError::Unavailable => (DesktopError::HelloUnavailable, 409),
            HelloError::Failed => (DesktopError::HelloFailed, 500),
        };
        kind.vault_error(status)
    }
}

type Signature = Zeroizing<Vec<u8>>;

pub trait HelloPort: Send + Sync {
    fn availability(&self) -> Availability;
    fn create_and_sign(&self, window: isize, name: &str, challenge: &[u8; 32]) -> Result<Signature, HelloError>;
    fn sign(&self, window: isize, name: &str, challenge: &[u8; 32]) -> Result<Signature, HelloError>;
    fn delete(&self, name: &str);
    fn cancel(&self);
}

#[derive(Default)]
struct ActivePrompt {
    cancelled: AtomicBool,
    #[cfg(not(feature = "e2e"))]
    operation: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl ActivePrompt {
    fn check(&self) -> Result<(), HelloError> {
        if self.cancelled.load(Ordering::SeqCst) { Err(HelloError::Cancelled) } else { Ok(()) }
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        #[cfg(not(feature = "e2e"))]
        {
            let cancel = self.operation.lock().unwrap().take();
            if let Some(cancel) = cancel {
                // Cancel itself is a COM call. A lock or window event must never wait for it.
                let _ = std::thread::Builder::new().spawn(cancel);
            }
        }
    }
}

#[derive(Default)]
struct SinglePrompt(Mutex<Weak<ActivePrompt>>);

impl SinglePrompt {
    fn begin(&self) -> Result<Arc<ActivePrompt>, HelloError> {
        let mut active = self.0.lock().unwrap();
        if active.upgrade().is_some() {
            return Err(HelloError::Busy);
        }
        let prompt = Arc::new(ActivePrompt::default());
        *active = Arc::downgrade(&prompt);
        Ok(prompt)
    }

    fn cancel(&self) {
        let prompt = self.0.lock().unwrap().upgrade();
        if let Some(prompt) = prompt {
            prompt.cancel();
        }
    }
}

pub fn port() -> Box<dyn HelloPort> {
    #[cfg(not(feature = "e2e"))]
    return Box::new(real::WindowsHello::default());
    #[cfg(feature = "e2e")]
    return Box::new(fake::FakeHello::new(std::env::var_os("CIPHER_VAULT_E2E_HELLO").map(Into::into)));
}

#[cfg(not(feature = "e2e"))]
mod real {
    use super::*;
    use std::ffi::c_void;
    use std::time::{Duration, Instant};
    use windows::Security::Credentials::{KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
    use windows::Security::Cryptography::CryptographicBuffer;
    use windows::Storage::Streams::DataReader;
    use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, TBS_E_TPM_NOT_FOUND};
    use windows::Win32::System::TpmBaseServices::{TPM_DEVICE_INFO, TPM_VERSION_20, Tbsi_GetDeviceInfo};
    use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize};
    use windows::core::{GUID, HRESULT, HSTRING, IInspectable_Vtbl, IUnknown, Interface};

    const LIMIT: Duration = Duration::from_secs(120);
    const POLL: Duration = Duration::from_millis(50);

    struct Apartment(bool);

    impl Apartment {
        fn enter() -> windows::core::Result<Self> {
            // SAFETY: the guard balances a successful initialization on this same thread.
            match unsafe { RoInitialize(RO_INIT_MULTITHREADED) } {
                Ok(()) => Ok(Self(true)),
                Err(error) if error.code() == RPC_E_CHANGED_MODE => Ok(Self(false)),
                Err(error) => Err(error),
            }
        }
    }

    impl Drop for Apartment {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: this guard is private to the thread that initialized WinRT.
                unsafe { RoUninitialize() };
            }
        }
    }

    #[repr(transparent)]
    #[derive(Clone)]
    struct KeyCredentialWithWindow(IUnknown);

    #[repr(C)]
    struct KeyCredentialWithWindowVtbl {
        base: IInspectable_Vtbl,
        sign: unsafe extern "system" fn(*mut c_void, u64, *mut c_void, *mut *mut c_void) -> HRESULT,
    }

    // SAFETY: the IID and vtable describe the WinRT IKeyCredentialWithWindow interface.
    unsafe impl Interface for KeyCredentialWithWindow {
        type Vtable = KeyCredentialWithWindowVtbl;
        const IID: GUID = GUID::from_u128(0x050deb3b_b19c_4635_9df6_5650d66c62b1);
    }

    fn credential_status(status: KeyCredentialStatus) -> Result<(), HelloError> {
        match status {
            KeyCredentialStatus::Success => Ok(()),
            KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => Err(HelloError::Cancelled),
            KeyCredentialStatus::NotFound => Err(HelloError::KeyMissing),
            _ => Err(HelloError::Failed),
        }
    }

    fn wait<T>(prompt: &ActivePrompt, deadline: Instant, cancel: impl FnOnce() + Send + 'static, poll: impl Fn() -> Result<Option<T>, HelloError>) -> Result<T, HelloError> {
        *prompt.operation.lock().unwrap() = Some(Box::new(cancel));
        let result = loop {
            if prompt.check().is_err() || Instant::now() >= deadline {
                prompt.cancel();
                break Err(HelloError::Cancelled);
            }
            match poll() {
                Ok(None) => std::thread::sleep(POLL),
                Ok(Some(done)) => break Ok(done),
                Err(error) => break Err(error),
            }
        };
        prompt.operation.lock().unwrap().take();
        result
    }

    // The windows crate's methods return the concrete AsyncOperation types. Let inference
    // name them so the app does not need a direct dependency on windows-future.
    macro_rules! wait_for {
        ($operation:expr, $prompt:expr, $deadline:expr) => {{
            let operation = $operation;
            let cancel = operation.clone();
            wait($prompt, $deadline, move || {
                if let Ok(_apartment) = Apartment::enter() {
                    let _ = cancel.Cancel();
                }
            }, || {
                // Windows.Foundation.AsyncStatus: Started, Completed, Canceled, Error.
                match operation.Status().map_err(|_| HelloError::Failed)?.0 {
                    0 => Ok(None),
                    1 => operation.GetResults().map(Some).map_err(|_| HelloError::Failed),
                    2 => Err(HelloError::Cancelled),
                    _ => Err(HelloError::Failed),
                }
            })
        }};
    }

    fn finish_in_background(prompt: &Arc<ActivePrompt>, action: impl FnOnce() + Send + 'static) {
        let active = Arc::clone(prompt);
        let _ = std::thread::Builder::new().spawn(move || {
            // The IPC waiter returns on cancellation. Keep the prompt slot while Windows
            // closes the old operation, so another prompt cannot overlap it.
            let _active = active;
            if let Ok(_apartment) = Apartment::enter() {
                action();
            }
        });
    }

    fn sign(credential: &KeyCredential, window: isize, challenge: &[u8; 32], prompt: &Arc<ActivePrompt>, deadline: Instant) -> Result<Signature, HelloError> {
        prompt.check()?;
        if Instant::now() >= deadline {
            return Err(HelloError::Cancelled);
        }
        let buffer = CryptographicBuffer::CreateFromByteArray(challenge).map_err(|_| HelloError::Failed)?;
        let operation = if let Ok(with_window) = credential.cast::<KeyCredentialWithWindow>() {
            let mut raw = std::ptr::null_mut();
            // SAFETY: the queried interface takes the HWND and an IBuffer and returns an owned
            // IAsyncOperation<KeyCredentialOperationResult> through its out parameter.
            unsafe { (with_window.vtable().sign)(with_window.as_raw(), window as u64, buffer.as_raw(), &mut raw) }.ok().map_err(|_| HelloError::Failed)?;
            if raw.is_null() {
                return Err(HelloError::Failed);
            }
            // SAFETY: checked for success and a non-null owned reference above.
            unsafe { Interface::from_raw(raw) }
        } else {
            credential.RequestSignAsync(&buffer).map_err(|_| HelloError::Failed)?
        };
        let result = match wait_for!(&operation, prompt, deadline) {
            Ok(result) => result,
            Err(error) => {
                finish_in_background(prompt, move || {
                    let _ = wait_for!(operation, &ActivePrompt::default(), Instant::now() + LIMIT);
                });
                return Err(error);
            }
        };
        credential_status(result.Status().map_err(|_| HelloError::Failed)?)?;
        prompt.check()?;
        let buffer = result.Result().map_err(|_| HelloError::Failed)?;
        if buffer.Length().map_err(|_| HelloError::Failed)? != 256 {
            return Err(HelloError::Failed);
        }
        let mut signature = Zeroizing::new(vec![0; 256]);
        DataReader::FromBuffer(&buffer).and_then(|reader| reader.ReadBytes(&mut signature)).map_err(|_| HelloError::Failed)?;
        Ok(signature)
    }

    #[derive(Default)]
    pub(super) struct WindowsHello(SinglePrompt);

    impl HelloPort for WindowsHello {
        fn availability(&self) -> Availability {
            let mut info = TPM_DEVICE_INFO::default();
            // SAFETY: info is writable for the length passed to TBS.
            let code = unsafe { Tbsi_GetDeviceInfo(std::mem::size_of_val(&info) as u32, (&mut info as *mut TPM_DEVICE_INFO).cast()) };
            if code == TBS_E_TPM_NOT_FOUND.0 as u32 || (code == 0 && info.tpmVersion != TPM_VERSION_20) {
                return Availability::NoTpm;
            }
            if code == 0 && let Ok(_apartment) = Apartment::enter()
                && let Ok(operation) = KeyCredentialManager::IsSupportedAsync()
                && wait_for!(operation, &ActivePrompt::default(), Instant::now() + LIMIT) == Ok(true)
            {
                return Availability::Available;
            }
            Availability::NotSetUp
        }

        fn create_and_sign(&self, window: isize, name: &str, challenge: &[u8; 32]) -> Result<Signature, HelloError> {
            let prompt = self.0.begin()?;
            let _apartment = Apartment::enter().map_err(|_| HelloError::Unavailable)?;
            let deadline = Instant::now() + LIMIT;
            prompt.check()?;
            let operation = KeyCredentialManager::RequestCreateAsync(&HSTRING::from(name), KeyCredentialCreationOption::FailIfExists).map_err(|_| HelloError::Failed)?;
            let result = match wait_for!(&operation, &prompt, deadline) {
                Ok(result) => result,
                Err(error) => {
                    // A late successful creation still belongs to this request. Never delete on
                    // an ambiguous or already-existing result from FailIfExists.
                    let name = name.to_owned();
                    finish_in_background(&prompt, move || {
                        if let Ok(result) = wait_for!(operation, &ActivePrompt::default(), Instant::now() + LIMIT)
                            && result.Status().is_ok_and(|status| status == KeyCredentialStatus::Success)
                        {
                            Self::default().delete(&name);
                        }
                    });
                    return Err(error);
                }
            };
            credential_status(result.Status().map_err(|_| HelloError::Failed)?)?;
            let signature = result.Credential().map_err(|_| HelloError::Failed)
                .and_then(|credential| sign(&credential, window, challenge, &prompt, deadline));
            if signature.is_err() {
                let name = name.to_owned();
                finish_in_background(&prompt, move || Self::default().delete(&name));
            }
            signature
        }

        fn sign(&self, window: isize, name: &str, challenge: &[u8; 32]) -> Result<Signature, HelloError> {
            let prompt = self.0.begin()?;
            let _apartment = Apartment::enter().map_err(|_| HelloError::Unavailable)?;
            let deadline = Instant::now() + LIMIT;
            let attempt = || {
                let operation = KeyCredentialManager::OpenAsync(&HSTRING::from(name)).map_err(|_| HelloError::Failed)?;
                let result = wait_for!(operation, &prompt, deadline)?;
                credential_status(result.Status().map_err(|_| HelloError::Failed)?)?;
                sign(&result.Credential().map_err(|_| HelloError::Failed)?, window, challenge, &prompt, deadline)
            };
            match attempt() {
                Err(HelloError::Failed) if self.availability() != Availability::Available => Err(HelloError::Unavailable),
                result => result,
            }
        }

        fn delete(&self, name: &str) {
            if let Ok(_apartment) = Apartment::enter()
                && let Ok(operation) = KeyCredentialManager::DeleteAsync(&HSTRING::from(name))
            {
                let _ = wait_for!(operation, &ActivePrompt::default(), Instant::now() + LIMIT);
            }
        }

        fn cancel(&self) {
            self.0.cancel();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn availability_does_not_prompt() {
            let _ = WindowsHello::default().availability();
        }

        #[test]
        fn credential_status_preserves_cancellation_and_missing_keys() {
            assert_eq!(credential_status(KeyCredentialStatus::Success), Ok(()));
            assert_eq!(credential_status(KeyCredentialStatus::UserCanceled), Err(HelloError::Cancelled));
            assert_eq!(credential_status(KeyCredentialStatus::UserPrefersPassword), Err(HelloError::Cancelled));
            assert_eq!(credential_status(KeyCredentialStatus::NotFound), Err(HelloError::KeyMissing));
            assert_eq!(credential_status(KeyCredentialStatus::UnknownError), Err(HelloError::Failed));
        }
    }
}

#[cfg(feature = "e2e")]
mod fake;
