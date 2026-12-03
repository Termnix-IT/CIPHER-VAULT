//! The CIPHER VAULT core for the Rust app. It was ported from the TypeScript services of the
//! Electron app. Errors carry stable codes so the screen can translate them. The TypeScript
//! services were removed after v0.9.0. The files and functions named in the module comments are in
//! `apps/api` and `apps/electron` at the git tag v0.9.0.

pub mod audit;
pub mod backup;
pub mod crypto;
pub mod error;
pub mod files;
pub mod icons;
pub mod input;
pub mod maintenance;
pub mod password;
mod quick_unlock;
pub mod recovery_key;
pub mod selection;
pub mod session;
mod settings;
pub mod unlock_guard;
pub mod v2;
pub mod vault;

pub use error::VaultError;
pub use session::LockReason;
pub use vault::Vault;
