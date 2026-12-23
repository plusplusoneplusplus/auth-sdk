//! Source-pinned authentication. Access tokens live only in memory.
//! Default features build the `auth` executable alongside this library.
//! Library consumers can disable default features to omit CLI dependencies.
//! See the crate README for lifecycle, storage and registration constraints.

mod app_secrets;
pub mod claude;
mod contracts;
pub mod github;
pub mod microsoft;
pub mod oauth;
pub mod pairing;
mod process;
mod storage;
mod vault;

pub use app_secrets::{AppSecretStore, AppSecretStoreOptions};
pub use contracts::*;
pub use storage::{credential_key, AuthSdkCredentialStore, CredentialStore, OsCredentialStore};
