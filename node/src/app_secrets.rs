//! Secrets of other services that the host manages, such as messaging tokens.

use super::error;
use auth::Secret;
use napi::Result;
use napi_derive::napi;

#[napi(object)]
pub struct AppSecretStoreOptions {
    /// Keeps apps, and data directories of one app, apart in the shared OS store.
    pub namespace: String,
    /// JSON file for the secrets the OS store does not hold.
    pub file: String,
    /// Existing owner-only directory, the same for every process sharing the secrets.
    pub coordination_directory: String,
    /// Prefer the OS store (Keychain, Credential Manager, Secret Service).
    pub os_store: bool,
}

#[napi]
pub struct NativeAppSecretStore {
    inner: auth::AppSecretStore,
}

#[napi]
impl NativeAppSecretStore {
    #[napi(constructor)]
    pub fn new(options: AppSecretStoreOptions) -> Result<Self> {
        let inner = auth::AppSecretStore::new(auth::AppSecretStoreOptions {
            namespace: options.namespace,
            file: options.file.into(),
            coordination_dir: options.coordination_directory.into(),
            os_store: options.os_store,
        })
        .map_err(error)?;
        Ok(Self { inner })
    }

    #[napi]
    pub async fn read(&self, id: String) -> Result<Option<String>> {
        let secret = self.inner.read(&id).await.map_err(error)?;
        Ok(secret.map(|s| s.expose().to_owned()))
    }

    #[napi]
    pub async fn save(&self, id: String, value: String) -> Result<()> {
        self.inner.save(&id, &Secret::new(value)).await.map_err(error)
    }

    #[napi]
    pub async fn delete(&self, id: String) -> Result<()> {
        self.inner.delete(&id).await.map_err(error)
    }
}
