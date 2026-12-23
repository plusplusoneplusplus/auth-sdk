//! Secrets of other services that the caller manages, at rest (spec ST-7, ST-8).

use crate::{
    contracts::fail,
    oauth::CredentialLock,
    vault::{valid_path, OsStore, SystemStore, Vault},
    ErrorCode, Result, Secret,
};
use std::{path::PathBuf, time::Duration};

/// Bounds one operation's wait for the lock.
const TIMEOUT: Duration = Duration::from_secs(30);
/// What Windows Credential Manager holds.
const MAX_BYTES: usize = 2560;
const SERVICE: &str = "auth-sdk-app";

#[derive(Clone, Debug)]
pub struct AppSecretStoreOptions {
    /// Keeps apps, and data directories of one app, apart in the shared OS store.
    pub namespace: String,
    /// JSON object of id to secret. Holds the secrets the OS store does not.
    pub file: PathBuf,
    /// Existing private directory (spec ST-5), the same for every process sharing the secrets.
    pub coordination_dir: PathBuf,
    /// Prefer the OS store. When false it is never read or written.
    pub os_store: bool,
}

/// Keeps secrets by a caller-chosen id. They are not checked or renewed.
pub struct AppSecretStore {
    vault: Vault,
}

impl AppSecretStore {
    /// Validation only; no I/O.
    pub fn new(options: AppSecretStoreOptions) -> Result<Self> {
        let os = options
            .os_store
            .then(|| Box::new(SystemStore { service: SERVICE }) as Box<dyn OsStore>);
        Self::with_os(options, os)
    }

    fn with_os(options: AppSecretStoreOptions, os: Option<Box<dyn OsStore>>) -> Result<Self> {
        if options.namespace.is_empty()
            || !valid_path(&options.file)
            || !valid_path(&options.coordination_dir)
        {
            return fail(ErrorCode::InvalidConfiguration);
        }
        let vault = Vault {
            kind: "app-secret",
            namespace: options.namespace,
            file: options.file,
            coordination_dir: options.coordination_dir,
            os,
        };
        Ok(Self { vault })
    }

    async fn lock(&self, id: &str) -> Result<CredentialLock> {
        if id.is_empty() {
            return fail(ErrorCode::InvalidConfiguration);
        }
        tokio::time::timeout(TIMEOUT, self.vault.lock(id))
            .await
            .unwrap_or_else(|_| fail(ErrorCode::TimedOut))
    }

    pub async fn read(&self, id: &str) -> Result<Option<Secret>> {
        self.vault.get(id).await
    }

    /// Stores a secret under `id`, replacing the one there.
    pub async fn save(&self, id: &str, value: &Secret) -> Result<()> {
        let text = value.expose();
        if text.is_empty() || text.len() > MAX_BYTES || text.contains(char::is_control) {
            return fail(ErrorCode::InvalidConfiguration);
        }
        let _lock = self.lock(id).await?;
        self.vault.put(id, value).await
    }

    /// Forgets the secret under `id`. The service that issued it is not told.
    pub async fn delete(&self, id: &str) -> Result<()> {
        let _lock = self.lock(id).await?;
        self.vault.remove(id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };

    #[derive(Clone, Default)]
    struct FakeOs {
        items: Arc<Mutex<HashMap<String, String>>>,
        broken: Arc<Mutex<bool>>,
    }

    impl FakeOs {
        fn items(&self) -> Result<std::sync::MutexGuard<'_, HashMap<String, String>>> {
            if *self.broken.lock().unwrap() {
                return fail(ErrorCode::StorageLocked);
            }
            Ok(self.items.lock().unwrap())
        }
    }

    #[async_trait]
    impl OsStore for FakeOs {
        async fn read(&self, key: &str) -> Result<Option<Secret>> {
            Ok(self.items()?.get(key).cloned().map(Secret::new))
        }
        async fn write(&self, key: &str, value: &Secret) -> Result<()> {
            self.items()?.insert(key.into(), value.expose().into());
            Ok(())
        }
        async fn delete(&self, key: &str) -> Result<()> {
            self.items()?.remove(key);
            Ok(())
        }
    }

    struct Fixture {
        dir: tempfile::TempDir,
        os: FakeOs,
        store: AppSecretStore,
    }

    fn fixture(os_store: bool) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        std::fs::create_dir(&locks).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&locks, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let options = AppSecretStoreOptions {
            namespace: "test".into(),
            file: dir.path().join("secrets.json"),
            coordination_dir: locks,
            os_store,
        };
        let os = FakeOs::default();
        let boxed = os_store.then(|| Box::new(os.clone()) as Box<dyn OsStore>);
        Fixture { store: AppSecretStore::with_os(options, boxed).unwrap(), dir, os }
    }

    async fn read(store: &AppSecretStore, id: &str) -> Option<String> {
        store.read(id).await.unwrap().map(|s| s.expose().to_owned())
    }

    #[tokio::test]
    async fn uses_its_own_key_in_the_os_store() {
        // spec: ST-7
        let f = fixture(true);
        f.store.save("slack:T1", &Secret::new("xoxp-1".into())).await.unwrap();
        // Computed outside the crate (Python hashlib) over ["app-secret", "test", "slack:T1"].
        let key = "auth-sdk:v1:c0b556804805c6c89370822ef76d7b58aad155036f8fa0460b8f008c7ee112af";
        assert_eq!(f.os.items().unwrap().get(key).map(String::as_str), Some("xoxp-1"));
        assert!(!f.dir.path().join("secrets.json").exists());
        assert_eq!(read(&f.store, "slack:T1").await.as_deref(), Some("xoxp-1"));
        f.store.delete("slack:T1").await.unwrap();
        assert_eq!(read(&f.store, "slack:T1").await, None);
    }

    #[tokio::test]
    async fn falls_back_to_the_file_and_deletes_from_it() {
        // spec: ST-7
        for os_store in [true, false] {
            let f = fixture(os_store);
            *f.os.broken.lock().unwrap() = true;
            f.store.save("a", &Secret::new("one".into())).await.unwrap();
            f.store.save("b", &Secret::new("two".into())).await.unwrap();
            f.store.save("a", &Secret::new("three".into())).await.unwrap();
            assert_eq!(read(&f.store, "a").await.as_deref(), Some("three"));
            f.store.delete("a").await.unwrap();
            let text = std::fs::read_to_string(f.dir.path().join("secrets.json")).unwrap();
            let saved: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(saved, serde_json::json!({ "b": "two" }));
        }
    }

    #[tokio::test]
    async fn refuses_what_a_store_cannot_hold() {
        // spec: ST-8
        let f = fixture(true);
        let long = "x".repeat(MAX_BYTES);
        f.store.save("a", &Secret::new(long.clone())).await.unwrap();
        for (id, text) in [("a", ""), ("a", "x\ny"), ("", "x"), ("a", &format!("{long}x"))] {
            let refused = f.store.save(id, &Secret::new(text.into())).await.unwrap_err();
            assert_eq!(refused.code, ErrorCode::InvalidConfiguration);
        }
        assert_eq!(read(&f.store, "a").await, Some(long));
    }
}
