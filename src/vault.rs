//! Where GitHub token and app secret records live: the OS store, or a file the caller names
//! (spec GH-4 to GH-7, ST-7).

use crate::{
    claude::persist::atomic_write, contracts::fail, oauth::CredentialLock, AuthError, ErrorCode,
    Result, Secret,
};
use async_trait::async_trait;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// The OS credential store, as this module uses it. Async because macOS goes through a helper.
#[async_trait]
pub(crate) trait OsStore: Send + Sync {
    async fn read(&self, key: &str) -> Result<Option<Secret>>;
    async fn write(&self, key: &str, value: &Secret) -> Result<()>;
    async fn delete(&self, key: &str) -> Result<()>;
}

/// macOS ties a Keychain item to the program that made it, so an updated or different Node
/// binary would lose access. Apple's `security` tool owns the item instead, as `gh` does it.
pub(crate) struct SystemStore {
    pub service: &'static str,
}

#[cfg(target_os = "macos")]
impl SystemStore {
    fn security(&self) -> crate::claude::keychain::macos::SecurityStore {
        crate::claude::keychain::macos::SecurityStore {
            service: self.service.into(),
            keychain: None,
            cancel: tokio_util::sync::CancellationToken::new(),
            deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(5),
        }
    }
}

#[cfg(target_os = "macos")]
#[async_trait]
impl OsStore for SystemStore {
    async fn read(&self, key: &str) -> Result<Option<Secret>> {
        crate::claude::keychain::ClaudeStore::read(&self.security(), key).await
    }
    async fn write(&self, key: &str, value: &Secret) -> Result<()> {
        crate::claude::keychain::ClaudeStore::write(&self.security(), key, value).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.security().delete(key).await
    }
}

#[cfg(not(target_os = "macos"))]
impl SystemStore {
    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&dyn crate::CredentialStore) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let service = self.service;
        tokio::task::spawn_blocking(move || work(&crate::OsCredentialStore::new(service)))
            .await
            .unwrap_or_else(|_| fail(ErrorCode::StorageFailed))
    }
}

#[cfg(not(target_os = "macos"))]
#[async_trait]
impl OsStore for SystemStore {
    async fn read(&self, key: &str) -> Result<Option<Secret>> {
        let key = key.to_owned();
        self.blocking(move |store| store.read(&key)).await
    }
    async fn write(&self, key: &str, value: &Secret) -> Result<()> {
        let (key, value) = (key.to_owned(), value.clone());
        self.blocking(move |store| store.write(&key, &value)).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        let key = key.to_owned();
        self.blocking(move |store| store.delete(&key)).await
    }
}

pub(crate) struct Vault {
    /// First part of every key; keeps kinds of record apart.
    pub kind: &'static str,
    pub namespace: String,
    pub file: PathBuf,
    pub coordination_dir: PathBuf,
    /// `None`: records stay in the file and the OS store is never touched.
    pub os: Option<Box<dyn OsStore>>,
}

impl Vault {
    fn key(&self, id: &str) -> String {
        crate::credential_key(&[self.kind, &self.namespace, id])
    }

    /// Serializes changes to one record. Take it before [`Self::put`] and [`Self::remove`].
    pub async fn lock(&self, id: &str) -> Result<CredentialLock> {
        CredentialLock::acquire(&self.coordination_dir, &self.key(id)).await
    }

    fn entries(&self) -> Result<Map<String, Value>> {
        match std::fs::read_to_string(&self.file).map(zeroize::Zeroizing::new) {
            Ok(text) => {
                serde_json::from_str(&text).map_err(|_| AuthError::new(ErrorCode::StorageFailed))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
            Err(_) => fail(ErrorCode::StorageFailed),
        }
    }

    pub fn file_entry(&self, id: &str) -> Result<Option<Secret>> {
        Ok(match self.entries()?.get(id) {
            Some(Value::String(text)) if !text.is_empty() => Some(Secret::new(text.clone())),
            _ => None,
        })
    }

    /// Records share one file, so every change to it holds the file's own lock.
    async fn edit_file(&self, id: &str, value: Option<&Secret>) -> Result<()> {
        let path = self.file.to_string_lossy();
        let _lock =
            CredentialLock::acquire(&self.coordination_dir, &format!("github:file:{path}")).await?;
        let mut entries = self.entries()?;
        match value {
            Some(value) => {
                entries.insert(id.to_owned(), Value::String(value.expose().to_owned()));
            }
            None if entries.remove(id).is_none() => return Ok(()),
            None => {}
        }
        let text = serde_json::to_string_pretty(&entries)
            .map(zeroize::Zeroizing::new)
            .map_err(|_| AuthError::new(ErrorCode::StorageFailed))?;
        atomic_write(&self.file, &text).map_err(|_| AuthError::new(ErrorCode::StorageFailed))
    }

    /// GH-4: the file wins, because a record is only there while the OS store does not hold it.
    pub async fn get(&self, id: &str) -> Result<Option<Secret>> {
        if let Some(value) = self.file_entry(id)? {
            return Ok(Some(value));
        }
        match &self.os {
            Some(os) => os.read(&self.key(id)).await,
            None => Ok(None),
        }
    }

    /// GH-5: at every step a crash leaves the newest value as the one [`Self::get`] returns.
    pub async fn put(&self, id: &str, value: &Secret) -> Result<()> {
        let in_file = self.file_entry(id)?.is_some();
        if in_file {
            self.edit_file(id, Some(value)).await?;
        }
        if self.put_os(id, value).await {
            return if in_file { self.edit_file(id, None).await } else { Ok(()) };
        }
        if in_file {
            return Ok(());
        }
        self.edit_file(id, Some(value)).await
    }

    /// Whether the OS store took the value and gives it back.
    async fn put_os(&self, id: &str, value: &Secret) -> bool {
        let Some(os) = &self.os else { return false };
        let key = self.key(id);
        os.write(&key, value).await.is_ok()
            && matches!(os.read(&key).await, Ok(Some(saved)) if saved.expose() == value.expose())
    }

    /// GH-7. An OS store that cannot be reached matters only when the record may be in it.
    pub async fn remove(&self, id: &str) -> Result<()> {
        let in_file = self.file_entry(id)?.is_some();
        let removed = match &self.os {
            Some(os) => os.delete(&self.key(id)).await,
            None => Ok(()),
        };
        if in_file {
            return self.edit_file(id, None).await;
        }
        match removed {
            Err(e) if e.code != ErrorCode::StorageUnavailable => Err(e),
            _ => Ok(()),
        }
    }

    /// Ids of the records still in the file.
    pub fn file_ids(&self) -> Result<Vec<String>> {
        Ok(self.entries()?.into_iter().map(|(id, _)| id).collect())
    }
}

pub(crate) fn valid_path(path: &Path) -> bool {
    path.is_absolute() && path.file_name().is_some()
}
