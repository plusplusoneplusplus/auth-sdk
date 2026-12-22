//! GitHub device sign-in and the store that keeps and renews its tokens. Refresh tokens stay
//! in Rust: a sign-in hands its token straight to a store.

use super::{configuration, error, refresh::refresh_error_reason};
use auth::{
    github::{self, GitHubToken},
    oauth::DeviceAuthorization,
    Secret,
};
use napi::{bindgen_prelude::PromiseRaw, Env, Error, Result};
use napi_derive::napi;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

#[napi(object)]
pub struct GitHubTokenStoreOptions {
    /// Keeps apps, and data directories of one app, apart in the shared OS store.
    pub namespace: String,
    /// JSON file for the tokens the OS store does not hold.
    pub file: String,
    /// Existing owner-only directory, the same for every process sharing the tokens.
    pub coordination_directory: String,
    /// Prefer the OS store (Keychain, Credential Manager, Secret Service).
    pub os_store: bool,
}

#[napi(object)]
pub struct GitHubAccessToken {
    pub token: String,
    /// Epoch milliseconds; absent for tokens that do not expire.
    pub expires_at: Option<f64>,
}

#[napi]
pub struct NativeGitHubTokenStore {
    inner: Arc<github::GitHubTokenStore>,
}

#[napi]
impl NativeGitHubTokenStore {
    #[napi(constructor)]
    pub fn new(options: GitHubTokenStoreOptions) -> Result<Self> {
        let inner = github::GitHubTokenStore::new(github::GitHubTokenStoreOptions {
            namespace: options.namespace,
            file: options.file.into(),
            coordination_dir: options.coordination_directory.into(),
            os_store: options.os_store,
        })
        .map_err(error)?;
        Ok(Self { inner: Arc::new(inner) })
    }

    #[napi]
    pub async fn token(&self, id: String) -> Result<GitHubAccessToken> {
        let token = self
            .inner
            .token(&id)
            .await
            .map_err(|value| Error::from_reason(refresh_error_reason(value)))?;
        Ok(GitHubAccessToken {
            token: token.access_token.expose().to_owned(),
            expires_at: token.expires_at.map(|v| v as f64),
        })
    }

    /// Stores a token the user pasted, or one another tool issued.
    #[napi]
    pub async fn save(&self, id: String, host: String, token: String) -> Result<()> {
        let token = GitHubToken::plain(&host, Secret::new(token)).map_err(error)?;
        self.inner.save(&id, &token).await.map_err(error)
    }

    #[napi]
    pub async fn delete(&self, id: String) -> Result<()> {
        self.inner.delete(&id).await.map_err(error)
    }

    #[napi]
    pub async fn move_to_os_store(&self) -> Result<u32> {
        self.inner.move_to_os_store().await.map_err(error)
    }
}

#[napi(object)]
pub struct GitHubDeviceSignInOptions {
    pub host: String,
    pub client_id: String,
    pub scopes: Vec<String>,
}

#[napi(object)]
pub struct GitHubDeviceCode {
    pub user_code: String,
    pub verification_uri: String,
    pub expires_at: f64,
}

/// What GitHub granted. The refresh token, if any, is not here.
#[napi(object)]
pub struct GitHubGrant {
    pub token: String,
    pub scopes: Vec<String>,
}

#[derive(Default)]
struct Progress {
    authorization: Option<DeviceAuthorization>,
    token: Option<GitHubToken>,
}

/// One sign-in: `begin`, `wait`, then `saveTo`.
#[napi]
pub struct NativeGitHubDeviceSignIn {
    inner: Arc<github::GitHubDeviceSignIn>,
    progress: Arc<Mutex<Progress>>,
    cancel: CancellationToken,
}

fn locked(progress: &Mutex<Progress>) -> std::sync::MutexGuard<'_, Progress> {
    progress.lock().unwrap_or_else(|e| e.into_inner())
}

#[napi]
impl NativeGitHubDeviceSignIn {
    #[napi(constructor)]
    pub fn new(options: GitHubDeviceSignInOptions) -> Result<Self> {
        let inner = github::GitHubDeviceSignIn::new(github::GitHubDeviceSignInOptions {
            host: options.host,
            client_id: options.client_id,
            scopes: options.scopes,
        })
        .map_err(error)?;
        Ok(Self {
            inner: Arc::new(inner),
            progress: Arc::default(),
            cancel: CancellationToken::new(),
        })
    }

    #[napi]
    pub async fn begin(&self) -> Result<GitHubDeviceCode> {
        let authorization = self.inner.begin().await.map_err(error)?;
        let code = authorization.code.clone();
        locked(&self.progress).authorization = Some(authorization);
        Ok(GitHubDeviceCode {
            user_code: code.user_code,
            verification_uri: code.verification_uri,
            expires_at: code.expires_at as f64,
        })
    }

    #[napi]
    pub async fn wait(&self) -> Result<GitHubGrant> {
        let authorization =
            locked(&self.progress).authorization.take().ok_or_else(configuration)?;
        let token = self.inner.wait(&authorization, &self.cancel).await.map_err(error)?;
        let scopes = token.scopes.as_deref().unwrap_or_default();
        let grant = GitHubGrant {
            token: token.access_token.expose().to_owned(),
            scopes: scopes.split([',', ' ']).filter(|s| !s.is_empty()).map(str::to_owned).collect(),
        };
        locked(&self.progress).token = Some(token);
        Ok(grant)
    }

    /// Stores the granted token, with what renews it, under `id`.
    #[napi]
    pub fn save_to<'env>(
        &self,
        env: &'env Env,
        store: &NativeGitHubTokenStore,
        id: String,
    ) -> Result<PromiseRaw<'env, ()>> {
        let token = locked(&self.progress).token.clone().ok_or_else(configuration)?;
        let store = store.inner.clone();
        env.spawn_future(async move { store.save(&id, &token).await.map_err(error) })
    }

    #[napi]
    pub fn cancel(&self) {
        self.cancel.cancel();
    }
}

impl Drop for NativeGitHubDeviceSignIn {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
