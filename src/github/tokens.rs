//! GitHub user tokens at rest, renewed before they expire (spec `GH`).

use super::{normalize_host, GitHubToken};
use crate::{
    contracts::fail,
    oauth::{
        error_response, success_fields_valid, CredentialLock, DeviceTokenResponse, Form,
        HttpTransport, OAuthRefreshError, OAuthRefreshRejection, ReqwestTransport,
    },
    vault::{valid_path, OsStore, SystemStore, Vault},
    AuthError, Clock, ErrorCode, Result, Secret, SystemClock,
};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::time::Instant;

/// Renew this long before expiry.
const MARGIN_MS: u64 = 5 * 60 * 1000;
/// Bounds one operation's wait for the lock and for GitHub.
const TIMEOUT: Duration = Duration::from_secs(30);
const SERVICE: &str = "auth-sdk-github";

#[derive(Clone, Debug)]
pub struct GitHubTokenStoreOptions {
    /// Keeps apps, and data directories of one app, apart in the shared OS store.
    pub namespace: String,
    /// JSON object of record id to record. Holds the records the OS store does not.
    pub file: PathBuf,
    /// Existing private directory (spec ST-5), the same for every process sharing the records.
    pub coordination_dir: PathBuf,
    /// Prefer the OS store. When false it is never read or written.
    pub os_store: bool,
}

pub struct GitHubAccessToken {
    pub access_token: Secret,
    /// Epoch milliseconds; `None` for tokens that do not expire.
    pub expires_at: Option<u64>,
}

/// Keeps GitHub user tokens by a caller-chosen id and hands out ones that work.
pub struct GitHubTokenStore {
    vault: Vault,
    http: Arc<dyn HttpTransport>,
    clock: Arc<dyn Clock>,
}

/// GH-3: what a token needs for renewal. A token without any of it is stored as is.
#[derive(Serialize, Deserialize)]
struct Record {
    v: u8,
    host: String,
    client_id: Option<String>,
    access_token: String,
    expires_at: Option<u64>,
    refresh_token: Option<String>,
    refresh_token_expires_at: Option<u64>,
}

impl Drop for Record {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

fn encode(token: &GitHubToken) -> Result<Secret> {
    let access = token.access_token.expose();
    if !success_fields_valid(
        access,
        None,
        1,
        None,
        token.refresh_token.as_ref().map(Secret::expose),
    ) || access.starts_with('{')
    {
        return fail(ErrorCode::InvalidTokenResponse);
    }
    if token.expires_at.is_none() && token.refresh_token.is_none() {
        return Ok(token.access_token.clone());
    }
    let record = Record {
        v: 1,
        host: token.host.clone(),
        client_id: token.client_id.clone(),
        access_token: access.to_owned(),
        expires_at: token.expires_at,
        refresh_token: token.refresh_token.as_ref().map(|t| t.expose().to_owned()),
        refresh_token_expires_at: token.refresh_token_expires_at,
    };
    serde_json::to_string(&record)
        .map(Secret::new)
        .map_err(|_| AuthError::new(ErrorCode::StorageFailed))
}

fn decode(value: &Secret) -> Result<GitHubToken> {
    if !value.expose().starts_with('{') {
        // Host and app matter only for renewal, which a plain token has none of.
        return GitHubToken::plain("github.com", value.clone());
    }
    let record: Record = serde_json::from_str(value.expose())
        .map_err(|_| AuthError::new(ErrorCode::StorageFailed))?;
    if record.v != 1 || record.access_token.is_empty() {
        return fail(ErrorCode::StorageFailed);
    }
    Ok(GitHubToken {
        host: normalize_host(&record.host)?,
        client_id: record.client_id.clone(),
        access_token: Secret::new(record.access_token.clone()),
        expires_at: record.expires_at,
        refresh_token: record.refresh_token.clone().map(Secret::new),
        refresh_token_expires_at: record.refresh_token_expires_at,
        scopes: None,
    })
}

/// GH-9: GitHub reports failures as 200 with an `error`, using its own names for some.
fn parse_renewal(
    body: &str,
    status: u16,
) -> std::result::Result<DeviceTokenResponse, OAuthRefreshError> {
    #[derive(Deserialize)]
    struct Failure {
        error: String,
    }
    let failed = |code, rejection| OAuthRefreshError {
        error: AuthError::new(code),
        status: Some(status),
        rejection,
    };
    if let Ok(failure) = serde_json::from_str::<Failure>(body) {
        return Err(match failure.error.as_str() {
            "bad_refresh_token" => {
                failed(ErrorCode::InteractionRequired, Some(OAuthRefreshRejection::InvalidGrant))
            }
            "incorrect_client_credentials" => failed(ErrorCode::InvalidConfiguration, None),
            _ => error_response(body, status),
        });
    }
    if status != 200 {
        return Err(error_response(body, status));
    }
    serde_json::from_str::<DeviceTokenResponse>(body)
        .ok()
        .filter(|r| {
            success_fields_valid(
                r.access_token.expose(),
                r.token_type.as_deref(),
                r.expires_in.unwrap_or(1),
                r.scope.as_deref(),
                r.refresh_token.as_ref().map(Secret::expose),
            )
        })
        .ok_or_else(|| failed(ErrorCode::InvalidTokenResponse, None))
}

impl GitHubTokenStore {
    /// Validation only; no I/O.
    pub fn new(options: GitHubTokenStoreOptions) -> Result<Self> {
        let os = options
            .os_store
            .then(|| Box::new(SystemStore { service: SERVICE }) as Box<dyn OsStore>);
        Self::with_dependencies(options, os, Arc::new(ReqwestTransport), Arc::new(SystemClock))
    }

    fn with_dependencies(
        options: GitHubTokenStoreOptions,
        os: Option<Box<dyn OsStore>>,
        http: Arc<dyn HttpTransport>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        if options.namespace.is_empty()
            || !valid_path(&options.file)
            || !valid_path(&options.coordination_dir)
        {
            return fail(ErrorCode::InvalidConfiguration);
        }
        let vault = Vault {
            kind: "github-user-token",
            namespace: options.namespace,
            file: options.file,
            coordination_dir: options.coordination_dir,
            os,
        };
        Ok(Self { vault, http, clock })
    }

    async fn lock(&self, id: &str, deadline: Instant) -> Result<CredentialLock> {
        tokio::time::timeout_at(deadline, self.vault.lock(id))
            .await
            .unwrap_or_else(|_| fail(ErrorCode::TimedOut))
    }

    async fn read(&self, id: &str) -> Result<GitHubToken> {
        decode(&self.vault.get(id).await?.ok_or_else(|| AuthError::new(ErrorCode::LoginRequired))?)
    }

    fn valid(&self, token: &GitHubToken, margin_ms: u64) -> bool {
        token
            .expires_at
            .is_none_or(|expiry| auth_core::token_valid(expiry, self.clock.now_ms(), margin_ms))
    }

    /// Stores a token under `id`, replacing the one there.
    pub async fn save(&self, id: &str, token: &GitHubToken) -> Result<()> {
        if id.is_empty() {
            return fail(ErrorCode::InvalidConfiguration);
        }
        let value = encode(token)?;
        let _lock = self.lock(id, Instant::now() + TIMEOUT).await?;
        self.vault.put(id, &value).await
    }

    /// The token under `id`, renewed first when it is about to expire. `LoginRequired` when
    /// there is none; `InteractionRequired` when it expired and can't be renewed.
    pub async fn token(
        &self,
        id: &str,
    ) -> std::result::Result<GitHubAccessToken, OAuthRefreshError> {
        let deadline = Instant::now() + TIMEOUT;
        let mut token = self.read(id).await?;
        if !self.valid(&token, MARGIN_MS) {
            let _lock = self.lock(id, deadline).await?;
            token = self.read(id).await?;
            if !self.valid(&token, MARGIN_MS) {
                match self.renew(&token, deadline).await {
                    // GH-8: GitHub has dropped the old pair, so the new one must be saved first.
                    Ok(renewed) => {
                        self.vault.put(id, &encode(&renewed)?).await?;
                        token = renewed;
                    }
                    // GH-2: a token GitHub still accepts is better than an error.
                    Err(_) if self.valid(&token, 0) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(GitHubAccessToken { access_token: token.access_token, expires_at: token.expires_at })
    }

    async fn renew(
        &self,
        token: &GitHubToken,
        deadline: Instant,
    ) -> std::result::Result<GitHubToken, OAuthRefreshError> {
        let (Some(refresh), Some(client_id)) = (&token.refresh_token, &token.client_id) else {
            return Err(AuthError::new(ErrorCode::InteractionRequired).into());
        };
        if token.refresh_token_expires_at.is_some_and(|expiry| self.clock.now_ms() >= expiry) {
            return Err(AuthError::new(ErrorCode::InteractionRequired).into());
        }
        let form = Form(vec![
            ("client_id".into(), client_id.clone()),
            ("grant_type".into(), "refresh_token".into()),
            ("refresh_token".into(), refresh.expose().to_owned()),
        ]);
        let endpoint = format!("https://{}/login/oauth/access_token", token.host);
        let output = tokio::time::timeout_at(deadline, self.http.request(&endpoint, Some(&form)))
            .await
            .unwrap_or_else(|_| fail(ErrorCode::TimedOut))?;
        let response = parse_renewal(output.body.expose(), output.status)?;
        let now = self.clock.now_ms();
        let absolute = |seconds| auth_core::absolute_expiry(now, seconds);
        let rotated = response.refresh_token.is_some();
        Ok(GitHubToken {
            access_token: response.access_token,
            expires_at: response.expires_in.map(absolute),
            refresh_token: response.refresh_token.or_else(|| token.refresh_token.clone()),
            refresh_token_expires_at: match response.refresh_token_expires_in {
                Some(seconds) => Some(absolute(seconds)),
                None if rotated => None,
                None => token.refresh_token_expires_at,
            },
            scopes: response.scope,
            ..token.clone()
        })
    }

    /// Forgets the token under `id`. GitHub is not told: revoking needs the app's secret.
    pub async fn delete(&self, id: &str) -> Result<()> {
        let _lock = self.lock(id, Instant::now() + TIMEOUT).await?;
        self.vault.remove(id).await
    }

    /// GH-6: moves records from the file to the OS store. Ones it won't take stay in the file
    /// and keep working. Returns how many moved.
    pub async fn move_to_os_store(&self) -> Result<u32> {
        let mut moved = 0;
        if self.vault.os.is_none() {
            return Ok(moved);
        }
        for id in self.vault.file_ids()? {
            let _lock = self.lock(&id, Instant::now() + TIMEOUT).await?;
            // Read again: another process may have changed or moved it.
            if let Some(value) = self.vault.file_entry(&id)? {
                self.vault.put(&id, &value).await?;
                moved += u32::from(self.vault.file_entry(&id)?.is_none());
            }
        }
        Ok(moved)
    }
}

#[cfg(test)]
#[path = "tokens_tests.rs"]
mod tests;
