//! GitHub OAuth device-flow sign-in (OAuth apps and GitHub Apps).
//!
//! Returns the token to the caller; persistence is the caller's choice.
//! [`super::GitHubTokenStore`] keeps it and renews it before it expires.

use super::normalize_host;
use crate::oauth::{
    poll_device_token, request_device_code, DeviceAuthorization, HttpTransport, ReqwestTransport,
};
use crate::{contracts::fail, Clock, ErrorCode, Result, Secret, SystemClock};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub struct GitHubDeviceSignInOptions {
    /// `github.com` or a GitHub Enterprise Server host name.
    pub host: String,
    /// OAuth app or GitHub App client ID with device flow enabled.
    pub client_id: String,
    /// OAuth scopes. Leave empty for GitHub Apps, which use their own permissions.
    pub scopes: Vec<String>,
}

impl GitHubDeviceSignInOptions {
    pub fn validate(&self) -> Result<()> {
        normalize_host(&self.host)?;
        if self.client_id.is_empty()
            || self.client_id.len() > 256
            || !self.client_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || self.scopes.len() > 64
            || self.scopes.iter().any(|s| {
                s.is_empty()
                    || s.len() > 256
                    || s.chars().any(|c| c.is_whitespace() || c.is_control())
            })
        {
            return fail(ErrorCode::InvalidConfiguration);
        }
        Ok(())
    }
}

/// A GitHub user token: from the device flow, or one the user pasted.
#[derive(Clone)]
pub struct GitHubToken {
    pub host: String,
    /// The app that issued the token. Renewal needs it; `None` for pasted tokens.
    pub client_id: Option<String>,
    pub access_token: Secret,
    /// Epoch milliseconds; `None` for tokens that do not expire.
    pub expires_at: Option<u64>,
    pub refresh_token: Option<Secret>,
    /// Epoch milliseconds; `None` when GitHub does not say.
    pub refresh_token_expires_at: Option<u64>,
    /// Space-separated scopes GitHub granted, when it says.
    pub scopes: Option<String>,
}

impl GitHubToken {
    /// A token with no known expiry and nothing to renew it with.
    pub fn plain(host: &str, access_token: Secret) -> Result<Self> {
        Ok(Self {
            host: normalize_host(host)?,
            client_id: None,
            access_token,
            expires_at: None,
            refresh_token: None,
            refresh_token_expires_at: None,
            scopes: None,
        })
    }
}

pub struct GitHubDeviceSignIn {
    host: String,
    client_id: String,
    scopes: Vec<String>,
    http: Arc<dyn HttpTransport>,
    clock: Arc<dyn Clock>,
}

impl GitHubDeviceSignIn {
    /// Validation only; no I/O until [`Self::begin`].
    pub fn new(options: GitHubDeviceSignInOptions) -> Result<Self> {
        Self::with_transport(options, Arc::new(ReqwestTransport), Arc::new(SystemClock))
    }

    /// Trusted injection for tests and embedders.
    pub fn with_transport(
        options: GitHubDeviceSignInOptions,
        http: Arc<dyn HttpTransport>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        options.validate()?;
        Ok(Self {
            host: normalize_host(&options.host)?,
            client_id: options.client_id,
            scopes: options.scopes,
            http,
            clock,
        })
    }

    /// Requests a user code. Show `authorization.code` to the user, then call [`Self::wait`].
    pub async fn begin(&self) -> Result<DeviceAuthorization> {
        request_device_code(
            self.http.as_ref(),
            self.clock.as_ref(),
            &format!("https://{}/login/device/code", self.host),
            &self.client_id,
            &self.scopes,
            &[&self.host],
        )
        .await
    }

    /// Waits for the user to approve the code shown by [`Self::begin`].
    pub async fn wait(
        &self,
        authorization: &DeviceAuthorization,
        cancel: &CancellationToken,
    ) -> Result<GitHubToken> {
        let response = poll_device_token(
            self.http.as_ref(),
            self.clock.as_ref(),
            &format!("https://{}/login/oauth/access_token", self.host),
            &self.client_id,
            authorization,
            cancel,
        )
        .await?;
        let now = self.clock.now_ms();
        let absolute = |seconds| auth_core::absolute_expiry(now, seconds);
        Ok(GitHubToken {
            host: self.host.clone(),
            client_id: Some(self.client_id.clone()),
            access_token: response.access_token,
            expires_at: response.expires_in.map(absolute),
            refresh_token: response.refresh_token,
            refresh_token_expires_at: response.refresh_token_expires_in.map(absolute),
            scopes: response.scope,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::HttpResponse;
    use async_trait::async_trait;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    type Request = (String, Vec<(String, String)>);

    struct FakeHttp {
        responses: Mutex<VecDeque<(u16, &'static str)>>,
        requests: Mutex<Vec<Request>>,
    }

    impl FakeHttp {
        fn new(responses: &[(u16, &'static str)]) -> Arc<Self> {
            Arc::new(Self {
                responses: Mutex::new(responses.iter().copied().collect()),
                requests: Mutex::default(),
            })
        }
    }

    #[async_trait]
    impl HttpTransport for FakeHttp {
        async fn request(
            &self,
            url: &str,
            form: Option<&[(String, String)]>,
        ) -> Result<HttpResponse> {
            self.requests.lock().unwrap().push((url.into(), form.unwrap_or_default().to_vec()));
            let (status, body) = self.responses.lock().unwrap().pop_front().expect("response");
            Ok(HttpResponse { status, body: Secret::new(body.into()) })
        }
    }

    struct TokioClock;
    impl Clock for TokioClock {
        fn now_ms(&self) -> u64 {
            // Follows paused tokio time so expiry tests are deterministic.
            static START: std::sync::OnceLock<tokio::time::Instant> = std::sync::OnceLock::new();
            let start = *START.get_or_init(tokio::time::Instant::now);
            1_000_000 + tokio::time::Instant::now().duration_since(start).as_millis() as u64
        }
    }

    const CODE: &str = r#"{"device_code":"dev-secret","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","expires_in":900,"interval":5}"#;

    fn signin(http: Arc<FakeHttp>, scopes: Vec<String>) -> GitHubDeviceSignIn {
        GitHubDeviceSignIn::with_transport(
            GitHubDeviceSignInOptions {
                host: "GitHub.com".into(),
                client_id: "Iv1.abc".into(),
                scopes,
            },
            http,
            Arc::new(TokioClock),
        )
        .unwrap()
    }

    #[test]
    fn options_are_validated() {
        let ok = GitHubDeviceSignInOptions {
            host: "github.com".into(),
            client_id: "Iv1.abc".into(),
            scopes: vec!["read:user".into()],
        };
        assert!(ok.validate().is_ok());
        for bad in [
            GitHubDeviceSignInOptions { host: "http://github.com".into(), ..ok.clone() },
            GitHubDeviceSignInOptions { client_id: String::new(), ..ok.clone() },
            GitHubDeviceSignInOptions { client_id: "a b".into(), ..ok.clone() },
            GitHubDeviceSignInOptions { scopes: vec!["a b".into()], ..ok.clone() },
            GitHubDeviceSignInOptions { scopes: vec![String::new()], ..ok.clone() },
        ] {
            assert_eq!(bad.validate().unwrap_err().code, ErrorCode::InvalidConfiguration);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn signs_in_after_pending_and_slow_down() {
        let http = FakeHttp::new(&[
            (200, CODE),
            (200, r#"{"error":"authorization_pending"}"#),
            (200, r#"{"error":"slow_down","interval":10}"#),
            (400, r#"{"error":"authorization_pending"}"#),
            (
                200,
                r#"{"access_token":"gho_token","token_type":"bearer","scope":"read:user","expires_in":28800,"refresh_token":"ghr_refresh"}"#,
            ),
        ]);
        let flow = signin(http.clone(), vec!["read:user".into(), "read:org".into()]);
        let started = tokio::time::Instant::now();
        let authorization = flow.begin().await.unwrap();
        assert_eq!(authorization.code.user_code, "ABCD-1234");
        assert_eq!(authorization.code.verification_uri, "https://github.com/login/device");
        let token = flow.wait(&authorization, &CancellationToken::new()).await.unwrap();
        assert_eq!(token.access_token.expose(), "gho_token");
        assert_eq!(token.refresh_token.unwrap().expose(), "ghr_refresh");
        assert_eq!(token.scopes.as_deref(), Some("read:user"));
        assert!(token.expires_at.is_some());
        // 5 + 5 + 10 (server interval after slow_down) + 10.
        assert_eq!(started.elapsed(), std::time::Duration::from_secs(30));

        let requests = http.requests.lock().unwrap();
        assert_eq!(requests[0].0, "https://github.com/login/device/code");
        assert!(requests[0].1.contains(&("scope".into(), "read:user read:org".into())));
        assert_eq!(requests[1].0, "https://github.com/login/oauth/access_token");
        assert!(requests[1].1.contains(&("device_code".into(), "dev-secret".into())));
        assert!(requests[1].1.contains(&(
            "grant_type".into(),
            "urn:ietf:params:oauth:grant-type:device_code".into()
        )));
    }

    #[tokio::test(start_paused = true)]
    async fn github_app_sends_no_scope_and_token_may_not_expire() {
        let http = FakeHttp::new(&[
            (200, CODE),
            (200, r#"{"access_token":"ghu_token","token_type":"bearer","scope":""}"#),
        ]);
        let flow = signin(http.clone(), vec![]);
        let authorization = flow.begin().await.unwrap();
        let token = flow.wait(&authorization, &CancellationToken::new()).await.unwrap();
        assert!(token.expires_at.is_none());
        assert!(token.refresh_token.is_none());
        assert!(!http.requests.lock().unwrap()[0].1.iter().any(|(k, _)| k == "scope"));
    }

    #[tokio::test(start_paused = true)]
    async fn declined_expired_and_cancelled() {
        for (body, code) in [
            (r#"{"error":"access_denied"}"#, ErrorCode::AccessDenied),
            (r#"{"error":"expired_token"}"#, ErrorCode::TokenExpired),
            (r#"{"error":"unsupported_grant_type"}"#, ErrorCode::InvalidTokenResponse),
            (r#"{"access_token":"x","token_type":"mac"}"#, ErrorCode::InvalidTokenResponse),
            ("not json", ErrorCode::InvalidTokenResponse),
        ] {
            let flow = signin(FakeHttp::new(&[(200, CODE), (200, body)]), vec![]);
            let authorization = flow.begin().await.unwrap();
            let err = flow.wait(&authorization, &CancellationToken::new()).await.err().unwrap();
            assert_eq!(err.code, code, "{body}");
        }

        let flow = signin(FakeHttp::new(&[(200, CODE)]), vec![]);
        let authorization = flow.begin().await.unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert_eq!(
            flow.wait(&authorization, &cancel).await.err().unwrap().code,
            ErrorCode::Cancelled
        );

        let short = r#"{"device_code":"d","user_code":"U","verification_uri":"https://github.com/login/device","expires_in":7,"interval":5}"#;
        let pending = r#"{"error":"authorization_pending"}"#;
        let flow = signin(FakeHttp::new(&[(200, short), (200, pending)]), vec![]);
        let authorization = flow.begin().await.unwrap();
        assert_eq!(
            flow.wait(&authorization, &CancellationToken::new()).await.err().unwrap().code,
            ErrorCode::TokenExpired
        );
    }

    #[tokio::test]
    async fn rejects_untrusted_verification_uri_and_bad_codes() {
        for body in [
            r#"{"device_code":"d","user_code":"U","verification_uri":"https://evil.example/login/device","expires_in":900}"#,
            r#"{"device_code":"d","user_code":"U","verification_uri":"http://github.com/login/device","expires_in":900}"#,
            r#"{"device_code":"","user_code":"U","verification_uri":"https://github.com/login/device","expires_in":900}"#,
            r#"{"device_code":"d","user_code":"U","verification_uri":"https://github.com/login/device","expires_in":0}"#,
            r#"{"device_code":"d","user_code":"U","verification_uri":"https://github.com/login/device","expires_in":900,"interval":0}"#,
        ] {
            let flow = signin(FakeHttp::new(&[(200, body)]), vec![]);
            assert_eq!(
                flow.begin().await.err().unwrap().code,
                ErrorCode::InvalidTokenResponse,
                "{body}"
            );
        }
        let flow = signin(FakeHttp::new(&[(404, "{}")]), vec![]);
        assert_eq!(flow.begin().await.err().unwrap().code, ErrorCode::InteractionRequired);
    }

    #[test]
    fn credential_keys_are_store_compatible() {
        let key = crate::credential_key(&["dtm", "github", "octocat"]);
        assert!(key.starts_with("auth-sdk:v1:") && key.len() == 76);
        assert_ne!(key, crate::credential_key(&["dtm", "githubocto", "cat"]));
    }
}
