use super::http::{Form, HttpTransport};
use crate::{contracts::fail, AuthError, ErrorCode, Secret};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;

/// Token endpoint fields only. An ID token here is unverified, not account evidence.
/// No credential fallback, persistence, or absolute-expiry calculation is performed.
#[derive(Deserialize)]
pub struct OAuthRefreshResponse {
    pub access_token: Secret,
    pub token_type: String,
    pub expires_in: u64,
    pub refresh_token: Option<Secret>,
    pub id_token: Option<Secret>,
    pub scope: Option<String>,
}

/// Exact rejections relevant to a caller-owned cache's invalidation policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OAuthRefreshRejection {
    InvalidGrant,
    InteractionRequired,
    ConsentRequired,
}

/// Safe exchange diagnostics; provider descriptions and unknown error strings are discarded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OAuthRefreshError {
    pub error: AuthError,
    pub status: Option<u16>,
    pub rejection: Option<OAuthRefreshRejection>,
}

impl From<AuthError> for OAuthRefreshError {
    fn from(error: AuthError) -> Self {
        Self { error, status: None, rejection: None }
    }
}

impl OAuthRefreshError {
    pub(crate) fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }
}

impl std::fmt::Display for OAuthRefreshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for OAuthRefreshError {}

/// Spec OA-1: the token endpoint's `error` value mapped to an SDK code and, where a cache
/// owner must act on it, a rejection kind. Unknown values are `InvalidTokenResponse`.
pub(crate) fn classify_error(error: &str) -> (ErrorCode, Option<OAuthRefreshRejection>) {
    match error {
        "invalid_grant" => {
            (ErrorCode::InteractionRequired, Some(OAuthRefreshRejection::InvalidGrant))
        }
        "interaction_required" => {
            (ErrorCode::InteractionRequired, Some(OAuthRefreshRejection::InteractionRequired))
        }
        "consent_required" => {
            (ErrorCode::InteractionRequired, Some(OAuthRefreshRejection::ConsentRequired))
        }
        "login_required" => (ErrorCode::InteractionRequired, None),
        "access_denied" | "authorization_declined" => (ErrorCode::AccessDenied, None),
        "expired_token" => (ErrorCode::TokenExpired, None),
        _ => (ErrorCode::InvalidTokenResponse, None),
    }
}

/// Spec OA-1, OA-2: a non-200 response. Only the `error` value is read; the status is kept;
/// a body without a string `error` is `InvalidTokenResponse`.
pub(crate) fn error_response(body: &str, status: u16) -> OAuthRefreshError {
    #[derive(Deserialize)]
    struct Failure {
        error: String,
    }
    let (code, rejection) = serde_json::from_str::<Failure>(body)
        .map(|failure| classify_error(&failure.error))
        .unwrap_or((ErrorCode::InvalidTokenResponse, None));
    OAuthRefreshError { error: AuthError::new(code), status: Some(status), rejection }
}

/// Largest accepted token, in bytes.
pub(crate) const MAX_TOKEN_BYTES: usize = 1024 * 1024;
/// Largest accepted `expires_in`, in seconds (7 days).
pub(crate) const MAX_EXPIRES_IN_S: u64 = 604_800;
/// Largest accepted `scope`, in bytes.
pub(crate) const MAX_SCOPE_BYTES: usize = 16_384;

/// Spec OA-3: field limits shared by every vendor's success response.
pub(crate) fn success_fields_valid(
    access_token: &str,
    token_type: Option<&str>,
    expires_in: u64,
    scope: Option<&str>,
    refresh_token: Option<&str>,
) -> bool {
    !access_token.is_empty()
        && access_token.len() <= MAX_TOKEN_BYTES
        && !access_token.chars().any(char::is_whitespace)
        && token_type.is_none_or(|t| t.eq_ignore_ascii_case("bearer"))
        && (1..=MAX_EXPIRES_IN_S).contains(&expires_in)
        && scope.is_none_or(|s| s.len() <= MAX_SCOPE_BYTES && !s.chars().any(char::is_control))
        && refresh_token.is_none_or(|r| {
            !r.is_empty() && r.len() <= MAX_TOKEN_BYTES && !r.chars().any(char::is_control)
        })
}

/// Parses a standard OAuth token endpoint response (spec OA-1 to OA-3). `token_type` is
/// required here; the status is kept on every error.
pub fn parse_token_response(
    body: &str,
    status: u16,
) -> std::result::Result<OAuthRefreshResponse, OAuthRefreshError> {
    let invalid = || {
        OAuthRefreshError::from(AuthError::new(ErrorCode::InvalidTokenResponse)).with_status(status)
    };
    if status != 200 {
        return Err(error_response(body, status));
    }
    let response: OAuthRefreshResponse = serde_json::from_str(body).map_err(|_| invalid())?;
    if !success_fields_valid(
        response.access_token.expose(),
        Some(&response.token_type),
        response.expires_in,
        response.scope.as_deref(),
        response.refresh_token.as_ref().map(Secret::expose),
    ) {
        return Err(invalid());
    }
    Ok(response)
}

/// Vendor-neutral options for a refresh token exchange.
pub struct ExchangeOptions<'a> {
    /// The token endpoint URL (e.g. `https://login.microsoftonline.com/common/oauth2/v2.0/token`).
    pub token_endpoint: &'a str,
    pub client_id: &'a str,
    pub scopes: &'a [String],
    pub resource: Option<&'a str>,
}

/// Exchanges caller-owned credentials without discovery, identity verification or storage access.
/// The caller retains scope policy, credential coordination and persistence ownership.
pub async fn exchange_refresh_token(
    http: &dyn HttpTransport,
    options: &ExchangeOptions<'_>,
    refresh: &Secret,
    cancel: &CancellationToken,
    deadline: tokio::time::Instant,
) -> std::result::Result<OAuthRefreshResponse, OAuthRefreshError> {
    crate::contracts::checkpoint(cancel, deadline)?;
    if refresh.expose().is_empty()
        || refresh.expose().len() > 1024 * 1024
        || refresh.expose().chars().any(char::is_control)
    {
        return Err(AuthError::new(ErrorCode::InvalidConfiguration).into());
    }
    let mut form = Form(vec![
        ("grant_type".into(), "refresh_token".into()),
        ("client_id".into(), options.client_id.to_owned()),
        ("refresh_token".into(), refresh.expose().to_owned()),
        ("scope".into(), options.scopes.join(" ")),
    ]);
    if let Some(resource) = options.resource {
        form.push(("resource".into(), resource.to_owned()));
    }
    let output = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(AuthError::new(ErrorCode::Cancelled)),
        output = tokio::time::timeout_at(deadline, http.request(options.token_endpoint, Some(&form))) =>
            output.unwrap_or_else(|_| fail(ErrorCode::TimedOut)),
    };
    crate::contracts::checkpoint(cancel, deadline)?;
    let output = output?;
    let response = parse_token_response(output.body.expose(), output.status)?;
    crate::contracts::checkpoint(cancel, deadline)?;
    Ok(response)
}

#[cfg(test)]
#[path = "exchange_conformance.rs"]
mod conformance;
