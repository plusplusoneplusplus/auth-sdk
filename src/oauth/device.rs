//! RFC 8628 device authorization: request a user code, then poll the token endpoint.
//!
//! Vendor modules supply endpoints and validate the verification URI host; this
//! module owns the wire format, polling cadence, and error mapping.

use super::http::{Form, HttpResponse, HttpTransport};
use crate::{contracts::fail, AuthError, Clock, ErrorCode, Result, Secret};
use serde::Deserialize;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;

const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// What the user must do to approve the sign-in. Contains no secrets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceCode {
    pub user_code: String,
    pub verification_uri: String,
    /// Epoch milliseconds after which the code is no longer accepted.
    pub expires_at: u64,
}

/// A started device authorization; hand it to [`poll_device_token`].
pub struct DeviceAuthorization {
    pub code: DeviceCode,
    device_code: Secret,
    interval: Duration,
}

/// Fields of a successful token response. Lifetimes are optional because some
/// providers (GitHub OAuth apps) issue non-expiring tokens.
#[derive(Deserialize)]
pub struct DeviceTokenResponse {
    pub access_token: Secret,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub refresh_token: Option<Secret>,
    #[serde(default)]
    pub refresh_token_expires_in: Option<u64>,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Deserialize)]
struct DeviceResponse {
    device_code: Secret,
    user_code: String,
    #[serde(alias = "verification_url")]
    verification_uri: String,
    expires_in: u64,
    #[serde(default)]
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct Pending {
    error: Option<String>,
    #[serde(default)]
    interval: Option<u64>,
}

/// Requests a device code. `allowed_hosts` lists the hosts the verification URI
/// may point at; anything else is rejected so a hostile endpoint cannot send the
/// user to a phishing page.
pub async fn request_device_code(
    http: &dyn HttpTransport,
    clock: &dyn Clock,
    endpoint: &str,
    client_id: &str,
    scopes: &[String],
    allowed_hosts: &[&str],
) -> Result<DeviceAuthorization> {
    let mut form = Form(vec![("client_id".into(), client_id.to_owned())]);
    if !scopes.is_empty() {
        form.push(("scope".into(), scopes.join(" ")));
    }
    let output = http.request(endpoint, Some(&form)).await?;
    if output.status != 200 {
        return fail(ErrorCode::InteractionRequired);
    }
    let device: DeviceResponse = serde_json::from_str(output.body.expose())
        .map_err(|_| AuthError::new(ErrorCode::InvalidTokenResponse))?;
    let uri = Url::parse(&device.verification_uri)
        .map_err(|_| AuthError::new(ErrorCode::InvalidTokenResponse))?;
    let interval = device.interval.unwrap_or(5);
    if uri.scheme() != "https"
        || !uri.username().is_empty()
        || uri.password().is_some()
        || uri.port().is_some()
        || !allowed_hosts.iter().any(|h| uri.host_str().is_some_and(|u| u.eq_ignore_ascii_case(h)))
        || device.device_code.expose().is_empty()
        || device.user_code.is_empty()
        || device.user_code.len() > 256
        || device.user_code.chars().any(char::is_control)
        || !(1..=1800).contains(&device.expires_in)
        || !(1..=60).contains(&interval)
    {
        return fail(ErrorCode::InvalidTokenResponse);
    }
    Ok(DeviceAuthorization {
        code: DeviceCode {
            user_code: device.user_code,
            verification_uri: device.verification_uri,
            expires_at: clock.now_ms().saturating_add(device.expires_in * 1000),
        },
        device_code: device.device_code,
        interval: Duration::from_secs(interval),
    })
}

/// Polls until the user approves (token), declines (`AccessDenied`), the code
/// expires (`TokenExpired`), or `cancel` fires (`Cancelled`). Handles both
/// conventions for pending responses: 200 with an `error` field (GitHub) and
/// 400 (Microsoft and RFC 8628).
pub async fn poll_device_token(
    http: &dyn HttpTransport,
    clock: &dyn Clock,
    endpoint: &str,
    client_id: &str,
    authorization: &DeviceAuthorization,
    cancel: &CancellationToken,
) -> Result<DeviceTokenResponse> {
    let mut interval = authorization.interval;
    let mut transient = 0;
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return fail(ErrorCode::Cancelled),
            _ = tokio::time::sleep(interval) => {}
        }
        if clock.now_ms() >= authorization.code.expires_at {
            return fail(ErrorCode::TokenExpired);
        }
        let form = Form(vec![
            ("client_id".into(), client_id.to_owned()),
            ("grant_type".into(), GRANT.into()),
            ("device_code".into(), authorization.device_code.expose().to_owned()),
        ]);
        let output = http.request(endpoint, Some(&form)).await;
        match classify_poll(output) {
            Poll::Token(token) => return Ok(token),
            Poll::Pending => transient = 0,
            Poll::SlowDown(named) => {
                transient = 0;
                // RFC 8628 3.5 (spec DV-1): add five seconds; a larger server-named
                // interval wins, a smaller one never shortens the wait.
                interval =
                    Duration::from_secs(auth_core::slow_down_interval(interval.as_secs(), named));
            }
            Poll::Transient(error) => {
                transient += 1;
                if transient > MAX_TRANSIENT {
                    return Err(error);
                }
            }
            Poll::Fail(code) => return fail(code),
        }
    }
}

/// Consecutive transient poll failures tolerated before giving up (spec DV-3).
const MAX_TRANSIENT: u32 = 3;

pub(crate) enum Poll {
    Token(DeviceTokenResponse),
    Pending,
    SlowDown(Option<u64>),
    Transient(AuthError),
    Fail(ErrorCode),
}

/// Spec DV-2, DV-3: one poll response. Pending responses come as 200 with an `error`
/// (GitHub) or 400 (Microsoft, RFC 8628). A transport error, or a 5xx without a readable
/// `error`, is transient.
pub(crate) fn classify_poll(output: Result<HttpResponse>) -> Poll {
    let output = match output {
        Ok(output) => output,
        Err(error) if matches!(error.code, ErrorCode::Cancelled | ErrorCode::Disposed) => {
            return Poll::Fail(error.code)
        }
        Err(error) => return Poll::Transient(error),
    };
    let body = output.body.expose();
    let Ok(pending) = serde_json::from_str::<Pending>(body) else {
        return if output.status >= 500 {
            Poll::Transient(AuthError::new(ErrorCode::InvalidTokenResponse))
        } else {
            Poll::Fail(ErrorCode::InvalidTokenResponse)
        };
    };
    match pending.error.as_deref() {
        None if output.status == 200 => match serde_json::from_str::<DeviceTokenResponse>(body) {
            Ok(token)
                if !token.access_token.expose().is_empty()
                    && token
                        .token_type
                        .as_deref()
                        .is_none_or(|t| t.eq_ignore_ascii_case("bearer")) =>
            {
                Poll::Token(token)
            }
            _ => Poll::Fail(ErrorCode::InvalidTokenResponse),
        },
        None if output.status >= 500 => {
            Poll::Transient(AuthError::new(ErrorCode::InvalidTokenResponse))
        }
        None => Poll::Fail(ErrorCode::InvalidTokenResponse),
        Some("authorization_pending") => Poll::Pending,
        Some("slow_down") => Poll::SlowDown(pending.interval),
        Some("expired_token") => Poll::Fail(ErrorCode::TokenExpired),
        Some("access_denied") | Some("authorization_declined") => {
            Poll::Fail(ErrorCode::AccessDenied)
        }
        Some(_) => Poll::Fail(ErrorCode::InvalidTokenResponse),
    }
}

#[cfg(test)]
#[path = "device_conformance.rs"]
mod conformance;
