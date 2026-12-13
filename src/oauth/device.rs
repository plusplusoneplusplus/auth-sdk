//! RFC 8628 device authorization: request a user code, then poll the token endpoint.
//!
//! Vendor modules supply endpoints and validate the verification URI host; this
//! module owns the wire format, polling cadence, and error mapping.

use super::http::{Form, HttpTransport};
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
        let output = http.request(endpoint, Some(&form)).await?;
        let body = output.body.expose();
        let pending: Pending = serde_json::from_str(body)
            .map_err(|_| AuthError::new(ErrorCode::InvalidTokenResponse))?;
        match pending.error.as_deref() {
            None if output.status == 200 => {
                let token: DeviceTokenResponse = serde_json::from_str(body)
                    .map_err(|_| AuthError::new(ErrorCode::InvalidTokenResponse))?;
                if token.access_token.expose().is_empty()
                    || token
                        .token_type
                        .as_deref()
                        .is_some_and(|t| !t.eq_ignore_ascii_case("bearer"))
                {
                    return fail(ErrorCode::InvalidTokenResponse);
                }
                return Ok(token);
            }
            None => return fail(ErrorCode::InvalidTokenResponse),
            Some("authorization_pending") => {}
            Some("slow_down") => {
                // RFC 8628 3.5 (spec DV-1): add five seconds; a larger server-named
                // interval wins, a smaller one never shortens the wait.
                interval = Duration::from_secs(auth_core::slow_down_interval(
                    interval.as_secs(),
                    pending.interval,
                ));
            }
            Some("expired_token") => return fail(ErrorCode::TokenExpired),
            Some("access_denied") | Some("authorization_declined") => {
                return fail(ErrorCode::AccessDenied)
            }
            Some(_) => return fail(ErrorCode::InvalidTokenResponse),
        }
    }
}
