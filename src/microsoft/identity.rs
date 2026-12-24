use super::{config::guid, HttpTransport, OAuthOptions};
use crate::{contracts::fail, Account, AuthError, Clock, ErrorCode, Result};
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use url::Url;

pub(crate) struct Metadata {
    pub authorize: String,
    pub token: String,
    pub device: String,
    pub jwks: String,
}

pub(crate) async fn metadata(http: &dyn HttpTransport, options: &OAuthOptions) -> Result<Metadata> {
    let authority = options.authority();
    let response =
        http.request(&format!("{authority}/v2.0/.well-known/openid-configuration"), None).await?;
    if response.status != 200 {
        return fail(ErrorCode::IdentityVerificationFailed);
    }
    let value: serde_json::Value = serde_json::from_str(response.body.expose())
        .map_err(|_| AuthError::new(ErrorCode::IdentityVerificationFailed))?;
    // The shared document names no tenant, but this literal placeholder.
    let tenant = if options.multi_tenant() { "{tenantid}".to_owned() } else { options.tenant() };
    let expected_issuer = options.issuer(&tenant);
    let authorize = format!("{authority}/oauth2/v2.0/authorize");
    let token = super::OAuthRefreshOptions::from(options).token_endpoint();
    if value["issuer"].as_str() != Some(&expected_issuer)
        || value["authorization_endpoint"].as_str() != Some(&authorize)
        || value["token_endpoint"].as_str() != Some(&token)
    {
        return fail(ErrorCode::IdentityVerificationFailed);
    }
    let jwks = value["jwks_uri"]
        .as_str()
        .ok_or_else(|| AuthError::new(ErrorCode::IdentityVerificationFailed))?;
    let jwks_url =
        Url::parse(jwks).map_err(|_| AuthError::new(ErrorCode::IdentityVerificationFailed))?;
    let base =
        Url::parse(&authority).map_err(|_| AuthError::new(ErrorCode::InvalidConfiguration))?;
    let tenant_keys = format!("/{}/discovery/v2.0/keys", options.tenant());
    if jwks_url.origin() != base.origin()
        || !["/common/discovery/v2.0/keys", &tenant_keys].contains(&jwks_url.path())
        || !jwks_url.username().is_empty()
        || jwks_url.password().is_some()
        || jwks_url.query().is_some()
        || jwks_url.fragment().is_some()
    {
        return fail(ErrorCode::IdentityVerificationFailed);
    }
    Ok(Metadata {
        authorize,
        token,
        device: format!("{authority}/oauth2/v2.0/devicecode"),
        jwks: jwks.to_owned(),
    })
}

#[derive(Clone, Deserialize)]
struct Claims {
    aud: serde_json::Value,
    iss: String,
    azp: Option<String>,
    oid: String,
    tid: String,
    exp: u64,
    iat: u64,
    nbf: Option<u64>,
    nonce: Option<String>,
}

pub(crate) async fn verify(
    http: &dyn HttpTransport,
    options: &OAuthOptions,
    metadata: &Metadata,
    id_token: &str,
    nonce: Option<&str>,
    clock: &dyn Clock,
) -> Result<Account> {
    let header = decode_header(id_token)
        .map_err(|_| AuthError::new(ErrorCode::IdentityVerificationFailed))?;
    if header.alg != Algorithm::RS256 {
        return fail(ErrorCode::IdentityVerificationFailed);
    }
    let kid = header.kid.ok_or_else(|| AuthError::new(ErrorCode::IdentityVerificationFailed))?;
    let response = http.request(&metadata.jwks, None).await?;
    if response.status != 200 {
        return fail(ErrorCode::IdentityVerificationFailed);
    }
    let keys: JwkSet = serde_json::from_str(response.body.expose())
        .map_err(|_| AuthError::new(ErrorCode::IdentityVerificationFailed))?;
    let jwk =
        keys.find(&kid).ok_or_else(|| AuthError::new(ErrorCode::IdentityVerificationFailed))?;
    let key = DecodingKey::from_jwk(jwk)
        .map_err(|_| AuthError::new(ErrorCode::IdentityVerificationFailed))?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[options.client_id.as_str()]);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "aud"]);
    // Use the same injectable clock as access-token expiry tests.
    validation.validate_exp = false;
    validation.validate_nbf = false;
    let claims = decode::<Claims>(id_token, &key, &validation)
        .map_err(|_| AuthError::new(ErrorCode::IdentityVerificationFailed))?
        .claims;
    if !auth_core::jwt_times_valid(claims.exp, claims.iat, claims.nbf, clock.now_ms())
        || !guid(&claims.oid)
        || !guid(&claims.tid)
        || !(options.multi_tenant() || claims.tid.eq_ignore_ascii_case(&options.tenant()))
        || claims.iss != options.issuer(&claims.tid.to_ascii_lowercase())
        || nonce.is_some_and(|n| claims.nonce.as_deref() != Some(n))
        || !only_audience(&claims.aud, &options.client_id)
        || claims.azp.as_ref().is_some_and(|azp| azp != &options.client_id)
    {
        return fail(ErrorCode::IdentityVerificationFailed);
    }
    Ok(Account { id: claims.oid.to_ascii_lowercase(), tenant: claims.tid.to_ascii_lowercase() })
}

/// OIDC Core 3.1.3.7 (3): reject a token that also names audiences we do not trust.
/// `jsonwebtoken` accepts any overlap, so the exact check lives here (spec ID-5).
fn only_audience(aud: &serde_json::Value, client_id: &str) -> bool {
    let audiences: Option<Vec<&[u8]>> = match aud {
        serde_json::Value::String(aud) => Some(vec![aud.as_bytes()]),
        serde_json::Value::Array(auds) => {
            auds.iter().map(|aud| aud.as_str().map(str::as_bytes)).collect()
        }
        _ => None,
    };
    audiences.is_some_and(|audiences| auth_core::only_audience(&audiences, client_id.as_bytes()))
}

#[cfg(test)]
#[path = "identity_conformance.rs"]
mod conformance;
