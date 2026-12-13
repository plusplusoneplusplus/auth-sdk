//! Conformance vectors for `spec/oauth.md`. Every vector runs through both the generic
//! parser (Microsoft) and the Claude refresh path, so the two cannot drift.

use super::*;
use crate::claude::{refresh_token, ClaudeRefreshOptions};
use crate::oauth::{HttpResponse, HttpTransport};
use proptest::prelude::*;
use serde_json::json;

struct Canned(u16, String);

#[async_trait::async_trait]
impl HttpTransport for Canned {
    async fn request(
        &self,
        _: &str,
        _: Option<&[(String, String)]>,
    ) -> crate::Result<HttpResponse> {
        unreachable!()
    }
    async fn request_json(&self, _: &str, _: &str) -> crate::Result<HttpResponse> {
        Ok(HttpResponse { status: self.0, body: Secret::new(self.1.clone()) })
    }
}

type Outcome = std::result::Result<(), (ErrorCode, Option<OAuthRefreshRejection>, Option<u16>)>;

fn generic(status: u16, body: &str) -> Outcome {
    parse_token_response(body, status)
        .map(|_| ())
        .map_err(|e| (e.error.code, e.rejection, e.status))
}

fn claude(status: u16, body: &str) -> Outcome {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    runtime.block_on(async {
        refresh_token(
            &Canned(status, body.to_owned()),
            &ClaudeRefreshOptions::default(),
            &Secret::new("rt".into()),
            &tokio_util::sync::CancellationToken::new(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .await
        .map(|_| ())
        .map_err(|e| (e.error.code, e.rejection, e.status))
    })
}

fn ok(extra: serde_json::Value) -> String {
    let mut body = json!({"access_token":"at","token_type":"Bearer","expires_in":3600});
    for (key, value) in extra.as_object().unwrap() {
        if value.is_null() {
            body.as_object_mut().unwrap().remove(key);
        } else {
            body[key] = value.clone();
        }
    }
    body.to_string()
}

const IR: ErrorCode = ErrorCode::InteractionRequired;
const BAD: ErrorCode = ErrorCode::InvalidTokenResponse;

#[test]
fn oa_1_error_values_map_the_same_for_every_vendor() {
    // spec: OA-1, OA-4
    use OAuthRefreshRejection::*;
    for (error, code, rejection) in [
        ("invalid_grant", IR, Some(InvalidGrant)),
        ("interaction_required", IR, Some(InteractionRequired)),
        ("consent_required", IR, Some(ConsentRequired)),
        ("login_required", IR, None),
        ("access_denied", ErrorCode::AccessDenied, None),
        ("authorization_declined", ErrorCode::AccessDenied, None),
        ("expired_token", ErrorCode::TokenExpired, None),
        ("invalid_client", BAD, None),
        ("temporarily_unavailable", BAD, None),
        ("INVALID_GRANT", BAD, None),
        ("", BAD, None),
    ] {
        for status in [400, 401, 403, 500] {
            let body =
                json!({"error":error,"error_description":"provider-private text"}).to_string();
            let expected = Err((code, rejection, Some(status)));
            assert_eq!(generic(status, &body), expected, "generic {error} {status}");
            assert_eq!(claude(status, &body), expected, "claude {error} {status}");
        }
    }
}

#[test]
fn oa_2_unreadable_error_bodies() {
    // spec: OA-2
    for body in ["", "not json", "{}", r#"{"error":42}"#, r#"{"error":null}"#, "[]", "<html>"] {
        for status in [201, 302, 400, 503] {
            let expected = Err((BAD, None, Some(status)));
            assert_eq!(generic(status, body), expected, "generic {body:?} {status}");
            assert_eq!(claude(status, body), expected, "claude {body:?} {status}");
        }
    }
}

#[test]
fn oa_3_success_field_limits() {
    // spec: OA-3
    let mib = 1024 * 1024;
    let both = |body: String, accepted: bool| {
        let expected = if accepted { Ok(()) } else { Err((BAD, None, Some(200))) };
        assert_eq!(generic(200, &body), expected, "generic {}", &body[..body.len().min(80)]);
        assert_eq!(claude(200, &body), expected, "claude {}", &body[..body.len().min(80)]);
    };
    both(ok(json!({})), true);
    both(ok(json!({"token_type":"bearer"})), true);
    both(ok(json!({"token_type":"mac"})), false);
    both(ok(json!({"expires_in":1})), true);
    both(ok(json!({"expires_in":604_800})), true);
    both(ok(json!({"expires_in":0})), false);
    both(ok(json!({"expires_in":604_801})), false);
    both(ok(json!({"expires_in":-1})), false);
    both(ok(json!({"expires_in":"3600"})), false);
    both(ok(json!({"expires_in":null})), false);
    both(ok(json!({"access_token":""})), false);
    both(ok(json!({"access_token":"a b"})), false);
    both(ok(json!({"access_token":"a\tb"})), false);
    both(ok(json!({"access_token":"a".repeat(mib)})), true);
    both(ok(json!({"access_token":"a".repeat(mib + 1)})), false);
    both(ok(json!({"access_token":null})), false);
    both(ok(json!({"scope":"a b"})), true);
    both(ok(json!({"scope":"s".repeat(16_384)})), true);
    both(ok(json!({"scope":"s".repeat(16_385)})), false);
    both(ok(json!({"scope":"a\u{0}b"})), false);
    both(ok(json!({"refresh_token":"r"})), true);
    both(ok(json!({"refresh_token":""})), false);
    both(ok(json!({"refresh_token":"a\nb"})), false);
    both(ok(json!({"refresh_token":"r".repeat(mib + 1)})), false);
    both("not json".into(), false);
}

#[test]
fn oa_3_token_type_is_required_only_by_the_generic_parser() {
    // spec: OA-3
    let body = ok(json!({"token_type":null}));
    assert_eq!(generic(200, &body), Err((BAD, None, Some(200))));
    assert_eq!(claude(200, &body), Ok(()));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, ..ProptestConfig::default() })]

    /// spec: OA-4. Any status and body: no panic, every error keeps the status, and the
    /// error's text is an SDK code only.
    #[test]
    fn oa_4_any_response_is_handled_safely(
        status in prop_oneof![Just(200u16), Just(400u16), 100u16..600],
        body in prop_oneof![
            ".{0,64}",
            r#"\{"error":"[a-z_]{0,20}","error_description":".{0,20}"\}"#,
            r#"\{"access_token":"[ -~]{0,8}","token_type":"[A-Za-z]{0,7}","expires_in":-?[0-9]{1,7}(,"scope":"[ -~]{0,8}")?\}"#,
        ],
    ) {
        for outcome in [generic(status, &body), claude(status, &body)] {
            if let Err((code, _, error_status)) = outcome {
                prop_assert_eq!(error_status, Some(status));
                let text = crate::AuthError::new(code).to_string();
                prop_assert!(text.starts_with("Authentication failed: ") && text.len() < 64);
            } else {
                prop_assert_eq!(status, 200);
            }
        }
        prop_assert_eq!(generic(status, &body).is_ok(), claude(status, &body).is_ok() && body.contains("\"token_type\""));
    }
}
