//! Vectors for `spec/device.md` (DV rules), against RFC 8628 §3.2 to §3.5.

use super::*;
use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};

fn response(status: u16, body: serde_json::Value) -> Result<HttpResponse> {
    Ok(HttpResponse { status, body: Secret::new(body.to_string()) })
}

fn kind(poll: Poll) -> String {
    match poll {
        Poll::Token(token) => format!("token {}", token.access_token.expose()),
        Poll::Pending => "pending".into(),
        Poll::SlowDown(named) => format!("slow_down {named:?}"),
        Poll::Transient(error) => format!("transient {:?}", error.code),
        Poll::Fail(code) => format!("fail {code:?}"),
    }
}

#[test]
fn dv_2_and_3_poll_classification() {
    // spec: DV-2, DV-3
    use serde_json::json;
    let raw = |status: u16, body: &str| Ok(HttpResponse { status, body: Secret::new(body.into()) });
    for (output, expected) in [
        (response(200, json!({"access_token":"t","token_type":"bearer"})), "token t"),
        (response(200, json!({"access_token":"t"})), "token t"),
        (
            response(200, json!({"access_token":"t","token_type":"mac"})),
            "fail InvalidTokenResponse",
        ),
        (response(200, json!({"access_token":""})), "fail InvalidTokenResponse"),
        (response(400, json!({"error":"authorization_pending"})), "pending"),
        (response(200, json!({"error":"authorization_pending"})), "pending"),
        (response(400, json!({"error":"slow_down"})), "slow_down None"),
        (response(200, json!({"error":"slow_down","interval":10})), "slow_down Some(10)"),
        (response(400, json!({"error":"expired_token"})), "fail TokenExpired"),
        (response(400, json!({"error":"access_denied"})), "fail AccessDenied"),
        (response(400, json!({"error":"authorization_declined"})), "fail AccessDenied"),
        (response(400, json!({"error":"invalid_client"})), "fail InvalidTokenResponse"),
        (response(400, json!({})), "fail InvalidTokenResponse"),
        (response(503, json!({})), "transient InvalidTokenResponse"),
        (response(503, json!({"error":"authorization_pending"})), "pending"),
        (raw(502, "<html>bad gateway</html>"), "transient InvalidTokenResponse"),
        (raw(400, "<html>"), "fail InvalidTokenResponse"),
        (raw(200, "not json"), "fail InvalidTokenResponse"),
        (Err(AuthError::new(ErrorCode::TimedOut)), "transient TimedOut"),
        (Err(AuthError::new(ErrorCode::Cancelled)), "fail Cancelled"),
    ] {
        assert_eq!(kind(classify_poll(output)), expected);
    }
}

struct Script {
    replies: Mutex<VecDeque<Result<HttpResponse>>>,
    polls: Mutex<Vec<tokio::time::Instant>>,
}

#[async_trait::async_trait]
impl HttpTransport for Script {
    async fn request(&self, _: &str, _: Option<&[(String, String)]>) -> Result<HttpResponse> {
        self.polls.lock().unwrap().push(tokio::time::Instant::now());
        self.replies.lock().unwrap().pop_front().expect("unexpected poll")
    }
}

struct Clock(AtomicU64);
impl crate::Clock for Clock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn authorization(interval: u64, expires_at: u64) -> DeviceAuthorization {
    DeviceAuthorization {
        code: DeviceCode {
            user_code: "U".into(),
            verification_uri: "https://x".into(),
            expires_at,
        },
        device_code: Secret::new("d".into()),
        interval: Duration::from_secs(interval),
    }
}

async fn run(
    replies: Vec<Result<HttpResponse>>,
    interval: u64,
) -> (std::result::Result<String, ErrorCode>, Vec<u64>) {
    let script = Script { replies: Mutex::new(replies.into()), polls: Mutex::default() };
    let start = tokio::time::Instant::now();
    let result = poll_device_token(
        &script,
        &Clock(AtomicU64::new(0)),
        "https://example/token",
        "client",
        &authorization(interval, u64::MAX),
        &CancellationToken::new(),
    )
    .await
    .map(|token| token.access_token.expose().to_owned())
    .map_err(|e| e.code);
    let gaps = script.polls.lock().unwrap().iter().map(|t| (*t - start).as_secs()).collect();
    (result, gaps)
}

#[tokio::test(start_paused = true)]
async fn dv_1_slow_down_accumulates_and_never_shortens() {
    // spec: DV-1
    use serde_json::json;
    let (result, polls) = run(
        vec![
            response(400, json!({"error":"slow_down"})),
            response(400, json!({"error":"slow_down","interval":2})),
            response(400, json!({"error":"authorization_pending"})),
            response(400, json!({"error":"slow_down","interval":40})),
            response(200, json!({"access_token":"t"})),
        ],
        5,
    )
    .await;
    assert_eq!(result, Ok("t".into()));
    // Waits: 5, then 10 (5+5), 15 (10+5, the named 2 ignored), 15, then 40 (named, larger).
    assert_eq!(polls, [5, 15, 30, 45, 85]);
}

#[tokio::test(start_paused = true)]
async fn dv_3_transient_failures_are_retried_three_times() {
    // spec: DV-3
    use serde_json::json;
    let busy = || response(503, json!({}));
    let (result, polls) =
        run(vec![busy(), busy(), busy(), response(200, json!({"access_token":"t"}))], 1).await;
    assert_eq!((result, polls.len()), (Ok("t".into()), 4));
    let (result, _) = run(vec![busy(), busy(), busy(), busy()], 1).await;
    assert_eq!(result, Err(ErrorCode::InvalidTokenResponse));
    let pending = || response(400, json!({"error":"authorization_pending"}));
    let (result, _) = run(
        vec![
            busy(),
            busy(),
            busy(),
            pending(),
            busy(),
            busy(),
            busy(),
            response(200, json!({"access_token":"t"})),
        ],
        1,
    )
    .await;
    assert_eq!(result, Ok("t".into()), "a good reply resets the count");
}

#[tokio::test(start_paused = true)]
async fn dv_4_expiry_is_checked_before_each_poll() {
    // spec: DV-4
    let script = Script { replies: Mutex::default(), polls: Mutex::default() };
    let clock = Clock(AtomicU64::new(10_000));
    let result = poll_device_token(
        &script,
        &clock,
        "https://example/token",
        "client",
        &authorization(1, 10_000),
        &CancellationToken::new(),
    )
    .await;
    assert_eq!(result.err().map(|e| e.code), Some(ErrorCode::TokenExpired));
    assert!(script.polls.lock().unwrap().is_empty(), "no request after expiry");
}

struct Device(serde_json::Value);
#[async_trait::async_trait]
impl HttpTransport for Device {
    async fn request(&self, _: &str, _: Option<&[(String, String)]>) -> Result<HttpResponse> {
        response(200, self.0.clone())
    }
}

#[tokio::test]
async fn dv_5_device_code_response_limits() {
    // spec: DV-5
    use serde_json::json;
    let base = json!({"device_code":"d","user_code":"ABCD-EFGH",
        "verification_uri":"https://microsoft.com/devicelogin","expires_in":900,"interval":5});
    let check = |overrides: serde_json::Value| {
        let mut body = base.clone();
        for (key, value) in overrides.as_object().unwrap() {
            if value.is_null() {
                body.as_object_mut().unwrap().remove(key);
            } else {
                body[key] = value.clone();
            }
        }
        async move {
            request_device_code(
                &Device(body),
                &Clock(AtomicU64::new(1_000)),
                "https://example/devicecode",
                "client",
                &[],
                &["microsoft.com"],
            )
            .await
            .map(|a| (a.code.expires_at, a.interval.as_secs()))
            .map_err(|e| e.code)
        }
    };
    assert_eq!(check(json!({})).await, Ok((901_000, 5)));
    assert_eq!(check(json!({"interval":null})).await, Ok((901_000, 5)), "RFC default 5 s");
    assert_eq!(
        check(json!({"verification_uri":null,"verification_url":"https://microsoft.com/x"}))
            .await
            .map(|_| ()),
        Ok(())
    );
    for bad in [
        json!({"verification_uri":"http://microsoft.com/devicelogin"}),
        json!({"verification_uri":"https://evil.example/devicelogin"}),
        json!({"verification_uri":"https://microsoft.com.evil.example/"}),
        json!({"verification_uri":"https://user@microsoft.com/"}),
        json!({"verification_uri":"https://microsoft.com:8443/"}),
        json!({"expires_in":0}),
        json!({"expires_in":1801}),
        json!({"interval":0}),
        json!({"interval":61}),
        json!({"user_code":""}),
        json!({"user_code":"A\nB"}),
        json!({"device_code":""}),
    ] {
        assert_eq!(
            check(bad.clone()).await.map(|_| ()),
            Err(ErrorCode::InvalidTokenResponse),
            "{bad}"
        );
    }
}
