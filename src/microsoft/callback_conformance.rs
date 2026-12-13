//! Vectors and properties for the loopback callback (`spec/device.md`, CB rules).

use super::{parse_callback, pkce_challenge};
use crate::ErrorCode;
use proptest::prelude::*;

const STATE: &str = "s-123";

fn parse(request: &str) -> Result<Option<String>, ErrorCode> {
    parse_callback(request.as_bytes(), STATE)
        .map(|code| code.map(|code| code.expose().to_owned()))
        .map_err(|e| e.code)
}

fn get(target: &str) -> String {
    format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
}

#[test]
fn cb_1_other_methods_and_paths_are_ignored() {
    // spec: CB-1
    for method in ["POST", "HEAD", "OPTIONS", "PUT", "get", "CONNECT"] {
        let request = format!("{method} /?state={STATE}&code=c HTTP/1.1\r\n\r\n");
        assert_eq!(parse(&request), Ok(None), "{method}");
    }
    for path in ["/favicon.ico", "/callback", "//", "/%2F", "/%2e/", "//other.example/", "/a/../"] {
        assert_eq!(parse(&get(&format!("{path}?state={STATE}&code=c"))), Ok(None), "{path}");
    }
}

#[test]
fn cb_2_state_must_match_exactly_once() {
    // spec: CB-2
    for query in [
        "code=c".to_owned(),
        "state=wrong&code=c".to_owned(),
        format!("state={STATE}&state={STATE}&code=c"),
        format!("state={STATE}x&code=c"),
        format!("state={}&code=c", STATE.to_uppercase()),
        "state=&code=c".to_owned(),
    ] {
        assert_eq!(
            parse(&get(&format!("/?{query}"))),
            Err(ErrorCode::IdentityVerificationFailed),
            "{query}"
        );
    }
    assert_eq!(parse(&get("/?code=c&state=s%2D123")), Ok(Some("c".into())), "decoded");
}

#[test]
fn cb_3_and_4_error_and_code() {
    // spec: CB-3, CB-4
    assert_eq!(
        parse(&get(&format!("/?state={STATE}&error=access_denied&code=c"))),
        Err(ErrorCode::AccessDenied)
    );
    assert_eq!(parse(&get(&format!("/?state={STATE}&error="))), Err(ErrorCode::AccessDenied));
    assert_eq!(parse(&get(&format!("/?state={STATE}"))), Err(ErrorCode::InvalidTokenResponse));
    assert_eq!(
        parse(&get(&format!("/?state={STATE}&code="))),
        Err(ErrorCode::InvalidTokenResponse)
    );
    assert_eq!(
        parse(&get(&format!("/?state={STATE}&code=a&code=b"))),
        Err(ErrorCode::InvalidTokenResponse)
    );
    assert_eq!(parse(&get(&format!("/?state={STATE}&code=a%20b"))), Ok(Some("a b".into())));
    assert_eq!(parse("GET\r\n\r\n"), Err(ErrorCode::InvalidTokenResponse));
    assert_eq!(
        parse_callback(b"GET /?\xff HTTP/1.1\r\n\r\n", STATE).err().map(|e| e.code),
        Some(ErrorCode::InvalidTokenResponse)
    );
}

#[test]
fn cb_5_pkce_s256_matches_rfc_7636_appendix_b() {
    // spec: CB-5
    assert_eq!(
        pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4_000, ..ProptestConfig::default() })]

    /// spec: CB-1, CB-2. Any request head: no panic, and a code is only ever accepted from a
    /// GET of `/` that carries the right state exactly once.
    #[test]
    fn cb_any_request_is_safe(
        method in prop_oneof![Just("GET".to_owned()), Just("POST".to_owned()), "[A-Z]{0,6}"],
        path in prop_oneof![Just("/".to_owned()), Just("/x".to_owned()), "/[ -~]{0,12}"],
        query in r"([a-z]{0,6}=[ -~&&[^ ]]{0,8}&?){0,4}",
        raw in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let request = format!("{method} {path}?{query} HTTP/1.1\r\n\r\n");
        if let Ok(Some(_)) = parse(&request) {
            prop_assert_eq!(method.as_str(), "GET");
            prop_assert_eq!(path.as_str(), "/");
            let want = format!("state={}", STATE);
            prop_assert!(query.contains(&want));
        }
        let _ = parse_callback(&raw, STATE);
    }
}
