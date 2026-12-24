//! Conformance vectors for `spec/identity.md`. Each case names the rule it pins.
//! A valid token is built once; every negative case breaks exactly one rule.

use super::{verify, Metadata};
use crate::microsoft::OAuthOptions;
use crate::oauth::{HttpResponse, HttpTransport};
use crate::{Clock, ErrorCode, Result, Secret};
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use openssl::{
    ec::{EcGroup, EcKey},
    nid::Nid,
    rsa::Rsa,
};
use serde_json::{json, Value};
use std::sync::OnceLock;

const TENANT: &str = "11111111-1111-4111-8111-111111111111";
const ACCOUNT: &str = "22222222-2222-4222-8222-222222222222";
const CLIENT: &str = "33333333-3333-4333-8333-333333333333";
const OTHER: &str = "44444444-4444-4444-8444-444444444444";
const NOW_S: u64 = 2_000_000_000;
const KID: &str = "conformance";
const JWKS: &str = "https://login.microsoftonline.com/common/discovery/v2.0/keys";

struct Keys {
    signing: EncodingKey,
    public_pem: Vec<u8>,
    jwk: Value,
    other_jwk: Value,
    ec_jwk: Value,
    ec_signing: EncodingKey,
}

fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let rsa = Rsa::generate(2048).unwrap();
        let other = Rsa::generate(2048).unwrap();
        let rsa_jwk = |rsa: &Rsa<openssl::pkey::Private>, kid: &str| {
            json!({"kty":"RSA","kid":kid,"use":"sig","alg":"RS256",
                "n":URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),
                "e":URL_SAFE_NO_PAD.encode(rsa.e().to_vec())})
        };
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let mut ctx = openssl::bn::BigNumContext::new().unwrap();
        let (mut x, mut y) =
            (openssl::bn::BigNum::new().unwrap(), openssl::bn::BigNum::new().unwrap());
        ec.public_key().affine_coordinates(&group, &mut x, &mut y, &mut ctx).unwrap();
        Keys {
            signing: EncodingKey::from_rsa_der(&rsa.private_key_to_der().unwrap()),
            public_pem: rsa.public_key_to_pem().unwrap(),
            jwk: rsa_jwk(&rsa, KID),
            other_jwk: rsa_jwk(&other, KID),
            ec_jwk: json!({"kty":"EC","kid":KID,"crv":"P-256","use":"sig",
                "x":URL_SAFE_NO_PAD.encode(x.to_vec_padded(32).unwrap()),
                "y":URL_SAFE_NO_PAD.encode(y.to_vec_padded(32).unwrap())}),
            ec_signing: EncodingKey::from_ec_der(
                &openssl::pkey::PKey::from_ec_key(ec).unwrap().private_key_to_pkcs8().unwrap(),
            ),
        }
    })
}

struct Jwks(Value);

#[async_trait]
impl HttpTransport for Jwks {
    async fn request(&self, url: &str, form: Option<&[(String, String)]>) -> Result<HttpResponse> {
        assert_eq!(url, JWKS);
        assert!(form.is_none());
        Ok(HttpResponse { status: 200, body: Secret::new(json!({"keys":self.0}).to_string()) })
    }
}

struct Fixed(u64);
impl Clock for Fixed {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

fn options() -> OAuthOptions {
    OAuthOptions {
        namespace: "conformance".into(),
        authority: format!("https://login.microsoftonline.com/{TENANT}"),
        client_id: CLIENT.into(),
        scopes: vec!["openid".into(), "profile".into(), "offline_access".into()],
        target: "conformance".into(),
        resource: None,
        coordination_dir: std::env::temp_dir(),
    }
}

fn metadata() -> Metadata {
    let base = format!("https://login.microsoftonline.com/{TENANT}");
    Metadata {
        authorize: format!("{base}/oauth2/v2.0/authorize"),
        token: format!("{base}/oauth2/v2.0/token"),
        device: format!("{base}/oauth2/v2.0/devicecode"),
        jwks: JWKS.into(),
    }
}

fn claims() -> Value {
    json!({
        "iss":format!("https://login.microsoftonline.com/{TENANT}/v2.0"),
        "aud":CLIENT,"iat":NOW_S,"exp":NOW_S + 3600,"tid":TENANT,"oid":ACCOUNT,"nonce":"n-0S6",
    })
}

fn with(overrides: Value) -> Value {
    let mut claims = claims();
    for (key, value) in overrides.as_object().unwrap() {
        if value.is_null() {
            claims.as_object_mut().unwrap().remove(key);
        } else {
            claims[key] = value.clone();
        }
    }
    claims
}

fn rs256(claims: &Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(KID.into());
    encode(&header, claims, &keys().signing).unwrap()
}

fn unsigned(header: Value, claims: &Value) -> String {
    format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

async fn check_with(
    token: &str,
    jwks: Value,
    nonce: Option<&str>,
    now_ms: u64,
) -> std::result::Result<crate::Account, ErrorCode> {
    verify(&Jwks(jwks), &options(), &metadata(), token, nonce, &Fixed(now_ms))
        .await
        .map_err(|e| e.code)
}

async fn check(token: &str) -> std::result::Result<crate::Account, ErrorCode> {
    check_with(token, json!([keys().jwk]), Some("n-0S6"), NOW_S * 1000).await
}

async fn rejects(name: &str, token: &str) {
    assert_eq!(check(token).await, Err(ErrorCode::IdentityVerificationFailed), "{name}");
}

#[tokio::test]
async fn id_valid_token_yields_lowercase_account() {
    // spec: ID-10, ID-11
    let token = rs256(&with(json!({"oid":ACCOUNT.to_uppercase(),"tid":TENANT.to_uppercase()})));
    let account = check(&token).await.unwrap();
    assert_eq!(account.id, ACCOUNT);
    assert_eq!(account.tenant, TENANT);
}

#[tokio::test]
async fn id_1_only_rs256_is_accepted() {
    // spec: ID-1
    let claims = claims();
    rejects("alg none", &unsigned(json!({"alg":"none","kid":KID}), &claims)).await;
    rejects("alg none lowercase typ", &unsigned(json!({"alg":"none","typ":"JWT"}), &claims)).await;
    let mut hs = Header::new(Algorithm::HS256);
    hs.kid = Some(KID.into());
    let confused = encode(&hs, &claims, &EncodingKey::from_secret(&keys().public_pem)).unwrap();
    rejects("HS256 keyed with the RSA public key", &confused).await;
    for alg in [Algorithm::RS384, Algorithm::RS512, Algorithm::PS256] {
        let mut header = Header::new(alg);
        header.kid = Some(KID.into());
        rejects(&format!("{alg:?}"), &encode(&header, &claims, &keys().signing).unwrap()).await;
    }
    let mut es = Header::new(Algorithm::ES256);
    es.kid = Some(KID.into());
    let ec = encode(&es, &claims, &keys().ec_signing).unwrap();
    assert_eq!(
        check_with(&ec, json!([keys().ec_jwk]), Some("n-0S6"), NOW_S * 1000).await,
        Err(ErrorCode::IdentityVerificationFailed),
        "ES256 with a matching EC key"
    );
}

#[tokio::test]
async fn id_2_kid_must_name_a_published_key() {
    // spec: ID-2
    let claims = claims();
    let token = encode(&Header::new(Algorithm::RS256), &claims, &keys().signing).unwrap();
    rejects("missing kid", &token).await;
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("unpublished".into());
    rejects("unknown kid", &encode(&header, &claims, &keys().signing).unwrap()).await;
    assert_eq!(
        check_with(&rs256(&claims), json!([]), Some("n-0S6"), NOW_S * 1000).await,
        Err(ErrorCode::IdentityVerificationFailed),
        "empty key set"
    );
}

#[tokio::test]
async fn id_3_signature_must_verify_with_that_key() {
    // spec: ID-3
    let token = rs256(&claims());
    assert_eq!(
        check_with(&token, json!([keys().other_jwk]), Some("n-0S6"), NOW_S * 1000).await,
        Err(ErrorCode::IdentityVerificationFailed),
        "same kid, different RSA key"
    );
    assert_eq!(
        check_with(&token, json!([keys().ec_jwk]), Some("n-0S6"), NOW_S * 1000).await,
        Err(ErrorCode::IdentityVerificationFailed),
        "same kid, EC key"
    );
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    parts[1] = URL_SAFE_NO_PAD.encode(with(json!({"oid":OTHER})).to_string());
    rejects("payload swapped after signing", &parts.join(".")).await;
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    parts[2] = String::new();
    rejects("signature stripped", &parts.join(".")).await;
    rejects("not a JWT", "not-a-jwt").await;
}

#[tokio::test]
async fn id_4_issuer_is_exact() {
    // spec: ID-4
    let issuer = format!("https://login.microsoftonline.com/{TENANT}/v2.0");
    for bad in [
        format!("{issuer}/"),
        issuer.to_uppercase(),
        format!("https://login.microsoftonline.com/{OTHER}/v2.0"),
        format!("https://sts.windows.net/{TENANT}/"),
        "https://attacker.example".to_owned(),
    ] {
        rejects(&bad, &rs256(&with(json!({ "iss": bad })))).await;
    }
    rejects("missing iss", &rs256(&with(json!({"iss":null})))).await;
}

#[tokio::test]
async fn id_5_audience_is_exactly_this_client() {
    // spec: ID-5
    assert!(check(&rs256(&with(json!({"aud":[CLIENT]})))).await.is_ok(), "single-entry array");
    rejects("other client", &rs256(&with(json!({"aud":OTHER})))).await;
    rejects("extra audience", &rs256(&with(json!({"aud":[CLIENT, OTHER]})))).await;
    rejects("extra audience first", &rs256(&with(json!({"aud":[OTHER, CLIENT]})))).await;
    rejects("empty array", &rs256(&with(json!({"aud":[]})))).await;
    rejects("client with a suffix", &rs256(&with(json!({"aud":format!("{CLIENT}0")})))).await;
    rejects("non-string audience", &rs256(&with(json!({"aud":[42]})))).await;
    rejects("missing aud", &rs256(&with(json!({"aud":null})))).await;
}

#[tokio::test]
async fn id_6_authorized_party_when_present_is_this_client() {
    // spec: ID-6
    assert!(check(&rs256(&with(json!({"azp":CLIENT})))).await.is_ok());
    rejects("azp other client", &rs256(&with(json!({"azp":OTHER})))).await;
}

#[tokio::test]
async fn id_7_expiry_has_no_skew() {
    // spec: ID-7
    let at = |exp: u64, now_ms: u64| {
        let token = rs256(&with(json!({"exp":exp,"iat":exp - 3600})));
        async move { check_with(&token, json!([keys().jwk]), Some("n-0S6"), now_ms).await }
    };
    assert!(at(NOW_S + 1, NOW_S * 1000).await.is_ok(), "one second left");
    assert!(at(NOW_S + 1, NOW_S * 1000 + 999).await.is_ok(), "sub-second clock still before exp");
    assert!(at(NOW_S, NOW_S * 1000).await.is_err(), "exp == now");
    assert!(at(NOW_S - 1, NOW_S * 1000).await.is_err(), "expired");
    rejects("missing exp", &rs256(&with(json!({"exp":null})))).await;
    rejects("string exp", &rs256(&with(json!({"exp":(NOW_S + 60).to_string()})))).await;
}

#[tokio::test]
async fn id_8_issued_at_and_not_before_allow_60_seconds_of_skew() {
    // spec: ID-8
    assert!(check(&rs256(&with(json!({"iat":NOW_S + 60})))).await.is_ok(), "iat now+60");
    rejects("iat now+61", &rs256(&with(json!({"iat":NOW_S + 61})))).await;
    rejects("missing iat", &rs256(&with(json!({"iat":null})))).await;
    assert!(check(&rs256(&with(json!({"nbf":NOW_S + 60})))).await.is_ok(), "nbf now+60");
    rejects("nbf now+61", &rs256(&with(json!({"nbf":NOW_S + 61})))).await;
    assert!(check(&rs256(&with(json!({"iat":0})))).await.is_ok(), "old iat is not checked");
}

#[tokio::test]
async fn id_9_tenant_matches_configuration() {
    // spec: ID-9
    rejects("other tenant", &rs256(&with(json!({"tid":OTHER})))).await;
    rejects("missing tid", &rs256(&with(json!({"tid":null})))).await;
    rejects("common", &rs256(&with(json!({"tid":"common"})))).await;
}

#[tokio::test]
async fn id_9_common_takes_any_tenant_that_issued_the_token() {
    // spec: ID-4, ID-9
    let mut options = options();
    options.authority = "https://login.microsoftonline.com/common".into();
    let options = &options;
    let issued = |tid: &str, by: &str| {
        let iss = format!("https://login.microsoftonline.com/{by}/v2.0");
        let token = rs256(&with(json!({"tid":tid,"iss":iss})));
        async move {
            let jwks = Jwks(json!([keys().jwk]));
            let clock = Fixed(NOW_S * 1000);
            verify(&jwks, options, &metadata(), &token, Some("n-0S6"), &clock)
                .await
                .map(|account| account.tenant)
                .map_err(|e| e.code)
        }
    };
    for tenant in [TENANT, OTHER] {
        assert_eq!(issued(tenant, tenant).await.as_deref(), Ok(tenant));
    }
    assert_eq!(issued(&OTHER.to_uppercase(), OTHER).await.as_deref(), Ok(OTHER));
    for (tid, by) in
        [(TENANT, OTHER), (OTHER, "common"), (OTHER, "{tenantid}"), ("common", "common")]
    {
        let failed = issued(tid, by).await;
        assert_eq!(failed, Err(ErrorCode::IdentityVerificationFailed), "{tid} by {by}");
    }
}

#[tokio::test]
async fn id_10_object_id_is_a_guid() {
    // spec: ID-10
    for bad in [json!(null), json!("invalid"), json!(""), json!(42), json!(format!("{ACCOUNT}x"))] {
        rejects(&bad.to_string(), &rs256(&with(json!({ "oid": bad })))).await;
    }
}

#[tokio::test]
async fn id_11_nonce_binds_interactive_sign_in() {
    // spec: ID-11
    rejects("other nonce", &rs256(&with(json!({"nonce":"other"})))).await;
    rejects("missing nonce", &rs256(&with(json!({"nonce":null})))).await;
    let without = rs256(&with(json!({"nonce":null})));
    assert!(
        check_with(&without, json!([keys().jwk]), None, NOW_S * 1000).await.is_ok(),
        "refresh does not require a nonce"
    );
}
