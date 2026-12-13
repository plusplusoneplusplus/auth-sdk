//! Golden fixtures for `spec/storage.md`. Expected values are literals computed outside
//! this crate (Python `hashlib`), so changing a key or record layout fails here instead of
//! silently orphaning every stored credential.

use super::config::OAuthOptions;
use super::oauth::{persist, read_credential};
use crate::{contracts::Lifetime, Account, CredentialStore, ErrorCode, Result, Secret};
use std::{collections::HashMap, sync::Mutex};
use tokio_util::sync::CancellationToken;

const TENANT: &str = "11111111-1111-4111-8111-111111111111";
const ACCOUNT: &str = "22222222-2222-4222-8222-222222222222";
const CLIENT: &str = "33333333-3333-4333-8333-333333333333";
const KEY: &str = "auth-sdk:v1:8cdb4c8bb817377a6f7c95de9cfbeb408205cd3a8f3122c0ab0c323bfbafa361";

fn options(authority: &str, client: &str) -> OAuthOptions {
    OAuthOptions {
        namespace: "coc".into(),
        authority: authority.into(),
        client_id: client.into(),
        scopes: vec!["openid".into(), "profile".into(), "offline_access".into()],
        target: "golden".into(),
        resource: None,
        coordination_dir: "/var/coc/auth".into(),
    }
}

fn account(id: &str, tenant: &str) -> Account {
    Account { id: id.into(), tenant: tenant.into() }
}

#[test]
fn st_3_microsoft_credential_key_is_stable_and_case_insensitive() {
    // spec: ST-3
    let base = options(&format!("https://login.microsoftonline.com/{TENANT}"), CLIENT);
    assert_eq!(base.credential_key(&account(ACCOUNT, TENANT)), KEY);
    let shouted = options(
        &format!("HTTPS://LOGIN.MICROSOFTONLINE.COM/{}/", TENANT.to_uppercase()),
        &CLIENT.to_uppercase(),
    );
    assert_eq!(
        shouted.credential_key(&account(&ACCOUNT.to_uppercase(), &TENANT.to_uppercase())),
        KEY
    );
    let mut other = base.clone();
    other.namespace = "other".into();
    assert_ne!(other.credential_key(&account(ACCOUNT, TENANT)), KEY);
}

#[derive(Default)]
struct Memory(Mutex<HashMap<String, String>>);
impl CredentialStore for Memory {
    fn read(&self, key: &str) -> Result<Option<Secret>> {
        Ok(self.0.lock().unwrap().get(key).cloned().map(Secret::new))
    }
    fn write(&self, key: &str, value: &Secret) -> Result<()> {
        self.0.lock().unwrap().insert(key.into(), value.expose().into());
        Ok(())
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

#[test]
fn st_4_microsoft_record_layout() {
    // spec: ST-4
    let store = Memory::default();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let upper = account(&ACCOUNT.to_uppercase(), &TENANT.to_uppercase());
    let refresh = Secret::new("0.AAAA-refresh.token_value".into());
    persist(&store, KEY, &upper, &refresh, &Lifetime::new(), &CancellationToken::new(), deadline)
        .unwrap();
    assert_eq!(
        store.0.lock().unwrap()[KEY],
        format!("v1\n{TENANT}\n{ACCOUNT}\n0.AAAA-refresh.token_value")
    );
    let read = read_credential(&store, KEY, &upper).unwrap();
    assert_eq!(read.expose(), "0.AAAA-refresh.token_value");
}

#[test]
fn st_4_microsoft_record_rejects_other_layouts() {
    // spec: ST-4
    let expected = account(ACCOUNT, TENANT);
    let other = "44444444-4444-4444-8444-444444444444";
    for (record, code) in [
        (format!("v2\n{TENANT}\n{ACCOUNT}\nrt"), ErrorCode::StorageFailed),
        (format!("v1\n{other}\n{ACCOUNT}\nrt"), ErrorCode::StorageFailed),
        (format!("v1\n{TENANT}\n{other}\nrt"), ErrorCode::StorageFailed),
        (format!("v1\n{TENANT}\n{ACCOUNT}\n"), ErrorCode::StorageFailed),
        (format!("v1\n{TENANT}\n{ACCOUNT}"), ErrorCode::StorageFailed),
        (format!("v1\n{TENANT}\n{ACCOUNT}\nrt\nextra"), ErrorCode::StorageFailed),
        (format!("v1\r\n{TENANT}\n{ACCOUNT}\nrt"), ErrorCode::StorageFailed),
        ("rt".to_owned(), ErrorCode::StorageFailed),
    ] {
        let store = Memory::default();
        store.0.lock().unwrap().insert(KEY.into(), record.clone());
        assert_eq!(
            read_credential(&store, KEY, &expected).err().map(|e| e.code),
            Some(code),
            "{record:?}"
        );
    }
    assert_eq!(
        read_credential(&Memory::default(), KEY, &expected).err().map(|e| e.code),
        Some(ErrorCode::InteractionRequired),
        "absent record"
    );
}

#[test]
fn st_4_refresh_tokens_with_control_characters_are_never_stored() {
    // spec: ST-4
    let store = Memory::default();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    for bad in ["", "a\nb", "a\rb", "a\u{0}b"] {
        let result = persist(
            &store,
            KEY,
            &account(ACCOUNT, TENANT),
            &Secret::new(bad.into()),
            &Lifetime::new(),
            &CancellationToken::new(),
            deadline,
        );
        assert_eq!(result.err().map(|e| e.code), Some(ErrorCode::InvalidTokenResponse), "{bad:?}");
    }
    assert!(store.0.lock().unwrap().is_empty());
}
