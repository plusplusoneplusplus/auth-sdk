use super::*;
use crate::oauth::HttpResponse;
use async_trait::async_trait;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

const ID: &str = "github:github.com:alice";
const HOUR: u64 = 3_600_000;
const NOW: u64 = 1_800_000_000_000;

#[derive(Default)]
struct OsState {
    items: HashMap<String, String>,
    fail: Option<ErrorCode>,
    /// Accept writes but lose them.
    lossy: bool,
    calls: usize,
    /// The token file as it was when each write arrived.
    file_at_write: Vec<Option<String>>,
}

#[derive(Clone)]
struct FakeOs(Arc<Mutex<OsState>>, PathBuf);

impl FakeOs {
    fn enter(&self) -> Result<std::sync::MutexGuard<'_, OsState>> {
        let mut state = self.0.lock().unwrap();
        state.calls += 1;
        match state.fail {
            Some(code) => fail(code),
            None => Ok(state),
        }
    }
}

#[async_trait]
impl OsStore for FakeOs {
    async fn read(&self, key: &str) -> Result<Option<Secret>> {
        Ok(self.enter()?.items.get(key).cloned().map(Secret::new))
    }
    async fn write(&self, key: &str, value: &Secret) -> Result<()> {
        let mut state = self.enter()?;
        state.file_at_write.push(std::fs::read_to_string(&self.1).ok());
        if !state.lossy {
            state.items.insert(key.into(), value.expose().into());
        }
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.enter()?.items.remove(key);
        Ok(())
    }
}

/// Accepts each refresh token once, as GitHub does.
struct FakeGitHub {
    refresh: Mutex<String>,
    forms: Mutex<Vec<(String, HashMap<String, String>)>>,
    reply: Mutex<Option<Result<(u16, String)>>>,
}

#[async_trait]
impl HttpTransport for FakeGitHub {
    async fn request(&self, url: &str, form: Option<&[(String, String)]>) -> Result<HttpResponse> {
        let form: HashMap<_, _> = form.unwrap().iter().cloned().collect();
        self.forms.lock().unwrap().push((url.into(), form.clone()));
        let count = self.forms.lock().unwrap().len();
        // Let a concurrent caller reach the lock.
        tokio::task::yield_now().await;
        let (status, body) = match self.reply.lock().unwrap().clone() {
            Some(reply) => reply?,
            None if form["refresh_token"] != *self.refresh.lock().unwrap() => {
                (200, r#"{"error":"bad_refresh_token"}"#.into())
            }
            None => {
                *self.refresh.lock().unwrap() = format!("ghr_{count}");
                (
                    200,
                    format!(
                        r#"{{"access_token":"ghu_{count}","token_type":"bearer","scope":"","expires_in":28800,"refresh_token":"ghr_{count}","refresh_token_expires_in":15897600}}"#
                    ),
                )
            }
        };
        Ok(HttpResponse { status, body: Secret::new(body) })
    }
}

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    os: Arc<Mutex<OsState>>,
    http: Arc<FakeGitHub>,
    clock: Arc<TestClock>,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        std::fs::create_dir(&locks).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&locks, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self {
            dir,
            os: Arc::default(),
            http: Arc::new(FakeGitHub {
                refresh: Mutex::new("ghr_0".into()),
                forms: Mutex::default(),
                reply: Mutex::default(),
            }),
            clock: Arc::new(TestClock(AtomicU64::new(NOW))),
        }
    }
    fn file(&self) -> PathBuf {
        self.dir.path().join("secrets.json")
    }
    fn options(&self) -> GitHubTokenStoreOptions {
        GitHubTokenStoreOptions {
            namespace: "test".into(),
            file: self.file(),
            coordination_dir: self.dir.path().join("locks"),
            os_store: true,
        }
    }
    fn with_os(&self, os: bool) -> GitHubTokenStore {
        let os = os.then(|| Box::new(FakeOs(self.os.clone(), self.file())) as Box<dyn OsStore>);
        GitHubTokenStore::with_dependencies(
            self.options(),
            os,
            self.http.clone(),
            self.clock.clone(),
        )
        .unwrap()
    }
    fn store(&self) -> GitHubTokenStore {
        self.with_os(true)
    }
    fn file_json(&self) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(self.file()).unwrap()).unwrap()
    }
    fn exchanges(&self) -> usize {
        self.http.forms.lock().unwrap().len()
    }
    fn advance(&self, ms: u64) {
        self.clock.0.fetch_add(ms, Ordering::SeqCst);
    }
}

fn plain(text: &str) -> GitHubToken {
    GitHubToken::plain("github.com", Secret::new(text.into())).unwrap()
}

fn expiring() -> GitHubToken {
    GitHubToken {
        client_id: Some("Iv1.abc".into()),
        expires_at: Some(NOW + 8 * HOUR),
        refresh_token: Some(Secret::new("ghr_0".into())),
        refresh_token_expires_at: Some(NOW + 4000 * HOUR),
        ..plain("ghu_0")
    }
}

async fn text(store: &GitHubTokenStore) -> String {
    store.token(ID).await.unwrap_or_else(|e| panic!("{e:?}")).access_token.expose().to_owned()
}

async fn code(store: &GitHubTokenStore) -> ErrorCode {
    store.token(ID).await.err().expect("an error").error.code
}

#[tokio::test]
async fn renews_only_inside_the_margin_and_keeps_the_new_pair() {
    // spec: GH-1, GH-8
    let f = Fixture::new();
    f.store().save(ID, &expiring()).await.unwrap();
    f.advance(8 * HOUR - MARGIN_MS - 1);
    assert_eq!(text(&f.store()).await, "ghu_0");
    assert_eq!(f.exchanges(), 0);

    f.advance(1);
    assert_eq!(text(&f.store()).await, "ghu_1");
    let (url, form) = f.http.forms.lock().unwrap()[0].clone();
    assert_eq!(url, "https://github.com/login/oauth/access_token");
    let expected =
        [("client_id", "Iv1.abc"), ("grant_type", "refresh_token"), ("refresh_token", "ghr_0")];
    assert_eq!(form, expected.map(|(k, v)| (k.to_owned(), v.to_owned())).into());

    // A second instance sees the saved pair, and the next renewal uses it.
    assert_eq!(text(&f.store()).await, "ghu_1");
    assert_eq!(f.exchanges(), 1);
    f.advance(8 * HOUR);
    assert_eq!(text(&f.store()).await, "ghu_2");
}

#[tokio::test]
async fn concurrent_callers_share_one_renewal() {
    // spec: GH-1
    for os in [true, false] {
        let f = Fixture::new();
        f.with_os(os).save(ID, &expiring()).await.unwrap();
        f.advance(9 * HOUR);
        let (a, b, c) = (f.with_os(os), f.with_os(os), f.with_os(os));
        let results = tokio::join!(text(&a), text(&b), text(&c));
        assert_eq!(results, ("ghu_1".into(), "ghu_1".into(), "ghu_1".into()));
        assert_eq!(f.exchanges(), 1);
    }
}

#[tokio::test]
async fn a_failed_renewal_keeps_a_token_that_still_works() {
    // spec: GH-2
    let f = Fixture::new();
    let store = f.store();
    store.save(ID, &expiring()).await.unwrap();
    *f.http.reply.lock().unwrap() = Some(fail(ErrorCode::TimedOut));
    f.advance(8 * HOUR - 1000);
    assert_eq!(text(&store).await, "ghu_0");
    f.advance(1000);
    assert_eq!(code(&store).await, ErrorCode::TimedOut);

    // GitHub is back: the stored pair was not lost.
    *f.http.reply.lock().unwrap() = None;
    assert!(text(&store).await.starts_with("ghu_"));
}

#[tokio::test]
async fn tokens_that_cannot_be_renewed_ask_for_sign_in_without_calling_github() {
    // spec: GH-2
    let f = Fixture::new();
    let store = f.store();
    assert_eq!(code(&store).await, ErrorCode::LoginRequired);
    for token in [
        GitHubToken { refresh_token: None, ..expiring() },
        GitHubToken { client_id: None, ..expiring() },
        GitHubToken { refresh_token_expires_at: Some(NOW + HOUR), ..expiring() },
    ] {
        store.save(ID, &token).await.unwrap();
        assert_eq!(text(&store).await, "ghu_0");
        f.advance(9 * HOUR);
        assert_eq!(code(&store).await, ErrorCode::InteractionRequired);
        f.clock.0.store(NOW, Ordering::SeqCst);
    }
    assert_eq!(f.exchanges(), 0);
}

#[tokio::test]
async fn tokens_in_an_existing_file_work_unchanged() {
    // spec: GH-3, GH-4
    let f = Fixture::new();
    let before = format!(r#"{{"{ID}":"ghp_old","github:ghe.test:bob":"gho_bob"}}"#);
    std::fs::write(f.file(), &before).unwrap();
    let store = f.with_os(false);
    let token = store.token(ID).await.unwrap();
    assert_eq!((token.access_token.expose(), token.expires_at), ("ghp_old", None));
    assert_eq!(std::fs::read_to_string(f.file()).unwrap(), before);

    // A token with nothing to renew stays a bare string; other records are untouched.
    store.save(ID, &plain("ghp_new")).await.unwrap();
    assert_eq!(f.file_json(), serde_json::json!({ID: "ghp_new", "github:ghe.test:bob": "gho_bob"}));
    assert_eq!(f.os.lock().unwrap().calls, 0);
}

#[tokio::test]
async fn record_golden() {
    // spec: GH-3
    let f = Fixture::new();
    let store = f.with_os(false);
    let token = GitHubToken { host: "ghe.test".into(), ..expiring() };
    store.save(ID, &token).await.unwrap();
    assert_eq!(
        f.file_json()[ID],
        r#"{"v":1,"host":"ghe.test","client_id":"Iv1.abc","access_token":"ghu_0","expires_at":1800028800000,"refresh_token":"ghr_0","refresh_token_expires_at":1814400000000}"#
    );
    f.advance(9 * HOUR);
    assert_eq!(text(&store).await, "ghu_1");
    assert_eq!(f.http.forms.lock().unwrap()[0].0, "https://ghe.test/login/oauth/access_token");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(f.file()).unwrap().permissions().mode() & 0o777, 0o600);
    }

    for bad in [r#"{"v":2}"#, "{not json"] {
        std::fs::write(f.file(), serde_json::json!({ ID: bad }).to_string()).unwrap();
        assert_eq!(code(&store).await, ErrorCode::StorageFailed);
    }
}

#[tokio::test]
async fn a_working_os_store_leaves_nothing_in_a_file() {
    // spec: GH-4
    let f = Fixture::new();
    let store = f.store();
    store.save(ID, &expiring()).await.unwrap();
    f.advance(9 * HOUR);
    assert_eq!(text(&store).await, "ghu_1");
    assert!(!f.file().exists());
    let keys: Vec<_> = f.os.lock().unwrap().items.keys().cloned().collect();
    assert_eq!(keys, [crate::credential_key(&["github-user-token", "test", ID])]);
}

#[tokio::test]
async fn an_os_store_that_fails_or_loses_writes_falls_back_to_the_file() {
    // spec: GH-4, GH-5
    for (error, lossy) in [
        (Some(ErrorCode::StorageUnavailable), false),
        (Some(ErrorCode::StorageLocked), false),
        (None, true),
    ] {
        let f = Fixture::new();
        *f.os.lock().unwrap() = OsState { fail: error, lossy, ..OsState::default() };
        let store = f.store();
        store.save(ID, &expiring()).await.unwrap();
        f.advance(9 * HOUR);
        assert_eq!(text(&store).await, "ghu_1");
        assert_eq!(store.move_to_os_store().await.unwrap(), 0);
        assert_eq!(text(&store).await, "ghu_1");

        // Once it works, the record moves and the file no longer has it.
        *f.os.lock().unwrap() = OsState::default();
        assert_eq!(store.move_to_os_store().await.unwrap(), 1);
        assert_eq!(f.file_json(), serde_json::json!({}));
        assert_eq!(text(&store).await, "ghu_1");
    }
}

#[tokio::test]
async fn a_renewal_that_was_in_the_file_reaches_the_file_before_the_os_store() {
    // spec: GH-5
    let f = Fixture::new();
    f.with_os(false).save(ID, &expiring()).await.unwrap();
    f.advance(9 * HOUR);
    assert_eq!(text(&f.store()).await, "ghu_1");
    let seen = f.os.lock().unwrap().file_at_write.clone();
    assert!(seen[0].as_ref().unwrap().contains("ghr_1"), "a crash here must not lose ghr_1");
    assert_eq!(f.file_json(), serde_json::json!({}));
}

#[tokio::test]
async fn a_newer_file_record_wins_over_a_stale_os_record() {
    // spec: GH-4, GH-5
    let f = Fixture::new();
    let store = f.store();
    store.save(ID, &plain("ghp_old")).await.unwrap();
    f.os.lock().unwrap().fail = Some(ErrorCode::StorageLocked);
    store.save(ID, &plain("ghp_new")).await.unwrap();
    f.os.lock().unwrap().fail = None;
    assert_eq!(text(&store).await, "ghp_new");
}

#[tokio::test]
async fn existing_records_move_to_the_os_store_once() {
    // spec: GH-6
    let f = Fixture::new();
    std::fs::write(f.file(), format!(r#"{{"{ID}":"ghp_old","b":"gho_b"}}"#)).unwrap();
    let store = f.store();
    assert_eq!(f.with_os(false).move_to_os_store().await.unwrap(), 0);
    assert_eq!(store.move_to_os_store().await.unwrap(), 2);
    assert_eq!(store.move_to_os_store().await.unwrap(), 0);
    assert_eq!(text(&store).await, "ghp_old");
    assert!(!std::fs::read_to_string(f.file()).unwrap().contains("gh"));
}

#[tokio::test]
async fn delete_removes_both_copies() {
    // spec: GH-7
    let f = Fixture::new();
    let store = f.store();
    store.save(ID, &plain("ghp_os")).await.unwrap();
    f.with_os(false).save(ID, &plain("ghp_file")).await.unwrap();
    store.delete(ID).await.unwrap();
    assert_eq!(code(&store).await, ErrorCode::LoginRequired);
    store.delete(ID).await.unwrap();

    // In the file: an unreachable OS store does not stop it.
    f.os.lock().unwrap().fail = Some(ErrorCode::StorageLocked);
    store.save(ID, &plain("ghp_file")).await.unwrap();
    store.delete(ID).await.unwrap();
    assert_eq!(f.file_json(), serde_json::json!({}));
    // Not in the file: it may be in the locked store, so say so.
    assert_eq!(store.delete(ID).await.unwrap_err().code, ErrorCode::StorageLocked);
    f.os.lock().unwrap().fail = Some(ErrorCode::StorageUnavailable);
    store.delete(ID).await.unwrap();
}

#[tokio::test]
async fn a_damaged_file_is_reported_and_not_overwritten() {
    // spec: GH-4
    let f = Fixture::new();
    std::fs::write(f.file(), "{broken").unwrap();
    let store = f.store();
    assert_eq!(code(&store).await, ErrorCode::StorageFailed);
    assert!(store.save(ID, &plain("ghp_x")).await.is_err());
    assert_eq!(std::fs::read_to_string(f.file()).unwrap(), "{broken");
}

#[tokio::test]
async fn unusable_tokens_and_options_are_refused() {
    // spec: GH-3
    let f = Fixture::new();
    let store = f.store();
    for bad in ["", "a b", "{x"] {
        let error = store.save(ID, &plain(bad)).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidTokenResponse, "{bad:?}");
    }
    assert!(store.save("", &plain("ghp_x")).await.is_err());
    for options in [
        GitHubTokenStoreOptions { namespace: String::new(), ..f.options() },
        GitHubTokenStoreOptions { file: "relative.json".into(), ..f.options() },
        GitHubTokenStoreOptions { coordination_dir: "relative".into(), ..f.options() },
    ] {
        assert!(GitHubTokenStore::new(options).is_err());
    }
}

#[test]
fn renewal_response_vectors() {
    // spec: GH-9
    use ErrorCode::*;
    let invalid_grant = Some(OAuthRefreshRejection::InvalidGrant);
    for (status, body, code, rejection) in [
        (200, r#"{"error":"bad_refresh_token"}"#, InteractionRequired, invalid_grant),
        (400, r#"{"error":"bad_refresh_token"}"#, InteractionRequired, invalid_grant),
        (200, r#"{"error":"incorrect_client_credentials"}"#, InvalidConfiguration, None),
        (200, r#"{"error":"invalid_grant"}"#, InteractionRequired, invalid_grant),
        (200, r#"{"error":"new_thing","error_description":"private"}"#, InvalidTokenResponse, None),
        (503, "<html>", InvalidTokenResponse, None),
        (200, "{}", InvalidTokenResponse, None),
        (200, r#"{"access_token":"a","expires_in":0}"#, InvalidTokenResponse, None),
        (200, r#"{"access_token":"a","token_type":"mac"}"#, InvalidTokenResponse, None),
    ] {
        let error = parse_renewal(body, status).err().expect(body);
        assert_eq!((error.error.code, error.rejection), (code, rejection), "{body}");
        assert_eq!(error.status, Some(status));
        assert!(!format!("{error:?} {error}").contains("private"));
    }
    assert!(parse_renewal(r#"{"access_token":"a","token_type":"bearer"}"#, 200).is_ok());
}

/// Uses the real OS store. CI runs it on every platform.
#[tokio::test]
#[ignore = "Explicit isolated OS store fixture"]
async fn isolated_os_store_fixture_github_tokens() {
    // spec: GH-4
    let f = Fixture::new();
    let namespace = f.dir.path().to_string_lossy().into_owned();
    let store =
        GitHubTokenStore::new(GitHubTokenStoreOptions { namespace, ..f.options() }).unwrap();
    assert_eq!(code(&store).await, ErrorCode::LoginRequired);
    let far = Some(crate::SystemClock.now_ms() + HOUR);
    for token in [plain("ghp_fixture"), GitHubToken { expires_at: far, ..expiring() }] {
        store.save(ID, &token).await.unwrap();
        assert!(!f.file().exists(), "the OS store took it");
        assert_eq!(text(&store).await, token.access_token.expose());
    }
    store.delete(ID).await.unwrap();
    store.delete(ID).await.unwrap();
    assert_eq!(code(&store).await, ErrorCode::LoginRequired);
}
