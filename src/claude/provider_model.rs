//! Model-based test for `spec/claude-refresh.md`.
//!
//! A fake Claude token server rotates refresh tokens exactly like the real one: each refresh
//! token works once. Random sequences of SDK acquisitions (alone and in concurrent pairs,
//! plain and forced), clock jumps, Claude CLI refreshes and sibling edits (between calls and
//! in the middle of an SDK exchange) and caller cancellations run against the real
//! `acquire_with_store`. After every step the invariants below must hold. A failing case is
//! shrunk by proptest to a minimal sequence.
//!
//! - INV-1 (CL-6, CL-7): the stored refresh token is one the server still accepts, so no
//!   rotation the SDK received is ever lost.
//! - INV-2 (CL-3): the SDK never presents a refresh token it already exchanged itself.
//! - INV-3 (CL-2): a token the SDK returns is the stored token and, when its expiry is known,
//!   is not within the margin.
//! - INV-4 (CL-6): sibling keys always hold the latest value any writer gave them.
//! - INV-5 (CL-2, CL-3): a fresh token is never refreshed without force, and concurrent
//!   callers that need a refresh share one exchange.

use super::*;
use crate::oauth::HttpResponse;
use async_trait::async_trait;
use proptest::prelude::*;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};

const MARGIN: u64 = super::super::EXPIRY_MARGIN_MS;
const LIFETIME_S: u64 = 3600;
const START: u64 = 1_900_000_000_000;

struct FakeClock(AtomicU64);
impl crate::Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Who {
    Sdk,
    Cli,
}

#[derive(Clone, Copy, Debug)]
enum Hook {
    CliRefreshBefore,
    CliRefreshAfter,
    SiblingEditAfter,
    CancelAfter,
}

#[derive(Default)]
struct Server {
    next: u64,
    valid: HashSet<String>,
    used_by_sdk: HashSet<String>,
    sdk_reuse: u64,
    sdk_exchanges: u64,
}

impl Server {
    fn exchange(&mut self, refresh: &str, who: Who) -> Option<(String, String)> {
        if who == Who::Sdk {
            self.sdk_exchanges += 1;
            if !self.used_by_sdk.insert(refresh.to_owned()) {
                self.sdk_reuse += 1;
            }
        }
        if !self.valid.remove(refresh) {
            return None;
        }
        self.next += 1;
        let refresh = format!("r{}", self.next);
        self.valid.insert(refresh.clone());
        Some((format!("a{}", self.next), refresh))
    }
}

struct World {
    _dir: tempfile::TempDir,
    sources: ClaudeCredentialSources,
    locks: PathBuf,
    path: PathBuf,
    clock: FakeClock,
    server: Mutex<Server>,
    sibling: Mutex<u64>,
    hook: Mutex<Option<(Hook, CancellationToken)>>,
}

impl World {
    fn new(expires_in_ms: Option<u64>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        std::fs::create_dir(&locks).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&locks, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.path().join(super::super::CREDENTIALS_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let sources = ClaudeCredentialSources {
            home_dir: dir.path().to_owned(),
            credentials_file_override: None,
            skip_keychain: true,
        };
        let mut server = Server::default();
        server.valid.insert("r0".into());
        let world = Self {
            _dir: dir,
            sources,
            locks,
            path,
            clock: FakeClock(AtomicU64::new(START)),
            server: Mutex::new(server),
            sibling: Mutex::new(0),
            hook: Mutex::new(None),
        };
        world.write_file(|oauth| {
            oauth["accessToken"] = "a0".into();
            oauth["refreshToken"] = "r0".into();
            oauth["expiresAt"] = match expires_in_ms {
                Some(ms) => (START + ms).into(),
                None => serde_json::Value::Null,
            };
        });
        world
    }

    fn file(&self) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(&self.path).unwrap()).unwrap()
    }

    /// An outside writer (the Claude CLI): plain read-modify-write, no SDK lock.
    fn write_file(&self, change: impl FnOnce(&mut serde_json::Value)) {
        let mut value = std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_else(|| serde_json::json!({"claudeAiOauth":{}}));
        value["mcpOAuth"] = serde_json::json!({ "edit": *self.sibling.lock().unwrap() });
        change(&mut value["claudeAiOauth"]);
        std::fs::write(&self.path, value.to_string()).unwrap();
    }

    fn cli_refresh(&self) {
        let refresh = self.file()["claudeAiOauth"]["refreshToken"].as_str().unwrap().to_owned();
        let issued = self.server.lock().unwrap().exchange(&refresh, Who::Cli);
        if let Some((access, refresh)) = issued {
            let expires = self.clock.0.load(Ordering::SeqCst) + LIFETIME_S * 1000;
            self.write_file(|oauth| {
                oauth["accessToken"] = access.into();
                oauth["refreshToken"] = refresh.into();
                oauth["expiresAt"] = expires.into();
            });
        }
    }

    fn sibling_edit(&self) {
        *self.sibling.lock().unwrap() += 1;
        self.write_file(|_| {});
    }

    fn run_hook(&self, after: bool) {
        let hook = self.hook.lock().unwrap().clone();
        let Some((hook, cancel)) = hook else { return };
        let fires = matches!(hook, Hook::CliRefreshBefore) != after;
        if !fires {
            return;
        }
        *self.hook.lock().unwrap() = None;
        match hook {
            Hook::CliRefreshBefore | Hook::CliRefreshAfter => self.cli_refresh(),
            Hook::SiblingEditAfter => self.sibling_edit(),
            Hook::CancelAfter => cancel.cancel(),
        }
    }

    async fn acquire(
        &self,
        force: bool,
        cancel: &CancellationToken,
    ) -> Result<ClaudeToken, OAuthRefreshError> {
        let options = ClaudeTokenOptions {
            sources: &self.sources,
            coordination_dir: &self.locks,
            force_refresh: force,
            refresh: ClaudeRefreshOptions::default(),
        };
        acquire_with_store(
            self,
            &options,
            &NoKeychain,
            None,
            &self.clock,
            cancel,
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        )
        .await
    }
}

struct NoKeychain;
impl crate::CredentialStore for NoKeychain {
    fn read(&self, _: &str) -> crate::Result<Option<Secret>> {
        panic!("the model uses the credentials file only")
    }
    fn write(&self, _: &str, _: &Secret) -> crate::Result<()> {
        panic!("the model uses the credentials file only")
    }
    fn delete(&self, _: &str) -> crate::Result<()> {
        panic!("the model uses the credentials file only")
    }
}

#[async_trait]
impl HttpTransport for World {
    async fn request(
        &self,
        _: &str,
        _: Option<&[(String, String)]>,
    ) -> crate::Result<HttpResponse> {
        panic!("Claude refresh must use JSON")
    }
    async fn request_json(&self, _: &str, body: &str) -> crate::Result<HttpResponse> {
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        let refresh = body["refresh_token"].as_str().unwrap().to_owned();
        self.run_hook(false);
        let issued = self.server.lock().unwrap().exchange(&refresh, Who::Sdk);
        self.run_hook(true);
        // Give a concurrent caller and a cancellation the chance to run mid-exchange.
        tokio::task::yield_now().await;
        let body = match issued {
            Some((access, refresh)) => serde_json::json!({
                "access_token": access, "refresh_token": refresh, "expires_in": LIFETIME_S,
            }),
            None => serde_json::json!({"error": "invalid_grant"}),
        };
        Ok(HttpResponse {
            status: if body.get("error").is_some() { 400 } else { 200 },
            body: Secret::new(body.to_string()),
        })
    }
}

#[derive(Clone, Debug)]
enum Op {
    Advance(u64),
    Acquire { force: bool },
    Pair { force_a: bool, force_b: bool },
    CliRefresh,
    SiblingEdit,
    AcquireWith { hook: Hook, force: bool },
}

fn op() -> impl Strategy<Value = Op> {
    let hook = prop_oneof![
        Just(Hook::CliRefreshBefore),
        Just(Hook::CliRefreshAfter),
        Just(Hook::SiblingEditAfter),
        Just(Hook::CancelAfter),
    ];
    prop_oneof![
        3 => prop_oneof![Just(0u64), Just(MARGIN - 1), Just(MARGIN), 0u64..(2 * LIFETIME_S * 1000)]
            .prop_map(Op::Advance),
        3 => any::<bool>().prop_map(|force| Op::Acquire { force }),
        2 => (any::<bool>(), any::<bool>()).prop_map(|(force_a, force_b)| Op::Pair { force_a, force_b }),
        1 => Just(Op::CliRefresh),
        1 => Just(Op::SiblingEdit),
        2 => (hook, any::<bool>()).prop_map(|(hook, force)| Op::AcquireWith { hook, force }),
    ]
}

fn stored(world: &World) -> (String, String, Option<u64>) {
    let oauth = world.file()["claudeAiOauth"].clone();
    (
        oauth["accessToken"].as_str().unwrap().to_owned(),
        oauth["refreshToken"].as_str().unwrap().to_owned(),
        oauth["expiresAt"].as_u64(),
    )
}

fn needs_refresh_now(world: &World) -> bool {
    stored(world)
        .2
        .is_some_and(|expiry| is_expired_at(expiry, world.clock.0.load(Ordering::SeqCst)))
}

fn check_returned(world: &World, token: &ClaudeToken) -> std::result::Result<(), TestCaseError> {
    let (access, refresh, expires) = stored(world);
    prop_assert_eq!(token.access_token.expose(), access, "INV-3: returned token is stored");
    prop_assert_eq!(token.refresh_token.as_ref().map(|r| r.expose().to_owned()), Some(refresh));
    prop_assert_eq!(token.expires_at, expires);
    if let Some(expiry) = token.expires_at {
        prop_assert!(
            !is_expired_at(expiry, world.clock.0.load(Ordering::SeqCst)),
            "INV-3: returned token inside the margin"
        );
    }
    Ok(())
}

fn check_invariants(world: &World) -> std::result::Result<(), TestCaseError> {
    let (_, refresh, _) = stored(world);
    let server = world.server.lock().unwrap();
    prop_assert!(
        server.valid.contains(&refresh),
        "INV-1: stored refresh token {} is dead",
        refresh
    );
    prop_assert_eq!(server.sdk_reuse, 0, "INV-2: SDK reused a refresh token it had exchanged");
    prop_assert_eq!(
        world.file()["mcpOAuth"]["edit"].as_u64(),
        Some(*world.sibling.lock().unwrap()),
        "INV-4: sibling edit lost"
    );
    Ok(())
}

async fn step(world: &World, op: &Op) -> std::result::Result<(), TestCaseError> {
    let exchanges = || world.server.lock().unwrap().sdk_exchanges;
    match *op {
        Op::Advance(ms) => {
            world.clock.0.fetch_add(ms, Ordering::SeqCst);
        }
        Op::CliRefresh => world.cli_refresh(),
        Op::SiblingEdit => world.sibling_edit(),
        Op::Acquire { force } => {
            let before = exchanges();
            let needed = force || needs_refresh_now(world);
            let token = world.acquire(force, &CancellationToken::new()).await;
            let token = token.map_err(|e| TestCaseError::fail(format!("acquire: {e}")))?;
            check_returned(world, &token)?;
            prop_assert_eq!(exchanges() - before, u64::from(needed), "INV-5");
        }
        Op::Pair { force_a, force_b } => {
            let before = exchanges();
            let earlier = stored(world).0;
            let needed = force_a || force_b || needs_refresh_now(world);
            let cancel = CancellationToken::new();
            let (a, b) =
                tokio::join!(world.acquire(force_a, &cancel), world.acquire(force_b, &cancel));
            for (force, token) in [(force_a, a), (force_b, b)] {
                let token = token.map_err(|e| TestCaseError::fail(format!("pair: {e}")))?;
                // A caller may finish before its partner rotates the token; then it holds
                // the token that was stored when it read it.
                if force || token.access_token.expose() != earlier {
                    check_returned(world, &token)?;
                }
            }
            prop_assert_eq!(exchanges() - before, u64::from(needed), "INV-5: one shared exchange");
        }
        Op::AcquireWith { hook, force } => {
            let cancel = CancellationToken::new();
            *world.hook.lock().unwrap() = Some((hook, cancel.clone()));
            let result = world.acquire(force, &cancel).await;
            let fired = world.hook.lock().unwrap().take().is_none();
            match (hook, result) {
                (_, Ok(token)) => check_returned(world, &token)?,
                (Hook::CliRefreshBefore, Err(e)) if fired => {
                    // The CLI used the refresh token first: the server rejects ours.
                    prop_assert_eq!(e.error.code, ErrorCode::InteractionRequired);
                }
                (Hook::CliRefreshAfter, Err(e)) if fired => {
                    // CL-5: the CLI's replacement wins; nothing of ours is written.
                    prop_assert_eq!(e.error.code, ErrorCode::AccountMismatch);
                }
                (Hook::CancelAfter, Err(e)) if fired => {
                    // CL-7: the rotation is saved but not returned.
                    prop_assert_eq!(e.error.code, ErrorCode::Cancelled);
                }
                (_, Err(e)) => return Err(TestCaseError::fail(format!("{hook:?}: {e}"))),
            }
        }
    }
    check_invariants(world)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn claude_acquisition_model(
        expires_in in prop_oneof![
            Just(None),
            Just(Some(0)),
            Just(Some(MARGIN)),
            Just(Some(MARGIN + 1)),
            (0u64..(2 * LIFETIME_S * 1000)).prop_map(Some),
        ],
        ops in proptest::collection::vec(op(), 1..24),
    ) {
        // spec: CL-2, CL-3, CL-5, CL-6, CL-7
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let world = World::new(expires_in);
            check_invariants(&world)?;
            for op in &ops {
                step(&world, op).await?;
            }
            Ok::<(), TestCaseError>(())
        })?;
    }
}
