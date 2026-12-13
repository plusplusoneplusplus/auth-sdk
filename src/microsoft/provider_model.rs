//! Model test for `MicrosoftTokenProvider` single flight (spec MS-1 to MS-4).
//!
//! Three providers share one trust domain (same options and dependencies). Random batches of
//! concurrent `get_token` calls, clock jumps, upstream failures and invalidations run against a
//! small reference model of each provider's cache and the shared last result.

use super::*;
use proptest::prelude::*;

const LIFETIME_S: u64 = 3600;
const MARGIN_S: u64 = 60;

struct ModelCli {
    clock: Arc<FakeClock>,
    issued: AtomicUsize,
    fail: std::sync::atomic::AtomicBool,
}
#[async_trait]
impl CliRunner for ModelCli {
    async fn run(&self, args: &[String]) -> Result<CliOutput> {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let value = if args[1] == "show" {
            serde_json::json!({"id":SUBSCRIPTION,"tenantId":TENANT,
                "user":{"name":"fixture-account","type":"user"}})
        } else {
            let id = self.issued.fetch_add(1, Ordering::SeqCst) + 1;
            // The exchange takes time, so every caller in a batch starts before it ends.
            tokio::time::sleep(Duration::from_millis(50)).await;
            if self.fail.load(Ordering::SeqCst) {
                return Ok(CliOutput { success: false, stdout: Secret::new(String::new()) });
            }
            serde_json::json!({"accessToken":format!("cli-{id}"),"tokenType":"Bearer",
                "tenant":TENANT,"subscription":SUBSCRIPTION,
                "expires_on":self.clock.now_ms() / 1000 + LIFETIME_S})
        };
        Ok(CliOutput { success: true, stdout: Secret::new(value.to_string()) })
    }
}

#[derive(Clone, Debug)]
enum Op {
    Batch(Vec<(usize, bool)>),
    Advance(u64),
    Fail(bool),
    Invalidate(usize),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => prop::collection::vec((0..3usize, any::<bool>()), 1..=4).prop_map(Op::Batch),
        2 => (0..2 * LIFETIME_S).prop_map(Op::Advance),
        1 => any::<bool>().prop_map(Op::Fail),
        1 => (0..3usize).prop_map(Op::Invalidate),
    ]
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Issued {
    id: usize,
    expires_at: u64,
}

#[derive(Default)]
struct Model {
    cache: [Option<Issued>; 3],
    /// The newest token in the shared state that callers not forcing a refresh may use.
    shared: Option<Issued>,
}

fn valid(token: Option<Issued>, now: u64) -> bool {
    token.is_some_and(|t| auth_core::token_valid(t.expires_at, now, MARGIN_S * 1000))
}

fn run_case(ops: Vec<Op>) -> std::result::Result<(), TestCaseError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async move {
        let fixture = Fixture::new();
        let cli = Arc::new(ModelCli {
            clock: fixture.clock.clone(),
            issued: AtomicUsize::new(0),
            fail: false.into(),
        });
        let deps = Arc::new(Dependencies {
            clock: fixture.clock.clone(),
            store: fixture.store.clone(),
            http: fixture.http.clone(),
            cli: cli.clone(),
        });
        let mut options = fixture.options(Refresh::Auto, false);
        options.expiry_margin_seconds = MARGIN_S;
        options.timeout = Duration::from_secs(30);
        let providers: Vec<_> = (0..3)
            .map(|_| {
                Arc::new(
                    MicrosoftTokenProvider::with_dependencies(options.clone(), deps.clone())
                        .unwrap(),
                )
            })
            .collect();
        let mut model = Model::default();
        for op in ops {
            let now = fixture.clock.now_ms();
            match op {
                Op::Advance(seconds) => {
                    fixture.clock.0.fetch_add(seconds * 1000, Ordering::SeqCst);
                }
                Op::Fail(fail) => cli.fail.store(fail, Ordering::SeqCst),
                Op::Invalidate(p) => {
                    providers[p].invalidate().await.unwrap();
                    model.cache[p] = None;
                    model.shared = None;
                }
                Op::Batch(calls) => {
                    let shared_valid = valid(model.shared, now);
                    let needs: Vec<bool> = calls
                        .iter()
                        .map(|&(p, force)| force || !(valid(model.cache[p], now) || shared_valid))
                        .collect();
                    let before = cli.issued.load(Ordering::SeqCst);
                    let mut tasks = tokio::task::JoinSet::new();
                    for (index, &(p, force)) in calls.iter().enumerate() {
                        let provider = providers[p].clone();
                        tasks.spawn(async move {
                            let result = provider.get_token(force, &CancellationToken::new()).await;
                            (index, result)
                        });
                    }
                    let mut results = vec![None; calls.len()];
                    while let Some(done) = tasks.join_next().await {
                        let (index, result) = done.unwrap();
                        results[index] = Some(result.map(|t| Issued {
                            id: t.access_token.expose()[4..].parse().unwrap(),
                            expires_at: t.expires_at,
                        }));
                    }
                    let acquired = cli.issued.load(Ordering::SeqCst) - before;
                    let failed = cli.fail.load(Ordering::SeqCst);
                    // MS-1: one upstream acquisition per batch at most; none when no call needs one.
                    prop_assert!(acquired <= 1, "{acquired} acquisitions in one batch");
                    prop_assert_eq!(acquired, usize::from(needs.contains(&true)));
                    for (index, &(p, _)) in calls.iter().enumerate() {
                        let result = results[index].clone().unwrap();
                        let alone =
                            !calls.iter().zip(&needs).any(|(&(q, _), &need)| q == p && need);
                        match result {
                            Ok(token) => {
                                // MS-2: every token handed out is valid now.
                                prop_assert!(valid(Some(token), now), "stale {token:?}");
                                if needs[index] {
                                    // MS-3: a forced or cold call gets this batch's token.
                                    prop_assert!(!failed);
                                    prop_assert_eq!(token.id, before + 1);
                                } else if alone && valid(model.cache[p], now) {
                                    prop_assert_eq!(Some(token), model.cache[p]);
                                }
                            }
                            Err(error) => {
                                // MS-4: a failed acquisition fails every caller that needed it.
                                prop_assert!(needs[index] && failed, "unexpected {error:?}");
                                prop_assert_eq!(error.code, ErrorCode::LoginRequired);
                            }
                        }
                    }
                    if acquired == 1 && !failed {
                        model.shared = Some(Issued {
                            id: before + 1,
                            expires_at: (now / 1000 + LIFETIME_S) * 1000,
                        });
                    }
                    for (index, &(p, _)) in calls.iter().enumerate() {
                        if let Some(Ok(token)) = results[index] {
                            model.cache[p] = Some(token);
                        }
                    }
                }
            }
        }
        Ok(())
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]
    /// spec: MS-1, MS-2, MS-3, MS-4
    #[test]
    fn provider_matches_single_flight_model(ops in prop::collection::vec(op(), 1..24)) {
        run_case(ops)?;
    }
}
