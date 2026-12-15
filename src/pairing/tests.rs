use super::tunnel::*;
use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

struct Env {
    dir: tempfile::TempDir,
    now: Arc<AtomicU64>,
}

impl Env {
    fn new() -> Self {
        Self { dir: tempfile::tempdir().unwrap(), now: Arc::new(AtomicU64::new(1_765_000_000_000)) }
    }
    fn data_dir(&self) -> PathBuf {
        self.dir.path().join("data")
    }
    fn keys(&self) -> PathBuf {
        self.dir.path().join("ssh").join("authorized_keys")
    }
    fn host_keys(&self) -> PathBuf {
        self.dir.path().join("etc")
    }
    fn pairings(&self) -> Pairings {
        let now = self.now.clone();
        Pairings::new(PairingConfig {
            data_dir: self.data_dir(),
            authorized_keys: self.keys(),
            host_key_dir: self.host_keys(),
            window_ms: DEFAULT_WINDOW_MS,
            clock: Arc::new(move || now.load(Ordering::SeqCst)),
        })
    }
    fn key_lines(&self) -> Vec<String> {
        fs::read_to_string(self.keys()).unwrap_or_default().lines().map(str::to_owned).collect()
    }
    fn advance(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }
}

fn phone_key() -> String {
    let key = generate_bootstrap_key();
    format!("{} phone@test", key.public_key)
}

#[test]
// spec: PA-1, PA-2, PA-3, PA-6
fn ssh_pairing_swaps_the_one_time_key_for_the_phone_key() {
    let env = Env::new();
    fs::create_dir_all(env.host_keys()).unwrap();
    fs::write(
        env.host_keys().join("ssh_host_ed25519_key.pub"),
        format!("{} root@box\n", generate_bootstrap_key().public_key),
    )
    .unwrap();
    let pairings = env.pairings();
    let opened = pairings.open(PairingMode::Ssh, 4000).unwrap();
    let ssh = opened.ssh.as_ref().unwrap();
    assert_eq!(ssh.host_key_fingerprints.len(), 1);
    assert!(ssh.host_key_fingerprints[0].starts_with("SHA256:"));
    assert_eq!(
        base64::engine::general_purpose::STANDARD.decode(&ssh.bootstrap_key).unwrap().len(),
        32
    );
    let lines = env.key_lines();
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0].starts_with("restrict,port-forwarding,permitopen=\"127.0.0.1:4000\" ssh-ed25519 ")
    );
    assert!(lines[0].ends_with(&format!(" coc-pairing-{}", opened.id)));

    let key = phone_key();
    let claimed = pairings.claim(&opened.secret, "  My phone ", Some(&key), 4000).unwrap();
    assert_eq!(claimed.device.name, "My phone");
    assert_eq!(claimed.device.mode, PairingMode::Ssh);
    let bare: Vec<&str> = key.split(' ').take(2).collect();
    assert_eq!(
        env.key_lines(),
        vec![format!(
            "restrict,port-forwarding,permitopen=\"127.0.0.1:4000\" {} coc-device-{}",
            bare.join(" "),
            claimed.device.id
        )]
    );
    assert!(!pairings.has_open_windows());
    // One use only.
    assert_eq!(
        pairings.claim(&opened.secret, "again", Some(&key), 4000).unwrap_err().kind,
        PairingErrorKind::PermissionDenied
    );

    pairings.remove(&claimed.device.id).unwrap();
    assert!(env.key_lines().is_empty());
    assert!(pairings.list().is_empty());
    assert_eq!(pairings.remove(&claimed.device.id).unwrap_err().kind, PairingErrorKind::NotFound);
}

#[test]
// spec: PA-1, PA-2, PA-3
fn bad_phone_key_and_expired_window_are_refused() {
    let env = Env::new();
    let pairings = env.pairings();
    let opened = pairings.open(PairingMode::Ssh, 4000).unwrap();
    assert_eq!(
        pairings.claim(&opened.secret, "p", Some("ssh-rsa AAAA"), 4000).unwrap_err().kind,
        PairingErrorKind::InvalidArgument
    );
    assert_eq!(
        pairings.claim(&opened.secret, "p", None, 4000).unwrap_err().kind,
        PairingErrorKind::InvalidArgument
    );
    env.advance(DEFAULT_WINDOW_MS);
    let key = phone_key();
    assert_eq!(
        pairings.claim(&opened.secret, "p", Some(&key), 4000).unwrap_err().kind,
        PairingErrorKind::PermissionDenied
    );
    assert!(env.key_lines().is_empty(), "expired window's key is removed");
}

#[test]
// spec: PA-2
fn sweep_and_close_remove_one_time_keys() {
    let env = Env::new();
    let pairings = env.pairings();
    let a = pairings.open(PairingMode::Ssh, 4000).unwrap();
    pairings.open(PairingMode::Ssh, 4000).unwrap();
    assert_eq!(env.key_lines().len(), 2);
    pairings.close(&a.id);
    assert_eq!(env.key_lines().len(), 1);
    env.advance(DEFAULT_WINDOW_MS + 1);
    pairings.sweep();
    assert!(env.key_lines().is_empty());
    assert!(!pairings.has_open_windows());
}

#[test]
// spec: PA-2
fn restart_drops_leftover_one_time_keys_but_keeps_others() {
    let env = Env::new();
    let pairings = env.pairings();
    pairings.open(PairingMode::Ssh, 4000).unwrap();
    let mut lines = env.key_lines();
    lines.insert(0, "ssh-ed25519 AAAAuser me@laptop".to_owned());
    fs::write(env.keys(), format!("{}\n", lines.join("\n"))).unwrap();
    drop(pairings);
    let _restarted = env.pairings();
    assert_eq!(env.key_lines(), vec!["ssh-ed25519 AAAAuser me@laptop".to_owned()]);
}

#[test]
// spec: PA-1, PA-5, PA-6
fn tunnel_and_tailscale_devices_authenticate_by_secret_and_mode() {
    let env = Env::new();
    let pairings = env.pairings();
    let opened = pairings.open(PairingMode::Tunnel, 4000).unwrap();
    assert!(opened.ssh.is_none());
    assert_eq!(pairings.peek(&opened.secret).unwrap(), PairingMode::Tunnel);
    let claimed = pairings.claim(&opened.secret, "", None, 4000).unwrap();
    assert_eq!(claimed.device.name, "Phone");
    assert!(env.key_lines().is_empty());

    env.advance(5_000);
    let seen = pairings
        .authenticate(&claimed.device.id, &claimed.device_secret, PairingMode::Tunnel)
        .unwrap();
    assert_ne!(seen.last_seen_at, claimed.device.last_seen_at);
    assert_eq!(pairings.list()[0].last_seen_at, seen.last_seen_at);
    assert!(pairings.authenticate(&claimed.device.id, "wrong", PairingMode::Tunnel).is_err());
    assert!(pairings
        .authenticate(&claimed.device.id, &claimed.device_secret, PairingMode::Tailscale)
        .is_err());

    let ts = pairings.open(PairingMode::Tailscale, 4000).unwrap();
    let phone = pairings.claim(&ts.secret, "tail", None, 4000).unwrap();
    assert!(has_devices(&env.data_dir(), PairingMode::Tailscale));
    let check = DeviceCheck::new(&env.data_dir(), PairingMode::Tailscale);
    assert!(check.check(Some(&format!("{} {}", phone.device.id, phone.device_secret))));
    assert!(
        !check.check(Some(&format!("{} {}", claimed.device.id, claimed.device_secret))),
        "a tunnel device is not a tailscale device"
    );
    assert!(!check.check(Some(&phone.device.id)));
    assert!(!check.check(None));
    pairings.remove(&phone.device.id).unwrap();
    // Removal shows up even within the same mtime tick on coarse file systems: bump it.
    std::thread::sleep(std::time::Duration::from_millis(20));
    pairings.remove(&claimed.device.id).unwrap();
    assert!(!check.check(Some(&format!("{} {}", phone.device.id, phone.device_secret))));
    assert!(!has_devices(&env.data_dir(), PairingMode::Tailscale));
}

#[test]
// spec: PA-4
fn devices_file_keeps_the_existing_format() {
    let env = Env::new();
    fs::create_dir_all(env.data_dir()).unwrap();
    // Written by the TypeScript implementation.
    let secret_hash = sha256_hex("s3cret");
    fs::write(
        env.data_dir().join("devices.json"),
        format!(r#"{{"devices":[{{"id":"dev-0011aabbccdd","name":"iPhone","mode":"tunnel","pairedAt":"2026-12-15T10:00:00.000Z","lastSeenAt":"2026-12-15T10:00:00.000Z","secretHash":"{secret_hash}"}}]}}"#),
    )
    .unwrap();
    let pairings = env.pairings();
    assert_eq!(pairings.list()[0].name, "iPhone");
    pairings.authenticate("dev-0011aabbccdd", "s3cret", PairingMode::Tunnel).unwrap();
    let raw: serde_json::Value =
        serde_json::from_slice(&fs::read(env.data_dir().join("devices.json")).unwrap()).unwrap();
    let device = &raw["devices"][0];
    assert_eq!(device["mode"], "tunnel");
    assert_eq!(device["pairedAt"], "2026-12-15T10:00:00.000Z");
    assert_eq!(device["secretHash"], secret_hash.as_str());
    assert!(device["lastSeenAt"].as_str().unwrap().ends_with('Z'));
}

#[test]
// spec: PA-4
fn iso_matches_javascript() {
    assert_eq!(iso(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(iso(1_765_000_000_123), "2025-12-06T05:46:40.123Z");
    assert_eq!(iso(951_782_400_000), "2000-02-29T00:00:00.000Z");
}

#[test]
// spec: PA-3
fn phone_key_keeps_type_and_key_and_checks_the_embedded_type() {
    let key = phone_key();
    let bare: Vec<&str> = key.split(' ').take(2).collect();
    assert_eq!(parse_phone_key(&key).unwrap(), bare.join(" "));
    let mismatched = format!("ecdsa-sha2-nistp256 {}", bare[1]);
    assert_eq!(parse_phone_key(&mismatched).unwrap_err().message, "public_key is malformed");
}

// ---- Dev Tunnel discovery ----

const PORT_LIST: &str = "Port Number  Protocol  URI\n4000  http  https://k0n84s8w-4000.usw2.devtunnels.ms/\n4000  http  https://k0n84s8w-4000-inspect.usw2.devtunnels.ms/\n";

fn jwt() -> String {
    // exp = 2026-12-14T00:00:00Z
    let payload = URL_SAFE_NO_PAD.encode(br#"{"exp":1765670400}"#);
    format!("eyJhbGciOiJFUzI1NiJ9.{payload}.c2lnbmF0dXJlc2lnbmF0dXJl")
}

struct Cli {
    calls: Mutex<Vec<Vec<String>>>,
}

impl Cli {
    fn run(&self, _cli: &Path, args: &[&str]) -> (bool, String) {
        self.calls.lock().unwrap().push(args.iter().map(|s| s.to_string()).collect());
        match args {
            ["port", "list", id] => {
                (true, if *id == "box-coc" { PORT_LIST.to_owned() } else { "no ports".to_owned() })
            }
            ["token", id, ..] => (true, format!("Token tunnel ID: {id}\nToken: {}\n", jwt())),
            _ => (false, "unexpected".to_owned()),
        }
    }
    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

fn with_deps<T>(
    data_dir: &Path,
    env: &[(&str, &str)],
    processes: Vec<Vec<&str>>,
    f: impl FnOnce(&TunnelDeps<'_>, &Cli) -> T,
) -> T {
    let cli = Arc::new(Cli { calls: Mutex::new(Vec::new()) });
    let c = cli.clone();
    let run = move |p: &Path, a: &[&str]| c.run(p, a);
    let procs: Vec<Vec<String>> =
        processes.into_iter().map(|p| p.into_iter().map(str::to_owned).collect()).collect();
    let list = move || procs.clone();
    let deps = TunnelDeps {
        data_dir,
        port: 4000,
        cli: Some(PathBuf::from("/bin/devtunnel")),
        env: env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        run: &run,
        list_processes: &list,
        now_ms: 0,
    };
    f(&deps, &cli)
}

#[test]
// spec: PA-7
fn prefers_the_desktop_app_tunnel() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("desktop-devtunnel.json"),
        r#"{"tunnelId":"mac-coc","enabled":true,"version":1,"publicUrl":"https://abc-4000.usw2.devtunnels.ms"}"#,
    )
    .unwrap();
    with_deps(dir.path(), &[("COC_DEVTUNNEL_ID", "other")], vec![], |deps, cli| {
        assert_eq!(
            find_hosted_tunnel(deps),
            Some(HostedTunnel {
                tunnel_id: "mac-coc".into(),
                url: "https://abc-4000.usw2.devtunnels.ms".into(),
                source: TunnelSource::Desktop
            })
        );
        assert!(cli.calls().is_empty());
    });
}

#[test]
// spec: PA-7
fn uses_env_id_and_url_or_looks_the_url_up() {
    let dir = tempfile::tempdir().unwrap();
    let url = "https://k0n84s8w-4000.usw2.devtunnels.ms";
    with_deps(
        dir.path(),
        &[("COC_DEVTUNNEL_ID", "box-coc"), ("COC_DEVTUNNEL_URL", url)],
        vec![],
        |deps, cli| {
            assert_eq!(find_hosted_tunnel(deps).unwrap().url, url);
            assert!(cli.calls().is_empty());
        },
    );
    with_deps(dir.path(), &[("COC_DEVTUNNEL_ID", "box-coc")], vec![], |deps, cli| {
        let found = find_hosted_tunnel(deps).unwrap();
        assert_eq!((found.url.as_str(), found.source), (url, TunnelSource::Env));
        assert_eq!(cli.calls(), vec![vec!["port", "list", "box-coc"]]);
    });
}

#[test]
// spec: PA-7
fn finds_a_devtunnel_host_process_for_this_port() {
    let dir = tempfile::tempdir().unwrap();
    let processes = vec![
        vec!["/usr/bin/node", "coc", "serve"],
        vec!["/home/me/.coc/bin/devtunnel", "host", "old-coc"],
        vec!["devtunnel", "host", "--verbosity", "info", "box-coc"],
    ];
    with_deps(dir.path(), &[], processes, |deps, cli| {
        let found = find_hosted_tunnel(deps).unwrap();
        assert_eq!((found.tunnel_id.as_str(), found.source), ("box-coc", TunnelSource::Process));
        assert_eq!(
            cli.calls(),
            vec![vec!["port", "list", "old-coc"], vec!["port", "list", "box-coc"]]
        );
    });
    with_deps(dir.path(), &[], vec![vec!["devtunnel", "host", "-p", "4000"]], |deps, _| {
        assert_eq!(find_hosted_tunnel(deps), None);
    });
}

#[test]
// spec: PA-7
fn reads_the_tunnel_id_only_from_devtunnel_host() {
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        hosted_tunnel_id_from_args(&args(&["devtunnel", "host", "box-coc"])).as_deref(),
        Some("box-coc")
    );
    assert_eq!(
        hosted_tunnel_id_from_args(&args(&[
            "C:\\Tools\\devtunnel.exe",
            "host",
            "-d",
            "my box",
            "win-coc"
        ]))
        .as_deref(),
        Some("win-coc")
    );
    assert_eq!(hosted_tunnel_id_from_args(&args(&["devtunnel", "host", "-p", "4000"])), None);
    assert_eq!(hosted_tunnel_id_from_args(&args(&["devtunnel", "show", "box-coc"])), None);
    assert_eq!(hosted_tunnel_id_from_args(&args(&["vim", "devtunnel"])), None);
}

#[test]
// spec: PA-7
fn picks_the_canonical_url_for_the_port() {
    assert_eq!(
        tunnel_url_for_port(PORT_LIST, 4000).as_deref(),
        Some("https://k0n84s8w-4000.usw2.devtunnels.ms")
    );
    assert_eq!(
        tunnel_url_for_port("https://k0n84s8w.usw2.devtunnels.ms:4000/", 4000).as_deref(),
        Some("https://k0n84s8w-4000.usw2.devtunnels.ms")
    );
    assert_eq!(tunnel_url_for_port(PORT_LIST, 5000), None);
}

#[test]
// spec: PA-8
fn mints_a_connect_token_and_explains_a_missing_tunnel() {
    let dir = tempfile::tempdir().unwrap();
    with_deps(dir.path(), &[("COC_DEVTUNNEL_ID", "box-coc")], vec![], |deps, cli| {
        let access = mint_tunnel_access(deps).unwrap();
        assert_eq!(access.url, "https://k0n84s8w-4000.usw2.devtunnels.ms");
        assert_eq!(access.token, jwt());
        assert_eq!(access.expires_at_ms, 1_765_670_400_000);
        assert!(cli.calls().contains(&vec![
            "token".to_owned(),
            "box-coc".into(),
            "--scopes".into(),
            "connect".into()
        ]));
    });
    with_deps(dir.path(), &[], vec![], |deps, _| {
        let err = mint_tunnel_access(deps).unwrap_err();
        assert_eq!(err.kind, PairingErrorKind::FailedPrecondition);
        assert!(err.message.contains("devtunnel host <id>"));
    });
}
