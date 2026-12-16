//! Dev Tunnel connect tokens for phones: find the tunnel that exposes this
//! CoC server and mint a `connect`-scoped token for it with the `devtunnel`
//! CLI the machine is signed in with.
//!
//! The tunnel comes from, first match wins:
//! 1. `desktop-devtunnel.json` in the data dir (the desktop app's tunnel);
//! 2. `COC_DEVTUNNEL_ID` (+ optional `COC_DEVTUNNEL_URL`);
//! 3. a running `devtunnel host <id>` process.
//!
//! When only the id is known, `devtunnel port list <id>` gives the URL for the port.

use super::{PairingError, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelSource {
    Desktop,
    Env,
    Process,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedTunnel {
    pub tunnel_id: String,
    pub url: String,
    pub source: TunnelSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelAccess {
    pub url: String,
    pub token: String,
    pub expires_at_ms: u64,
}

/// Runs a CLI: `(ok, stdout + stderr)`.
pub type Runner = dyn Fn(&Path, &[&str]) -> (bool, String) + Send + Sync;
/// Command lines of running processes.
pub type ProcessLister = dyn Fn() -> Vec<Vec<String>> + Send + Sync;

pub struct TunnelDeps<'a> {
    pub data_dir: &'a Path,
    pub port: u16,
    pub cli: Option<PathBuf>,
    pub env: HashMap<String, String>,
    pub run: &'a Runner,
    pub list_processes: &'a ProcessLister,
    /// Milliseconds since the epoch, for the fallback token expiry.
    pub now_ms: u64,
}

/// Runs `cli args` with a 30 s timeout.
pub fn run_cli(cli: &Path, args: &[&str]) -> (bool, String) {
    let child = Command::new(cli)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let Ok(mut child) = child else { return (false, String::new()) };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                break;
            }
        }
    }
    match child.wait_with_output() {
        Ok(out) => (
            out.status.success(),
            format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        ),
        Err(_) => (false, String::new()),
    }
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn split_command_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if c == '"' {
            chars.next();
            out.push(chars.by_ref().take_while(|&c| c != '"').collect());
        } else {
            let mut word = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                word.push(c);
                chars.next();
            }
            out.push(word);
        }
    }
    out
}

/// Command lines of running processes: /proc on Linux, `ps` on macOS, CIM on Windows.
pub fn list_process_command_lines() -> Vec<Vec<String>> {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/proc") else { return Vec::new() };
        entries
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()))
            .filter_map(|e| std::fs::read(e.path().join("cmdline")).ok())
            .map(|raw| {
                raw.split(|b| *b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
            })
            .filter(|args| !args.is_empty())
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        #[cfg(windows)]
        let (cmd, args): (&str, Vec<&str>) = (
            "powershell.exe",
            vec![
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-CimInstance Win32_Process -Filter \"Name='devtunnel.exe'\" | ForEach-Object { $_.CommandLine }",
            ],
        );
        #[cfg(not(windows))]
        let (cmd, args): (&str, Vec<&str>) = ("ps", vec!["-ax", "-o", "args="]);
        let (_, output) = run_cli(Path::new(cmd), &args);
        output.lines().filter(|l| !l.trim().is_empty()).map(split_command_line).collect()
    }
}

/// The `<code>-<port>.<cluster>.devtunnels.ms` URL for `port` in CLI output, canonical form.
pub fn tunnel_url_for_port(text: &str, port: u16) -> Option<String> {
    let mut rest = text;
    while let Some(start) = rest.find("https://") {
        let tail = &rest[start + 8..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | '"' | '\''))
            .unwrap_or(tail.len());
        let raw = tail[..end].trim_end_matches(['.', ';', ')', ']']);
        rest = &tail[end..];
        let authority = raw.split(['/', '?', '#']).next().unwrap_or("").to_ascii_lowercase();
        let (host, url_port) = match authority.rsplit_once(':') {
            Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => {
                (h.to_owned(), p.parse::<u32>().ok())
            }
            _ => (authority.clone(), None),
        };
        let Some(labels) = host.strip_suffix(".devtunnels.ms") else { continue };
        let labels: Vec<&str> = labels.split('.').collect();
        if labels.len() != 2 {
            continue;
        }
        let (code, labelled_port) = match labels[0].rsplit_once('-') {
            Some((c, p))
                if !c.is_empty()
                    && (1..=5).contains(&p.len())
                    && p.bytes().all(|b| b.is_ascii_digit()) =>
            {
                (c, p.parse::<u32>().ok())
            }
            _ => (labels[0], None),
        };
        let found = labelled_port.or(url_port);
        if found == Some(u32::from(port)) && !code.ends_with("-inspect") {
            return Some(format!("https://{code}-{port}.{}.devtunnels.ms", labels[1]));
        }
    }
    None
}

const HOST_VALUE_FLAGS: [&str; 13] = [
    "-p",
    "--port-numbers",
    "--protocol",
    "-e",
    "--expiration",
    "-d",
    "--description",
    "--labels",
    "--host-header",
    "--origin-header",
    "--access-token",
    "--verbosity",
    "-v",
];

/// The tunnel id in a `devtunnel host <id> [...]` command line.
pub fn hosted_tunnel_id_from_args(args: &[String]) -> Option<String> {
    let is_cli = |a: &String| {
        let name =
            a.trim_matches('"').rsplit(['/', '\\']).next().unwrap_or("").to_ascii_lowercase();
        name == "devtunnel" || name == "devtunnel.exe"
    };
    let exe = args.iter().position(is_cli)?;
    if args.get(exe + 1).map(String::as_str) != Some("host") {
        return None;
    }
    let mut i = exe + 2;
    while i < args.len() {
        let arg = &args[i];
        if arg.starts_with('-') {
            if HOST_VALUE_FLAGS.contains(&arg.as_str()) {
                i += 1;
            }
            i += 1;
            continue;
        }
        return Some(arg.clone());
    }
    None
}

fn read_desktop_tunnel(data_dir: &Path) -> (Option<String>, Option<String>) {
    let parsed: Option<serde_json::Value> = std::fs::read(data_dir.join("desktop-devtunnel.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let field = |k: &str| parsed.as_ref().and_then(|v| v.get(k)?.as_str().map(str::to_owned));
    (field("tunnelId"), field("publicUrl"))
}

fn url_from_cli(deps: &TunnelDeps<'_>, tunnel_id: &str) -> Option<String> {
    let cli = deps.cli.as_deref()?;
    let (ok, output) = (deps.run)(cli, &["port", "list", tunnel_id]);
    if ok {
        tunnel_url_for_port(&output, deps.port)
    } else {
        None
    }
}

pub fn find_hosted_tunnel(deps: &TunnelDeps<'_>) -> Option<HostedTunnel> {
    if let (Some(tunnel_id), Some(url)) = read_desktop_tunnel(deps.data_dir) {
        return Some(HostedTunnel { tunnel_id, url, source: TunnelSource::Desktop });
    }
    let env = |k: &str| deps.env.get(k).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    if let Some(id) = env("COC_DEVTUNNEL_ID") {
        let url = env("COC_DEVTUNNEL_URL").or_else(|| url_from_cli(deps, &id))?;
        return Some(HostedTunnel { tunnel_id: id, url, source: TunnelSource::Env });
    }
    let mut seen = Vec::new();
    for id in (deps.list_processes)().iter().filter_map(|a| hosted_tunnel_id_from_args(a)) {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id.clone());
        if let Some(url) = url_from_cli(deps, &id) {
            return Some(HostedTunnel { tunnel_id: id, url, source: TunnelSource::Process });
        }
    }
    None
}

/// `devtunnel` on PATH or in `~/.coc/bin`.
pub fn find_devtunnel_cli(env: &HashMap<String, String>) -> Option<PathBuf> {
    let name = if cfg!(windows) { "devtunnel.exe" } else { "devtunnel" };
    let mut dirs: Vec<PathBuf> =
        env.get("PATH").map(|p| std::env::split_paths(p).collect()).unwrap_or_default();
    let home = env.get(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    if let Some(home) = home {
        dirs.push(Path::new(home).join(".coc").join("bin"));
    }
    dirs.into_iter()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.join(name))
        .find(|p| p.exists())
}

fn find_jwt(text: &str) -> Option<String> {
    let is_b64 = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    text.split(|c: char| !(is_b64(c) || c == '.')).find_map(|word| {
        let parts: Vec<&str> = word.split('.').collect();
        (parts.len() >= 3).then(|| {
            // First run of three >=10-char segments.
            parts.windows(3).find(|w| w.iter().all(|p| p.len() >= 10)).map(|w| w.join("."))
        })?
    })
}

fn jwt_expiry_ms(token: &str) -> Option<u64> {
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?.trim_end_matches('=')).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    claims.get("exp")?.as_f64().map(|exp| (exp * 1000.0) as u64)
}

/// Find this server's tunnel and mint a connect token for it.
pub fn mint_tunnel_access(deps: &TunnelDeps<'_>) -> Result<TunnelAccess> {
    let tunnel = find_hosted_tunnel(deps).ok_or_else(|| {
        PairingError::precondition(
            "No Dev Tunnel is sharing this server. Host one with `coc-serve-loop --tunnel-id <id>`, `devtunnel host <id>`, or the desktop app's Dev Tunnel menu, then try again.",
        )
    })?;
    let cli = deps.cli.as_deref().ok_or_else(|| {
        PairingError::precondition("the devtunnel CLI is not installed on this server")
    })?;
    let (ok, output) = (deps.run)(cli, &["token", &tunnel.tunnel_id, "--scopes", "connect"]);
    if !ok {
        return Err(PairingError::unavailable(format!(
            "devtunnel token failed: {}",
            output.trim()
        )));
    }
    let token = find_jwt(&output)
        .ok_or_else(|| PairingError::unavailable("devtunnel token printed no token"))?;
    let expires_at_ms = jwt_expiry_ms(&token).unwrap_or(deps.now_ms + 3_600_000);
    Ok(TunnelAccess { url: tunnel.url, token, expires_at_ms })
}

/// How far a phone's Dev Tunnel token reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenScope {
    /// Only the phone port: the relay refuses it on every other port of the tunnel.
    Port,
    /// Every port of the tunnel (the fallback when a port token can't be minted).
    Tunnel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneTunnelAccess {
    /// The phone port's tunnel URL.
    pub url: String,
    pub token: String,
    pub expires_at_ms: u64,
    pub scope: TokenScope,
    /// Why the token is tunnel-wide, when it is.
    pub fallback_reason: Option<String>,
}

/// Mints a port-scoped `connect` token: `(tunnel id, port, manage token) -> token`.
pub type PortTokenFetcher<'a> =
    dyn Fn(&str, u16, &str) -> std::result::Result<String, String> + Send + Sync + 'a;

const TUNNELS_API: &str = "https://global.rel.tunnels.api.visualstudio.com";
const TUNNELS_API_VERSION: &str = "2023-09-27-preview";

/// The management API URL of one port: `<name>` goes to the global host,
/// `<id>.<cluster>` to that cluster's host.
pub fn port_api_url(tunnel_id: &str, port: u16) -> String {
    let base = match tunnel_id.split_once('.') {
        Some((id, cluster)) if !id.is_empty() && !cluster.is_empty() => {
            (format!("https://{cluster}.rel.tunnels.api.visualstudio.com"), id)
        }
        _ => (TUNNELS_API.to_owned(), tunnel_id),
    };
    format!(
        "{}/tunnels/{}/ports/{port}?tokenScopes=connect&api-version={TUNNELS_API_VERSION}",
        base.0, base.1
    )
}

/// `GET /tunnels/{id}/ports/{port}?tokenScopes=connect` with `Authorization: Tunnel <manage token>`;
/// the port's `accessTokens.connect` is restricted to that port.
pub fn fetch_port_connect_token(
    tunnel_id: &str,
    port: u16,
    manage_token: &str,
) -> std::result::Result<String, String> {
    let url = port_api_url(tunnel_id, port);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let response = reqwest::Client::new()
            .get(&url)
            .header("Authorization", format!("Tunnel {manage_token}"))
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| format!("port token request failed: {e}"))?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("port token request: HTTP {}", status.as_u16()));
        }
        let body: serde_json::Value =
            response.json().await.map_err(|e| format!("port token reply: {e}"))?;
        body.pointer("/accessTokens/connect")
            .and_then(|v| v.as_str())
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| "the port reply carried no connect token".to_owned())
    })
}

/// Find this server's tunnel (by `deps.port`), make sure `phone_port` is one of its
/// ports, and mint a token for phones that reaches only that port. If the port token
/// can't be had and `allow_tunnel_fallback` is set, a tunnel-wide connect token is
/// returned instead, marked [`TokenScope::Tunnel`] with the reason.
pub fn mint_phone_access(
    deps: &TunnelDeps<'_>,
    phone_port: u16,
    fetch: &PortTokenFetcher<'_>,
    allow_tunnel_fallback: bool,
) -> Result<PhoneTunnelAccess> {
    let tunnel = find_hosted_tunnel(deps).ok_or_else(|| {
        PairingError::precondition(
            "No Dev Tunnel is sharing this server. Host one with `coc-serve-loop --tunnel-id <id>`, `devtunnel host <id>`, or the desktop app's Dev Tunnel menu, then try again.",
        )
    })?;
    let cli = deps.cli.as_deref().ok_or_else(|| {
        PairingError::precondition("the devtunnel CLI is not installed on this server")
    })?;
    let id = tunnel.tunnel_id.as_str();
    let port = phone_port.to_string();
    let listed = |run: &Runner| {
        let (ok, out) = run(cli, &["port", "list", id]);
        if ok {
            tunnel_url_for_port(&out, phone_port)
        } else {
            None
        }
    };
    let url = match listed(deps.run) {
        Some(url) => url,
        None => {
            let (ok, out) = (deps.run)(cli, &["port", "create", id, "-p", &port]);
            if !ok && !out.to_ascii_lowercase().contains("already") {
                return Err(PairingError::unavailable(format!(
                    "devtunnel port create failed: {}",
                    out.trim()
                )));
            }
            listed(deps.run).ok_or_else(|| {
                PairingError::unavailable(format!(
                    "the tunnel has no URL for the phone port {phone_port}"
                ))
            })?
        }
    };
    let (ok, out) = (deps.run)(cli, &["token", id, "--scopes", "manage"]);
    let port_token = if !ok {
        Err(format!("devtunnel token --scopes manage failed: {}", out.trim()))
    } else {
        match find_jwt(&out) {
            Some(manage) => fetch(id, phone_port, &manage),
            None => Err("devtunnel token printed no manage token".to_owned()),
        }
    };
    match port_token {
        Ok(token) => Ok(PhoneTunnelAccess {
            url,
            expires_at_ms: jwt_expiry_ms(&token).unwrap_or(deps.now_ms + 3_600_000),
            token,
            scope: TokenScope::Port,
            fallback_reason: None,
        }),
        Err(reason) if allow_tunnel_fallback => {
            let access = mint_tunnel_access(deps)?;
            Ok(PhoneTunnelAccess {
                url,
                token: access.token,
                expires_at_ms: access.expires_at_ms,
                scope: TokenScope::Tunnel,
                fallback_reason: Some(reason),
            })
        }
        Err(reason) => Err(PairingError::unavailable(format!(
            "could not mint a token for the phone port: {reason}"
        ))),
    }
}
