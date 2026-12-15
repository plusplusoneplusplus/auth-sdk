//! Phone pairing for a CoC server: one-time pairing windows opened by QR code,
//! the list of paired phones, and the checks that let only those phones in.
//!
//! Three ways a phone reaches the server:
//! - **SSH**: the window adds a one-time Ed25519 key to `authorized_keys` that
//!   may only forward to the server's port; the phone swaps it for its own key.
//! - **Dev Tunnel**: phones get connect tokens for the tunnel that serves this
//!   server (see [`tunnel`]).
//! - **Tailscale**: phones send `<device id> <device secret>` on every request,
//!   checked by [`DeviceCheck`].
//!
//! [`gate`] decides what a request arriving through a phone-facing door may do.
//!
//! State lives in `<data dir>/devices.json` (secrets stored as sha256 only,
//! mode 0600); open windows live in memory and end on expiry or restart.

pub mod gate;
mod ssh;
pub mod tunnel;

pub use ssh::{
    generate_bootstrap_key, parse_phone_key, read_host_key_fingerprints, restricted_key_line,
    BootstrapKey,
};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const DEVICES_FILE: &str = "devices.json";
const BOOTSTRAP_TAG: &str = "coc-pairing-";
const DEVICE_TAG: &str = "coc-device-";
/// Default pairing window: 3 minutes, long enough to scan, short enough to leak little.
pub const DEFAULT_WINDOW_MS: u64 = 3 * 60_000;
/// Wrong pairing codes tolerated per [`FAILURE_PERIOD_MS`] before every claim is refused.
pub const MAX_FAILED_CLAIMS: usize = 10;
pub const FAILURE_PERIOD_MS: u64 = 60_000;

/// Why a pairing call failed. `kind` maps onto an RPC status code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingError {
    pub kind: PairingErrorKind,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingErrorKind {
    InvalidArgument,
    PermissionDenied,
    NotFound,
    FailedPrecondition,
    Unavailable,
    Io,
}

impl PairingError {
    fn new(kind: PairingErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::new(PairingErrorKind::InvalidArgument, message)
    }
    pub(crate) fn precondition(message: impl Into<String>) -> Self {
        Self::new(PairingErrorKind::FailedPrecondition, message)
    }
    pub(crate) fn unavailable(message: impl Into<String>) -> Self {
        Self::new(PairingErrorKind::Unavailable, message)
    }
}

impl std::fmt::Display for PairingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PairingError {}

impl From<std::io::Error> for PairingError {
    fn from(error: std::io::Error) -> Self {
        Self::new(PairingErrorKind::Io, error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, PairingError>;

/// How a phone reaches the server. Serialized as stored in devices.json.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PairingMode {
    Ssh,
    Tunnel,
    Tailscale,
}

/// One paired phone, as kept in devices.json.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredDevice {
    pub id: String,
    pub name: String,
    pub mode: PairingMode,
    pub paired_at: String,
    pub last_seen_at: String,
    /// sha256 (hex) of the device secret.
    pub secret_hash: String,
}

#[derive(Serialize, Deserialize, Default)]
struct DevicesFile {
    #[serde(default)]
    devices: Vec<StoredDevice>,
}

/// Milliseconds since the Unix epoch. Injectable for tests.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    })
}

pub struct PairingConfig {
    pub data_dir: PathBuf,
    pub authorized_keys: PathBuf,
    /// Folder holding `ssh_host_*_key.pub`.
    pub host_key_dir: PathBuf,
    pub window_ms: u64,
    pub clock: Clock,
}

/// What [`Pairings::open`] hands back for the QR code.
#[derive(Debug, Clone)]
pub struct OpenedPairing {
    pub id: String,
    /// One-time secret for [`Pairings::claim`].
    pub secret: String,
    pub expires_at_ms: u64,
    /// SSH only.
    pub ssh: Option<SshWindow>,
}

#[derive(Debug, Clone)]
pub struct SshWindow {
    pub host_key_fingerprints: Vec<String>,
    /// Ed25519 seed, base64.
    pub bootstrap_key: String,
}

/// What [`Pairings::claim`] hands back to the new phone.
#[derive(Debug, Clone)]
pub struct ClaimedDevice {
    pub device: StoredDevice,
    /// Shown once; only its hash is kept.
    pub device_secret: String,
}

struct Window {
    id: String,
    mode: PairingMode,
    secret: String,
    expires_at_ms: u64,
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn random_id(prefix: &str) -> String {
    let mut buf = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    format!("{prefix}{}", buf.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Constant-time equality of two equal-length byte strings (hashes).
fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn same_secret(a: &str, b: &str) -> bool {
    same_bytes(sha256_hex(a).as_bytes(), sha256_hex(b).as_bytes())
}

/// Matches `secret` against a stored sha256 hex hash, in constant time.
pub fn secret_matches(secret_hash: &str, secret: &str) -> bool {
    same_bytes(secret_hash.as_bytes(), sha256_hex(secret).as_bytes())
}

pub(crate) fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    options.open(path)?.write_all(data)
}

fn iso(ms: u64) -> String {
    // RFC 3339 in UTC with milliseconds, like JavaScript's toISOString.
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        ms % 1000
    )
}

/// Howard Hinnant's days-to-civil.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Reads devices.json; a missing or broken file is an empty list.
pub fn read_devices(data_dir: &Path) -> Vec<StoredDevice> {
    fs::read(data_dir.join(DEVICES_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<DevicesFile>(&bytes).ok())
        .map(|f| f.devices)
        .unwrap_or_default()
}

fn write_devices(data_dir: &Path, devices: &[StoredDevice]) -> Result<()> {
    fs::create_dir_all(data_dir)?;
    let file = data_dir.join(DEVICES_FILE);
    let tmp = data_dir.join(format!("{DEVICES_FILE}.tmp"));
    let body = serde_json::to_vec_pretty(&serde_json::json!({ "devices": devices }))
        .map_err(|e| PairingError::new(PairingErrorKind::Io, e.to_string()))?;
    write_private(&tmp, &body)?;
    fs::rename(&tmp, &file)?;
    Ok(())
}

/// True when any phone paired with `mode` is in devices.json.
pub fn has_devices(data_dir: &Path, mode: PairingMode) -> bool {
    read_devices(data_dir).iter().any(|d| d.mode == mode)
}

/// Pairing windows and the paired-phone list for one server.
pub struct Pairings {
    config: PairingConfig,
    windows: Mutex<HashMap<String, Window>>,
    /// When recent wrong pairing codes were tried (newest last).
    failures: Mutex<VecDeque<u64>>,
}

impl Pairings {
    /// Also removes one-time SSH keys left by a previous run: they can't be claimed any more.
    pub fn new(config: PairingConfig) -> Self {
        if config.authorized_keys.exists() {
            let _ = ssh::edit_authorized_keys(&config.authorized_keys, |lines| {
                lines.into_iter().filter(|l| !l.contains(&format!(" {BOOTSTRAP_TAG}"))).collect()
            });
        }
        Self { config, windows: Mutex::new(HashMap::new()), failures: Mutex::new(VecDeque::new()) }
    }

    fn now(&self) -> u64 {
        (self.config.clock)()
    }

    fn end(&self, window: &Window) {
        if window.mode == PairingMode::Ssh {
            let tag = format!("{BOOTSTRAP_TAG}{}", window.id);
            let _ = ssh::edit_authorized_keys(&self.config.authorized_keys, |l| {
                ssh::without_tag(l, &tag)
            });
        }
    }

    fn sweep_locked(&self, windows: &mut HashMap<String, Window>) {
        let now = self.now();
        let expired: Vec<String> =
            windows.values().filter(|w| w.expires_at_ms <= now).map(|w| w.id.clone()).collect();
        for id in expired {
            if let Some(w) = windows.remove(&id) {
                self.end(&w);
            }
        }
    }

    /// End windows that ran out, removing their one-time SSH keys.
    pub fn sweep(&self) {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        self.sweep_locked(&mut windows);
    }

    pub fn has_open_windows(&self) -> bool {
        !self.windows.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    /// Open a pairing window. For SSH this adds a one-time key that may only
    /// forward to `127.0.0.1:<port>`: pass the pairing-only port, not the server's.
    pub fn open(&self, mode: PairingMode, port: u16) -> Result<OpenedPairing> {
        let id = random_id("pair-");
        let secret = random_token(24);
        let expires_at_ms = self.now() + self.config.window_ms;
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        self.sweep_locked(&mut windows);
        let ssh = if mode == PairingMode::Ssh {
            let key = generate_bootstrap_key();
            let line = restricted_key_line(&key.public_key, port, &format!("{BOOTSTRAP_TAG}{id}"));
            ssh::edit_authorized_keys(&self.config.authorized_keys, |mut lines| {
                lines.push(line);
                lines
            })?;
            Some(SshWindow {
                host_key_fingerprints: read_host_key_fingerprints(&self.config.host_key_dir),
                bootstrap_key: key.seed,
            })
        } else {
            None
        };
        windows.insert(
            id.clone(),
            Window { id: id.clone(), mode, secret: secret.clone(), expires_at_ms },
        );
        Ok(OpenedPairing { id, secret, expires_at_ms, ssh })
    }

    /// Close one window early (the QR was dismissed).
    pub fn close(&self, id: &str) {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = windows.remove(id) {
            self.end(&w);
        }
    }

    /// Close every open window (server shutdown).
    pub fn close_all(&self) {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        for (_, w) in windows.drain() {
            self.end(&w);
        }
    }

    /// The id of the open window `secret` belongs to. Too many wrong codes in a
    /// row lock pairing for a minute, open windows included.
    fn find_window(&self, windows: &HashMap<String, Window>, secret: &str) -> Result<String> {
        let now = self.now();
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        while failures.front().is_some_and(|at| now.saturating_sub(*at) >= FAILURE_PERIOD_MS) {
            failures.pop_front();
        }
        if failures.len() >= MAX_FAILED_CLAIMS {
            return Err(PairingError::new(
                PairingErrorKind::Unavailable,
                "too many wrong pairing codes; try again in a minute",
            ));
        }
        match windows.values().find(|w| same_secret(&w.secret, secret)) {
            Some(w) => Ok(w.id.clone()),
            None => {
                failures.push_back(now);
                Err(PairingError::new(
                    PairingErrorKind::PermissionDenied,
                    "pairing code is unknown or expired",
                ))
            }
        }
    }

    /// The mode of the open window `secret` belongs to, without using it up.
    pub fn peek(&self, secret: &str) -> Result<PairingMode> {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        self.sweep_locked(&mut windows);
        let id = self.find_window(&windows, secret)?;
        Ok(windows[&id].mode)
    }

    /// Use up a window: register the phone, swap an SSH phone's one-time key for
    /// its own (`public_key`, required for SSH), and return the device secret.
    pub fn claim(
        &self,
        secret: &str,
        name: &str,
        public_key: Option<&str>,
        port: u16,
    ) -> Result<ClaimedDevice> {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        self.sweep_locked(&mut windows);
        let id = self.find_window(&windows, secret)?;
        let window = &windows[&id];
        let phone_key = if window.mode == PairingMode::Ssh {
            Some(parse_phone_key(public_key.unwrap_or(""))?)
        } else {
            None
        };
        let at = iso(self.now());
        let trimmed: String = name.trim().chars().take(80).collect();
        let device_secret = random_token(24);
        let device = StoredDevice {
            id: random_id("dev-"),
            name: if trimmed.is_empty() { "Phone".to_owned() } else { trimmed },
            mode: window.mode,
            paired_at: at.clone(),
            last_seen_at: at,
            secret_hash: sha256_hex(&device_secret),
        };
        if let Some(key) = phone_key {
            let bootstrap = format!("{BOOTSTRAP_TAG}{}", window.id);
            let line = restricted_key_line(&key, port, &format!("{DEVICE_TAG}{}", device.id));
            ssh::edit_authorized_keys(&self.config.authorized_keys, |lines| {
                let mut lines = ssh::without_tag(lines, &bootstrap);
                lines.push(line);
                lines
            })?;
        }
        let mut devices = read_devices(&self.config.data_dir);
        devices.push(device.clone());
        write_devices(&self.config.data_dir, &devices)?;
        if let Some(w) = windows.remove(&id) {
            self.end(&w);
        }
        Ok(ClaimedDevice { device, device_secret })
    }

    /// Check a phone's id and secret for `mode`, and note that it was seen.
    pub fn authenticate(
        &self,
        device_id: &str,
        device_secret: &str,
        mode: PairingMode,
    ) -> Result<StoredDevice> {
        let mut devices = read_devices(&self.config.data_dir);
        let found = devices
            .iter_mut()
            .find(|d| d.id == device_id && d.mode == mode)
            .filter(|d| secret_matches(&d.secret_hash, device_secret))
            .ok_or_else(|| {
                PairingError::new(PairingErrorKind::PermissionDenied, "unknown device")
            })?;
        found.last_seen_at = iso(self.now());
        let device = found.clone();
        write_devices(&self.config.data_dir, &devices)?;
        Ok(device)
    }

    pub fn list(&self) -> Vec<StoredDevice> {
        read_devices(&self.config.data_dir)
    }

    /// Forget a phone; an SSH phone's key leaves `authorized_keys`.
    pub fn remove(&self, id: &str) -> Result<()> {
        let devices = read_devices(&self.config.data_dir);
        let found = devices.iter().find(|d| d.id == id).ok_or_else(|| {
            PairingError::new(PairingErrorKind::NotFound, format!("device {id} not found"))
        })?;
        if found.mode == PairingMode::Ssh {
            let tag = format!("{DEVICE_TAG}{id}");
            ssh::edit_authorized_keys(&self.config.authorized_keys, |l| ssh::without_tag(l, &tag))?;
        }
        let rest: Vec<StoredDevice> = devices.iter().filter(|d| d.id != id).cloned().collect();
        write_devices(&self.config.data_dir, &rest)
    }
}

/// Checks `<device id> <device secret>` against devices.json for one mode,
/// re-reading the file only when its modification time changes.
pub struct DeviceCheck {
    file: PathBuf,
    mode: PairingMode,
    cache: Mutex<Option<(SystemTime, Vec<StoredDevice>)>>,
}

impl DeviceCheck {
    pub fn new(data_dir: &Path, mode: PairingMode) -> Self {
        Self { file: data_dir.join(DEVICES_FILE), mode, cache: Mutex::new(None) }
    }

    pub fn check(&self, header: Option<&str>) -> bool {
        let mut parts = header.unwrap_or("").split_whitespace();
        let (Some(id), Some(secret)) = (parts.next(), parts.next()) else { return false };
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(modified) = fs::metadata(&self.file).and_then(|m| m.modified()) else {
            *cache = None;
            return false;
        };
        if cache.as_ref().map(|(at, _)| *at) != Some(modified) {
            let devices = fs::read(&self.file)
                .ok()
                .and_then(|b| serde_json::from_slice::<DevicesFile>(&b).ok())
                .map(|f| f.devices)
                .unwrap_or_default();
            *cache = Some((modified, devices));
        }
        cache.as_ref().is_some_and(|(_, devices)| {
            devices.iter().any(|d| {
                d.id == id && d.mode == self.mode && secret_matches(&d.secret_hash, secret)
            })
        })
    }
}

#[cfg(test)]
mod tests;
