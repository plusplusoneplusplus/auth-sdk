//! Phone pairing bindings: windows, paired devices, the device check and Dev
//! Tunnel connect tokens. Errors read `[pairing:<Kind>] <message>`.

use auth::pairing::{
    self,
    gate::{Door, PhoneGate, Verdict},
    tunnel, ClaimedDevice, DeviceCheck, OpenedPairing, PairingConfig, PairingError,
    PairingErrorKind, PairingMode, Pairings, StoredDevice,
};
use napi::{Error, Result};
use napi_derive::napi;
use std::collections::HashMap;
use std::path::PathBuf;

fn pairing_error(error: PairingError) -> Error {
    let kind = match error.kind {
        PairingErrorKind::InvalidArgument => "InvalidArgument",
        PairingErrorKind::PermissionDenied => "PermissionDenied",
        PairingErrorKind::NotFound => "NotFound",
        PairingErrorKind::FailedPrecondition => "FailedPrecondition",
        PairingErrorKind::Unavailable => "Unavailable",
        PairingErrorKind::Io => "Io",
    };
    Error::from_reason(format!("[pairing:{kind}] {}", error.message))
}

fn mode(value: &str) -> Result<PairingMode> {
    match value {
        "ssh" => Ok(PairingMode::Ssh),
        "tunnel" => Ok(PairingMode::Tunnel),
        "tailscale" => Ok(PairingMode::Tailscale),
        _ => Err(Error::from_reason(format!(
            "[pairing:InvalidArgument] unknown pairing mode {value}"
        ))),
    }
}

fn mode_name(mode: PairingMode) -> String {
    match mode {
        PairingMode::Ssh => "ssh",
        PairingMode::Tunnel => "tunnel",
        PairingMode::Tailscale => "tailscale",
    }
    .to_owned()
}

fn port(value: u32) -> Result<u16> {
    u16::try_from(value)
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| Error::from_reason("[pairing:InvalidArgument] port must be 1-65535"))
}

#[napi(object)]
pub struct PairingOptions {
    pub data_dir: String,
    pub authorized_keys_path: String,
    pub host_key_dir: String,
    /// Default 10 minutes.
    pub window_ms: Option<u32>,
}

#[napi(object)]
pub struct PairedDevice {
    pub id: String,
    pub name: String,
    /// `ssh`, `tunnel` or `tailscale`.
    pub mode: String,
    pub paired_at: String,
    pub last_seen_at: String,
}

impl From<StoredDevice> for PairedDevice {
    fn from(d: StoredDevice) -> Self {
        Self {
            id: d.id,
            name: d.name,
            mode: mode_name(d.mode),
            paired_at: d.paired_at,
            last_seen_at: d.last_seen_at,
        }
    }
}

#[napi(object)]
pub struct SshPairingWindow {
    pub host_key_fingerprints: Vec<String>,
    /// One-time Ed25519 seed, base64.
    pub bootstrap_key: String,
}

#[napi(object)]
pub struct OpenedPairingWindow {
    pub id: String,
    pub secret: String,
    pub expires_at_ms: f64,
    pub ssh: Option<SshPairingWindow>,
}

impl From<OpenedPairing> for OpenedPairingWindow {
    fn from(o: OpenedPairing) -> Self {
        Self {
            id: o.id,
            secret: o.secret,
            expires_at_ms: o.expires_at_ms as f64,
            ssh: o.ssh.map(|s| SshPairingWindow {
                host_key_fingerprints: s.host_key_fingerprints,
                bootstrap_key: s.bootstrap_key,
            }),
        }
    }
}

#[napi(object)]
pub struct ClaimedPairedDevice {
    pub device: PairedDevice,
    pub device_secret: String,
}

impl From<ClaimedDevice> for ClaimedPairedDevice {
    fn from(c: ClaimedDevice) -> Self {
        Self { device: c.device.into(), device_secret: c.device_secret }
    }
}

/// Pairing windows (in memory) and the paired-device list (devices.json) for one server.
#[napi]
pub struct NativePairings {
    inner: Pairings,
}

#[napi]
impl NativePairings {
    /// Removes one-time SSH keys a previous run left behind.
    #[napi(constructor)]
    pub fn new(options: PairingOptions) -> Self {
        Self {
            inner: Pairings::new(PairingConfig {
                data_dir: options.data_dir.into(),
                authorized_keys: options.authorized_keys_path.into(),
                host_key_dir: options.host_key_dir.into(),
                window_ms: options.window_ms.map(u64::from).unwrap_or(pairing::DEFAULT_WINDOW_MS),
                clock: pairing::system_clock(),
            }),
        }
    }

    /// Open a window; SSH adds a one-time key that may only forward to `127.0.0.1:<port>`.
    #[napi]
    pub fn open(&self, mode_value: String, coc_port: u32) -> Result<OpenedPairingWindow> {
        self.inner.open(mode(&mode_value)?, port(coc_port)?).map(Into::into).map_err(pairing_error)
    }

    #[napi]
    pub fn close(&self, id: String) {
        self.inner.close(&id);
    }

    #[napi]
    pub fn close_all(&self) {
        self.inner.close_all();
    }

    #[napi]
    pub fn sweep(&self) {
        self.inner.sweep();
    }

    #[napi]
    pub fn has_open_windows(&self) -> bool {
        self.inner.has_open_windows()
    }

    /// The mode of the open window `secret` belongs to, without using it up.
    #[napi]
    pub fn peek(&self, secret: String) -> Result<String> {
        self.inner.peek(&secret).map(mode_name).map_err(pairing_error)
    }

    /// Use up a window and register the phone. SSH needs the phone's public key.
    #[napi]
    pub fn claim(
        &self,
        secret: String,
        name: String,
        public_key: Option<String>,
        coc_port: u32,
    ) -> Result<ClaimedPairedDevice> {
        self.inner
            .claim(&secret, &name, public_key.as_deref(), port(coc_port)?)
            .map(Into::into)
            .map_err(pairing_error)
    }

    /// Check a device's id and secret for its mode, and note that it was seen.
    #[napi]
    pub fn authenticate(
        &self,
        device_id: String,
        device_secret: String,
        mode_value: String,
    ) -> Result<PairedDevice> {
        self.inner
            .authenticate(&device_id, &device_secret, mode(&mode_value)?)
            .map(Into::into)
            .map_err(pairing_error)
    }

    #[napi]
    pub fn list(&self) -> Vec<PairedDevice> {
        self.inner.list().into_iter().map(Into::into).collect()
    }

    #[napi]
    pub fn remove(&self, id: String) -> Result<()> {
        self.inner.remove(&id).map_err(pairing_error)
    }
}

/// Checks `<device id> <device secret>` headers for one mode against devices.json.
#[napi]
pub struct NativeDeviceCheck {
    inner: DeviceCheck,
}

#[napi]
impl NativeDeviceCheck {
    #[napi(constructor)]
    pub fn new(data_dir: String, mode_value: String) -> Result<Self> {
        Ok(Self { inner: DeviceCheck::new(&PathBuf::from(data_dir), mode(&mode_value)?) })
    }

    #[napi]
    pub fn check(&self, header: Option<String>) -> bool {
        self.inner.check(header.as_deref())
    }
}

/// Decides requests that came through a phone-facing door: `door` is `tailnet`,
/// `pairing` or `tunnel`; the answer is `allow`, `unauthenticated` or `forbidden`.
#[napi]
pub struct NativePhoneGate {
    inner: PhoneGate,
}

#[napi]
impl NativePhoneGate {
    #[napi(constructor)]
    pub fn new(data_dir: String) -> Self {
        Self { inner: PhoneGate::new(&PathBuf::from(data_dir)) }
    }

    #[napi]
    pub fn check(&self, door: String, path: String, header: Option<String>) -> Result<String> {
        let door = match door.as_str() {
            "tailnet" => Door::Tailnet,
            "pairing" => Door::PairingPort,
            "tunnel" => Door::TunnelPhone,
            _ => {
                return Err(Error::from_reason(format!(
                    "[pairing:InvalidArgument] unknown phone door {door}"
                )))
            }
        };
        Ok(match self.inner.check(door, &path, header.as_deref()) {
            Verdict::Allow => "allow",
            Verdict::Unauthenticated => "unauthenticated",
            Verdict::Forbidden => "forbidden",
        }
        .to_owned())
    }
}

/// True for a Tailscale peer address (100.64.0.0/10, fd7a:115c:a1e0::/48, IPv4-mapped too).
#[napi]
pub fn is_tailnet_address(address: String) -> bool {
    pairing::gate::is_tailnet_address(&address)
}

/// True when a phone paired with `mode` is in `<dataDir>/devices.json`.
#[napi]
pub fn has_paired_devices(data_dir: String, mode_value: String) -> Result<bool> {
    Ok(pairing::has_devices(&PathBuf::from(data_dir), mode(&mode_value)?))
}

#[napi(object)]
pub struct TunnelAccessOptions {
    pub data_dir: String,
    pub port: u32,
    /// Default: the process environment.
    pub env: Option<HashMap<String, String>>,
}

#[napi(object)]
pub struct NativeTunnelAccess {
    pub url: String,
    pub token: String,
    pub expires_at_ms: f64,
}

/// Find the Dev Tunnel sharing this server and mint a connect token with the
/// `devtunnel` CLI's own sign-in. Runs off the JS thread.
#[napi]
pub async fn mint_tunnel_access(options: TunnelAccessOptions) -> Result<NativeTunnelAccess> {
    let coc_port = port(options.port)?;
    tokio::task::spawn_blocking(move || {
        let env = options.env.unwrap_or_else(|| std::env::vars().collect());
        let deps = tunnel::TunnelDeps {
            data_dir: &PathBuf::from(options.data_dir),
            port: coc_port,
            cli: tunnel::find_devtunnel_cli(&env),
            env,
            run: &tunnel::run_cli,
            list_processes: &tunnel::list_process_command_lines,
            now_ms: (pairing::system_clock())(),
        };
        tunnel::mint_tunnel_access(&deps)
    })
    .await
    .map_err(|e| Error::from_reason(format!("[pairing:Unavailable] {e}")))?
    .map(|a| NativeTunnelAccess {
        url: a.url,
        token: a.token,
        expires_at_ms: a.expires_at_ms as f64,
    })
    .map_err(pairing_error)
}

#[napi(object)]
pub struct PhoneAccessOptions {
    pub data_dir: String,
    /// The CoC server's own port (finds the tunnel).
    pub port: u32,
    /// The loopback port phones reach through the tunnel.
    pub phone_port: u32,
    /// Hand out a tunnel-wide token when a port token can't be minted. Default false.
    pub allow_tunnel_fallback: Option<bool>,
    /// Default: the process environment.
    pub env: Option<HashMap<String, String>>,
}

#[napi(object)]
pub struct NativePhoneTunnelAccess {
    pub url: String,
    pub token: String,
    pub expires_at_ms: f64,
    /// `port` or `tunnel`.
    pub scope: String,
    pub fallback_reason: Option<String>,
}

/// Make sure the phone port is on this server's tunnel and mint a connect token
/// limited to it (see `auth::pairing::tunnel::mint_phone_access`). Runs off the JS thread.
#[napi]
pub async fn mint_phone_tunnel_access(
    options: PhoneAccessOptions,
) -> Result<NativePhoneTunnelAccess> {
    let coc_port = port(options.port)?;
    let phone_port = port(options.phone_port)?;
    tokio::task::spawn_blocking(move || {
        let env = options.env.unwrap_or_else(|| std::env::vars().collect());
        let deps = tunnel::TunnelDeps {
            data_dir: &PathBuf::from(options.data_dir),
            port: coc_port,
            cli: tunnel::find_devtunnel_cli(&env),
            env,
            run: &tunnel::run_cli,
            list_processes: &tunnel::list_process_command_lines,
            now_ms: (pairing::system_clock())(),
        };
        tunnel::mint_phone_access(
            &deps,
            phone_port,
            &tunnel::fetch_port_connect_token,
            options.allow_tunnel_fallback.unwrap_or(false),
        )
    })
    .await
    .map_err(|e| Error::from_reason(format!("[pairing:Unavailable] {e}")))?
    .map(|a| NativePhoneTunnelAccess {
        url: a.url,
        token: a.token,
        expires_at_ms: a.expires_at_ms as f64,
        scope: match a.scope {
            tunnel::TokenScope::Port => "port",
            tunnel::TokenScope::Tunnel => "tunnel",
        }
        .to_owned(),
        fallback_reason: a.fallback_reason,
    })
    .map_err(pairing_error)
}
