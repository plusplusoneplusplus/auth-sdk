//! The phone gate: what a request may do when it reached the server through a
//! phone-facing door rather than from the desktop.
//!
//! Two doors exist today:
//! - [`Door::Tailnet`]: any request whose peer is a Tailscale address (the
//!   tailnet listener, or the main server when it binds a wildcard address).
//!   Paired Tailscale phones get in with `<device id> <device secret>`; only
//!   `CreateDevice` is open without it.
//! - [`Door::PairingPort`]: the loopback port that SSH one-time keys may forward
//!   to. It serves `CreateDevice` and nothing else.
//! - [`Door::TunnelPhone`]: the loopback port Dev Tunnel phones reach through
//!   their own tunnel port. `CreateDevice` and `RenewTunnelAccess` (which prove
//!   themselves in the request body) are open; everything else needs a paired
//!   Dev Tunnel phone's `<device id> <device secret>`.
//!
//! Phones never reach the device-admin methods (opening pairing windows,
//! listing or forgetting devices), even with a valid device secret: a phone
//! that leaks must not be able to pair more phones or hide itself.

use super::{DeviceCheck, PairingMode};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

const SERVICE: &str = "coc.v1.serverservice";
/// The one method open without a device secret: it proves itself with the pairing secret.
pub const CREATE_DEVICE_PATH: &str = "/rpc/coc.v1.ServerService/CreateDevice";
/// Open on the Dev Tunnel phone door: the device id and secret are in the body.
pub const RENEW_TUNNEL_ACCESS_PATH: &str = "/rpc/coc.v1.ServerService/RenewTunnelAccess";
/// Methods only the desktop may call (lower case, compared case-insensitively).
const ADMIN_METHODS: [&str; 4] = ["createpairing", "deletepairing", "listdevices", "deletedevice"];

/// Which phone-facing door a request came through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    Tailnet,
    PairingPort,
    TunnelPhone,
}

/// What the gate decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// No valid device secret (HTTP 401).
    Unauthenticated,
    /// Never for phones on this door, secret or not (HTTP 403).
    Forbidden,
}

/// True for Tailscale addresses: 100.64.0.0/10, fd7a:115c:a1e0::/48, and either
/// written as an IPv4-mapped IPv6 address (`::ffff:100.x.y.z`).
pub fn is_tailnet_address(address: &str) -> bool {
    let trimmed = address.trim().trim_start_matches('[').trim_end_matches(']');
    let without_zone = trimmed.split('%').next().unwrap_or("");
    match without_zone.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => is_tailnet_v4(v4),
        Ok(IpAddr::V6(v6)) => v6.to_ipv4_mapped().is_some_and(is_tailnet_v4) || is_tailnet_v6(v6),
        Err(_) => false,
    }
}

fn is_tailnet_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

fn is_tailnet_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
}

/// Decode `%XX` escapes; anything malformed is kept as written.
fn percent_decode(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// The request path without its query, decoded, with empty segments dropped.
fn segments(path: &str) -> Vec<String> {
    let path = path.split(['?', '#']).next().unwrap_or("");
    percent_decode(path).split('/').filter(|s| !s.is_empty()).map(str::to_owned).collect()
}

/// True when `path` names a device-admin method, however it is spelled.
pub fn is_admin_method(path: &str) -> bool {
    let parts = segments(path);
    // Any spelling that ends in `<service>/<method>` counts, whatever prefix the router accepts.
    parts.windows(2).any(|w| {
        w[0].eq_ignore_ascii_case(SERVICE)
            && ADMIN_METHODS.iter().any(|m| w[1].eq_ignore_ascii_case(m))
    })
}

fn is_create_device(path: &str) -> bool {
    path == CREATE_DEVICE_PATH
}

/// Decides requests on the phone-facing doors of one server.
pub struct PhoneGate {
    tailscale: DeviceCheck,
    tunnel: DeviceCheck,
}

impl PhoneGate {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            tailscale: DeviceCheck::new(data_dir, PairingMode::Tailscale),
            tunnel: DeviceCheck::new(data_dir, PairingMode::Tunnel),
        }
    }

    /// `path` is the raw request target; `header` the `X-Coc-Device` value.
    pub fn check(&self, door: Door, path: &str, header: Option<&str>) -> Verdict {
        if is_admin_method(path) {
            return Verdict::Forbidden;
        }
        match door {
            Door::PairingPort if is_create_device(path) => Verdict::Allow,
            Door::PairingPort => Verdict::Forbidden,
            Door::Tailnet if is_create_device(path) => Verdict::Allow,
            Door::Tailnet if self.tailscale.check(header) => Verdict::Allow,
            Door::Tailnet => Verdict::Unauthenticated,
            Door::TunnelPhone if is_create_device(path) || path == RENEW_TUNNEL_ACCESS_PATH => {
                Verdict::Allow
            }
            Door::TunnelPhone if self.tunnel.check(header) => Verdict::Allow,
            Door::TunnelPhone => Verdict::Unauthenticated,
        }
    }
}
