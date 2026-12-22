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
//!
//! Which paths are open, refused or need a device is decided by the proved
//! [`auth_core::pairing::access`]; this module only checks the device secret.

use super::{DeviceCheck, PairingMode};
pub use auth_core::pairing::Door;
use auth_core::pairing::{access, Access};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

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
        match access(door, path.as_bytes()) {
            Access::Never => Verdict::Forbidden,
            Access::Open => Verdict::Allow,
            Access::NeedsDevice => {
                let paired = match door {
                    Door::TunnelPhone => self.tunnel.check(header),
                    Door::Tailnet | Door::PairingPort => self.tailscale.check(header),
                };
                if paired {
                    Verdict::Allow
                } else {
                    Verdict::Unauthenticated
                }
            }
        }
    }
}
