//! SSH pieces of phone pairing: one-time bootstrap keys, phone key checks,
//! host key fingerprints and restricted `authorized_keys` lines.

use super::{PairingError, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

const PHONE_KEY_TYPES: [&str; 2] = ["ecdsa-sha2-nistp256", "ssh-ed25519"];

fn ssh_string(value: &[u8]) -> Vec<u8> {
    let mut out = (value.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(value);
    out
}

/// A fresh Ed25519 key: the 32-byte seed (base64) and its `ssh-ed25519 …` public line.
pub struct BootstrapKey {
    pub seed: String,
    pub public_key: String,
}

pub fn generate_bootstrap_key() -> BootstrapKey {
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    seed.fill(0);
    let mut blob = ssh_string(b"ssh-ed25519");
    blob.extend(ssh_string(signing.verifying_key().as_bytes()));
    BootstrapKey {
        seed: STANDARD.encode(signing.to_bytes()),
        public_key: format!("ssh-ed25519 {}", STANDARD.encode(blob)),
    }
}

/// Check a phone's public key line and return its `type base64` part, without any comment.
pub fn parse_phone_key(line: &str) -> Result<String> {
    let mut parts = line.split_whitespace();
    let (Some(kind), Some(data)) = (parts.next(), parts.next()) else {
        return Err(PairingError::invalid(
            "public_key must be an ecdsa-sha2-nistp256 or ssh-ed25519 key",
        ));
    };
    if !PHONE_KEY_TYPES.contains(&kind) {
        return Err(PairingError::invalid(
            "public_key must be an ecdsa-sha2-nistp256 or ssh-ed25519 key",
        ));
    }
    let blob =
        STANDARD.decode(data).map_err(|_| PairingError::invalid("public_key is malformed"))?;
    let inner = (blob.len() >= 4)
        .then(|| {
            let len = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
            blob.get(4..4 + len)
        })
        .flatten();
    if inner != Some(kind.as_bytes()) {
        return Err(PairingError::invalid("public_key is malformed"));
    }
    Ok(format!("{kind} {data}"))
}

/// OpenSSH-style fingerprints (`SHA256:…`) of the `ssh_host_*_key.pub` files in `dir`.
pub fn read_host_key_fingerprints(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with("ssh_host_") && n.ends_with("_key.pub"))
        .collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|name| {
            let text = fs::read_to_string(dir.join(name)).ok()?;
            let data = STANDARD.decode(text.split_whitespace().nth(1)?).ok()?;
            Some(format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(data))))
        })
        .collect()
}

/// `authorized_keys` line that may only forward to `127.0.0.1:<port>`.
pub fn restricted_key_line(key: &str, port: u16, tag: &str) -> String {
    format!("restrict,port-forwarding,permitopen=\"127.0.0.1:{port}\" {key} {tag}")
}

/// Rewrite `file` through `edit`, atomically, mode 0600. A missing file starts empty.
pub fn edit_authorized_keys(
    file: &Path,
    edit: impl FnOnce(Vec<String>) -> Vec<String>,
) -> Result<()> {
    let lines = match fs::read_to_string(file) {
        Ok(text) => text.split('\n').filter(|l| !l.is_empty()).map(str::to_owned).collect(),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = file.parent() {
                fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
            Vec::new()
        }
        Err(e) => return Err(e.into()),
    };
    let next = edit(lines);
    let mut tmp = file.as_os_str().to_owned();
    tmp.push(".coc-tmp");
    let tmp = Path::new(&tmp);
    let body = if next.is_empty() { String::new() } else { format!("{}\n", next.join("\n")) };
    super::write_private(tmp, body.as_bytes())?;
    fs::rename(tmp, file)?;
    Ok(())
}

/// Drop lines ending with ` <tag>`.
pub fn without_tag(lines: Vec<String>, tag: &str) -> Vec<String> {
    let suffix = format!(" {tag}");
    lines.into_iter().filter(|l| !l.trim_end().ends_with(&suffix)).collect()
}
