//! The pure decision logic behind auth-sdk: expiry arithmetic, JWT time checks, the
//! audience rule, key encoding, the stored record layout, GUID syntax and device-flow polling.
//!
//! It has no dependencies so that every function can be proved with
//! [Kani](https://model-checking.github.io/kani/) (`cargo kani -p auth-core`); the proofs
//! are in `proofs.rs` and name the rules of `spec/` they establish. `auth` calls these
//! functions instead of repeating the logic.

#![forbid(unsafe_code)]

/// Access-token validity: usable while `expires_at > now + margin`. Saturating, so a clock or
/// margin near `u64::MAX` reads as expired instead of wrapping to "valid".
pub fn token_valid(expires_at_ms: u64, now_ms: u64, margin_ms: u64) -> bool {
    expires_at_ms > now_ms.saturating_add(margin_ms)
}

/// Absolute expiry from a relative lifetime in seconds, saturating at `u64::MAX`.
pub fn absolute_expiry(now_ms: u64, expires_in_s: u64) -> u64 {
    now_ms.saturating_add(expires_in_s.saturating_mul(1000))
}

/// Allowed clock skew for `iat` and `nbf` (spec ID-8).
pub const JWT_SKEW_S: u64 = 60;

/// ID token time claims (spec ID-7, ID-8): `exp` strictly after now with no skew; `iat`
/// and `nbf` at most [`JWT_SKEW_S`] ahead. `now_ms` is floored to whole seconds.
pub fn jwt_times_valid(exp: u64, iat: u64, nbf: Option<u64>, now_ms: u64) -> bool {
    let now = now_ms / 1000;
    let latest = now.saturating_add(JWT_SKEW_S);
    exp > now && iat <= latest && nbf.is_none_or(|nbf| nbf <= latest)
}

/// Spec ID-5: the audience names exactly this client and nothing else.
/// `audiences` is `aud` as a list (a string `aud` is a list of one).
pub fn only_audience(audiences: &[&str], client_id: &str) -> bool {
    audiences.len() == 1 && audiences[0] == client_id
}

/// Spec ST-2: each part as its 8-byte big-endian length, then its bytes. Injective, so
/// distinct part lists never hash the same input.
pub fn length_prefixed(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0u8; encoded_len(parts)];
    write_length_prefixed(parts, &mut out);
    out
}

/// Bytes [`length_prefixed`] produces for `parts`.
pub fn encoded_len(parts: &[&[u8]]) -> usize {
    parts.iter().map(|part| 8 + part.len()).sum()
}

/// Writes the [`length_prefixed`] encoding into `out`, which must be exactly
/// [`encoded_len`] bytes. Separate from the allocation so Kani can prove it on a fixed buffer.
pub fn write_length_prefixed(parts: &[&[u8]], out: &mut [u8]) {
    let mut pos = 0;
    for part in parts {
        out[pos..pos + 8].copy_from_slice(&(part.len() as u64).to_be_bytes());
        out[pos + 8..pos + 8 + part.len()].copy_from_slice(part);
        pos += 8 + part.len();
    }
}

/// GUID syntax: 36 bytes, hyphens at 8, 13, 18, 23, hex digits elsewhere.
pub fn guid(value: &[u8]) -> bool {
    value.len() == 36
        && value.iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// Text that may sit in one field of a record: non-empty and free of control characters.
/// Works on UTF-8 bytes: C0 controls and DEL are single bytes, C1 controls (U+0080..U+009F)
/// are `0xC2 0x80..=0x9F`. For valid UTF-8 this equals `!s.chars().any(char::is_control)`
/// (checked over every code point by a unit test).
pub fn field(value: &[u8]) -> bool {
    if value.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < value.len() {
        let b = value[i];
        if b < 0x20
            || b == 0x7f
            || (b == 0xc2 && i + 1 < value.len() && (0x80..=0x9f).contains(&value[i + 1]))
        {
            return false;
        }
        i += 1;
    }
    true
}

fn eq_lowercase(stored: &[u8], expected: &[u8]) -> bool {
    if stored.len() != expected.len() {
        return false;
    }
    let mut i = 0;
    while i < stored.len() {
        if stored[i] != expected[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

/// Spec ST-4: `v1\n<tenant>\n<object id>\n<refresh token>`, tenant and object id lowercased.
/// `None` when any field is empty or holds a control character.
pub fn encode_record(tenant: &[u8], object_id: &[u8], refresh: &[u8]) -> Option<Vec<u8>> {
    if !field(tenant) || !field(object_id) || !field(refresh) {
        return None;
    }
    let mut out = Vec::with_capacity(6 + tenant.len() + object_id.len() + refresh.len());
    out.extend_from_slice(b"v1\n");
    out.extend(tenant.iter().map(u8::to_ascii_lowercase));
    out.push(b'\n');
    out.extend(object_id.iter().map(u8::to_ascii_lowercase));
    out.push(b'\n');
    out.extend_from_slice(refresh);
    Some(out)
}

/// Spec ST-4: the refresh token of a record written for exactly this tenant and object id
/// (compared lowercased), or `None` for any other layout.
pub fn decode_record<'a>(value: &'a [u8], tenant: &[u8], object_id: &[u8]) -> Option<&'a [u8]> {
    // Positions of the first three newlines; the token is everything after the third.
    let mut breaks = [0usize; 3];
    let mut found = 0;
    let mut i = 0;
    while i < value.len() && found < 3 {
        if value[i] == b'\n' {
            breaks[found] = i;
            found += 1;
        }
        i += 1;
    }
    if found < 3
        || &value[..breaks[0]] != b"v1"
        || !eq_lowercase(&value[breaks[0] + 1..breaks[1]], tenant)
        || !eq_lowercase(&value[breaks[1] + 1..breaks[2]], object_id)
    {
        return None;
    }
    let refresh = &value[breaks[2] + 1..];
    field(refresh).then_some(refresh)
}

/// Device-flow polling bounds (seconds).
pub const MIN_INTERVAL_S: u64 = 1;
pub const MAX_SERVER_INTERVAL_S: u64 = 60;

/// RFC 8628 §3.5: after `slow_down` the interval grows by 5 seconds "for this and all
/// subsequent requests". A server-named interval (GitHub sends one) is honoured when it is
/// larger and within bounds; it can never shorten the wait.
pub fn slow_down_interval(current_s: u64, server_s: Option<u64>) -> u64 {
    let grown = current_s.saturating_add(5);
    match server_s {
        Some(s) if (MIN_INTERVAL_S..=MAX_SERVER_INTERVAL_S).contains(&s) => grown.max(s),
        _ => grown,
    }
}

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests;
