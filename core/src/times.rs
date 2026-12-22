//! Expiry arithmetic, JWT time claims and device-flow polling.

use vstd::prelude::*;

verus! {

/// Allowed clock skew for `iat` and `nbf` (spec ID-8).
pub const JWT_SKEW_S: u64 = 60;

/// Device-flow polling bounds (seconds).
pub const MIN_INTERVAL_S: u64 = 1;

pub const MAX_SERVER_INTERVAL_S: u64 = 60;

fn add(a: u64, b: u64) -> (r: u64)
    ensures
        r == if a + b > u64::MAX { u64::MAX as int } else { a + b },
{
    if a > u64::MAX - b { u64::MAX } else { a + b }
}

/// Access-token validity: usable while `expires_at > now + margin`, on unbounded integers,
/// so a clock or margin near `u64::MAX` reads as expired instead of wrapping to "valid".
pub fn token_valid(expires_at_ms: u64, now_ms: u64, margin_ms: u64) -> (r: bool)
    ensures
        r <==> expires_at_ms > now_ms + margin_ms,
{
    expires_at_ms > add(now_ms, margin_ms)
}

/// Absolute expiry from a relative lifetime in seconds, saturating at `u64::MAX`.
pub fn absolute_expiry(now_ms: u64, expires_in_s: u64) -> (r: u64)
    ensures
        r == if now_ms + expires_in_s * 1000 > u64::MAX { u64::MAX as int } else { now_ms + expires_in_s * 1000 },
        r >= now_ms,
{
    if expires_in_s > u64::MAX / 1000 {
        assert(expires_in_s * 1000 > u64::MAX) by (nonlinear_arith)
            requires expires_in_s > u64::MAX / 1000;
        return u64::MAX;
    }
    assert(expires_in_s * 1000 <= u64::MAX) by (nonlinear_arith)
        requires expires_in_s <= u64::MAX / 1000;
    add(now_ms, expires_in_s * 1000)
}

/// ID token time claims (spec ID-7, ID-8): `exp` strictly after now with no skew; `iat`
/// and `nbf` at most [`JWT_SKEW_S`] ahead. `now_ms` is floored to whole seconds.
pub fn jwt_times_valid(exp: u64, iat: u64, nbf: Option<u64>, now_ms: u64) -> (r: bool)
    ensures
        r <==> {
            &&& exp > now_ms / 1000
            &&& iat <= now_ms / 1000 + JWT_SKEW_S
            &&& nbf is Some ==> nbf->0 <= now_ms / 1000 + JWT_SKEW_S
        },
{
    let now = now_ms / 1000;
    let latest = now + JWT_SKEW_S;
    exp > now && iat <= latest && match nbf {
        Some(nbf) => nbf <= latest,
        None => true,
    }
}

/// RFC 8628 §3.5: after `slow_down` the interval grows by 5 seconds "for this and all
/// subsequent requests". A server-named interval (GitHub sends one) is honoured when it is
/// larger and within bounds; it can never shorten the wait.
pub fn slow_down_interval(current_s: u64, server_s: Option<u64>) -> (r: u64)
    ensures
        r >= current_s + 5 || r == u64::MAX,
        server_s matches Some(s) ==> MIN_INTERVAL_S <= s <= MAX_SERVER_INTERVAL_S ==> r >= s,
        r > current_s + 5 ==> server_s == Some(r) && r <= MAX_SERVER_INTERVAL_S,
{
    let grown = add(current_s, 5);
    match server_s {
        Some(s) if s >= MIN_INTERVAL_S && s <= MAX_SERVER_INTERVAL_S && s > grown => s,
        _ => grown,
    }
}

} // verus!
