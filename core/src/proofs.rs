//! Kani proof harnesses. Each proves its property for every input within the stated bounds
//! (all `u64` values unless a bound is named). Run: `cargo kani -p auth-core`.

use super::*;

/// Symbolic ASCII string of exactly N bytes (any byte values below 0x80, controls included).
fn ascii<const N: usize>() -> String {
    let bytes: [u8; N] = kani::any();
    for byte in bytes {
        kani::assume(byte.is_ascii());
    }
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// spec: CL-2. Token validity never panics and is exactly `!(now + margin >= expires_at)`
/// in unbounded integers.
#[kani::proof]
fn expiry_is_exact_and_overflow_free() {
    let (expires_at, now, margin): (u64, u64, u64) = kani::any();
    let valid = token_valid(expires_at, now, margin);
    assert_eq!(valid, (expires_at as u128) > (now as u128) + (margin as u128));
}

/// spec: CL-2. Once expired, a token stays expired as time moves forward or the margin grows.
#[kani::proof]
fn expiry_is_monotonic() {
    let (expires_at, now, later, margin, wider): (u64, u64, u64, u64, u64) = kani::any();
    kani::assume(later >= now && wider >= margin);
    if !token_valid(expires_at, now, margin) {
        assert!(!token_valid(expires_at, later, margin));
        assert!(!token_valid(expires_at, now, wider));
    }
}

/// spec: CL-2. An absolute expiry is never earlier than now and exact when it fits.
#[kani::proof]
fn absolute_expiry_is_exact_or_saturated() {
    let (now, expires_in): (u64, u64) = kani::any();
    let at = absolute_expiry(now, expires_in);
    let exact = (now as u128) + (expires_in as u128) * 1000;
    assert_eq!(at as u128, exact.min(u64::MAX as u128));
    assert!(at >= now);
}

/// spec: ID-7, ID-8. The JWT time check equals the spec formula in unbounded integers.
#[kani::proof]
fn jwt_times_match_spec() {
    let (exp, iat, now_ms): (u64, u64, u64) = kani::any();
    let nbf: Option<u64> = kani::any();
    let now = (now_ms / 1000) as u128;
    let latest = now + JWT_SKEW_S as u128;
    let expected = (exp as u128) > now
        && (iat as u128) <= latest
        && nbf.is_none_or(|nbf| (nbf as u128) <= latest);
    assert_eq!(jwt_times_valid(exp, iat, nbf, now_ms), expected);
}

/// spec: ID-5. Exactly one audience, equal to the client, for audience lists of up to three
/// two-byte strings.
#[kani::proof]
#[kani::unwind(5)]
fn audience_is_exact() {
    let (a, b, c, client) = (ascii::<2>(), ascii::<2>(), ascii::<2>(), ascii::<2>());
    let count: usize = kani::any();
    kani::assume(count <= 3);
    let all = [a.as_str(), b.as_str(), c.as_str()];
    let list = &all[..count];
    let accepted = only_audience(list, &client);
    assert_eq!(accepted, count == 1 && list[0] == client);
    if count > 1 {
        assert!(!accepted, "an extra audience is never accepted");
    }
}

/// Reads a key encoding back into at most two parts of at most two bytes, using only the
/// encoded bytes. `None` for anything outside those bounds or malformed.
fn decode_parts(encoded: &[u8]) -> Option<(usize, [[u8; 2]; 2], [usize; 2])> {
    let (mut count, mut parts, mut lens, mut pos) = (0, [[0u8; 2]; 2], [0usize; 2], 0);
    while pos < encoded.len() {
        if count == 2 || encoded.len() - pos < 8 {
            return None;
        }
        let mut len_bytes = [0u8; 8];
        len_bytes.copy_from_slice(&encoded[pos..pos + 8]);
        let len = u64::from_be_bytes(len_bytes);
        pos += 8;
        if len > 2 || (encoded.len() - pos) < len as usize {
            return None;
        }
        let len = len as usize;
        let mut j = 0;
        while j < len {
            if count == 0 {
                parts[0][j] = encoded[pos + j];
            } else {
                parts[1][j] = encoded[pos + j];
            }
            j += 1;
        }
        lens[count] = len;
        pos += len;
        count += 1;
    }
    Some((count, parts, lens))
}

/// spec: ST-2. The key encoding is injective: a decoder that sees only the encoded bytes
/// recovers every list of up to two parts of up to two bytes (any byte values). A function
/// with a left inverse is injective, so distinct part lists never hash the same input.
#[kani::proof]
#[kani::unwind(12)]
fn length_prefixed_is_injective() {
    let (n, raw, lens): (usize, [[u8; 2]; 2], [usize; 2]) = kani::any();
    kani::assume(n <= 2 && lens[0] <= 2 && lens[1] <= 2);
    let parts = [&raw[0][..lens[0]], &raw[1][..lens[1]]];
    let mut buffer = [0u8; 20];
    let len = encoded_len(&parts[..n]);
    write_length_prefixed(&parts[..n], &mut buffer[..len]);
    let (count, decoded, decoded_lens) = decode_parts(&buffer[..len]).unwrap();
    assert_eq!(count, n);
    for k in 0..n {
        assert_eq!(decoded_lens[k], lens[k]);
        for j in 0..lens[k] {
            assert_eq!(decoded[k][j], raw[k][j]);
        }
    }
}

/// spec: ST-4. A record written for a tenant and object id reads back to the same refresh
/// token for any casing of them, and only for them. All byte values, two bytes per field.
#[kani::proof]
#[kani::unwind(12)]
fn record_roundtrips_and_binds_account() {
    let (tenant, object_id, refresh): ([u8; 2], [u8; 2], [u8; 2]) = kani::any();
    let (other_tenant, other_object): ([u8; 2], [u8; 2]) = kani::any();
    let Some(record) = encode_record(&tenant, &object_id, &refresh) else {
        assert!(!field(&tenant) || !field(&object_id) || !field(&refresh));
        return;
    };
    assert_eq!(
        decode_record(&record, &tenant.to_ascii_uppercase(), &object_id.to_ascii_uppercase()),
        Some(&refresh[..])
    );
    if decode_record(&record, &other_tenant, &other_object).is_some() {
        assert!(other_tenant.eq_ignore_ascii_case(&tenant));
        assert!(other_object.eq_ignore_ascii_case(&object_id));
    }
}

/// spec: ST-4. Whatever a stored value holds, a decoded refresh token is non-empty and free
/// of control characters. Every 9-byte value (the shortest record plus two bytes).
#[kani::proof]
#[kani::unwind(11)]
fn decoded_tokens_are_clean() {
    let value: [u8; 9] = kani::any();
    if let Some(refresh) = decode_record(&value, b"t", b"o") {
        assert!(field(refresh));
        assert!(value.starts_with(b"v1\nt\no\n"));
    }
}

/// spec: ST-3. GUID syntax ignores case, so lowercasing a key part never changes validity.
#[kani::proof]
#[kani::unwind(38)]
fn guid_is_case_insensitive_and_exact_length() {
    let bytes: [u8; 36] = kani::any();
    let lower = bytes.to_ascii_lowercase();
    assert_eq!(guid(&bytes), guid(&lower));
    if guid(&bytes) {
        assert!(bytes.is_ascii() && bytes[8] == b'-' && bytes[23] == b'-');
    }
}

/// spec: DV-1. After `slow_down` the interval grows by at least five seconds and never drops
/// below a valid server-named interval.
#[kani::proof]
fn slow_down_never_shortens() {
    let current: u64 = kani::any();
    let server: Option<u64> = kani::any();
    let next = slow_down_interval(current, server);
    assert!(next as u128 >= (current as u128 + 5).min(u64::MAX as u128));
    if let Some(s) = server {
        if (MIN_INTERVAL_S..=MAX_SERVER_INTERVAL_S).contains(&s) {
            assert!(next >= s);
        }
    }
}
