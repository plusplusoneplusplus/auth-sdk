//! Concrete cases for each function; `proofs.rs` covers all inputs within bounds.
use super::*;

#[test]
fn expiry_edges() {
    assert!(token_valid(1_001, 0, 1_000));
    assert!(!token_valid(1_000, 0, 1_000));
    assert!(!token_valid(u64::MAX, u64::MAX, 0));
    assert!(!token_valid(u64::MAX, 1, u64::MAX));
    assert_eq!(absolute_expiry(u64::MAX - 1, 1), u64::MAX);
}

#[test]
fn jwt_time_edges() {
    let now = 2_000_000_000_000;
    assert!(jwt_times_valid(2_000_000_001, 2_000_000_060, Some(2_000_000_060), now));
    assert!(!jwt_times_valid(2_000_000_000, 0, None, now + 999));
    assert!(!jwt_times_valid(2_000_000_001, 2_000_000_061, None, now));
    assert!(!jwt_times_valid(2_000_000_001, 0, Some(2_000_000_061), now));
}

#[test]
fn record_roundtrip_and_rejections() {
    let record = encode_record(b"T", b"O", b"rt").unwrap();
    assert_eq!(record, b"v1\nt\no\nrt");
    assert_eq!(decode_record(&record, b"t", b"O"), Some(&b"rt"[..]));
    assert_eq!(decode_record(&record, b"x", b"o"), None);
    assert_eq!(decode_record(b"v1\nt\no\n", b"t", b"o"), None);
    assert_eq!(decode_record(b"v1\nt\no\nr\nx", b"t", b"o"), None);
    assert_eq!(decode_record(b"v1\nT\no\nrt", b"t", b"o"), None, "stored text is lowercase");
    assert_eq!(encode_record(b"t", b"o", b"a\nb"), None);
    assert_eq!(encode_record(b"", b"o", b"rt"), None);
}

#[test]
fn field_equals_char_is_control_for_every_code_point() {
    for c in (0..=0x10ffffu32).filter_map(char::from_u32) {
        let text = format!("a{c}b");
        assert_eq!(field(text.as_bytes()), !text.chars().any(char::is_control), "{:x}", c as u32);
    }
    assert!(!field(b""));
}

#[test]
fn slow_down_edges() {
    assert_eq!(slow_down_interval(5, None), 10);
    assert_eq!(slow_down_interval(5, Some(2)), 10);
    assert_eq!(slow_down_interval(5, Some(30)), 30);
    assert_eq!(slow_down_interval(5, Some(61)), 10);
    assert_eq!(slow_down_interval(u64::MAX, None), u64::MAX);
}

#[test]
fn guid_syntax() {
    assert!(guid(b"11111111-1111-4111-8111-11111111aBcD"));
    assert!(!guid(b"11111111-1111-4111-8111-11111111111"));
    assert!(!guid(b"11111111x1111-4111-8111-111111111111"));
}

#[test]
fn length_prefixed_layout() {
    let encoded = length_prefixed(&[&[255], &[241, 128]]);
    assert_eq!(
        encoded,
        [&[0, 0, 0, 0, 0, 0, 0, 1, 255][..], &[0, 0, 0, 0, 0, 0, 0, 2, 241, 128]].concat()
    );
}
