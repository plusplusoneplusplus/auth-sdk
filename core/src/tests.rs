//! Concrete cases for each function; the `ensures` clauses are proved for all inputs.
use super::*;
use crate::pairing::*;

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

#[test]
fn audience_edges() {
    assert!(only_audience(&[b"app"], b"app"));
    assert!(!only_audience(&[b"app", b"app"], b"app"));
    assert!(!only_audience(&[b"App"], b"app"));
    assert!(!only_audience(&[], b"app"));
}

#[test]
fn hashes_compare_whole() {
    assert!(same_hash(b"abc", b"abc"));
    assert!(!same_hash(b"abc", b"abd") && !same_hash(b"abc", b"bbc") && !same_hash(b"abc", b"ab"));
}

// spec: PA-9
#[test]
fn wrong_codes_run_out_and_come_back() {
    let mut failures = Failures::new();
    for i in 0..10 {
        assert!(failures.may_try(1_000 + i));
        failures.failed(1_000 + i);
    }
    assert!(!failures.may_try(1_009));
    assert!(!failures.may_try(60_999));
    assert!(failures.may_try(61_000));
    failures.failed(61_000);
    assert!(!failures.may_try(61_000));
}

// spec: PA-12
#[test]
fn admin_methods_are_refused_however_spelled() {
    for path in [
        "/rpc/coc.v1.ServerService/CreatePairing",
        "/rpc//COC.V1.serverservice/%43reatePairing?x",
        "/rpc/coc.v1.ServerService%2fListDevices",
        "/rpc/coc.v1.ServerService/./DeleteDevice",
        "/rpc/coc.v1.ServerService/x/../DeletePairing",
        "/rpc/coc.v1.ServerService/%2e/DeletePairing/",
        r"/rpc\coc.v1.ServerService\CreatePairing",
        "/rpc/coc.v1.ServerService/%5cCreatePairing#x",
    ] {
        for door in [Door::Tailnet, Door::PairingPort, Door::TunnelPhone] {
            assert_eq!(access(door, path.as_bytes()), Access::Never, "{path}");
        }
    }
}

// spec: PA-11, PA-13
#[test]
fn doors_open_only_their_own_paths() {
    let create = b"/rpc/coc.v1.ServerService/CreateDevice";
    let renew = b"/rpc/coc.v1.ServerService/RenewTunnelAccess";
    let chat = b"/rpc/coc.v1.ChatService/ListDevices?next=/coc.v1.ServerService/ListDevices";
    for door in [Door::Tailnet, Door::PairingPort, Door::TunnelPhone] {
        assert_eq!(access(door, create), Access::Open);
    }
    assert_eq!(access(Door::TunnelPhone, renew), Access::Open);
    assert_eq!(access(Door::Tailnet, renew), Access::NeedsDevice);
    assert_eq!(access(Door::PairingPort, renew), Access::Never);
    assert_eq!(access(Door::Tailnet, chat), Access::NeedsDevice);
    assert_eq!(access(Door::PairingPort, chat), Access::Never);
    assert_eq!(
        access(Door::Tailnet, b"/rpc/coc.v1.ServerService/CreateDevice/"),
        Access::NeedsDevice
    );
}
