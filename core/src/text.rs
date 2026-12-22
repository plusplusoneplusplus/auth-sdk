//! Byte strings: comparison, case folding, and what may sit in a stored field.

use vstd::prelude::*;

verus! {

/// ASCII lowercase; every other byte is unchanged.
pub open spec fn low(b: u8) -> u8 {
    if 0x41 <= b <= 0x5a { (b + 0x20) as u8 } else { b }
}

pub open spec fn lowered(s: Seq<u8>) -> Seq<u8> {
    s.map_values(|b: u8| low(b))
}

pub fn lower(b: u8) -> (r: u8)
    ensures
        r == low(b),
{
    if 0x41 <= b && b <= 0x5a { b + 0x20 } else { b }
}

/// Equality ignoring ASCII case.
pub fn same_ignoring_case(a: &[u8], b: &[u8]) -> (r: bool)
    ensures
        r == (lowered(a@) == lowered(b@)),
{
    if a.len() != b.len() {
        assert(lowered(a@).len() != lowered(b@).len());
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|j: int| 0 <= j < i ==> low(#[trigger] a@[j]) == low(b@[j]),
        decreases a.len() - i,
    {
        if lower(a[i]) != lower(b[i]) {
            assert(lowered(a@)[i as int] != lowered(b@)[i as int]);
            return false;
        }
        i += 1;
    }
    assert(lowered(a@) =~= lowered(b@));
    true
}

pub fn same(a: &[u8], b: &[u8]) -> (r: bool)
    ensures
        r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] a@[j] == b@[j],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

/// Equality of two hashes that always reads every byte.
pub fn same_hash(a: &[u8], b: &[u8]) -> (r: bool)
    ensures
        r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            diff == 0 <==> forall|j: int| 0 <= j < i ==> #[trigger] a@[j] == b@[j],
        decreases a.len() - i,
    {
        let (x, y) = (a[i], b[i]);
        assert(diff | (x ^ y) == 0 <==> diff == 0 && x == y) by (bit_vector);
        diff = diff | (x ^ y);
        i += 1;
    }
    assert(diff == 0 ==> a@ =~= b@);
    diff == 0
}

/// Whether the character starting at `i` is a control character: C0 and DEL are single
/// bytes, C1 controls (U+0080..U+009F) are `0xC2 0x80..=0x9F`.
pub open spec fn control_at(s: Seq<u8>, i: int) -> bool {
    s[i] < 0x20 || s[i] == 0x7f || (s[i] == 0xc2 && i + 1 < s.len() && 0x80 <= s[i + 1] <= 0x9f)
}

/// Non-empty and free of control characters.
pub open spec fn clean(s: Seq<u8>) -> bool {
    s.len() > 0 && forall|i: int| 0 <= i < s.len() ==> !#[trigger] control_at(s, i)
}

/// Text that may sit in one field of a record. For valid UTF-8 this equals
/// `!s.is_empty() && !s.chars().any(char::is_control)` (a unit test checks every code point).
pub fn field(value: &[u8]) -> (r: bool)
    ensures
        r == clean(value@),
{
    if value.len() == 0 {
        return false;
    }
    let mut i: usize = 0;
    while i < value.len()
        invariant
            i <= value.len(),
            forall|j: int| 0 <= j < i ==> !#[trigger] control_at(value@, j),
        decreases value.len() - i,
    {
        let b = value[i];
        if b < 0x20 || b == 0x7f || (b == 0xc2 && value.len() - i > 1 && value[i + 1] >= 0x80
            && value[i + 1] <= 0x9f) {
            assert(control_at(value@, i as int));
            return false;
        }
        i += 1;
    }
    true
}

pub open spec fn hex_digit(b: u8) -> bool {
    0x30 <= b <= 0x39 || 0x41 <= b <= 0x46 || 0x61 <= b <= 0x66
}

pub open spec fn guid_spec(s: Seq<u8>) -> bool {
    s.len() == 36 && forall|i: int|
        0 <= i < 36 ==> if i == 8 || i == 13 || i == 18 || i == 23 {
            #[trigger] s[i] == 0x2d
        } else {
            hex_digit(s[i])
        }
}

/// GUID syntax: 36 bytes, hyphens at 8, 13, 18, 23, hex digits elsewhere.
pub fn guid(value: &[u8]) -> (r: bool)
    ensures
        r == guid_spec(value@),
{
    if value.len() != 36 {
        return false;
    }
    let mut i: usize = 0;
    while i < 36
        invariant
            i <= 36,
            value.len() == 36,
            forall|j: int|
                0 <= j < i ==> if j == 8 || j == 13 || j == 18 || j == 23 {
                    #[trigger] value@[j] == 0x2d
                } else {
                    hex_digit(value@[j])
                },
        decreases 36 - i,
    {
        let b = value[i];
        let ok = if i == 8 || i == 13 || i == 18 || i == 23 {
            b == 0x2d
        } else {
            (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66)
        };
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Spec ST-3: lowercasing a key part never changes whether it is a GUID.
pub proof fn lemma_guid_ignores_case(s: Seq<u8>)
    ensures
        guid_spec(lowered(s)) == guid_spec(s),
{
    if s.len() == 36 {
        assert(forall|i: int| 0 <= i < 36 ==> #[trigger] lowered(s)[i] == low(s[i]));
        if guid_spec(lowered(s)) {
            assert forall|i: int| 0 <= i < 36 implies if i == 8 || i == 13 || i == 18 || i == 23 {
                #[trigger] s[i] == 0x2d
            } else {
                hex_digit(s[i])
            } by {
                assert(lowered(s)[i] == low(s[i]));
            }
        }
    }
}

/// Spec ID-5: the audience names exactly this client and nothing else.
/// `audiences` is `aud` as a list (a string `aud` is a list of one).
pub fn only_audience(audiences: &[&[u8]], client_id: &[u8]) -> (r: bool)
    ensures
        r <==> audiences@.len() == 1 && audiences@[0]@ == client_id@,
{
    audiences.len() == 1 && same(audiences[0], client_id)
}

} // verus!
