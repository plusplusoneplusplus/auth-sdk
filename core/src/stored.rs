//! What is written to a credential store: hashed key parts and the refresh-token record.

#[cfg(verus_only)]
use crate::text::{clean, control_at, low, lowered};
use crate::text::{field, lower, same};
use vstd::bytes::*;
use vstd::prelude::*;
use vstd::slice::slice_subrange;

verus! {

/// Eight bytes, big-endian.
pub open spec fn be8(x: u64) -> Seq<u8> {
    spec_u64_to_le_bytes(x).reverse()
}

proof fn lemma_be8(x: u64, y: u64)
    ensures
        be8(x).len() == 8,
        be8(x) == be8(y) ==> x == y,
{
    lemma_auto_spec_u64_to_from_le_bytes();
    if be8(x) == be8(y) {
        assert(be8(x).reverse() =~= spec_u64_to_le_bytes(x));
        assert(be8(y).reverse() =~= spec_u64_to_le_bytes(y));
    }
}

/// Spec ST-2: each part as its 8-byte big-endian length, then its bytes.
pub open spec fn encoded(parts: Seq<Seq<u8>>) -> Seq<u8>
    decreases parts.len(),
{
    if parts.len() == 0 {
        Seq::empty()
    } else {
        be8(parts[0].len() as u64) + parts[0] + encoded(parts.drop_first())
    }
}

pub open spec fn views(parts: Seq<&[u8]>) -> Seq<Seq<u8>> {
    parts.map_values(|p: &[u8]| p@)
}

/// The encoding hashed into credential keys.
pub fn length_prefixed(parts: &[&[u8]]) -> (out: Vec<u8>)
    ensures
        out@ == encoded(views(parts@)),
{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    proof {
        assert(views(parts@).skip(0) =~= views(parts@));
        assert(out@ + encoded(views(parts@)) =~= encoded(views(parts@)));
    }
    while i < parts.len()
        invariant
            i <= parts.len(),
            out@ + encoded(views(parts@).skip(i as int)) == encoded(views(parts@)),
        decreases parts.len() - i,
    {
        let part = parts[i];
        let ghost rest = views(parts@).skip(i as int);
        let ghost before = out@;
        let len = u64_to_le_bytes(part.len() as u64);
        proof {
            lemma_be8(part.len() as u64, 0);
        }
        let mut k: usize = 8;
        while k > 0
            invariant
                k <= 8,
                len.len() == 8,
                len@.len() == 8,
                out@ =~= before + len@.reverse().take(8 - k),
            decreases k,
        {
            k -= 1;
            out.push(len[k]);
        }
        let mut j: usize = 0;
        while j < part.len()
            invariant
                j <= part.len(),
                out@ =~= before + len@.reverse() + part@.take(j as int),
            decreases part.len() - j,
        {
            out.push(part[j]);
            j += 1;
        }
        proof {
            assert(rest[0] == part@);
            assert(rest.drop_first() =~= views(parts@).skip(i as int + 1));
            assert(part@.take(part.len() as int) =~= part@);
            assert(out@ + encoded(rest.drop_first()) =~= before + encoded(rest));
        }
        i += 1;
    }
    assert(views(parts@).skip(parts.len() as int) =~= Seq::empty());
    assert(out@ + Seq::<u8>::empty() =~= out@);
    out
}

/// Distinct part lists never hash the same input.
pub proof fn lemma_encoding_is_injective(a: Seq<Seq<u8>>, b: Seq<Seq<u8>>)
    requires
        encoded(a) == encoded(b),
        forall|i: int| 0 <= i < a.len() ==> (#[trigger] a[i]).len() <= u64::MAX,
        forall|i: int| 0 <= i < b.len() ==> (#[trigger] b[i]).len() <= u64::MAX,
    ensures
        a == b,
    decreases a.len(),
{
    if a.len() == 0 {
        if b.len() > 0 {
            lemma_be8(b[0].len() as u64, 0);
            assert(encoded(b).len() >= 8);
        }
        assert(a =~= b);
    } else {
        lemma_be8(a[0].len() as u64, 0);
        assert(encoded(a).len() >= 8);
        assert(b.len() > 0);
        let (x, y) = (a[0].len() as u64, b[0].len() as u64);
        lemma_be8(y, 0);
        assert(encoded(a).take(8) =~= be8(x));
        assert(encoded(b).take(8) =~= be8(y));
        lemma_be8(x, y);
        let end = 8 + a[0].len() as int;
        assert(encoded(a).subrange(8, end) =~= a[0]);
        assert(encoded(b).subrange(8, end) =~= b[0]);
        assert(encoded(a).skip(end) =~= encoded(a.drop_first()));
        assert(encoded(b).skip(end) =~= encoded(b.drop_first()));
        assert forall|i: int| 0 <= i < a.drop_first().len() implies (#[trigger] a.drop_first()[i]).len()
            <= u64::MAX by {
            assert(a.drop_first()[i] == a[i + 1]);
        }
        assert forall|i: int| 0 <= i < b.drop_first().len() implies (#[trigger] b.drop_first()[i]).len()
            <= u64::MAX by {
            assert(b.drop_first()[i] == b[i + 1]);
        }
        lemma_encoding_is_injective(a.drop_first(), b.drop_first());
        assert(a =~= seq![a[0]] + a.drop_first());
        assert(b =~= seq![b[0]] + b.drop_first());
    }
}

/// `v1\n<tenant>\n<object id>\n`, tenant and object id lowercased.
pub open spec fn header(tenant: Seq<u8>, object_id: Seq<u8>) -> Seq<u8> {
    seq![0x76u8, 0x31, 0x0a] + lowered(tenant) + seq![0x0au8] + lowered(object_id) + seq![0x0au8]
}

fn push_lowered(out: &mut Vec<u8>, part: &[u8])
    ensures
        final(out)@ == old(out)@ + lowered(part@),
{
    let ghost before = out@;
    let mut i: usize = 0;
    while i < part.len()
        invariant
            i <= part.len(),
            out@ =~= before + lowered(part@).take(i as int),
        decreases part.len() - i,
    {
        out.push(lower(part[i]));
        i += 1;
    }
    assert(lowered(part@).take(part.len() as int) =~= lowered(part@));
}

fn write_header(tenant: &[u8], object_id: &[u8]) -> (out: Vec<u8>)
    ensures
        out@ == header(tenant@, object_id@),
{
    let mut out: Vec<u8> = Vec::new();
    out.push(0x76);
    out.push(0x31);
    out.push(0x0a);
    assert(out@ =~= seq![0x76u8, 0x31, 0x0a]);
    push_lowered(&mut out, tenant);
    out.push(0x0a);
    push_lowered(&mut out, object_id);
    out.push(0x0a);
    assert(out@ =~= header(tenant@, object_id@));
    out
}

/// Spec ST-4: `v1\n<tenant>\n<object id>\n<refresh token>`, tenant and object id lowercased.
/// `None` when any field is empty or holds a control character.
pub fn encode_record(tenant: &[u8], object_id: &[u8], refresh: &[u8]) -> (r: Option<Vec<u8>>)
    ensures
        r is Some <==> clean(tenant@) && clean(object_id@) && clean(refresh@),
        r matches Some(out) ==> out@ == header(tenant@, object_id@) + refresh@,
{
    if !field(tenant) || !field(object_id) || !field(refresh) {
        return None;
    }
    let mut out = write_header(tenant, object_id);
    let ghost before = out@;
    let mut i: usize = 0;
    while i < refresh.len()
        invariant
            i <= refresh.len(),
            out@ =~= before + refresh@.take(i as int),
        decreases refresh.len() - i,
    {
        out.push(refresh[i]);
        i += 1;
    }
    assert(refresh@.take(refresh.len() as int) =~= refresh@);
    Some(out)
}

pub open spec fn decoded(value: Seq<u8>, tenant: Seq<u8>, object_id: Seq<u8>) -> Option<Seq<u8>> {
    let h = header(tenant, object_id);
    if clean(tenant) && clean(object_id) && value.len() > h.len() && value.take(h.len() as int) == h
        && clean(value.skip(h.len() as int)) {
        Some(value.skip(h.len() as int))
    } else {
        None
    }
}

/// Spec ST-4: the refresh token of a record written for exactly this tenant and object id
/// (compared lowercased), or `None` for any other layout. A token is never empty and never
/// holds a control character, whatever was stored.
pub fn decode_record<'a>(value: &'a [u8], tenant: &[u8], object_id: &[u8]) -> (r: Option<&'a [u8]>)
    ensures
        r is Some == decoded(value@, tenant@, object_id@) is Some,
        r matches Some(token) ==> decoded(value@, tenant@, object_id@) == Some(token@) && clean(token@),
{
    if !field(tenant) || !field(object_id) {
        return None;
    }
    let expected = write_header(tenant, object_id);
    let n = expected.len();
    if value.len() <= n || !same(slice_subrange(value, 0, n), expected.as_slice()) {
        assert(value@.len() >= n ==> value@.subrange(0, n as int) =~= value@.take(n as int));
        return None;
    }
    let token = slice_subrange(value, n, value.len());
    assert(token@ =~= value@.skip(n as int));
    assert(value@.subrange(0, n as int) =~= value@.take(n as int));
    if field(token) { Some(token) } else { None }
}

proof fn lemma_no_newline(s: Seq<u8>)
    requires
        clean(s),
    ensures
        forall|i: int| 0 <= i < s.len() ==> #[trigger] lowered(s)[i] != 0x0a,
{
    assert forall|i: int| 0 <= i < s.len() implies #[trigger] lowered(s)[i] != 0x0a by {
        assert(!control_at(s, i));
        assert(lowered(s)[i] == low(s[i]));
    }
}

/// Text before the first newline is unambiguous.
proof fn lemma_split_at_newline(a: Seq<u8>, x: Seq<u8>, b: Seq<u8>, y: Seq<u8>)
    requires
        a + seq![0x0au8] + x == b + seq![0x0au8] + y,
        forall|i: int| 0 <= i < a.len() ==> #[trigger] a[i] != 0x0a,
        forall|i: int| 0 <= i < b.len() ==> #[trigger] b[i] != 0x0a,
    ensures
        a == b,
        x == y,
{
    let l = a + seq![0x0au8] + x;
    let r = b + seq![0x0au8] + y;
    if a.len() < b.len() {
        assert(l[a.len() as int] == 0x0a);
        assert(r[a.len() as int] == b[a.len() as int]);
    }
    if b.len() < a.len() {
        assert(r[b.len() as int] == 0x0a);
        assert(l[b.len() as int] == a[b.len() as int]);
    }
    assert(l.take(a.len() as int) =~= a);
    assert(r.take(b.len() as int) =~= b);
    assert(l.skip(a.len() as int + 1) =~= x);
    assert(r.skip(b.len() as int + 1) =~= y);
}

/// A record reads back to its token for its own account in any letter case, and to nothing
/// for every other account.
pub proof fn lemma_record_binds_account(
    tenant: Seq<u8>,
    object_id: Seq<u8>,
    refresh: Seq<u8>,
    other_tenant: Seq<u8>,
    other_object: Seq<u8>,
)
    requires
        clean(tenant),
        clean(object_id),
        clean(refresh),
        clean(other_tenant),
        clean(other_object),
    ensures
        ({
            let read = decoded(header(tenant, object_id) + refresh, other_tenant, other_object);
            if lowered(tenant) == lowered(other_tenant) && lowered(object_id) == lowered(other_object) {
                read == Some(refresh)
            } else {
                read is None
            }
        }),
{
    let h = header(tenant, object_id);
    let o = header(other_tenant, other_object);
    let value = h + refresh;
    assert(value.take(h.len() as int) =~= h);
    assert(value.skip(h.len() as int) =~= refresh);
    if decoded(value, other_tenant, other_object) is Some {
        let rest = value.skip(o.len() as int);
        let nl = seq![0x0au8];
        assert(value =~= o + rest);
        let l = lowered(object_id) + nl + refresh;
        let r = lowered(other_object) + nl + rest;
        assert(value.skip(3) =~= lowered(tenant) + nl + l);
        assert(value.skip(3) =~= lowered(other_tenant) + nl + r);
        lemma_no_newline(tenant);
        lemma_no_newline(object_id);
        lemma_no_newline(other_tenant);
        lemma_no_newline(other_object);
        lemma_split_at_newline(lowered(tenant), l, lowered(other_tenant), r);
        lemma_split_at_newline(lowered(object_id), refresh, lowered(other_object), rest);
    }
}

} // verus!
