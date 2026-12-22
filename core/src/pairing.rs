//! Phone pairing: the limit on wrong codes, and what a request may do at each phone door.

#[cfg(verus_only)]
use crate::text::lowered;
use crate::text::{same, same_ignoring_case};
use vstd::prelude::*;

verus! {

/// Wrong pairing codes tolerated per [`FAILURE_PERIOD_MS`] before every claim is refused.
pub const MAX_FAILED_CLAIMS: usize = 10;

pub const FAILURE_PERIOD_MS: u64 = 60_000;

/// Recent wrong pairing codes, oldest first (spec PA-9). The proofs assume the clock does
/// not run backwards; each promise about a call says so with `on_time`.
#[allow(dead_code)] // `all` and `clock` exist only in the proofs.
pub struct Failures {
    recent: Vec<u64>,
    /// Every wrong code ever counted, and the latest time seen.
    all: Ghost<Seq<u64>>,
    clock: Ghost<u64>,
}

/// At most ten wrong codes in any minute: the eleventh comes a minute after the first.
pub open spec fn at_most_ten_a_minute(all: Seq<u64>) -> bool {
    forall|i: int|
        0 <= i && i + MAX_FAILED_CLAIMS < all.len() ==> #[trigger] all[i] + FAILURE_PERIOD_MS <= all[i
            + MAX_FAILED_CLAIMS]
}

impl Failures {
    pub closed spec fn recent(self) -> Seq<u64> {
        self.recent@
    }

    pub closed spec fn all(self) -> Seq<u64> {
        self.all@
    }

    pub closed spec fn on_time(self, now: u64) -> bool {
        self.clock@ <= now
    }

    pub closed spec fn inv(self) -> bool {
        let (r, a) = (self.recent@, self.all@);
        let gone = a.len() - r.len();
        &&& r.len() <= MAX_FAILED_CLAIMS
        &&& 0 <= gone
        &&& r == a.skip(gone)
        &&& forall|i: int| 0 <= i < gone ==> #[trigger] a[i] + FAILURE_PERIOD_MS <= self.clock@
        &&& forall|i: int| 0 <= i < a.len() ==> #[trigger] a[i] <= self.clock@
        &&& at_most_ten_a_minute(a)
    }

    #[allow(clippy::new_without_default)]
    pub fn new() -> (r: Self)
        ensures
            r.inv(),
            r.all() == Seq::<u64>::empty(),
            forall|now: u64| r.on_time(now),
    {
        let r = Failures { recent: Vec::new(), all: Ghost(Seq::empty()), clock: Ghost(0) };
        assert(r.recent@ =~= r.all@.skip(0));
        r
    }

    /// Whether a code may be checked at `now`. Forgets failures a minute old, so a refusal
    /// ends when the oldest counted failure is a minute old.
    pub fn may_try(&mut self, now: u64) -> (r: bool)
        ensures
            r == (final(self).recent().len() < MAX_FAILED_CLAIMS),
            final(self).recent().len() > 0 ==> now - final(self).recent()[0] < FAILURE_PERIOD_MS,
            final(self).all() == old(self).all(),
            old(self).inv() && old(self).on_time(now) ==> final(self).inv() && final(self).on_time(
                now,
            ),
    {
        let ghost start = *self;
        let mut gone: usize = 0;
        while gone < self.recent.len() && now >= self.recent[gone] && now - self.recent[gone]
            >= FAILURE_PERIOD_MS
            invariant
                gone <= self.recent.len(),
                *self == start,
                forall|i: int| 0 <= i < gone ==> #[trigger] self.recent@[i] + FAILURE_PERIOD_MS <= now,
            decreases self.recent.len() - gone,
        {
            gone += 1;
        }
        let mut kept: Vec<u64> = Vec::new();
        let mut i = gone;
        while i < self.recent.len()
            invariant
                gone <= i <= self.recent.len(),
                *self == start,
                kept@ =~= self.recent@.subrange(gone as int, i as int),
            decreases self.recent.len() - i,
        {
            kept.push(self.recent[i]);
            i += 1;
        }
        self.recent = kept;
        proof {
            if start.inv() && start.on_time(now) {
                self.clock@ = now;
                let a = start.all@;
                let n = a.len() - start.recent.len();
                assert(self.recent@ =~= a.skip(n + gone));
                assert forall|i: int| 0 <= i < n + gone implies #[trigger] a[i] + FAILURE_PERIOD_MS
                    <= now by {
                    if i >= n {
                        assert(start.recent@[i - n] == a[i]);
                    }
                }
            }
        }
        self.recent.len() < MAX_FAILED_CLAIMS
    }

    /// Counts a wrong code. Call it only after [`Self::may_try`] allowed the check at `now`.
    pub fn failed(&mut self, now: u64)
        ensures
            final(self).recent() == old(self).recent().push(now),
            final(self).all() == old(self).all().push(now),
            old(self).inv() && old(self).on_time(now) && old(self).recent().len() < MAX_FAILED_CLAIMS
                ==> final(self).inv() && final(self).on_time(now),
    {
        let ghost start = *self;
        self.recent.push(now);
        proof {
            let a = start.all@;
            self.all@ = a.push(now);
            if start.inv() && start.on_time(now) && start.recent@.len() < MAX_FAILED_CLAIMS {
                self.clock@ = now;
                let gone = a.len() - start.recent@.len();
                assert(self.recent@ =~= self.all@.skip(gone));
                // Fewer than ten are recent, so the tenth before this one is a minute old.
                assert forall|i: int| 0 <= i && i + MAX_FAILED_CLAIMS < self.all@.len() implies
                    #[trigger] self.all@[i] + FAILURE_PERIOD_MS <= self.all@[i + MAX_FAILED_CLAIMS] by {
                    assert(self.all@[i] == a[i]);
                }
            }
        }
    }
}

/// The guarantee of PA-9 a caller gets from the invariant.
pub proof fn lemma_failures_are_limited(f: Failures)
    requires
        f.inv(),
    ensures
        at_most_ten_a_minute(f.all()),
{
}

/// Which phone-facing door a request came through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    Tailnet,
    PairingPort,
    TunnelPhone,
}

/// What a door makes of a path before any device secret is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Allowed without a device secret: the request proves itself.
    Open,
    /// Allowed only with the secret of a phone paired for this door.
    NeedsDevice,
    /// Never allowed, secret or not.
    Never,
}

pub open spec fn hex_value(b: u8) -> Option<u8> {
    if 0x30 <= b <= 0x39 {
        Some((b - 0x30) as u8)
    } else if 0x41 <= b <= 0x46 {
        Some((b - 0x37) as u8)
    } else if 0x61 <= b <= 0x66 {
        Some((b - 0x57) as u8)
    } else {
        None
    }
}

fn hex(b: u8) -> (r: Option<u8>)
    ensures
        r == hex_value(b),
        r is Some ==> r->0 < 16,
{
    if b >= 0x30 && b <= 0x39 {
        Some(b - 0x30)
    } else if b >= 0x41 && b <= 0x46 {
        Some(b - 0x37)
    } else if b >= 0x61 && b <= 0x66 {
        Some(b - 0x57)
    } else {
        None
    }
}

/// The path from byte `i` to the first `?` or `#`, with `%XX` escapes decoded once.
/// Malformed escapes stay as written.
pub open spec fn decoded(s: Seq<u8>, i: int) -> Seq<u8>
    decreases s.len() - i,
{
    if i < 0 || i >= s.len() || s[i] == 0x3f || s[i] == 0x23 {
        Seq::empty()
    } else if s[i] == 0x25 && i + 2 < s.len() && hex_value(s[i + 1]) is Some && hex_value(s[i + 2]) is Some {
        seq![(hex_value(s[i + 1])->0 * 16 + hex_value(s[i + 2])->0) as u8] + decoded(s, i + 3)
    } else {
        seq![s[i]] + decoded(s, i + 1)
    }
}

fn decode(path: &[u8]) -> (out: Vec<u8>)
    ensures
        out@ == decoded(path@, 0),
{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < path.len() && path[i] != 0x3f && path[i] != 0x23
        invariant
            i <= path.len(),
            out@ + decoded(path@, i as int) == decoded(path@, 0),
        decreases path.len() - i,
    {
        let ghost before = out@;
        if path[i] == 0x25 && path.len() - i > 2 {
            if let (Some(hi), Some(lo)) = (hex(path[i + 1]), hex(path[i + 2])) {
                out.push(hi * 16 + lo);
                assert(out@ + decoded(path@, i + 3) =~= before + decoded(path@, i as int));
                i += 3;
                continue;
            }
        }
        out.push(path[i]);
        assert(out@ + decoded(path@, i + 1) =~= before + decoded(path@, i as int));
        i += 1;
    }
    assert(out@ + Seq::<u8>::empty() =~= out@);
    out
}

/// `/`, or the `\` that URL parsers read as `/`.
pub open spec fn separator(b: u8) -> bool {
    b == 0x2f || b == 0x5c
}

/// The segments between separators, empty ones included.
pub open spec fn segments(s: Seq<u8>) -> Seq<Seq<u8>>
    decreases s.len(),
{
    if s.len() == 0 {
        seq![Seq::empty()]
    } else {
        let before = segments(s.drop_last());
        if separator(s.last()) {
            before.push(Seq::empty())
        } else {
            before.drop_last().push(before.last().push(s.last()))
        }
    }
}

pub open spec fn is_service(segment: Seq<u8>) -> bool {
    lowered(segment) == lowered(b"coc.v1.serverservice"@)
}

/// The methods only the desktop may call.
pub open spec fn is_admin(segment: Seq<u8>) -> bool {
    ||| lowered(segment) == lowered(b"createpairing"@)
    ||| lowered(segment) == lowered(b"deletepairing"@)
    ||| lowered(segment) == lowered(b"listdevices"@)
    ||| lowered(segment) == lowered(b"deletedevice"@)
}

pub open spec fn has_service(parts: Seq<Seq<u8>>) -> bool {
    exists|i: int| 0 <= i < parts.len() && is_service(#[trigger] parts[i])
}

/// The service, then at any later segment one of its admin methods.
pub open spec fn names_admin(parts: Seq<Seq<u8>>) -> bool {
    exists|i: int, j: int|
        0 <= i < j < parts.len() && is_service(#[trigger] parts[i]) && is_admin(#[trigger] parts[j])
}

proof fn lemma_push(parts: Seq<Seq<u8>>, x: Seq<u8>)
    ensures
        has_service(parts.push(x)) == (has_service(parts) || is_service(x)),
        names_admin(parts.push(x)) == (names_admin(parts) || (has_service(parts) && is_admin(x))),
{
    let all = parts.push(x);
    let n = parts.len() as int;
    assert(all[n] == x);
    assert(forall|i: int| 0 <= i < n ==> all[i] == parts[i]);
    if has_service(parts) {
        let i = choose|i: int| 0 <= i < n && is_service(#[trigger] parts[i]);
        assert(is_service(all[i]));
        if is_admin(x) {
            assert(is_admin(all[n]));
        }
    }
    if names_admin(parts) {
        let (i, j) = choose|i: int, j: int|
            0 <= i < j < n && is_service(#[trigger] parts[i]) && is_admin(#[trigger] parts[j]);
        assert(is_service(all[i]) && is_admin(all[j]));
    }
    if names_admin(all) {
        let (i, j) = choose|i: int, j: int|
            0 <= i < j < all.len() && is_service(#[trigger] all[i]) && is_admin(#[trigger] all[j]);
        assert(is_service(parts[i]));
        if j < n {
            assert(is_admin(parts[j]));
        }
    }
}

fn service(segment: &[u8]) -> (r: bool)
    ensures
        r == is_service(segment@),
{
    same_ignoring_case(segment, b"coc.v1.serverservice")
}

fn admin(segment: &[u8]) -> (r: bool)
    ensures
        r == is_admin(segment@),
{
    same_ignoring_case(segment, b"createpairing") || same_ignoring_case(segment, b"deletepairing")
        || same_ignoring_case(segment, b"listdevices") || same_ignoring_case(segment, b"deletedevice")
}

/// True when `path` names a device-admin method, however it is spelled (spec PA-12).
pub fn is_admin_method(path: &[u8]) -> (r: bool)
    ensures
        r == names_admin(segments(decoded(path@, 0))),
{
    let text = decode(path);
    let mut current: Vec<u8> = Vec::new();
    let mut service_seen = false;
    let mut found = false;
    let mut i: usize = 0;
    assert(text@.take(0) =~= Seq::empty());
    assert(segments(text@.take(0)).drop_last() =~= Seq::empty());
    while i < text.len()
        invariant
            i <= text.len(),
            segments(text@.take(i as int)).len() > 0,
            current@ == segments(text@.take(i as int)).last(),
            service_seen == has_service(segments(text@.take(i as int)).drop_last()),
            found == names_admin(segments(text@.take(i as int)).drop_last()),
        decreases text.len() - i,
    {
        let b = text[i];
        proof {
            let before = segments(text@.take(i as int));
            let next = text@.take(i + 1);
            assert(next.drop_last() =~= text@.take(i as int));
            assert(next.last() == b);
            if separator(b) {
                assert(segments(next).drop_last() =~= before.drop_last().push(before.last()));
                lemma_push(before.drop_last(), before.last());
            } else {
                assert(segments(next).drop_last() =~= before.drop_last());
            }
        }
        if b == 0x2f || b == 0x5c {
            found = found || (service_seen && admin(current.as_slice()));
            service_seen = service_seen || service(current.as_slice());
            current = Vec::new();
            assert(current@ =~= Seq::empty());
        } else {
            current.push(b);
        }
        i += 1;
    }
    proof {
        assert(text@.take(text.len() as int) =~= text@);
        let parts = segments(text@);
        assert(parts =~= parts.drop_last().push(parts.last()));
        lemma_push(parts.drop_last(), parts.last());
    }
    found || (service_seen && admin(current.as_slice()))
}

pub open spec fn create_device(path: Seq<u8>) -> bool {
    path == b"/rpc/coc.v1.ServerService/CreateDevice"@
}

pub open spec fn renew_tunnel_access(path: Seq<u8>) -> bool {
    path == b"/rpc/coc.v1.ServerService/RenewTunnelAccess"@
}

/// Specs PA-11, PA-12 and PA-13. `path` is the raw request target.
pub fn access(door: Door, path: &[u8]) -> (r: Access)
    ensures
        names_admin(segments(decoded(path@, 0))) ==> r is Never,
        r is Open ==> create_device(path@) || (door is TunnelPhone && renew_tunnel_access(path@)),
        door is PairingPort ==> r is Never || create_device(path@),
        door is PairingPort ==> !(r is NeedsDevice),
        !(door is PairingPort) && r is Never ==> names_admin(segments(decoded(path@, 0))),
        !names_admin(segments(decoded(path@, 0))) && create_device(path@) ==> r is Open,
{
    if is_admin_method(path) {
        return Access::Never;
    }
    if same(path, b"/rpc/coc.v1.ServerService/CreateDevice") {
        return Access::Open;
    }
    match door {
        Door::PairingPort => Access::Never,
        Door::TunnelPhone if same(path, b"/rpc/coc.v1.ServerService/RenewTunnelAccess") => Access::Open,
        _ => Access::NeedsDevice,
    }
}

/// What a router may do to a path before it looks for `<service>/<method>`: drop segments
/// (empty ones, `.`, `..` and what `..` cancels, a prefix), never reorder them.
/// `kept[k]` is where the router's `k`th segment stood in the request.
pub open spec fn keeps_order(kept: Seq<int>, count: nat) -> bool {
    &&& forall|k: int| 0 <= k < kept.len() ==> 0 <= #[trigger] kept[k] < count
    &&& forall|k: int, l: int| 0 <= k < l < kept.len() ==> #[trigger] kept[k] < #[trigger] kept[l]
}

/// Spec PA-12: whatever such a router does to a path that is not refused, it never lands on
/// an admin method of the service.
pub proof fn lemma_no_router_reaches_admin(path: Seq<u8>, kept: Seq<int>, at: int)
    requires
        !names_admin(segments(decoded(path, 0))),
        keeps_order(kept, segments(decoded(path, 0)).len()),
        0 <= at,
        at + 1 < kept.len(),
        is_service(segments(decoded(path, 0))[kept[at]]),
    ensures
        !is_admin(segments(decoded(path, 0))[kept[at + 1]]),
{
    assert(kept[at] < kept[at + 1]);
}

} // verus!
