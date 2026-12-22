# auth-sdk specification

These documents state the behaviour that auth-sdk guarantees, as numbered rules.
Code that changes a rule must change the spec in the same pull request.

| Document | Prefix | Covers |
|----------|--------|--------|
| [identity.md](identity.md) | `ID` | Microsoft OpenID Connect discovery and ID token verification |
| [storage.md](storage.md) | `ST` | Credential keys, stored record layouts, lock files, OS stores |
| [claude-refresh.md](claude-refresh.md) | `CL` | Claude Code credential acquisition with rotating refresh tokens |
| [microsoft-provider.md](microsoft-provider.md) | `MS` | Microsoft token provider single flight and shared results |
| [device.md](device.md) | `DV` | RFC 8628 device authorization polling |
| [callback.md](callback.md) | `CB` | Loopback sign-in callback and PKCE |
| [oauth.md](oauth.md) | `OA` | Token endpoint responses: error mapping and field limits |
| [github.md](github.md) | `GH` | GitHub user tokens: renewal, records and where they are kept |
| [pairing.md](pairing.md) | `PA` | Phone pairing windows, paired devices, SSH keys and Dev Tunnel tokens |

## How rules are checked

Every rule is pinned by at least one test, at one of three strengths:

| Strength | Meaning | Where |
|----------|---------|-------|
| Vector | Fixed inputs with expected outputs, written outside the code under test (RFC examples, literals computed with Python) | `*_conformance.rs`, `*_golden.rs` |
| Scenario | A hand-written sequence against fakes (HTTP, store, clock, CLI) | module `tests` |
| Model | Random operation sequences against a reference model, shrunk on failure | `src/claude/provider_model.rs`, `src/microsoft/provider_model.rs` |
| Proof | A Verus `ensures` clause or lemma, proved for every input | `core/src/` |

A test names the rules it pins in a comment: `// spec: ID-5` (several: `// spec: ST-1, ST-2`).
`scripts/spec-coverage.sh` fails CI when a rule has no test, or a test names a rule that does not exist.

## Proved core

The decision logic that the rules depend on lives in the `auth-core` crate (`core/`), and
`auth` calls it instead of repeating it. Its functions are proved with
[Verus](https://github.com/verus-lang/verus) for every input of every length, in CI
(`scripts/verus.sh`). An ordinary build erases the proofs.

| Proved in `core/src/` | What holds |
|---------|--------|
| `times.rs` `token_valid`, `absolute_expiry` | Valid means exactly `expires_at > now + margin`; an expiry is exact or saturated, never before now (CL-2) |
| `times.rs` `jwt_times_valid` | The `exp`/`iat`/`nbf` check equals the ID-7/ID-8 formula |
| `times.rs` `slow_down_interval` | The polling interval grows by at least 5 s, and honours a larger server value up to 60 s (DV-1) |
| `text.rs` `only_audience` | Exactly one audience, equal to the client (ID-5) |
| `text.rs` `guid`, `lemma_guid_ignores_case` | GUID syntax, unchanged by letter case (ST-3) |
| `text.rs` `same_hash` | True exactly when the hashes are equal |
| `stored.rs` `length_prefixed`, `lemma_encoding_is_injective` | Different key parts never encode to the same bytes (ST-2) |
| `stored.rs` `encode_record`, `decode_record`, `lemma_record_binds_account` | A record reads back to its token for its own account only, and a token read back is never empty or holds a control character (ST-4) |
| `pairing.rs` `Failures` | At most 10 wrong pairing codes are checked in any minute, and refusals end when the oldest counted one is a minute old (PA-9) |
| `pairing.rs` `access` | Which paths each phone door opens, refuses, or allows only with a device (PA-11, PA-13) |
| `pairing.rs` `is_admin_method`, `lemma_no_router_reaches_admin` | A path that is not refused reaches no device-admin method, for any router that decodes `%XX` once, splits on `/` or `\`, and drops segments without reordering them (PA-12) |

Assumed, not proved: Verus itself, SHA-256, the clock never running backwards (PA-9), and that
`auth` passes these functions the right values. Constant time is not proved for `same_hash`.
Everything outside `core/` (HTTP, files, keychains, SSH, JWT signatures) is tested, not proved.

Rules use these words: **must** is enforced and tested; **never** is the same for a negative.
Times are Unix epoch; access-token expiry is in milliseconds, JWT claims are in seconds.
