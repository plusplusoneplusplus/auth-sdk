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
| Proof | A Kani harness that checks the property for every input in its bounds | `core/src/proofs.rs` |

A test names the rules it pins in a comment: `// spec: ID-5` (several: `// spec: ST-1, ST-2`).
`scripts/spec-coverage.sh` fails CI when a rule has no test, or a test names a rule that does not exist.

## Proved core

The decision logic that the rules depend on lives in the dependency-free `auth-core` crate
(`core/`), and `auth` calls it instead of repeating it. Each function is proved with
[Kani](https://model-checking.github.io/kani/), a bit-precise model checker for Rust, in CI
(`cargo kani -p auth-core`):

| Harness | Proves | Bounds |
|---------|--------|--------|
| `expiry_is_exact_and_overflow_free` | Token validity is exactly `expires_at > now + margin`, never wraps (CL-2) | all `u64` |
| `expiry_is_monotonic` | An expired token stays expired as time or margin grows (CL-2) | all `u64` |
| `absolute_expiry_is_exact_or_saturated` | `now + expires_in * 1000`, saturated, never before now (CL-2) | all `u64` |
| `jwt_times_match_spec` | `exp`/`iat`/`nbf` check equals the ID-7/ID-8 formula | all `u64` |
| `audience_is_exact` | Exactly one audience equal to the client (ID-5) | up to 3 audiences of 2 bytes |
| `length_prefixed_is_injective` | The key encoding has a left inverse, so it is injective (ST-2) | up to 2 parts of 2 bytes, any bytes |
| `record_roundtrips_and_binds_account` | Record write then read returns the token, only for its account (ST-4) | 2-byte fields, any bytes |
| `decoded_tokens_are_clean` | A decoded token is never empty or holds a control character (ST-4) | every 9-byte value |
| `guid_is_case_insensitive_and_exact_length` | GUID syntax ignores case (ST-3) | every 36-byte value |
| `slow_down_never_shortens` | Polling interval grows by at least 5 s (DV-1) | all `u64` |

Integer proofs cover every value. String and byte proofs cover every value up to the stated
size; longer inputs are covered by unit tests and golden vectors, not by proof.

Rules use these words: **must** is enforced and tested; **never** is the same for a negative.
Times are Unix epoch; access-token expiry is in milliseconds, JWT claims are in seconds.
