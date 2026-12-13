# auth-sdk specification

These documents state the behaviour that auth-sdk guarantees, as numbered rules.
Code that changes a rule must change the spec in the same pull request.

| Document | Prefix | Covers |
|----------|--------|--------|
| [identity.md](identity.md) | `ID` | Microsoft OpenID Connect discovery and ID token verification |
| [storage.md](storage.md) | `ST` | Credential keys, stored record layouts, lock files, OS stores |
| [claude-refresh.md](claude-refresh.md) | `CL` | Claude Code credential acquisition with rotating refresh tokens |

## How rules are checked

Every rule is pinned by at least one test, at one of three strengths:

| Strength | Meaning | Where |
|----------|---------|-------|
| Vector | Fixed inputs with expected outputs, written outside the code under test (RFC examples, literals computed with Python) | `*_conformance.rs`, `*_golden.rs` |
| Scenario | A hand-written sequence against fakes (HTTP, store, clock, CLI) | module `tests` |
| Proof | A Kani harness that checks the property for every input in its bounds | `#[cfg(kani)]` modules |

A test names the rules it pins in a comment: `// spec: ID-5` (several: `// spec: ST-1, ST-2`).
`scripts/spec-coverage.sh` fails CI when a rule has no test, or a test names a rule that does not exist.

Rules use these words: **must** is enforced and tested; **never** is the same for a negative.
Times are Unix epoch; access-token expiry is in milliseconds, JWT claims are in seconds.
