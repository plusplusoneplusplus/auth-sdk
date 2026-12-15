# auth-sdk

Standalone Rust crate (`auth`) providing an authentication library and CLI. It has no Node dependency or application policy. Build with `cargo build --locked`; library-only consumers set `default-features = false` to drop the CLI. Not yet on crates.io: depend on it by git tag, for example `auth = { git = "https://github.com/plusplusoneplusplus/auth-sdk", tag = "v0.2.0", default-features = false }`.

| Module | Purpose |
|--------|---------|
| `auth::oauth` | Vendor-neutral OAuth: refresh exchange, RFC 8628 device authorization, bounded HTTP transport, advisory-lock coordination |
| `auth::microsoft` | Microsoft OAuth (public, US Gov, China clouds), browser/device sign-in, Azure CLI acquisition |
| `auth::github` | Device-flow sign-in for a caller-owned OAuth app or GitHub App; reads an explicitly selected Copilot CLI or GitHub CLI credential |
| `auth::claude` | Reads, refreshes, and persists Claude Code OAuth credentials |
| `auth::pairing` | CoC phone pairing: QR pairing windows, paired devices, SSH one-time keys, per-request device check, Dev Tunnel connect tokens |
| `contracts`, `storage` | Shared `Account`, `Token`, `Secret`, `Clock`, `AuthError`; `CredentialStore`, `OsCredentialStore`, `AuthSdkCredentialStore` |

New vendors get their own module on top of `oauth`, not a shared options object.

## Specification

[`spec/`](spec/README.md) states the guarantees as numbered rules (identity verification, stored formats, Claude refresh). Every rule is pinned by a test that names it, and `scripts/spec-coverage.sh` fails CI when a rule has none.

## Contracts

**Microsoft.** Construction does no I/O. No inferred sources, client IDs, targets, ambient tokens, or fallbacks. OAuth requires an explicit tenant UUID, a matching verified object ID, and scopes including `openid profile offline_access`. Azure CLI takes either an explicit account/tenant/subscription or `selection: 'active-account'`, which pins the active account on first use and returns `AccountMismatch` if it changes; it never runs `az login` or changes CLI state. Sign-in verifies ID-token signature, issuer, audience, tenant, and object ID; the browser callback binds `127.0.0.1` and accepts only `http://localhost:<port>/`. Token access never starts interactive sign-in.

Lifecycle: a token is usable while `expiresAt > now + margin` (default 60 s). `never` allows the initial noninteractive acquisition but no renewal (`RefreshDisabled`). `invalidate()` clears caches, `deleteCredentials()` deletes the stored OAuth credential (not the server grant), `dispose()` cancels work. Concurrent matching operations share results; cancelling one waiter does not cancel another provider.

**GitHub.** The host resolves the config path (including `COPILOT_HOME`). Lookup: `authTokens[host:login:github].token`, `authTokens[host:login].token`, `copilotTokens[host:login]`. Only an absent or empty file token allows OS lookup (Windows Credential Manager or macOS Keychain service `copilot-cli`); Linux is file-only. `gh auth token --hostname --user` runs with token env vars removed. 10 s deadline, 16 KiB output cap. Imports never log in, refresh, or persist.

`GitHubDeviceSignIn` runs the device flow against `https://<host>/login/device/code` with the caller's client ID (scopes empty for GitHub Apps). It only accepts a verification URI on the same host, honours `slow_down`, and returns the token without storing it. Callers that persist it use `AuthSdkCredentialStore` with a key from `credential_key(&[...])`.

**Claude.** Sources in order: an explicit credentials file (exclusive when set, e.g. `$CLAUDE_CREDENTIALS_FILE`), `~/.claude/.credentials.json`, then macOS Keychain `Claude Code-credentials` via `/usr/bin/security`. `acquire_token` pins the source, takes its advisory lock, re-reads, and refreshes only if still within the 5-minute margin (or `force_refresh`). Rotated tokens are saved to the same source before being returned; Keychain failures never redirect to a file, sibling JSON keys survive, and an external token replacement returns `AccountMismatch`. A failed save never returns the rotated token. External writers such as the Claude CLI do not share the lock.

**Storage.** `AuthSdkCredentialStore` enforces `auth-sdk:v1:<64 hex>` keys over OS stores (Windows Credential Manager, macOS Keychain, Linux Secret Service). No plaintext fallback; locked or denied stores fail without prompting. Callers supply a private local coordination directory (Unix mode excludes group/other; Windows needs a private ACL) and must use one stable spelling across processes. OS credential transactions in progress are non-preemptible, so disposal waits for them.

**Pairing.** A window lasts 10 minutes by default and is used once. SSH windows add a one-time Ed25519 key that may only forward to `127.0.0.1:<port>` and is removed on claim, close, expiry or restart; the phone's own key replaces it with the same restriction. `<data dir>/devices.json` (mode 0600) stores device secrets as sha256 only. Dev Tunnel tokens come from the `devtunnel` CLI's own sign-in (`devtunnel token <id> --scopes connect`). See [`spec/pairing.md`](spec/pairing.md).

Registrations, consent, and per-resource access (Graph, Teams MCP, IC3, ADO, Kusto) are the caller's responsibility.

## CLI

```sh
cargo install --locked --git https://github.com/plusplusoneplusplus/auth-sdk
auth microsoft login                                  # runs az login
auth microsoft token --resource https://graph.microsoft.com
```

`token` (alias `get-access-token`) uses the active Azure CLI account with `auto` refresh; omit `--resource` for Azure Resource Manager. Source-specific forms:

```sh
auth --show-secrets microsoft sign-in device \
  --namespace <ns> --authority https://login.microsoftonline.com/<tenant-id> \
  --client-id <client-id> --scope openid --scope profile --scope offline_access \
  --scope <resource-scope> --target <target> --coordination-directory <private-dir>

auth microsoft token oauth <same OAuth flags> --account-id <object-id> --refresh auto
auth microsoft token azure-cli --namespace <ns> --account-id <cli-user> \
  --tenant-id <tenant-id> --subscription <sub-id> --resource <resource> --refresh never
```

Replace `device` with `browser` for a PKCE URL. Output is JSON Lines with secrets masked to the first and last eight characters (fully masked at 16 or fewer, and in URL queries). `--show-secrets` prints full values, which sign-in needs for usable URLs and codes; treat that output as secret. Other flags: `--force-refresh` (rejected with `never`), `--expiry-margin-seconds` (0-3600), `--timeout-ms`.

## Node bindings

`node/` holds the N-API bindings: the `auth-node` crate (Microsoft OAuth
sign-in and token providers, refresh-token exchange, Claude and GitHub
credentials, CoC phone pairing) and a TypeScript wrapper over it.

```sh
cd node
npm ci
npm run build:native   # builds auth-node.<triple>.node and src/native-bindings.ts
npm test
```

An app that links several SDKs' bindings into one addon depends on the
`auth-node` crate as an rlib, calls `auth_node::link()` so the linker keeps
it, and passes its loaded module to `configureNativeAddon()`.

## Tests

```sh
cargo test --locked
cargo test --locked --no-default-features
scripts/ci.sh   # everything CI runs
```

Tests use fake clocks, synthetic OAuth/JWKS, fake CLIs, and isolated stores. The ignored `isolated_os_store_fixture` and `isolated_macos_cli_keychain_fixture` tests touch real OS stores and run explicitly in CI.

## License

MIT
