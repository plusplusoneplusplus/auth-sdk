# auth-sdk

Standalone Rust crate (`auth`) providing an authentication library and CLI. It has no Node dependency or application policy. Build with `cargo build --locked`; library-only consumers set `default-features = false` to drop the CLI. Not yet on crates.io: depend on it by git tag, for example `auth = { git = "https://github.com/plusplusoneplusplus/auth-sdk", tag = "v0.1.0", default-features = false }`.

| Module | Purpose |
|--------|---------|
| `auth::oauth` | Vendor-neutral OAuth: refresh exchange, RFC 8628 device authorization, bounded HTTP transport, advisory-lock coordination |
| `auth::microsoft` | Microsoft OAuth (public, US Gov, China clouds), browser/device sign-in, Azure CLI acquisition |
| `auth::github` | Device-flow sign-in for a caller-owned OAuth app or GitHub App; keeps user tokens and renews expiring ones; reads an explicitly selected Copilot CLI or GitHub CLI credential |
| `auth::claude` | Reads, refreshes, and persists Claude Code OAuth credentials |
| `auth::pairing` | CoC phone pairing: QR pairing windows, paired devices, SSH one-time keys, per-request device check, Dev Tunnel connect tokens |
| `contracts`, `storage` | Shared `Account`, `Token`, `Secret`, `Clock`, `AuthError`; `CredentialStore`, `OsCredentialStore`, `AuthSdkCredentialStore`, `AppSecretStore` |

New vendors get their own module on top of `oauth`, not a shared options object.

## Specification

[`spec/`](spec/README.md) states the guarantees as numbered rules (identity verification, stored formats, Claude refresh). Every rule is pinned by a test that names it, and `scripts/spec-coverage.sh` fails CI when a rule has none.

## Contracts

The spec holds the exact rules. In short:

- **Nothing is inferred.** Construction does no I/O. Callers name the source, client ID, tenant and scopes, and there is no fallback to ambient tokens or another account. A changed account is an error (`AccountMismatch`).
- **Token access never signs in.** Interactive sign-in is a separate call. Tokens refresh within a margin of expiry, unless the caller asks for `never`. Concurrent matching requests share one refresh.
- **Microsoft.** Browser or device sign-in with verified ID tokens, for one tenant or, with the authority `common`, for any work, school or personal account, or the Azure CLI's account, whose state is never changed.
- **GitHub.** Imports a named Copilot CLI or `gh` credential without refreshing or storing it. `GitHubDeviceSignIn` runs the device flow for the caller's own client ID. `GitHubTokenStore` keeps the tokens and renews them before they expire.
- **Claude.** Reads an explicit credentials file, else `~/.claude/.credentials.json`, else the macOS Keychain. A rotated token is saved back to the same source before it is returned; if the save fails, it is not returned.
- **Storage.** Credentials live in the OS store (Windows Credential Manager, macOS Keychain, Linux Secret Service), never in plain text. A locked store fails. The exceptions are `GitHubTokenStore` and `AppSecretStore` (secrets of other services that the caller manages), for servers without an OS store: the caller names an owner-only file for what the OS store does not take. Callers supply one private coordination directory for lock files.
- **Pairing.** A pairing window is short and used once. SSH keys may only forward to the app's loopback port, and device secrets are stored as hashes.

App registrations, consent and access to each resource (Graph, IC3, ADO and so on) are the caller's responsibility.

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
credentials, app secrets, CoC phone pairing) and a TypeScript wrapper over it.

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

Tests use fake clocks, synthetic OAuth/JWKS, fake CLIs, and isolated stores. The ignored `isolated_os_store_fixture*` and `isolated_macos_cli_keychain_fixture` tests touch real OS stores and run explicitly in CI.

## License

MIT
