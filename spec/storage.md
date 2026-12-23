# Storage: keys, records and locks (`ST`)

Code: `src/storage.rs`, `src/microsoft/config.rs`, `src/microsoft/oauth.rs`,
`src/oauth/coordination.rs`, `src/app_secrets.rs`. Vectors: `src/microsoft/format_golden.rs`, `src/storage.rs` tests,
`src/oauth/coordination.rs` tests, `src/app_secrets.rs` tests.

Stored formats outlive any one release. A change to a key, a record layout or a lock name
makes every existing credential unreachable, which users see as being signed out. These
rules are pinned by literal values computed outside the crate, so such a change cannot pass
CI unnoticed; a deliberate change needs a new version prefix and a migration.

## Keys

- **ST-1** auth-sdk credential keys are `auth-sdk:v1:` followed by 64 lowercase hex digits
  (76 bytes). `AuthSdkCredentialStore` rejects any other key with `InvalidConfiguration`
  before calling the OS store.
- **ST-2** The digest is SHA-256 over the key parts, each written as its UTF-8 byte length
  (8 bytes, big-endian) followed by its bytes. Different part lists therefore never collide
  by moving a delimiter (`["ab","c"]` and `["a","bc"]` differ).
- **ST-3** A Microsoft OAuth credential key hashes, in order: namespace, authority (lowercased,
  trailing `/` removed), client ID (lowercased), account object ID (lowercased), tenant
  (lowercased), coordination directory (as given). Case differences in the authority, client,
  account or tenant never produce a second key.

## Records

- **ST-4** A Microsoft OAuth record is the UTF-8 text `v1\n<tenant>\n<object id>\n<refresh token>`
  with tenant and object ID lowercased. A refresh token that is empty or contains a control
  character is never written (`InvalidTokenResponse`). On read, a missing record is
  `InteractionRequired`; any other version, tenant, object ID, empty token or token containing
  a control character is `StorageFailed`. A record is never silently repaired.

## Coordination

- **ST-5** The advisory lock for a key is the file `<coordination dir>/<ST-2 digest of [key]>.lock`.
  The directory must exist, must not be a symlink, and on Unix must have no group or other
  permission bits; the lock file must not be a symlink. Otherwise the operation fails with
  `CoordinationUnavailable` before any credential is read.

## OS stores

- **ST-6** Credentials are stored only in the OS store (Windows Credential Manager, macOS
  Keychain, Linux Secret Service). There is no plaintext fallback, except the file a caller
  names for GitHub user tokens (GH-4) and app secrets (ST-7). A locked or denied store
  fails with `StorageLocked` or `StorageDenied` without prompting; an unavailable one with
  `StorageUnavailable`.

## App secrets

`AppSecretStore` keeps secrets that another service issued and only the caller understands,
such as a messaging network's tokens. auth-sdk neither checks nor renews them.

- **ST-7** An app secret is stored as given, by the rules GH-4, GH-5 and GH-7, with OS store
  service `auth-sdk-app` and key ST-1 over `["app-secret", namespace, id]`.
- **ST-8** A secret is 1 to 2,560 bytes of UTF-8, what Windows Credential Manager holds, with no
  control character. Any other is refused with `InvalidConfiguration`, as is an empty id.

The Claude Code credential file and Keychain item are owned by the Claude CLI, not by
auth-sdk; their write rules are in [claude-refresh.md](claude-refresh.md) (CL-6).
