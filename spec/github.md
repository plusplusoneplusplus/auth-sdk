# GitHub user tokens (`GH`)

Code: `src/github/tokens.rs`, `src/github/vault.rs`. Vectors and scenarios:
`src/github/tokens_tests.rs`.

GitHub apps issue user tokens that last 8 hours, with a refresh token that lasts 6 months. A
renewal returns a new pair and ends the old one, access token included. Older apps and pasted
tokens have no expiry. `GitHubTokenStore` keeps both kinds under an id the caller chooses.

## Renewal

- **GH-1** A token is renewed when its expiry is known and at most 5 minutes away. The caller
  takes the record's advisory lock (ST-5) and reads the record again first, so callers that
  share a coordination directory exchange each refresh token at most once.
- **GH-2** If a renewal fails and the token has not expired yet, the token is returned. Once it
  has expired, the error is returned and the record is kept. A token that expired and has no
  refresh token, no client ID, or an expired refresh token is `InteractionRequired`, without a
  request to GitHub. A missing record is `LoginRequired`.
- **GH-8** A renewed token is returned only after its record is stored.
- **GH-9** GitHub reports failures as status 200 with an `error`. `bad_refresh_token` is
  `InteractionRequired` with the `InvalidGrant` rejection, `incorrect_client_credentials` is
  `InvalidConfiguration`, and the rest follow OA-1. Success follows OA-3, except that
  `token_type` and `expires_in` may be missing.

## Records

- **GH-3** A token with no expiry and no refresh token is stored as its bare text. Any other is
  single-line JSON: `v` (1), `host`, `client_id`, `access_token`, `expires_at`,
  `refresh_token`, `refresh_token_expires_at`, times in epoch milliseconds. Another version or
  shape is `StorageFailed`. Empty tokens and tokens with whitespace are refused.
- **GH-4** Records go to the OS store, service `auth-sdk-github`, key ST-1 over
  `["github-user-token", namespace, id]`. On macOS the `security` tool owns the item, so a new
  Node binary can still read it. A record the OS store does not take, or does not give back, goes
  to the file the caller named: a JSON object of id to record, readable by its owner only. A
  record in the file wins over one in the OS store. With `os_store` off, the OS store is never
  touched. A file that is not a JSON object is `StorageFailed` and is never overwritten.
- **GH-5** When a record is in the file, a new value is written there first, then to the OS
  store, and only then removed from the file. A crash at any step leaves the newest value as the
  one that is read.
- **GH-6** `move_to_os_store` moves the file's records to the OS store by GH-5. Records it does
  not take stay in the file.
- **GH-7** Deleting removes both copies. An OS store that fails is an error only if the record
  was not in the file and the store exists (`StorageLocked`, `StorageDenied`, `StorageFailed`).

## Known limits

If the answer to a renewal is lost, GitHub may already have ended the old pair, and the user has
to sign in again.
