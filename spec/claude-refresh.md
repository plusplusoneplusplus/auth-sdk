# Claude credential acquisition (`CL`)

Code: `src/claude/provider.rs`, `src/claude/refresh.rs`, `src/claude/persist.rs`,
`src/claude/credentials.rs`.

Claude uses rotating refresh tokens: a successful refresh returns a new refresh token and
invalidates the old one. A lost or duplicated rotation therefore signs the user out. The Claude
CLI writes the same credentials and does not take auth-sdk's lock, so these rules also say what
happens when it writes concurrently.

## Selection

- **CL-1** Sources are tried in order: an explicit credentials file (exclusive when set),
  `~/.claude/.credentials.json`, then the macOS Keychain item `Claude Code-credentials`.
  Once a source is selected for an acquisition, every read and the write use that source;
  the operation never moves to another backend.

## When to refresh

- **CL-2** A token needs refresh when its `expiresAt` is known and `now + 5 min >= expiresAt`
  (saturating, so a clock near the maximum reads as expired). `now` comes from the injected
  `Clock`.
  A token with unknown expiry is returned unchanged unless the caller forces a refresh.
  A fresh token is returned without taking the lock or touching the network.
- **CL-3** Before refreshing, the caller takes the source's advisory lock (ST-5) and re-reads
  the source. If the re-read token no longer needs refresh, it is returned. A forced refresh is
  skipped when the re-read shows another caller already replaced the token. So SDK callers that
  share a coordination directory exchange each refresh token at most once.
- **CL-4** A missing refresh token is `LoginRequired`. A refresh token whose
  `refreshTokenExpiresAt` has passed is `InteractionRequired`. Neither calls the token endpoint.

## Committing a rotation

- **CL-5** After the exchange, the source is read again. If its access token or refresh token
  differs from the ones used for the exchange (an outside writer replaced it, or it was
  deleted), the result is `AccountMismatch` and nothing is written: the outside value wins.
- **CL-6** The write changes only `claudeAiOauth.accessToken`, `refreshToken`, `expiresAt` and
  `scopes` (the old scopes if the server returned none); every other key at either level is kept
  as read in CL-5. The value is single-line JSON. A file is replaced atomically (write a temp
  file in the same directory, sync, rename) with owner-only permissions, through a symlink to
  its target. A Keychain write that fails is an error; it never falls back to a file.
- **CL-7** The new token is returned only after the write succeeded. Once the exchange request
  has been sent, cancellation no longer abandons it, because the server may already have
  rotated the refresh token: the SDK waits for the response (bounded only by the deadline),
  saves a successful rotation, and then reports `Cancelled` without returning the token.
  A failed write never returns the new token.

## Failures

- **CL-8** A rejected refresh (for example `invalid_grant`) leaves the stored credentials
  unchanged and reports only SDK error codes, the HTTP status and the rejection kind, never
  the provider's message.
- **CL-9** Cancellation or an expired deadline before the first read reads nothing. Waiting
  for the lock is bounded by the deadline and cancellation. A hung exchange ends at the
  deadline and releases the lock.
- **CL-10** An unusable coordination directory fails with `CoordinationUnavailable` before
  any exchange.

## Model check

`src/claude/provider_model.rs` runs random sequences (512 per CI run, shrunk on failure) of
SDK acquisitions alone and in concurrent pairs, forced and not, clock jumps, Claude CLI
refreshes and sibling edits between calls and in the middle of an exchange, and caller
cancellation mid-exchange, against a fake server that accepts each refresh token once. After
every step it checks: the stored refresh token is still accepted by the server (no lost
rotation), the SDK never presents a refresh token it already used, returned tokens are the
stored ones and outside the margin, sibling edits survive, and fresh tokens are not refreshed
while concurrent callers share one exchange. It found the CL-7 cancellation gap.

## Known limits

If the deadline passes while an exchange is in flight, the outcome is unknown: the server may
have rotated the token and the response is lost. Nothing on the client can close this; pick a
deadline well above the token endpoint's latency.

The lock coordinates SDK callers only. If the Claude CLI rotates the token between CL-5's
re-read and the write, the CLI's rotation is overwritten; this window is a single local file
write and cannot be closed without the CLI taking the same lock.
