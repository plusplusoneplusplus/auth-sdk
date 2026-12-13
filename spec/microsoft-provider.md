# Microsoft token provider (`MS`)

Code: `src/microsoft/provider.rs` (`MicrosoftTokenProvider::get_token`).

Providers built with the same options and the same dependencies share one trust domain:
one shared last result, while each provider also keeps its own cache. "Valid" means the
token's expiry is later than now plus the expiry margin (core `token_valid`). The rules hold
for any interleaving of concurrent calls, clock jumps, upstream failures and invalidations.

- **MS-1** Single flight. Calls that start while no acquisition has finished share one
  upstream acquisition: a batch of concurrent calls makes at most one, and none when every
  call can be served from a valid cached or shared token without a forced refresh.
- **MS-2** Every token returned is valid at the time it is returned.
- **MS-3** A forced refresh, or a call with no valid token to use, returns a token acquired
  after the call started; it never returns a token it could already see.
- **MS-4** A failed acquisition fails exactly the calls that needed it (MS-3). A call that
  did not force a refresh and could use a valid token when it started still gets a valid
  token, even when a forced refresh elsewhere in the same trust domain fails meanwhile.
  `invalidate` drops every shared token, including the one kept for this rule.

## Model check

`src/microsoft/provider_model.rs` runs random sequences (batches of 1 to 4 concurrent
calls across three providers, clock jumps, failure toggles, invalidations) against a
reference model of each provider's cache and the shared token, on a paused Tokio clock.
It found that a failing forced refresh in one provider made a concurrent non-forced call
in a sibling provider fail although a valid token was shared (now MS-4).
