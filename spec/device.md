# Device authorization flow (`DV`)

Code: `src/oauth/device.rs`, `core/src/lib.rs` (`slow_down_interval`).
Source: [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) §3.2 to §3.5.

- **DV-1** After a `slow_down` response the polling interval grows by 5 seconds and keeps
  that value for all later polls (RFC 8628 §3.5). If the server names an interval between 1
  and 60 seconds that is larger, it is used instead; a smaller one never shortens the wait.
  The interval saturates instead of overflowing.
- **DV-2** One poll response is classified as exactly one of: token, pending, slow down,
  transient failure, or final failure. Pending arrives as `authorization_pending` with status
  200 (GitHub) or 400 (Microsoft, RFC 8628 §3.5). A token needs status 200, no `error`, a
  non-empty `access_token` and a `token_type` that is absent or `Bearer` (any case).
  `expired_token` maps to `TokenExpired`, `access_denied` and `authorization_declined` to
  `AccessDenied`, and any other `error` or malformed body below 500 to `InvalidTokenResponse`.
- **DV-3** A transport failure (other than cancel or dispose), or a 5xx response without a
  readable `error`, is transient: polling continues at the same interval. More than 3
  transient failures in a row end the flow with the last error. A pending or slow down reply
  resets the count.
- **DV-4** Before every poll the device code's expiry is checked against the injected clock;
  at or after `expires_at` the flow ends with `TokenExpired` without sending a request.
  Cancellation ends the wait between polls with `Cancelled`.
- **DV-5** A device code response is accepted only with a non-empty `device_code`, a
  `user_code` of 1 to 256 characters without control characters, an `https` verification URI
  (`verification_uri` or `verification_url`) whose host is exactly one of the allowed hosts
  with no user info and no port, `expires_in` in 1..=1800 seconds and `interval` in 1..=60
  seconds (default 5 when absent). Anything else is `InvalidTokenResponse`.
