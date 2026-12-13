# Loopback sign-in callback (`CB`)

Code: `src/microsoft/signin.rs` (`parse_callback`, `pkce_challenge`).
Sources: [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252) §7.3 (loopback redirect),
[RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) §4.1.2 and §10.12 (state),
[RFC 7636](https://www.rfc-editor.org/rfc/rfc7636) (PKCE).

The browser sign-in listens on a loopback port and reads one request head at a time.
Each rule below is about one request.

- **CB-1** Only a `GET` (exact case) to the path `/` can complete sign-in. Any other method or
  path (favicon requests, probes, encoded or dotted paths) is ignored and the listener keeps
  waiting; it never ends the sign-in.
- **CB-2** The query must carry exactly one `state`, equal byte for byte (after URL decoding)
  to the state this sign-in sent. Missing, repeated, empty or different state fails with
  `IdentityVerificationFailed`, before `error` or `code` are looked at.
- **CB-3** With a valid state, any `error` parameter fails with `AccessDenied`.
- **CB-4** With a valid state and no error, the query must carry exactly one non-empty `code`,
  which is returned URL decoded. Otherwise, or if the request head is not UTF-8 or has no
  target, it fails with `InvalidTokenResponse`. No input panics.
- **CB-5** The PKCE challenge is `BASE64URL(SHA-256(verifier))` without padding (S256),
  matching RFC 7636 Appendix B.
