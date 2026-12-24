# Identity: Microsoft ID token verification (`ID`)

Code: `src/microsoft/identity.rs`. Vectors: `src/microsoft/identity_conformance.rs`.

An ID token is the only evidence of which account a refresh token belongs to. Sign-in stores
a refresh token only after the ID token passes every rule below. A refresh response's ID
token, when present, must pass the same rules (without ID-11) and name the stored account.
Any failure is `IdentityVerificationFailed`, with no provider text in the error.

Sources: [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) (JWS),
[RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) (JWT),
[RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) (JWT best practices),
[OpenID Connect Core 1.0 §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation).

## Signature

- **ID-1** The JOSE header `alg` must be exactly `RS256`. `none`, HMAC (`HS*`), other RSA
  (`RS384`, `RS512`, `PS*`) and EC algorithms are rejected before any key is used, so a token
  "signed" with the public key as an HMAC secret can never verify (RFC 8725 §2.1, §3.1).
- **ID-2** The header must carry a `kid`, and the key set fetched from the discovered
  `jwks_uri` must contain a key with that `kid`. A missing `kid`, an unknown `kid` or an empty
  key set is rejected; there is no "try every key" fallback.
- **ID-3** The signature must verify with that key. A key of another type (EC for an RSA token),
  a different RSA key under the same `kid`, a modified payload, or a stripped signature is
  rejected.

## Claims

- **ID-4** `iss` must equal `https://<login host>/<tid>/v2.0` exactly, with the authority's login
  host and the token's own `tid`, both lowercased. No trailing slash, case folding or v1 issuer
  is accepted.
- **ID-5** `aud` must be exactly the configured client ID: a string equal to it, or an array
  holding only it. A token that also names another audience is rejected (OIDC Core 3.1.3.7
  step 3). The JWT library accepts any overlap, so this check is done by auth-sdk itself.
- **ID-6** If `azp` is present it must equal the client ID.
- **ID-7** `exp` must be present, an integer, and strictly greater than the current time in
  whole seconds (`floor(now_ms / 1000)`). There is no skew allowance for expiry.
- **ID-8** `iat` must be present and an integer, and both `iat` and `nbf` (when present) may be
  at most 60 seconds ahead of now. An old `iat` is not rejected.
- **ID-9** `tid` must be a GUID. When the authority names a tenant, `tid` must equal it, ignoring
  ASCII case. The authority `common` takes an account of any tenant, personal accounts included,
  and the account's tenant is then part of its identity. `organizations` and `consumers` are
  not accepted for sign-in.
- **ID-10** `oid` must be a GUID (8-4-4-4-12 hex). The returned account is `oid` and `tid`
  lowercased.
- **ID-11** Interactive sign-in sends a fresh random `nonce`; the ID token's `nonce` must equal
  it. Refresh does not send a nonce and does not check one.

## Discovery

- **ID-12** OpenID discovery is fetched from `<authority>/v2.0/.well-known/openid-configuration`
  and must return status 200 with `issuer`, `authorization_endpoint` and `token_endpoint`
  equal to the values derived from the authority. For `common`, `issuer` holds the literal
  `{tenantid}` in place of a tenant. `jwks_uri` must have the authority's origin,
  the path `/common/discovery/v2.0/keys` or `/<tenant>/discovery/v2.0/keys`, and no userinfo,
  query or fragment. Discovery can therefore never move a credential or key request to another
  host.

## Clock

All time checks use the injected `Clock`, never the system clock, so tests and proofs can
place `now` exactly on each boundary.
