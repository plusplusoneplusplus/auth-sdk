# Token endpoint responses (`OA`)

Code: `src/oauth/exchange.rs` (`classify_error`, `error_response`, `success_fields_valid`,
`parse_token_response`), used by Microsoft and Claude (`src/claude/refresh.rs`).
Vectors: `src/oauth/exchange_conformance.rs`, which runs every vector through both vendors.
Source: [RFC 6749 §5.1, §5.2](https://www.rfc-editor.org/rfc/rfc6749#section-5).

- **OA-1** A non-200 response's `error` value maps to an SDK code, and for values a cache
  owner must act on, a rejection kind:

  | `error` | Code | Rejection |
  |---------|------|-----------|
  | `invalid_grant` | `InteractionRequired` | `InvalidGrant` |
  | `interaction_required` | `InteractionRequired` | `InteractionRequired` |
  | `consent_required` | `InteractionRequired` | `ConsentRequired` |
  | `login_required` | `InteractionRequired` | none |
  | `access_denied`, `authorization_declined` | `AccessDenied` | none |
  | `expired_token` | `TokenExpired` | none |
  | anything else, compared case-sensitively | `InvalidTokenResponse` | none |

  The HTTP status does not change the mapping.
- **OA-2** A non-200 response without a string `error` (empty, not JSON, other shapes) is
  `InvalidTokenResponse` with no rejection.
- **OA-3** A 200 response must have: `access_token` of 1 byte to 1 MiB with no whitespace;
  `expires_in` an integer from 1 to 604800 seconds; `scope`, if present, at most 16384 bytes
  with no control character; `refresh_token`, if present, 1 byte to 1 MiB with no control
  character; `token_type` equal to `Bearer` ignoring case. The generic parser requires
  `token_type`; Claude may omit it, but if sent it must be `Bearer`. Anything else is
  `InvalidTokenResponse`.
- **OA-4** Every error from a response carries the HTTP status. Errors never contain provider
  text (`error_description`, bodies): only the SDK code, status and rejection kind. No input
  panics.
