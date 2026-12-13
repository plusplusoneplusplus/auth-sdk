# Device authorization flow (`DV`)

Code: `src/oauth/device.rs`, `core/src/lib.rs` (`slow_down_interval`).
Source: [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) §3.2 to §3.5.

- **DV-1** After a `slow_down` response the polling interval grows by 5 seconds and keeps
  that value for all later polls (RFC 8628 §3.5). If the server names an interval between 1
  and 60 seconds that is larger, it is used instead; a smaller one never shortens the wait.
  The interval saturates instead of overflowing.
