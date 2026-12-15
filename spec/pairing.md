# Phone pairing (`PA`)

Code: `src/pairing/mod.rs`, `src/pairing/ssh.rs`, `src/pairing/tunnel.rs`.

A CoC server pairs phones by QR code. A pairing window hands the phone a one-time secret
(and, for SSH, a one-time key); the phone trades it for a device secret.

- **PA-1** A pairing window lasts the configured time (10 minutes by default) and is used at
  most once. Claiming with an unknown, used or expired secret fails with `PermissionDenied`.
  Secrets are compared through their sha256 in constant time.
- **PA-2** An SSH window adds one `authorized_keys` line for a fresh Ed25519 key, restricted
  to `restrict,port-forwarding,permitopen="127.0.0.1:<port>"` and tagged
  `coc-pairing-<window id>`. The line is removed when the window is claimed, closed, swept
  after expiry, or found at start-up (a window never outlives the process).
- **PA-3** Claiming an SSH window requires the phone's own `ecdsa-sha2-nistp256` or
  `ssh-ed25519` key whose embedded type matches its prefix; it is stored without its comment,
  with the same restriction, tagged `coc-device-<device id>`. Any other key fails with
  `InvalidArgument` and leaves the window open.
- **PA-4** `devices.json` keeps the layout `{"devices":[{id, name, mode, pairedAt, lastSeenAt,
  secretHash}]}` (mode `ssh`, `tunnel` or `tailscale`; times as JavaScript ISO strings), is
  written atomically with mode 0600, and stores only the sha256 (hex) of each device secret.
  Device names are trimmed, cut to 80 characters, and default to `Phone`.
- **PA-5** A device authenticates only with its id, its secret and its own mode; success
  updates `lastSeenAt`. `DeviceCheck` accepts `<device id> <device secret>` for one mode and
  sees additions and removals once the file changes.
- **PA-6** Removing a device deletes it from `devices.json` and, for SSH, its
  `authorized_keys` line. Removing an unknown id fails with `NotFound`.
- **PA-7** The Dev Tunnel serving the server is found in this order: `desktop-devtunnel.json`
  (id and URL), `COC_DEVTUNNEL_ID` with `COC_DEVTUNNEL_URL` or a `devtunnel port list`
  lookup, then running `devtunnel host <id>` processes. URLs are canonical
  `https://<code>-<port>.<cluster>.devtunnels.ms` for the server's port; `-inspect` URLs and
  id-less `devtunnel host -p` processes are ignored.
- **PA-8** A connect token is minted with `devtunnel token <id> --scopes connect`; its expiry
  is the JWT `exp`, else one hour. No tunnel fails with `FailedPrecondition` naming how to
  host one.
