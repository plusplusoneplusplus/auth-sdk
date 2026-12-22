# Phone pairing (`PA`)

Code: `src/pairing/mod.rs`, `src/pairing/ssh.rs`, `src/pairing/tunnel.rs`, `src/pairing/gate.rs`.

A CoC server pairs phones by QR code. A pairing window hands the phone a one-time secret
(and, for SSH, a one-time key); the phone trades it for a device secret.

- **PA-1** A pairing window lasts the configured time (3 minutes by default) and is used at
  most once. Claiming with an unknown, used or expired secret fails with `PermissionDenied`.
  Secrets are compared through their sha256 in constant time.
- **PA-2** An SSH window adds one `authorized_keys` line for a fresh Ed25519 key, restricted
  to `restrict,port-forwarding,permitopen="127.0.0.1:<port>"` (the port given when the window
  opens: CoC passes its pairing-only port) and tagged
  `coc-pairing-<window id>`. The line is removed when the window is claimed, closed, swept
  after expiry, or found at start-up (a window never outlives the process).
- **PA-3** Claiming an SSH window requires the phone's own `ecdsa-sha2-nistp256` or
  `ssh-ed25519` key whose embedded type matches its prefix; it is stored without its comment,
  with the same restriction to the port given when claiming, tagged `coc-device-<device id>`. Any other key fails with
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
- **PA-9** After `MAX_FAILED_CLAIMS` (10) wrong pairing codes within `FAILURE_PERIOD_MS`
  (one minute), `peek` and `claim` fail with `Unavailable` for every code, right ones included,
  until the oldest failure is a minute old.
- **PA-10** Tailscale addresses are 100.64.0.0/10 and fd7a:115c:a1e0::/48, also written as
  IPv4-mapped IPv6, in brackets or with a zone; anything unparsable is not one.
- **PA-11** On the tailnet door, `/rpc/coc.v1.ServerService/CreateDevice` is open; everything
  else needs a valid Tailscale device header, else `Unauthenticated`. On the pairing port, only
  that exact path is allowed; everything else is `Forbidden`.
- **PA-12** The device-admin methods (`CreatePairing`, `DeletePairing`, `ListDevices`,
  `DeleteDevice` of `coc.v1.ServerService`) are `Forbidden` on every phone door, with or without
  a device secret, however the path is spelled (case, `%XX` escapes, extra slashes,
  backslashes, `.` and `..` segments, prefix, query).
- **PA-13** On the Dev Tunnel phone door, `CreateDevice` and `RenewTunnelAccess` (exact paths)
  are open; everything else needs a valid Dev Tunnel device header (a Tailscale device's does not
  count), else `Unauthenticated`; device-admin methods stay `Forbidden` (PA-12).
  `RenewTunnelAccess` is not open on the other doors.
- **PA-14** Phone access for a Dev Tunnel: the phone port is added to the server's tunnel with
  `devtunnel port create <id> -p <port>` when `devtunnel port list` has no URL for it; a `manage`
  token from `devtunnel token <id> --scopes manage` is traded for the port's own `connect` token
  (`GET /tunnels/<id>/ports/<port>?tokenScopes=connect`, `Authorization: Tunnel <manage>`, on the
  global host for `<name>` or `<cluster>.rel.tunnels.api.visualstudio.com` for `<id>.<cluster>`),
  scope `port`. If that fails, a tunnel-wide connect token is returned only when the caller allows
  it, scope `tunnel` with the reason; otherwise `Unavailable` naming the reason.
