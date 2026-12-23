/* eslint-disable */
/**
 * The `auth-node` crate's type surface, generated from its `#[napi]` items
 * by `npm run build:native`. Do not edit.
 *
 * Declarations only: the implementations come from the binary the loader
 * resolves.
 */

export declare class NativeAppSecretStore {
  constructor(options: AppSecretStoreOptions)
  read(id: string): Promise<string | null>
  save(id: string, value: string): Promise<void>
  delete(id: string): Promise<void>
}

/** One acquisition, one cancellation scope. No cached provider or token state. */
export declare class NativeClaudeCredentialRequest {
  constructor(options: ClaudeCredentialOptions)
  acquire(): Promise<ClaudeCredentialSnapshot>
  cancel(): void
}

/** Checks `<device id> <device secret>` headers for one mode against devices.json. */
export declare class NativeDeviceCheck {
  constructor(dataDir: string, modeValue: string)
  check(header?: string | undefined | null): boolean
}

/** One request, one cancellation token; never a cached provider or shared cancellation scope. */
export declare class NativeGitHubCredentialRequest {
  static copilotCliConfig(configPath: string, account?: GitHubAccount | undefined | null, timeoutMs?: number | undefined | null): NativeGitHubCredentialRequest
  static ghCli(account: GitHubAccount, timeoutMs?: number | undefined | null): NativeGitHubCredentialRequest
  read(): Promise<GitHubCredentialSnapshot>
  cancel(): void
}

/** One sign-in: `begin`, `wait`, then `saveTo`. */
export declare class NativeGitHubDeviceSignIn {
  constructor(options: GitHubDeviceSignInOptions)
  begin(): Promise<GitHubDeviceCode>
  wait(): Promise<GitHubGrant>
  /** Stores the granted token, with what renews it, under `id`. */
  saveTo(store: NativeGitHubTokenStore, id: string): Promise<undefined>
  cancel(): void
}

export declare class NativeGitHubTokenStore {
  constructor(options: GitHubTokenStoreOptions)
  token(id: string): Promise<GitHubAccessToken>
  /** Stores a token the user pasted, or one another tool issued. */
  save(id: string, host: string, token: string): Promise<void>
  delete(id: string): Promise<void>
  moveToOsStore(): Promise<number>
}

/** Exchange only: no account discovery, credential store or token cache. */
export declare class NativeMicrosoftOAuthRefreshRequest {
  constructor(options: MicrosoftOAuthRefreshOptions, timeoutMs?: number | undefined | null)
  exchange(refreshToken: string): Promise<MicrosoftOAuthRefreshResponse>
  cancel(): void
}

export declare class NativeMicrosoftOAuthSignIn {
  constructor(options: MicrosoftOAuthOptions, expectedAccount?: MicrosoftAccount | undefined | null, timeoutMs?: number | undefined | null)
  beginBrowser(): Promise<MicrosoftSignInInstructions>
  beginDevice(): Promise<MicrosoftSignInInstructions>
  wait(): Promise<MicrosoftSignInResult>
  cancel(): void
  dispose(): void
}

export declare class NativeMicrosoftTokenProvider {
  static oauth(optionsValue: MicrosoftOAuthOptions, account: MicrosoftAccount, policy: MicrosoftProviderPolicy): NativeMicrosoftTokenProvider
  static azureCli(optionsValue: MicrosoftAzureCliOptions, policy: MicrosoftProviderPolicy): NativeMicrosoftTokenProvider
  static azureCliActive(optionsValue: MicrosoftActiveAzureCliOptions, policy: MicrosoftProviderPolicy): NativeMicrosoftTokenProvider
  getToken(forceRefresh?: boolean | undefined | null): Promise<MicrosoftToken>
  invalidate(): Promise<void>
  deleteCredentials(): Promise<undefined>
  cancelOutstanding(): void
  dispose(): void
}

/** Pairing windows (in memory) and the paired-device list (devices.json) for one server. */
export declare class NativePairings {
  /** Removes one-time SSH keys a previous run left behind. */
  constructor(options: PairingOptions)
  /** Open a window; SSH adds a one-time key that may only forward to `127.0.0.1:<port>`. */
  open(modeValue: string, cocPort: number): OpenedPairingWindow
  close(id: string): void
  closeAll(): void
  sweep(): void
  hasOpenWindows(): boolean
  /** The mode of the open window `secret` belongs to, without using it up. */
  peek(secret: string): string
  /** Use up a window and register the phone. SSH needs the phone's public key. */
  claim(secret: string, name: string, publicKey: string | undefined | null, cocPort: number): ClaimedPairedDevice
  /** Check a device's id and secret for its mode, and note that it was seen. */
  authenticate(deviceId: string, deviceSecret: string, modeValue: string): PairedDevice
  list(): Array<PairedDevice>
  remove(id: string): void
}

/**
 * Decides requests that came through a phone-facing door: `door` is `tailnet`,
 * `pairing` or `tunnel`; the answer is `allow`, `unauthenticated` or `forbidden`.
 */
export declare class NativePhoneGate {
  constructor(dataDir: string)
  check(door: string, path: string, header?: string | undefined | null): string
}

export interface AppSecretStoreOptions {
  /** Keeps apps, and data directories of one app, apart in the shared OS store. */
  namespace: string
  /** JSON file for the secrets the OS store does not hold. */
  file: string
  /** Existing owner-only directory, the same for every process sharing the secrets. */
  coordinationDirectory: string
  /** Prefer the OS store (Keychain, Credential Manager, Secret Service). */
  osStore: boolean
}

export interface ClaimedPairedDevice {
  device: PairedDevice
  deviceSecret: string
}

export interface ClaudeCredentialOptions {
  homeDir: string
  coordinationDirectory: string
  credentialsFile?: string
  skipKeychain?: boolean
  forceRefresh?: boolean
  timeoutMs?: number
}

/** Refresh secrets stay in Rust; JS receives only the access credential and metadata. */
export interface ClaudeCredentialSnapshot {
  accessToken: string
  expiresAt?: number
  scopes: Array<string>
  subscriptionType?: string
  rateLimitTier?: string
}

export interface GitHubAccessToken {
  token: string
  /** Epoch milliseconds; absent for tokens that do not expire. */
  expiresAt?: number
}

export interface GitHubAccount {
  host: string
  login: string
}

export interface GitHubCredentialSnapshot {
  host: string
  login: string
  token: string
}

export interface GitHubDeviceCode {
  userCode: string
  verificationUri: string
  expiresAt: number
}

export interface GitHubDeviceSignInOptions {
  host: string
  clientId: string
  scopes: Array<string>
}

/** What GitHub granted. The refresh token, if any, is not here. */
export interface GitHubGrant {
  token: string
  scopes: Array<string>
}

export interface GitHubTokenStoreOptions {
  /** Keeps apps, and data directories of one app, apart in the shared OS store. */
  namespace: string
  /** JSON file for the tokens the OS store does not hold. */
  file: string
  /** Existing owner-only directory, the same for every process sharing the tokens. */
  coordinationDirectory: string
  /** Prefer the OS store (Keychain, Credential Manager, Secret Service). */
  osStore: boolean
}

/** True when a phone paired with `mode` is in `<dataDir>/devices.json`. */
export declare function hasPairedDevices(dataDir: string, modeValue: string): boolean

/** True for a Tailscale peer address (100.64.0.0/10, fd7a:115c:a1e0::/48, IPv4-mapped too). */
export declare function isTailnetAddress(address: string): boolean

export interface MicrosoftAccount {
  id: string
  tenant: string
}

export interface MicrosoftActiveAzureCliOptions {
  namespace: string
  resource: string
}

export interface MicrosoftAzureCliOptions {
  namespace: string
  account: MicrosoftAccount
  subscription: string
  resource: string
}

export interface MicrosoftOAuthOptions {
  namespace: string
  authority: string
  clientId: string
  scopes: Array<string>
  target: string
  resource?: string
  coordinationDirectory: string
}

export interface MicrosoftOAuthRefreshOptions {
  authority: string
  clientId: string
  scopes: Array<string>
  resource?: string
}

export interface MicrosoftOAuthRefreshResponse {
  accessToken: string
  tokenType: string
  /** Lifetime in seconds, as reported by the token endpoint. */
  expiresIn: number
  scope?: string
  refreshToken?: string
}

export interface MicrosoftProviderPolicy {
  refresh: string
  expiryMarginSeconds?: number
  timeoutMs?: number
}

export interface MicrosoftSignInInstructions {
  authorizationUrl?: string
  userCode?: string
  verificationUri?: string
  expiresAt: number
}

export interface MicrosoftSignInResult {
  account: MicrosoftAccount
  token: MicrosoftToken
}

export interface MicrosoftToken {
  accessToken: string
  tokenType: string
  expiresAt: number
  source: string
  target: string
  account: MicrosoftAccount
  grantedScopes?: Array<string>
}

/**
 * Make sure the phone port is on this server's tunnel and mint a connect token
 * limited to it (see `auth::pairing::tunnel::mint_phone_access`). Runs off the JS thread.
 */
export declare function mintPhoneTunnelAccess(options: PhoneAccessOptions): Promise<NativePhoneTunnelAccess>

/**
 * Find the Dev Tunnel sharing this server and mint a connect token with the
 * `devtunnel` CLI's own sign-in. Runs off the JS thread.
 */
export declare function mintTunnelAccess(options: TunnelAccessOptions): Promise<NativeTunnelAccess>

export interface NativePhoneTunnelAccess {
  url: string
  token: string
  expiresAtMs: number
  /** `port` or `tunnel`. */
  scope: string
  fallbackReason?: string
}

export interface NativeTunnelAccess {
  url: string
  token: string
  expiresAtMs: number
}

export interface OpenedPairingWindow {
  id: string
  secret: string
  expiresAtMs: number
  ssh?: SshPairingWindow
}

export interface PairedDevice {
  id: string
  name: string
  /** `ssh`, `tunnel` or `tailscale`. */
  mode: string
  pairedAt: string
  lastSeenAt: string
}

export interface PairingOptions {
  dataDir: string
  authorizedKeysPath: string
  hostKeyDir: string
  /** Default 10 minutes. */
  windowMs?: number
}

export interface PhoneAccessOptions {
  dataDir: string
  /** The CoC server's own port (finds the tunnel). */
  port: number
  /** The loopback port phones reach through the tunnel. */
  phonePort: number
  /** Hand out a tunnel-wide token when a port token can't be minted. Default false. */
  allowTunnelFallback?: boolean
  /** Default: the process environment. */
  env?: Record<string, string>
}

export interface SshPairingWindow {
  hostKeyFingerprints: Array<string>
  /** One-time Ed25519 seed, base64. */
  bootstrapKey: string
}

export interface TunnelAccessOptions {
  dataDir: string
  port: number
  /** Default: the process environment. */
  env?: Record<string, string>
}
