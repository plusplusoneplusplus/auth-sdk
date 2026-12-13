/* eslint-disable */
/**
 * The `auth-node` crate's type surface, generated from its `#[napi]` items
 * by `npm run build:native`. Do not edit.
 *
 * Declarations only: the implementations come from the binary the loader
 * resolves.
 */

/** One acquisition, one cancellation scope. No cached provider or token state. */
export declare class NativeClaudeCredentialRequest {
  constructor(options: ClaudeCredentialOptions)
  acquire(): Promise<ClaudeCredentialSnapshot>
  cancel(): void
}

/** One request, one cancellation token; never a cached provider or shared cancellation scope. */
export declare class NativeGitHubCredentialRequest {
  static copilotCliConfig(configPath: string, account?: GitHubAccount | undefined | null, timeoutMs?: number | undefined | null): NativeGitHubCredentialRequest
  static ghCli(account: GitHubAccount, timeoutMs?: number | undefined | null): NativeGitHubCredentialRequest
  read(): Promise<GitHubCredentialSnapshot>
  cancel(): void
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

export interface GitHubAccount {
  host: string
  login: string
}

export interface GitHubCredentialSnapshot {
  host: string
  login: string
  token: string
}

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
