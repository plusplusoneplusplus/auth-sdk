/**
 * Node bindings for auth-sdk: Microsoft OAuth sign-in and token providers,
 * Microsoft refresh-token exchange, Claude credentials, GitHub credentials,
 * sign-in and stored tokens, app secrets, and CoC phone pairing.
 *
 * The native code is the `auth-node` crate in this folder. A host addon that
 * links it hands its module over with {@link configureNativeAddon}; otherwise
 * the standalone binary from `npm run build:native` is used.
 */

export { configureNativeAddon, NativeAddonLoadError, nativeBinaryName, nativeTriple } from './loader';
export type { NativeAddon } from './loader';
export { AppSecretStore, loadNativeAppSecrets } from './app-secrets';
export type { AppSecretStoreOptions } from './app-secrets';
export { acquireClaudeCredential, loadNativeClaudeAuth, ClaudeCredentialError } from './claude-auth';
export type { ClaudeCredentialOptions, ClaudeCredentialSnapshot } from './claude-auth';
export { loadNativeGitHubAuth, readGitHubCredential } from './github-auth';
export type { GitHubAccount, GitHubCredentialOptions, GitHubCredentialSnapshot } from './github-auth';
export { GitHubDeviceSignIn, GitHubTokenError, GitHubTokenStore, loadNativeGitHubTokens } from './github-tokens';
export type {
    GitHubAccessToken, GitHubDeviceCode, GitHubDeviceSignInOptions, GitHubGrant, GitHubTokenStoreOptions,
} from './github-tokens';
export {
    AuthError, DEFAULT_MICROSOFT_CLIENT_ID, decodeAuthError, decodeOAuthRefreshError, loadNativeAuth,
    MicrosoftOAuthSignIn, MicrosoftTokenProvider, exchangeMicrosoftRefreshToken,
    loadNativeMicrosoftOAuthRefresh, MicrosoftOAuthRefreshError,
} from './auth';
export type {
    AuthErrorCode,
    OAuthRefreshRejection,
    MicrosoftAccount,
    MicrosoftOAuthOptions,
    MicrosoftOAuthRefreshOptions,
    MicrosoftOAuthRefreshResponse,
    MicrosoftOAuthRefreshRejection,
    MicrosoftSignInInstructions,
    MicrosoftSignInResult,
    MicrosoftToken,
    MicrosoftTokenProviderOptions,
    MicrosoftTokenSource,
} from './auth';
export {
    createDeviceCheck, createPhoneGate, decodePairingError, hasPairedDevices, isTailnetAddress, loadNativePairing, mintPhoneTunnelAccess, mintTunnelAccess, PairingError, Pairings,
} from './pairing';
export type {
    ClaimedPairedDevice, OpenedPairingWindow, PairedDevice, PairingErrorKind, PairingMode, PairingOptions, PhoneDoor,
    PhoneGateVerdict, PhoneTunnelAccess, TunnelAccess,
} from './pairing';
