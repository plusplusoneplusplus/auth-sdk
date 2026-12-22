import { loadNativeAddon, NativeAddonLoadError, REBUILD_HINT } from './loader';
import { AuthError, decodeAuthError, decodeOAuthRefreshError } from './auth';
import type { AuthErrorCode, OAuthRefreshRejection } from './auth';
import type * as Bindings from './native-bindings';

export type GitHubTokenStoreOptions = Bindings.GitHubTokenStoreOptions;
export type GitHubAccessToken = Readonly<Bindings.GitHubAccessToken>;
export type GitHubDeviceSignInOptions = Bindings.GitHubDeviceSignInOptions;
export type GitHubDeviceCode = Readonly<Bindings.GitHubDeviceCode>;
export type GitHubGrant = Readonly<Bindings.GitHubGrant>;

export class GitHubTokenError extends AuthError {
    constructor(code: AuthErrorCode, readonly status?: number, readonly rejection?: OAuthRefreshRejection) {
        super(code);
    }
}

type Addon = Pick<typeof Bindings, 'NativeGitHubTokenStore' | 'NativeGitHubDeviceSignIn'>;

export function loadNativeGitHubTokens(): Addon {
    const addon = loadNativeAddon() as Partial<Addon>;
    if (typeof addon.NativeGitHubTokenStore !== 'function' || typeof addon.NativeGitHubDeviceSignIn !== 'function') {
        throw new NativeAddonLoadError(`auth-sdk: missing GitHub token capability. ${REBUILD_HINT}`);
    }
    return addon as Addon;
}

function create<T>(make: () => T): T {
    try { return make(); } catch (error) {
        return decodeAuthError(error);
    }
}

/**
 * GitHub user tokens by id. They are kept in the OS store when it works, else
 * in `file`, and renewed before they expire.
 */
export class GitHubTokenStore {
    /** @internal */
    readonly native: Bindings.NativeGitHubTokenStore;

    constructor(options: GitHubTokenStoreOptions) {
        this.native = create(() => new (loadNativeGitHubTokens().NativeGitHubTokenStore)(options));
    }

    /**
     * A token that works now. Throws {@link GitHubTokenError}: `LoginRequired`
     * when there is none, `InteractionRequired` when it ended and can't be renewed.
     */
    token(id: string): Promise<GitHubAccessToken> {
        return this.native.token(id).catch(error => decodeOAuthRefreshError(error, GitHubTokenError));
    }

    /** Store a token that has nothing to renew it with, such as a pasted one. */
    save(id: string, host: string, token: string): Promise<void> {
        return this.native.save(id, host, token).catch(decodeAuthError);
    }

    delete(id: string): Promise<void> {
        return this.native.delete(id).catch(decodeAuthError);
    }

    /** Move tokens from `file` to the OS store. Resolves to how many moved; the rest keep working. */
    moveToOsStore(): Promise<number> {
        return this.native.moveToOsStore().catch(decodeAuthError);
    }
}

/** One device-flow sign-in: `begin()`, show the code, `wait()`, then `saveTo()`. */
export class GitHubDeviceSignIn {
    private readonly native: Bindings.NativeGitHubDeviceSignIn;

    constructor(options: GitHubDeviceSignInOptions) {
        this.native = create(() => new (loadNativeGitHubTokens().NativeGitHubDeviceSignIn)(options));
    }

    begin(): Promise<GitHubDeviceCode> {
        return this.native.begin().catch(decodeAuthError);
    }

    /** Resolves once the user approves. Throws `AccessDenied`, `TokenExpired` or `Cancelled` otherwise. */
    wait(): Promise<GitHubGrant> {
        return this.native.wait().catch(decodeAuthError);
    }

    /** Store the granted token, with what renews it. */
    async saveTo(store: GitHubTokenStore, id: string): Promise<void> {
        await create(() => this.native.saveTo(store.native, id)).catch(decodeAuthError);
    }

    cancel(): void {
        this.native.cancel();
    }
}
