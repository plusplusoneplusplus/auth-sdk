import { loadNativeAddon, NativeAddonLoadError, REBUILD_HINT } from './loader';
import { decodeAuthError } from './auth';
import type * as Bindings from './native-bindings';

export type AppSecretStoreOptions = Bindings.AppSecretStoreOptions;

type Addon = Pick<typeof Bindings, 'NativeAppSecretStore'>;

export function loadNativeAppSecrets(): Addon {
    const addon = loadNativeAddon() as Partial<Addon>;
    if (typeof addon.NativeAppSecretStore !== 'function') {
        throw new NativeAddonLoadError(`auth-sdk: missing app secret capability. ${REBUILD_HINT}`);
    }
    return addon as Addon;
}

/**
 * Secrets of other services by id, such as messaging tokens. They are kept in
 * the OS store when it works, else in `file`, and are not checked or renewed.
 */
export class AppSecretStore {
    private readonly native: Bindings.NativeAppSecretStore;

    constructor(options: AppSecretStoreOptions) {
        try { this.native = new (loadNativeAppSecrets().NativeAppSecretStore)(options); } catch (error) {
            decodeAuthError(error);
        }
    }

    async read(id: string): Promise<string | undefined> {
        return (await this.native.read(id).catch(decodeAuthError)) ?? undefined;
    }

    /** Replaces the secret there. At most 2,560 bytes, without control characters. */
    save(id: string, value: string): Promise<void> {
        return this.native.save(id, value).catch(decodeAuthError);
    }

    delete(id: string): Promise<void> {
        return this.native.delete(id).catch(decodeAuthError);
    }
}
