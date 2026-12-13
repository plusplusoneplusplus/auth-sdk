/**
 * Finds the native module that carries the auth bindings.
 *
 * Two ways to get one:
 *   - a host addon that links `auth-node` into its own binary (CoC's SDK
 *     addon does this) hands its loaded module over with
 *     {@link configureNativeAddon};
 *   - otherwise the standalone `auth-node.<triple>.node` built by
 *     `npm run build:native` in this package is loaded, or the file named by
 *     `AUTH_NODE_PATH`.
 *
 * A module that cannot be found or loaded is a fatal {@link NativeAddonLoadError}.
 */

import * as fs from 'fs';
import * as path from 'path';

/** The loaded module, keyed by export name. */
export interface NativeAddon {
    readonly [exportName: string]: unknown;
}

/** Package root — one level above `src/` and `dist/`. */
const PACKAGE_ROOT = path.resolve(__dirname, '..');

/** What callers are told to do when the bindings are missing. */
export const REBUILD_HINT =
    'Rebuild the native addon that links auth-node (in auth-sdk: `npm run build:native` in node/).';

/** Raised when the bindings are required but cannot be loaded. */
export class NativeAddonLoadError extends Error {
    override readonly name = 'NativeAddonLoadError';

    constructor(message: string, options?: { cause?: unknown }) {
        super(message, options);
    }
}

/** Platform/arch/abi triple used in binary file names. */
export function nativeTriple(platform: string = process.platform, arch: string = process.arch): string {
    if (platform === 'linux') return `linux-${arch}-gnu`;
    if (platform === 'win32') return `win32-${arch}-msvc`;
    return `${platform}-${arch}`;
}

/** File name of the standalone binary for a platform/arch. */
export function nativeBinaryName(platform: string = process.platform, arch: string = process.arch): string {
    return `auth-node.${nativeTriple(platform, arch)}.node`;
}

type Source = () => NativeAddon;

let source: Source | undefined;
let cached: { addon: NativeAddon } | { error: NativeAddonLoadError } | undefined;

/**
 * Use a host's module instead of the standalone binary. Pass the module
 * itself or a function that loads it on first use.
 */
export function configureNativeAddon(addon: NativeAddon | Source): void {
    source = typeof addon === 'function' ? addon as Source : () => addon;
    cached = undefined;
}

function loadStandalone(): NativeAddon {
    const candidate = process.env.AUTH_NODE_PATH ?? path.join(PACKAGE_ROOT, nativeBinaryName());
    if (!fs.existsSync(candidate)) {
        throw new NativeAddonLoadError(
            `auth-sdk: no native binary for ${nativeTriple()} at ${candidate}, and no host addon was configured. ` +
            REBUILD_HINT,
        );
    }
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    return require(candidate) as NativeAddon;
}

function resolve(): { addon: NativeAddon } | { error: NativeAddonLoadError } {
    try {
        const addon = (source ?? loadStandalone)();
        if (typeof addon !== 'object' || addon === null) {
            return { error: new NativeAddonLoadError('auth-sdk: the configured native addon is not a module') };
        }
        return { addon };
    } catch (err) {
        if (err instanceof NativeAddonLoadError) return { error: err };
        const message = err instanceof Error ? err.message : String(err);
        return { error: new NativeAddonLoadError(`auth-sdk: failed to load the native addon: ${message}`, { cause: err }) };
    }
}

/** The loaded module. Throws {@link NativeAddonLoadError}; cached. */
export function loadNativeAddon(): NativeAddon {
    cached ??= resolve();
    if ('error' in cached) throw cached.error;
    return cached.addon;
}

/** Drop the cached resolution — for tests. */
export function resetNativeAddonCache(): void {
    cached = undefined;
}
