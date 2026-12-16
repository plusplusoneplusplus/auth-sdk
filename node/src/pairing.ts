/**
 * Phone pairing for a CoC server: QR pairing windows, the paired-device list,
 * the per-request device check and Dev Tunnel connect tokens. The logic lives
 * in the `auth` crate (`src/pairing`); this file loads it and turns its errors
 * into {@link PairingError}.
 */
import { loadNativeAddon, NativeAddonLoadError, REBUILD_HINT } from './loader';
import type * as Bindings from './native-bindings';

export type PairingMode = 'ssh' | 'tunnel' | 'tailscale';
export type PairingOptions = Bindings.PairingOptions;
export type PairedDevice = Readonly<Bindings.PairedDevice> & { readonly mode: PairingMode };
export type OpenedPairingWindow = Readonly<Bindings.OpenedPairingWindow>;
export type ClaimedPairedDevice = { readonly device: PairedDevice; readonly deviceSecret: string };
export type TunnelAccess = Readonly<Bindings.NativeTunnelAccess>;

export type PairingErrorKind =
    'InvalidArgument' | 'PermissionDenied' | 'NotFound' | 'FailedPrecondition' | 'Unavailable' | 'Io';

const KINDS: readonly PairingErrorKind[] =
    ['InvalidArgument', 'PermissionDenied', 'NotFound', 'FailedPrecondition', 'Unavailable', 'Io'];

/** A pairing call failed; `kind` maps onto an RPC status code. */
export class PairingError extends Error {
    override readonly name = 'PairingError';

    constructor(readonly kind: PairingErrorKind, message: string) {
        super(message);
    }
}

/** Rethrow a native `[pairing:<Kind>] <message>` error as a {@link PairingError}. */
export function decodePairingError(error: unknown): never {
    const match = error instanceof Error ? /^\[pairing:(\w+)\] ([\s\S]*)$/.exec(error.message) : null;
    if (match && (KINDS as readonly string[]).includes(match[1])) {
        throw new PairingError(match[1] as PairingErrorKind, match[2]);
    }
    throw error;
}

type PairingBindings = Pick<typeof Bindings,
    'NativePairings' | 'NativeDeviceCheck' | 'NativePhoneGate' | 'isTailnetAddress' | 'hasPairedDevices' | 'mintTunnelAccess'
    | 'mintPhoneTunnelAccess'>;

export function loadNativePairing(): PairingBindings {
    const addon = loadNativeAddon() as Partial<PairingBindings>;
    const { NativePairings, NativeDeviceCheck, NativePhoneGate, isTailnetAddress, hasPairedDevices, mintTunnelAccess, mintPhoneTunnelAccess } = addon;
    if (typeof NativePairings !== 'function' || typeof NativeDeviceCheck !== 'function'
        || typeof NativePhoneGate !== 'function' || typeof isTailnetAddress !== 'function'
        || typeof hasPairedDevices !== 'function' || typeof mintTunnelAccess !== 'function'
        || typeof mintPhoneTunnelAccess !== 'function') {
        throw new NativeAddonLoadError(`auth-sdk: missing phone pairing capability. ${REBUILD_HINT}`);
    }
    return { NativePairings, NativeDeviceCheck, NativePhoneGate, isTailnetAddress, hasPairedDevices, mintTunnelAccess, mintPhoneTunnelAccess };
}

const call = <T>(fn: () => T): T => {
    try {
        return fn();
    } catch (error) {
        return decodePairingError(error);
    }
};

/**
 * Pairing windows (in memory, ended on expiry, close or restart) and the
 * paired phones (`<dataDir>/devices.json`, secrets stored hashed).
 */
export class Pairings {
    private readonly native: Bindings.NativePairings;

    /** Removes one-time SSH keys a previous run left in `authorizedKeysPath`. */
    constructor(options: PairingOptions) {
        const { NativePairings } = loadNativePairing();
        this.native = call(() => new NativePairings(options));
    }

    /** Open a window. SSH adds a one-time key that may only forward to `127.0.0.1:<port>`. */
    open(mode: PairingMode, port: number): OpenedPairingWindow {
        return call(() => this.native.open(mode, port));
    }

    close(id: string): void { this.native.close(id); }
    closeAll(): void { this.native.closeAll(); }
    /** End windows that ran out, removing their one-time SSH keys. */
    sweep(): void { this.native.sweep(); }
    hasOpenWindows(): boolean { return this.native.hasOpenWindows(); }

    /** The mode of the open window `secret` belongs to, without using it up. */
    peek(secret: string): PairingMode {
        return call(() => this.native.peek(secret)) as PairingMode;
    }

    /** Use up a window and register the phone. SSH needs the phone's own public key. */
    claim(secret: string, name: string, publicKey: string | undefined, port: number): ClaimedPairedDevice {
        return call(() => this.native.claim(secret, name, publicKey, port)) as ClaimedPairedDevice;
    }

    /** Check a device's id and secret for its mode, and note that it was seen. */
    authenticate(deviceId: string, deviceSecret: string, mode: PairingMode): PairedDevice {
        return call(() => this.native.authenticate(deviceId, deviceSecret, mode)) as PairedDevice;
    }

    list(): PairedDevice[] { return this.native.list() as PairedDevice[]; }

    /** Forget a phone; an SSH phone's key leaves `authorized_keys`. */
    remove(id: string): void { call(() => this.native.remove(id)); }
}

/** Checks `<device id> <device secret>` for one mode, re-reading devices.json when it changes. */
export function createDeviceCheck(dataDir: string, mode: PairingMode): (header: string | undefined) => boolean {
    const { NativeDeviceCheck } = loadNativePairing();
    const check = call(() => new NativeDeviceCheck(dataDir, mode));
    return header => check.check(header);
}

/** A phone-facing door: the tailnet, the loopback port SSH one-time keys forward to, or the Dev Tunnel phone port. */
export type PhoneDoor = 'tailnet' | 'pairing' | 'tunnel';
export type PhoneGateVerdict = 'allow' | 'unauthenticated' | 'forbidden';

/**
 * Decides requests that came through a phone-facing door. Tailnet: CreateDevice
 * is open, the rest needs a paired Tailscale phone's `X-Coc-Device`. Pairing
 * port: CreateDevice only. Tunnel: CreateDevice and RenewTunnelAccess are open,
 * the rest needs a paired Dev Tunnel phone's `X-Coc-Device`. Device-admin
 * methods are forbidden on every door.
 */
export function createPhoneGate(dataDir: string): (door: PhoneDoor, path: string, header: string | undefined) => PhoneGateVerdict {
    const { NativePhoneGate } = loadNativePairing();
    const gate = new NativePhoneGate(dataDir);
    return (door, path, header) => call(() => gate.check(door, path, header)) as PhoneGateVerdict;
}

/** True for a Tailscale peer address (100.64.0.0/10, fd7a:115c:a1e0::/48, IPv4-mapped too). */
export function isTailnetAddress(address: string): boolean {
    return loadNativePairing().isTailnetAddress(address);
}

/** True when a phone paired with `mode` is in `<dataDir>/devices.json`. */
export function hasPairedDevices(dataDir: string, mode: PairingMode): boolean {
    return call(() => loadNativePairing().hasPairedDevices(dataDir, mode));
}

/**
 * Find the Dev Tunnel sharing this server (desktop app, `COC_DEVTUNNEL_ID`, or
 * a running `devtunnel host <id>`) and mint a connect token for it with the
 * `devtunnel` CLI's own sign-in.
 */
export async function mintTunnelAccess(options: Bindings.TunnelAccessOptions): Promise<TunnelAccess> {
    try {
        return await loadNativePairing().mintTunnelAccess(options);
    } catch (error) {
        return decodePairingError(error);
    }
}

export type PhoneTunnelAccess = Readonly<Bindings.NativePhoneTunnelAccess> & { readonly scope: 'port' | 'tunnel' };

/**
 * Make sure `phonePort` is a port of the tunnel sharing this server and mint a
 * connect token the relay accepts only on that port. With `allowTunnelFallback`,
 * a tunnel-wide token comes back (scope `tunnel`, with the reason) when a port
 * token can't be minted.
 */
export async function mintPhoneTunnelAccess(options: Bindings.PhoneAccessOptions): Promise<PhoneTunnelAccess> {
    try {
        return await loadNativePairing().mintPhoneTunnelAccess(options) as PhoneTunnelAccess;
    } catch (error) {
        return decodePairingError(error);
    }
}
