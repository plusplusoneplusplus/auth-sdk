import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createDeviceCheck, createPhoneGate, hasPairedDevices, isTailnetAddress, mintTunnelAccess, PairingError, Pairings } from '../src/pairing';

let dir: string;
let options: { dataDir: string; authorizedKeysPath: string; hostKeyDir: string };
const keyLines = () => readFileSync(options.authorizedKeysPath, 'utf8').split('\n').filter(Boolean);

beforeEach(() => {
    dir = mkdtempSync(path.join(tmpdir(), 'pairing-'));
    options = { dataDir: path.join(dir, 'data'), authorizedKeysPath: path.join(dir, 'ssh', 'authorized_keys'), hostKeyDir: path.join(dir, 'etc') };
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe('Pairings', () => {
    it('pairs a phone over SSH and swaps the one-time key for the phone key', () => {
        const pairings = new Pairings(options);
        const window = pairings.open('ssh', 4000);
        expect(window.ssh?.bootstrapKey).toMatch(/^[A-Za-z0-9+/]{43}=$/);
        expect(keyLines()).toEqual([expect.stringMatching(new RegExp(`^restrict,port-forwarding,permitopen="127.0.0.1:4000" ssh-ed25519 \\S+ coc-pairing-${window.id}$`))]);
        expect(pairings.peek(window.secret)).toBe('ssh');

        // The bootstrap public key doubles as a well-formed phone key here.
        const phoneKey = keyLines()[0].split(' ').slice(1, 3).join(' ');
        const { device, deviceSecret } = pairings.claim(window.secret, 'iPhone', `${phoneKey} me@phone`, 4000);
        expect(device).toMatchObject({ name: 'iPhone', mode: 'ssh' });
        expect(deviceSecret.length).toBeGreaterThan(20);
        expect(keyLines()).toEqual([`restrict,port-forwarding,permitopen="127.0.0.1:4000" ${phoneKey} coc-device-${device.id}`]);
        expect(pairings.list().map(d => d.id)).toEqual([device.id]);

        pairings.remove(device.id);
        expect(keyLines()).toEqual([]);
    });

    it('reports failures as PairingError kinds', () => {
        const pairings = new Pairings(options);
        expect(() => pairings.claim('nope', 'p', undefined, 4000)).toThrow(expect.objectContaining({ kind: 'PermissionDenied' }));
        const window = pairings.open('ssh', 4000);
        const error = (() => { try { pairings.claim(window.secret, 'p', 'ssh-rsa AAAA', 4000); } catch (e) { return e; } })();
        expect(error).toBeInstanceOf(PairingError);
        expect(error).toMatchObject({ kind: 'InvalidArgument' });
        expect(() => pairings.remove('dev-missing')).toThrow(expect.objectContaining({ kind: 'NotFound' }));
        expect(() => pairings.open('carrier-pigeon' as never, 4000)).toThrow(expect.objectContaining({ kind: 'InvalidArgument' }));
        pairings.closeAll();
        expect(keyLines()).toEqual([]);
    });

    it('checks Tailscale devices per request and authenticates tunnel devices', () => {
        const pairings = new Pairings(options);
        const tail = pairings.claim(pairings.open('tailscale', 4000).secret, 'tail', undefined, 4000);
        const tunnel = pairings.claim(pairings.open('tunnel', 4000).secret, 'tun', undefined, 4000);
        const check = createDeviceCheck(options.dataDir, 'tailscale');
        expect(check(`${tail.device.id} ${tail.deviceSecret}`)).toBe(true);
        expect(check(`${tunnel.device.id} ${tunnel.deviceSecret}`)).toBe(false);
        expect(check(undefined)).toBe(false);
        expect(hasPairedDevices(options.dataDir, 'tailscale')).toBe(true);
        expect(pairings.authenticate(tunnel.device.id, tunnel.deviceSecret, 'tunnel').id).toBe(tunnel.device.id);
        expect(() => pairings.authenticate(tunnel.device.id, 'wrong', 'tunnel')).toThrow(expect.objectContaining({ kind: 'PermissionDenied' }));
    });
});

describe('mintTunnelAccess', () => {
    it.skipIf(process.platform === 'win32')('mints a connect token with the devtunnel CLI on PATH', async () => {
        const bin = path.join(dir, 'bin');
        mkdirSync(bin);
        const payload = Buffer.from(JSON.stringify({ exp: 1765670400 })).toString('base64url');
        const jwt = `eyJhbGciOiJFUzI1NiJ9.${payload}.c2lnbmF0dXJlc2lnbmF0dXJl`;
        writeFileSync(path.join(bin, 'devtunnel'), `#!/bin/sh\nif [ "$1" = token ]; then echo "Token: ${jwt}"; else echo "https://k0n84s8w-4000.usw2.devtunnels.ms/"; fi\n`);
        chmodSync(path.join(bin, 'devtunnel'), 0o755);
        const access = await mintTunnelAccess({ dataDir: options.dataDir, port: 4000, env: { PATH: bin, COC_DEVTUNNEL_ID: 'box-coc' } });
        expect(access).toEqual({ url: 'https://k0n84s8w-4000.usw2.devtunnels.ms', token: jwt, expiresAtMs: 1765670400000 });
    });

    it('explains how to host a tunnel when none shares the server', async () => {
        await expect(mintTunnelAccess({ dataDir: options.dataDir, port: 4000, env: { PATH: '' } }))
            .rejects.toMatchObject({ kind: 'FailedPrecondition', message: expect.stringContaining('devtunnel host <id>') });
    });
});

describe('phone gate', () => {
    it('lets paired Tailscale phones in but keeps every phone out of device admin', () => {
        const pairings = new Pairings(options);
        const window = pairings.open('tailscale', 4000);
        const { device, deviceSecret } = pairings.claim(window.secret, 'p', undefined, 4000);
        const gate = createPhoneGate(options.dataDir);
        const header = `${device.id} ${deviceSecret}`;
        expect(gate('tailnet', '/rpc/coc.v1.ServerService/CreateDevice', undefined)).toBe('allow');
        expect(gate('tailnet', '/api/processes', undefined)).toBe('unauthenticated');
        expect(gate('tailnet', '/api/processes', header)).toBe('allow');
        expect(gate('tailnet', '/rpc/coc.v1.ServerService/CreatePairing', header)).toBe('forbidden');
        expect(gate('pairing', '/rpc/coc.v1.ServerService/CreateDevice', undefined)).toBe('allow');
        expect(gate('pairing', '/api/processes', header)).toBe('forbidden');
        expect(() => gate('elsewhere' as never, '/', undefined)).toThrow(expect.objectContaining({ kind: 'InvalidArgument' }));
    });

    it('recognises Tailscale addresses', () => {
        expect(isTailnetAddress('100.101.2.3')).toBe(true);
        expect(isTailnetAddress('::ffff:100.101.2.3')).toBe(true);
        expect(isTailnetAddress('127.0.0.1')).toBe(false);
    });
});
