import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { GitHubDeviceSignIn, GitHubTokenError, GitHubTokenStore } from '../src/index';

const ID = 'github:github.com:alice';
let directory: string;
let file: string;
beforeEach(() => {
    directory = mkdtempSync(path.join(tmpdir(), 'github-tokens-'));
    mkdirSync(path.join(directory, 'locks'), { mode: 0o700 });
    file = path.join(directory, 'secrets.json');
});
afterEach(() => rmSync(directory, { recursive: true, force: true }));

const store = () => new GitHubTokenStore({
    namespace: directory, file, coordinationDirectory: path.join(directory, 'locks'), osStore: false,
});

describe('GitHubTokenStore', () => {
    it('reads an existing file, saves and deletes', async () => {
        writeFileSync(file, JSON.stringify({ [ID]: 'gho_old' }));
        const tokens = store();
        expect((await tokens.token(ID)).token).toBe('gho_old');
        await tokens.save('b', 'github.com', 'ghp_b');
        expect(JSON.parse(readFileSync(file, 'utf8'))).toEqual({ [ID]: 'gho_old', b: 'ghp_b' });
        if (process.platform !== 'win32') expect(statSync(file).mode & 0o777).toBe(0o600);
        await tokens.delete(ID);
        await expect(tokens.token(ID)).rejects.toMatchObject({ code: 'LoginRequired' });
        await expect(tokens.token(ID)).rejects.toBeInstanceOf(GitHubTokenError);
        expect(await tokens.moveToOsStore()).toBe(0);
    });

    it('returns the expiry, and asks for sign-in once a token ended with nothing to renew it', async () => {
        const record = (expiresAt: number) => JSON.stringify({
            v: 1, host: 'github.com', client_id: null, access_token: 'ghu_x', expires_at: expiresAt,
            refresh_token: null, refresh_token_expires_at: null,
        });
        const later = Date.now() + 3_600_000;
        writeFileSync(file, JSON.stringify({ [ID]: record(later), old: record(1) }));
        expect(await store().token(ID)).toEqual({ token: 'ghu_x', expiresAt: later });
        await expect(store().token('old')).rejects.toMatchObject({ code: 'InteractionRequired' });
    });

    it('refuses bad options and tokens', async () => {
        expect(() => new GitHubTokenStore({ namespace: '', file, coordinationDirectory: directory, osStore: false }))
            .toThrow(expect.objectContaining({ code: 'InvalidConfiguration' }));
        await expect(store().save(ID, 'github.com', 'a b')).rejects.toMatchObject({ code: 'InvalidTokenResponse' });
    });
});

describe('GitHubDeviceSignIn', () => {
    it('refuses steps out of order and bad options', async () => {
        const signIn = new GitHubDeviceSignIn({ host: 'github.com', clientId: 'Iv1.abc', scopes: [] });
        await expect(signIn.wait()).rejects.toMatchObject({ code: 'InvalidConfiguration' });
        await expect(signIn.saveTo(store(), ID)).rejects.toMatchObject({ code: 'InvalidConfiguration' });
        signIn.cancel();
        expect(() => new GitHubDeviceSignIn({ host: 'github.com', clientId: '', scopes: [] }))
            .toThrow(expect.objectContaining({ code: 'InvalidConfiguration' }));
    });
});
