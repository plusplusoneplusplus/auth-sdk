import { afterEach, beforeEach, expect, it } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { AppSecretStore } from '../src/index';

let directory: string;
let file: string;
beforeEach(() => {
    directory = mkdtempSync(path.join(tmpdir(), 'app-secrets-'));
    mkdirSync(path.join(directory, 'locks'), { mode: 0o700 });
    file = path.join(directory, 'secrets.json');
});
afterEach(() => rmSync(directory, { recursive: true, force: true }));

const store = () => new AppSecretStore({
    namespace: directory, file, coordinationDirectory: path.join(directory, 'locks'), osStore: false,
});

it('keeps secrets in an owner-only file for a server without an OS store', async () => {
    expect(await store().read('slack')).toBeUndefined();
    await store().save('slack', '{"token":"xoxp-1"}');
    expect(await store().read('slack')).toBe('{"token":"xoxp-1"}');
    expect(JSON.parse(readFileSync(file, 'utf8'))).toEqual({ slack: '{"token":"xoxp-1"}' });
    if (process.platform !== 'win32') expect(statSync(file).mode & 0o777).toBe(0o600);
    await store().delete('slack');
    expect(await store().read('slack')).toBeUndefined();
});

it('refuses bad options and secrets', async () => {
    expect(() => new AppSecretStore({ namespace: '', file, coordinationDirectory: directory, osStore: false }))
        .toThrow(expect.objectContaining({ code: 'InvalidConfiguration' }));
    await expect(store().save('slack', '')).rejects.toMatchObject({ code: 'InvalidConfiguration' });
});
