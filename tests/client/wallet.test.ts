import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { IDBFactory } from 'fake-indexeddb';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp, type App } from '../../server/src/app.js';
import { AccountManager } from '../../client/src/accounts.js';
import { ApiClient, ApiError, previewCiphertext, redactCiphertexts, type ApiExchange } from '../../client/src/api.js';
import type { CkksProfile } from '../../client/src/crypto/index.js';
import { openAccountStore } from '../../client/src/storage/accountStore.js';
import { activateAccount, checkBalance, parseAmount, topup } from '../../client/src/wallet.js';

const { profiles } = JSON.parse(readFileSync(new URL('../../config/ckks-profiles.json', import.meta.url), 'utf8')) as {
  profiles: Record<string, CkksProfile>;
};
const tol = profiles.standard.tolerances.money_abs_tolerance;

const dir = mkdtempSync(join(tmpdir(), 'fhe-wallet-'));
let app: App;
let api: ApiClient;
let manager: AccountManager;

beforeAll(async () => {
  app = createApp({ dbPath: join(dir, 'test.db') });
  await new Promise<void>((r) => app.server.listen(0, '127.0.0.1', r));
  api = new ApiClient(`http://127.0.0.1:${(app.server.address() as AddressInfo).port}/`);
  manager = new AccountManager(await openAccountStore(new IDBFactory()), profiles);
});
afterAll(async () => {
  manager.dispose();
  await app.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('ApiClient (A-05)', () => {
  it('memotong ciphertext pada log request/response', () => {
    const long = 'A'.repeat(500);
    expect(previewCiphertext(long)).toBe(`${'A'.repeat(48)}… (500 karakter)`);
    expect(previewCiphertext('pendek')).toBe('pendek');
    expect(
      redactCiphertexts({ user_id: 'alice', amount_ciphertext_b64: long, list: [{ bill_ciphertext_b64: long }] }),
    ).toEqual({
      user_id: 'alice',
      amount_ciphertext_b64: previewCiphertext(long),
      list: [{ bill_ciphertext_b64: previewCiphertext(long) }],
    });
  });

  it('memanggil health & catalog dan mencatat pertukaran terakhir', async () => {
    const seen: ApiExchange[] = [];
    const off = api.onExchange((e) => seen.push(e));
    expect(await api.health()).toEqual({ status: 'ok' });
    const catalog = await api.catalog();
    off();
    expect(catalog.products.length).toBeGreaterThan(0);
    expect(seen.map((e) => `${e.method} ${e.path} ${e.status}`)).toEqual(['GET /api/health 200', 'GET /api/catalog 200']);
    expect(api.lastExchange?.path).toBe('/api/catalog');
  });

  it('mengubah amplop error menjadi ApiError dengan code & message', async () => {
    const error = await api.checkBalance('tidak_ada').catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 404, code: 'ACCOUNT_NOT_FOUND' });
    expect(api.lastExchange).toMatchObject({ status: 404, path: '/api/check-balance?user_id=tidak_ada' });
  });

  it('melaporkan NETWORK_ERROR jika server tidak dapat dihubungi', async () => {
    const offline = new ApiClient('http://127.0.0.1:1');
    await expect(offline.health()).rejects.toMatchObject({ code: 'NETWORK_ERROR', status: 0 });
    expect(offline.lastExchange?.status).toBe(0);
  });
});

describe('alur GUI Activate / CheckBalance / Topup (A-06..A-08)', () => {
  it('U01: aktivasi akun baru menghasilkan saldo awal ≈ 0 dan kunci tersimpan lokal', async () => {
    const result = await activateAccount(manager, api, 'alice', 'standard');
    expect(result.response).toMatchObject({ status: 'activated', user_id: 'alice', profile_id: 'standard', scale_bits: 45 });
    expect(result.reusedLocalKeys).toBe(false);
    expect(result.balance.nearZero).toBe(true);
    expect(result.balance.negative).toBe(false);
    expect(Math.abs(result.balance.raw)).toBeLessThanOrEqual(tol);
    expect(manager.current?.meta.user_id).toBe('alice');
    expect(await manager.find('alice')).toBeDefined();
    expect(result.steps.map((s) => s.label)).toContain('POST /api/activate');

    const sent = api.lastExchange?.request as Record<string, string>;
    expect(sent.initial_balance_ciphertext_b64).toMatch(/… \(\d+ karakter\)$/);
    expect(Object.keys(sent)).not.toContain('secret_key_b64');
  });

  it('ACCOUNT_ALREADY_ACTIVE: aktivasi ulang dengan kunci baru ditolak dan tidak menyimpan kunci', async () => {
    const other = new AccountManager(await openAccountStore(new IDBFactory()), profiles);
    try {
      await expect(activateAccount(other, api, 'alice', 'standard')).rejects.toMatchObject({ code: 'ACCOUNT_ALREADY_ACTIVE' });
      expect(await other.list()).toHaveLength(0);
      expect(other.current).toBeUndefined();
    } finally {
      other.dispose();
    }
  });

  it('U04: topup berulang bilangan bulat dan desimal menambah saldo', async () => {
    const session = await manager.select('alice');
    let expected = 0;
    for (const amount of [100000, 50000, 12500.75]) {
      const result = await topup(session, api, amount);
      expected += amount;
      expect(Math.abs(result.balance.raw - expected)).toBeLessThanOrEqual(tol);
      expect(result.response.server_eval_ms).toBeGreaterThanOrEqual(0);
    }
    const balance = await checkBalance(session, api);
    expect(Math.abs(balance.balance.raw - 162500.75)).toBeLessThanOrEqual(tol);
    expect(balance.balance.rounded).toBe(162501);
    expect(balance.balance.negative).toBe(false);
  });

  it('menolak nominal topup tidak valid sebelum mengirim ke server', async () => {
    const session = await manager.select('alice');
    await expect(topup(session, api, 0)).rejects.toThrow(RangeError);
    await expect(topup(session, api, Number.NaN)).rejects.toThrow(RangeError);
  });

  it('U10: akun lokal yang belum diaktifkan mendapat ACCOUNT_NOT_FOUND, lalu bisa diaktifkan dengan kunci yang sama', async () => {
    await manager.create('bob', 'standard');
    const session = await manager.select('bob');
    await expect(checkBalance(session, api)).rejects.toMatchObject({ code: 'ACCOUNT_NOT_FOUND', status: 404 });
    await expect(topup(session, api, 1000)).rejects.toMatchObject({ code: 'ACCOUNT_NOT_FOUND' });

    const before = (await manager.find('bob'))!.publicKey;
    const result = await activateAccount(manager, api, 'bob', 'high_precision');
    expect(result.reusedLocalKeys).toBe(true);
    expect(result.response.profile_id).toBe('standard');
    expect((await manager.find('bob'))!.publicKey).toEqual(before);
    expect((await checkBalance(manager.current!, api)).balance.nearZero).toBe(true);
  });
});

describe('parseAmount', () => {
  it.each([
    ['100000', 100000],
    ['12500.75', 12500.75],
    ['12500,75', 12500.75],
    [' 50 000 ', 50000],
  ])('menerima %s', (input, expected) => expect(parseAmount(input)).toBe(expected));

  it.each(['', '0', '-5', 'abc', '1e5', '1.2.3'])('menolak %s', (input) => expect(() => parseAmount(input)).toThrow(RangeError));
});
