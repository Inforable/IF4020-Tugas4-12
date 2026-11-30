import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { IDBFactory } from 'fake-indexeddb';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp, type App } from '../../server/src/app.js';
import { AccountManager, type AccountSession } from '../../client/src/accounts.js';
import { ApiClient, type Catalog } from '../../client/src/api.js';
import type { CkksProfile } from '../../client/src/crypto/index.js';
import {
  decodeTransaction,
  expectedBill,
  getTransactions,
  loadCatalog,
  parseQuantity,
  transact,
} from '../../client/src/shop.js';
import { openAccountStore } from '../../client/src/storage/accountStore.js';
import { activateAccount, checkBalance, topup } from '../../client/src/wallet.js';

const { profiles } = JSON.parse(readFileSync(new URL('../../config/ckks-profiles.json', import.meta.url), 'utf8')) as {
  profiles: Record<string, CkksProfile>;
};
const tol = profiles.standard.tolerances.money_abs_tolerance;

const dir = mkdtempSync(join(tmpdir(), 'fhe-shop-'));
let app: App;
let api: ApiClient;
let manager: AccountManager;
let catalog: Catalog;
let alice: AccountSession;

beforeAll(async () => {
  app = createApp({ dbPath: join(dir, 'test.db') });
  await new Promise<void>((r) => app.server.listen(0, '127.0.0.1', r));
  api = new ApiClient(`http://127.0.0.1:${(app.server.address() as AddressInfo).port}`);
  manager = new AccountManager(await openAccountStore(new IDBFactory()), profiles);
  catalog = await loadCatalog(api);
  await activateAccount(manager, api, 'alice', 'standard');
  alice = manager.current!;
  await topup(alice, api, 100000);
});
afterAll(async () => {
  manager.dispose();
  await app.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('helper katalog & input', () => {
  it('menghitung tagihan acuan p × q × (1 − d) − k', () => {
    expect(expectedBill({ unit_price: 12500 }, { rate: 0.1, fixed_cut: 500 }, 2)).toBe(22000);
    expect(expectedBill({ unit_price: 8500 }, { rate: 0, fixed_cut: 0 }, 3)).toBe(25500);
  });

  it('menyimpan katalog per ApiClient', async () => {
    expect(await loadCatalog(api)).toBe(catalog);
  });

  it.each([
    ['1', 1],
    [' 25 ', 25],
  ])('menerima kuantitas %s', (input, expected) => expect(parseQuantity(input)).toBe(expected));

  it.each(['', '0', '-1', '1.5', '2,5', 'abc', '1000001'])('menolak kuantitas %s', (input) =>
    expect(() => parseQuantity(input)).toThrow(RangeError),
  );
});

describe('Transact & GetTransact dari klien (A-09, A-10)', () => {
  it('contoh acuan: PROD-001 × 2 dengan DISC-COMBO10 → tagihan 22000, saldo 100000 → 78000', async () => {
    const result = await transact(alice, api, catalog, { productId: 'PROD-001', discountCode: 'DISC-COMBO10', quantity: 2 });
    expect(Math.abs(result.bill.raw - 22000)).toBeLessThanOrEqual(tol);
    expect(result.check).toMatchObject({ expected: 22000, withinTolerance: true });
    expect(Math.abs(result.balance.raw - 78000)).toBeLessThanOrEqual(tol);
    expect(result.response.tx_id).toMatch(/^tx_/);
    expect(result.steps.map((s) => s.label)).toContain('POST /api/transact');

    const sent = api.lastExchange?.request as Record<string, string>;
    expect(sent.product_id).toBe('PROD-001');
    expect(sent.quantity_ciphertext_b64).toMatch(/… \(\d+ karakter\)$/);
    expect(Object.values(sent)).not.toContain('2');
  });

  it.each([
    ['PROD-002', 'NONE', 3],
    ['PROD-003', 'DISC-PCT15', 1],
    ['PROD-005', 'DISC-FIX2000', 1],
    ['PROD-001', 'DISC-VIP20', 4],
  ])('U05: %s dengan %s × %i sesuai rumus acuan', async (productId, discountCode, quantity) => {
    const result = await transact(alice, api, catalog, { productId, discountCode, quantity });
    expect(result.check.withinTolerance).toBe(true);
  });

  it('menolak pesanan tidak valid sebelum mengirim ke server', async () => {
    await expect(transact(alice, api, catalog, { productId: 'X', discountCode: 'NONE', quantity: 1 })).rejects.toThrow(RangeError);
    await expect(transact(alice, api, catalog, { productId: 'PROD-001', discountCode: 'X', quantity: 1 })).rejects.toThrow(RangeError);
    await expect(transact(alice, api, catalog, { productId: 'PROD-001', discountCode: 'NONE', quantity: 0 })).rejects.toThrow(RangeError);
  });

  it('U06: transaksi melebihi saldo tetap diproses dan saldo hasil dekripsi negatif', async () => {
    const before = (await checkBalance(alice, api)).balance.raw;
    const result = await transact(alice, api, catalog, { productId: 'PROD-004', discountCode: 'NONE', quantity: 2 });
    expect(Math.abs(result.balance.raw - (before - 130000))).toBeLessThanOrEqual(tol);
    expect(result.balance.negative).toBe(true);
  });

  it('GetTransact memulihkan produk, kuantitas, diskon, dan tagihan setiap transaksi secara berurutan', async () => {
    const history = await getTransactions(alice, api, catalog);
    expect(history.rows).toHaveLength(6);
    expect(history.invalidCount).toBe(0);
    expect(history.rows.map((r) => [r.metadata.productId, r.quantity.value, r.metadata.discountCode])).toEqual([
      ['PROD-001', 2, 'DISC-COMBO10'],
      ['PROD-002', 3, 'NONE'],
      ['PROD-003', 1, 'DISC-PCT15'],
      ['PROD-005', 1, 'DISC-FIX2000'],
      ['PROD-001', 4, 'DISC-VIP20'],
      ['PROD-004', 2, 'NONE'],
    ]);
    for (const row of history.rows) expect(row.check?.withinTolerance).toBe(true);
    const expectedTotal = history.rows.reduce((sum, r) => sum + r.check!.expected, 0);
    expect(Math.abs(history.totalBill - expectedTotal)).toBeLessThanOrEqual(tol * history.rows.length);
  });

  it('U03: riwayat yang didekripsi dengan kunci akun lain ditandai gagal dipulihkan', async () => {
    const { response } = await api.getTransact('alice').then((r) => ({ response: r }));
    const other = new AccountManager(await openAccountStore(new IDBFactory()), profiles);
    try {
      await other.create('mallory', 'standard');
      const wrong = await other.select('mallory');
      const rows = response.transactions.map((record) => decodeTransaction(wrong, catalog, record));
      expect(rows.every((r) => !r.metadata.valid)).toBe(true);
      expect(rows[0].metadata.issues.length).toBeGreaterThan(0);
      expect(rows[0].check).toBeUndefined();
    } finally {
      other.dispose();
    }
  });

  it('ciphertext rusak tidak menggagalkan seluruh riwayat', async () => {
    const [record] = (await api.getTransact('alice')).transactions;
    const row = decodeTransaction(alice, catalog, { ...record, metadata_ciphertext_b64: 'AAAA', bill_ciphertext_b64: 'AAAA' });
    expect(row.metadata.valid).toBe(false);
    expect(row.metadata.issues.join(' ')).toMatch(/gagal didekripsi/);
    expect(Number.isNaN(row.bill.raw)).toBe(true);
  });

  it('U10: akun lokal yang belum aktif mendapat ACCOUNT_NOT_FOUND pada Transact & GetTransact', async () => {
    await manager.create('bob', 'standard');
    const bob = await manager.select('bob');
    await expect(transact(bob, api, catalog, { productId: 'PROD-001', discountCode: 'NONE', quantity: 1 })).rejects.toMatchObject({
      code: 'ACCOUNT_NOT_FOUND',
    });
    await expect(getTransactions(bob, api, catalog)).rejects.toMatchObject({ code: 'ACCOUNT_NOT_FOUND' });
  });
});
