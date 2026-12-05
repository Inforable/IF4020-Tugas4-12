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
  batchHeadroom,
  billModulusBits,
  getTransactions,
  HEADROOM_SAFETY,
  HeadroomError,
  loadCatalog,
  randomOrders,
  simdBatch,
  SIMD_PADDING_PREVIEW,
  type OrderInput,
} from '../../client/src/shop.js';
import { openAccountStore } from '../../client/src/storage/accountStore.js';
import { activateAccount, checkBalance, topup } from '../../client/src/wallet.js';

const { profiles } = JSON.parse(readFileSync(new URL('../../config/ckks-profiles.json', import.meta.url), 'utf8')) as {
  profiles: Record<string, CkksProfile>;
};
const tol = profiles.standard.tolerances.money_abs_tolerance;

const BATCH_8: OrderInput[] = [
  { productId: 'PROD-001', discountCode: 'DISC-COMBO10', quantity: 2 },
  { productId: 'PROD-003', discountCode: 'DISC-PCT15', quantity: 1 },
  { productId: 'PROD-002', discountCode: 'NONE', quantity: 3 },
  { productId: 'PROD-004', discountCode: 'DISC-VIP20', quantity: 1 },
  { productId: 'PROD-005', discountCode: 'DISC-FIX2000', quantity: 4 },
  { productId: 'PROD-001', discountCode: 'NONE', quantity: 5 },
  { productId: 'PROD-002', discountCode: 'DISC-PCT15', quantity: 7 },
  { productId: 'PROD-003', discountCode: 'DISC-COMBO10', quantity: 10 },
];

const dir = mkdtempSync(join(tmpdir(), 'fhe-client-simd-'));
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

describe('SIMD batch dari klien (A-12)', () => {
  it.each([2, 8])('batch %i item: setiap slot tagihan sesuai acuan dan sisa slot ≈ 0', async (size) => {
    const result = await simdBatch(alice, api, catalog, BATCH_8.slice(0, size));
    expect(result.response.batch_size).toBe(size);
    expect(result.response.slot_capacity).toBe(alice.ctx.slotCount);
    expect(result.slots).toHaveLength(size);
    expect(result.mismatchCount).toBe(0);
    for (const slot of result.slots) expect(Math.abs(slot.bill.raw - slot.check.expected)).toBeLessThanOrEqual(tol);
    expect(result.padding).toHaveLength(SIMD_PADDING_PREVIEW);
    for (const value of result.padding) expect(Math.abs(value)).toBeLessThanOrEqual(tol);
    expect(Math.abs(result.totalBill - result.expectedTotal)).toBeLessThanOrEqual(tol * size);
  });

  it('slot 0 batch contoh acuan bernilai 22000', async () => {
    const { slots } = await simdBatch(alice, api, catalog, BATCH_8.slice(0, 2));
    expect(slots[0].check.expected).toBe(22000);
    expect(Math.abs(slots[0].bill.raw - 22000)).toBeLessThanOrEqual(tol);
  });

  it('semua kuantitas dikirim dalam satu ciphertext tanpa nilai plaintext', async () => {
    await simdBatch(alice, api, catalog, BATCH_8);
    const sent = api.lastExchange?.request as { items: Record<string, unknown>[]; quantities_ciphertext_b64: string };
    expect(api.lastExchange?.path).toBe('/api/simd/transact-batch');
    expect(sent.items).toHaveLength(8);
    for (const item of sent.items) expect(Object.keys(item).sort()).toEqual(['discount_code', 'product_id']);
    expect(sent.quantities_ciphertext_b64).toMatch(/… \(\d+ karakter\)$/);
  });

  it('batch tidak mengubah saldo maupun riwayat', async () => {
    const before = (await checkBalance(alice, api)).balance.raw;
    const historyBefore = (await getTransactions(alice, api, catalog)).rows.length;
    await simdBatch(alice, api, catalog, BATCH_8);
    expect(Math.abs((await checkBalance(alice, api)).balance.raw - before)).toBeLessThanOrEqual(tol);
    expect((await getTransactions(alice, api, catalog)).rows).toHaveLength(historyBefore);
  });

  it('batch acak 128 item di bawah headroom tetap tepat di setiap slot', async () => {
    let seed = 7;
    const random = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
    const result = await simdBatch(alice, api, catalog, randomOrders(catalog, 128, 3, random));
    expect(result.headroom.fits).toBe(true);
    expect(result.mismatchCount).toBe(0);
  });

  it('menghitung headroom dari modulus sisa setelah dua perkalian: slot_count × 2^(bit_sisa − scale − 1)', () => {
    expect(billModulusBits(profiles.standard)).toBe(60);
    expect(billModulusBits(profiles.high_precision)).toBe(110);
    const headroom = batchHeadroom(profiles.standard, 4096, [22000, -500]);
    expect(headroom.limit).toBe(4096 * 2 ** 14 * HEADROOM_SAFETY);
    expect(headroom.sumAbs).toBe(22500);
    expect(headroom.fits).toBe(true);
    expect(batchHeadroom(profiles.high_precision, 8192, [600_000_000]).fits).toBe(true);
  });

  it('batch N/2 slot yang melebihi headroom ditahan sebelum dikirim, dan bila dipaksa setiap slot bergeser', async () => {
    let seed = 11;
    const random = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
    const orders = randomOrders(catalog, alice.ctx.slotCount, 10, random);
    const last = api.lastExchange;
    const error = await simdBatch(alice, api, catalog, orders).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(HeadroomError);
    expect((error as HeadroomError).headroom.fits).toBe(false);
    expect(api.lastExchange).toBe(last);

    const forced = await simdBatch(alice, api, catalog, orders, { allowOverflow: true });
    expect(forced.response.batch_size).toBe(alice.ctx.slotCount);
    expect(forced.padding).toHaveLength(0);
    expect(forced.mismatchCount).toBeGreaterThan(0);
    const shift = 2 ** (billModulusBits(profiles.standard) - profiles.standard.scale_bits);
    const offsets = forced.slots.slice(0, 16).map((s) => (s.check.expected - s.bill.raw) / shift);
    for (const k of offsets) expect(Math.abs(k - Math.round(k))).toBeLessThan(0.01);
  }, 60_000);

  it('high_precision: batch penuh N/2 slot masih di dalam headroom dan tepat di setiap slot', async () => {
    const other = new AccountManager(await openAccountStore(new IDBFactory()), profiles);
    try {
      await activateAccount(other, api, 'carol', 'high_precision');
      const carol = other.current!;
      let seed = 13;
      const random = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
      const result = await simdBatch(carol, api, catalog, randomOrders(catalog, carol.ctx.slotCount, 10, random));
      expect(result.response.batch_size).toBe(8192);
      expect(result.headroom.fits).toBe(true);
      expect(result.mismatchCount).toBe(0);
    } finally {
      other.dispose();
    }
  }, 120_000);

  it('menolak batch kosong, melebihi N/2, atau berisi item tidak valid sebelum dikirim', async () => {
    const count = api.lastExchange;
    await expect(simdBatch(alice, api, catalog, [])).rejects.toThrow(RangeError);
    await expect(simdBatch(alice, api, catalog, randomOrders(catalog, alice.ctx.slotCount + 1))).rejects.toThrow(RangeError);
    await expect(
      simdBatch(alice, api, catalog, [BATCH_8[0], { productId: 'PROD-404', discountCode: 'NONE', quantity: 1 }]),
    ).rejects.toThrow(/Item 2/);
    await expect(
      simdBatch(alice, api, catalog, [{ productId: 'PROD-001', discountCode: 'NONE', quantity: 0 }]),
    ).rejects.toThrow(RangeError);
    expect(api.lastExchange).toBe(count);
  });

  it('server menolak batch_size di luar kapasitas dengan BATCH_CAPACITY_EXCEEDED', async () => {
    await expect(
      api.simdTransactBatch({ user_id: 'alice', items: [], quantities_ciphertext_b64: alice.codec.encryptScalar(1) }),
    ).rejects.toMatchObject({ status: 400, code: 'BATCH_CAPACITY_EXCEEDED' });
  });

  it('U10: akun lokal yang belum aktif mendapat ACCOUNT_NOT_FOUND', async () => {
    await manager.create('bob', 'standard');
    const bob = await manager.select('bob');
    await expect(simdBatch(bob, api, catalog, BATCH_8.slice(0, 2))).rejects.toMatchObject({ code: 'ACCOUNT_NOT_FOUND' });
  });
});
