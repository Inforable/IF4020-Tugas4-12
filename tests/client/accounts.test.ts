import { readFileSync } from 'node:fs';
import { IDBFactory } from 'fake-indexeddb';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AccountManager } from '../../client/src/accounts.js';
import type { CkksProfile } from '../../client/src/crypto/index.js';
import { openAccountStore, toStoredAccount, type AccountStore } from '../../client/src/storage/accountStore.js';
import { readZip } from '../../client/src/storage/zip.js';

const { profiles } = JSON.parse(readFileSync(new URL('../../config/ckks-profiles.json', import.meta.url), 'utf8')) as {
  profiles: Record<string, CkksProfile>;
};
const tol = profiles.standard.tolerances.money_abs_tolerance;

const fakeBundle = (userId: string, createdAt: string) =>
  toStoredAccount(
    {
      meta: { user_id: userId, profile_id: 'standard', scale_bits: 45 },
      params: Uint8Array.of(1),
      secretKey: Uint8Array.of(2),
      publicKey: Uint8Array.of(3),
      relinKeys: Uint8Array.of(4),
    },
    createdAt,
  );

describe('AccountStore', () => {
  it('IndexedDB menyimpan akun dan pilihan aktif lintas pembukaan ulang', async () => {
    const factory = new IDBFactory();
    const store = await openAccountStore(factory);
    expect(store.persistent).toBe(true);
    await store.put(fakeBundle('bob', '2026-11-28T02:00:00.000Z'));
    await store.put(fakeBundle('alice', '2026-11-28T01:00:00.000Z'));
    await store.setActive('bob');
    store.close();

    const reopened = await openAccountStore(factory);
    expect((await reopened.list()).map((a) => a.user_id)).toEqual(['alice', 'bob']);
    expect(await reopened.getActive()).toBe('bob');
    expect((await reopened.get('alice'))?.secretKey).toEqual(Uint8Array.of(2));

    await reopened.remove('bob');
    expect(await reopened.getActive()).toBeUndefined();
    expect((await reopened.list()).map((a) => a.user_id)).toEqual(['alice']);
    reopened.close();
  });

  it('beralih ke penyimpanan memori jika IndexedDB tidak tersedia', async () => {
    const store = await openAccountStore(undefined);
    expect(store.persistent).toBe(false);
    await store.put(fakeBundle('alice', '2026-11-28T01:00:00.000Z'));
    expect(await store.list()).toHaveLength(1);
  });

  it('beralih ke penyimpanan memori jika IndexedDB tidak merespons', async () => {
    const hanging = { open: () => ({}) } as unknown as IDBFactory;
    const store = await openAccountStore(hanging, 50);
    expect(store.persistent).toBe(false);
  });
});

describe('AccountManager (A-04)', () => {
  let factory: IDBFactory;
  let store: AccountStore;
  let manager: AccountManager;

  beforeEach(async () => {
    factory = new IDBFactory();
    store = await openAccountStore(factory);
    manager = new AccountManager(store, profiles);
  });
  afterEach(() => manager.dispose());

  it('mendukung dua akun dengan kunci berbeda dan memilih akun aktif (dasar U03)', async () => {
    await manager.create('alice', 'standard');
    await manager.create('bob', 'standard');
    expect((await manager.list()).map((a) => a.user_id)).toEqual(['alice', 'bob']);

    const alice = await manager.select('alice');
    const ciphertext = alice.codec.encryptScalar(100000);
    expect(Math.abs(alice.codec.decryptScalar(ciphertext) - 100000)).toBeLessThanOrEqual(tol);

    const bob = await manager.select('bob');
    expect(manager.current?.meta.user_id).toBe('bob');
    expect(Math.abs(bob.codec.decryptScalar(ciphertext) - 100000)).toBeGreaterThan(1000);
  });

  it('menolak user_id duplikat dan user_id tidak valid', async () => {
    await manager.create('alice', 'standard');
    await expect(manager.create('alice', 'standard')).rejects.toThrow(/sudah ada/);
    await expect(manager.create('a b', 'standard')).rejects.toThrow(/user_id/);
    await expect(manager.create('eve', 'nope')).rejects.toThrow(/tidak dikenal/);
  });

  it('pilihan akun dipulihkan setelah halaman dimuat ulang', async () => {
    await manager.create('alice', 'standard');
    await manager.select('alice');
    const saved = manager.current!.codec.encryptScalar(42);
    manager.dispose();

    manager = new AccountManager(await openAccountStore(factory), profiles);
    const restored = await manager.restoreSelection();
    expect(restored?.meta.user_id).toBe('alice');
    expect(Math.abs(restored!.codec.decryptScalar(saved) - 42)).toBeLessThanOrEqual(tol);
  });

  it('ekspor → hapus data lokal → impor memulihkan akun yang sama (dasar U02)', async () => {
    await manager.create('alice', 'standard');
    const before = await manager.select('alice');
    const saved = before.codec.encryptScalar(78000);
    const zip = await manager.exportZip('alice');
    expect([...(await readZip(zip)).keys()].sort()).toEqual(
      ['account.meta.json', 'params.bin', 'public.key', 'relin.key', 'secret.key'],
    );

    await manager.remove('alice');
    expect(manager.current).toBeUndefined();
    expect(await manager.list()).toHaveLength(0);

    const meta = await manager.import([{ name: 'alice-keys.zip', data: zip }]);
    expect(meta.user_id).toBe('alice');
    const after = await manager.select('alice');
    expect(Math.abs(after.codec.decryptScalar(saved) - 78000)).toBeLessThanOrEqual(tol);
  });

  it('impor dari lima berkas terpisah juga diterima', async () => {
    await manager.create('alice', 'standard');
    const files = await manager.exportFiles('alice');
    await manager.remove('alice');
    const meta = await manager.import(files.map((f) => ({ name: `Downloads/${f.name}`, data: f.data })));
    expect(meta.user_id).toBe('alice');
  });

  it('menolak impor yang menimpa akun dengan kunci berbeda, tetapi mengizinkan impor ulang kunci yang sama', async () => {
    await manager.create('alice', 'standard');
    const original = await manager.exportZip('alice');

    const other = new AccountManager(await openAccountStore(new IDBFactory()), profiles);
    try {
      await other.create('alice', 'standard');
      const impostor = await other.exportZip('alice');
      await expect(manager.import([{ name: 'alice.zip', data: impostor }])).rejects.toThrow(/kunci berbeda/);
    } finally {
      other.dispose();
    }

    await expect(manager.import([{ name: 'alice.zip', data: original }])).resolves.toMatchObject({ user_id: 'alice' });
  });

  it('impor yang gagal tidak mengubah data tersimpan', async () => {
    await expect(manager.import([{ name: 'x.zip', data: Uint8Array.of(1, 2, 3) }])).rejects.toThrow();
    expect(await manager.list()).toHaveLength(0);
  });
});
