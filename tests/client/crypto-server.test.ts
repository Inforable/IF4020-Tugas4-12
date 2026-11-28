import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp, type App } from '../../server/src/app.js';
import {
  createCodec,
  createContext,
  exportPublicArtifacts,
  generateKeys,
  recoverMetadata,
  type CatalogIdMaps,
  type CkksContext,
  type CkksProfile,
  type Codec,
  type KeySet,
} from '../../client/src/crypto/index.js';

const readJson = (rel: string) => JSON.parse(readFileSync(new URL(rel, import.meta.url), 'utf8'));
const config = readJson('../../config/ckks-profiles.json') as {
  profiles: Record<string, CkksProfile>;
  reference_vector: Record<string, number | string | number[]>;
};
const catalog = readJson('../../data/catalog.json') as CatalogIdMaps;
const ref = config.reference_vector;

const dir = mkdtempSync(join(tmpdir(), 'fhe-client-'));
let app: App;
let base: string;

const post = async (path: string, body: unknown) => {
  const res = await fetch(base + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json() };
};
const get = async (path: string) => {
  const res = await fetch(base + path);
  return { status: res.status, json: await res.json() };
};

beforeAll(async () => {
  app = createApp({ dbPath: join(dir, 'test.db') });
  await new Promise<void>((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
});
afterAll(async () => {
  await app.close();
  rmSync(dir, { recursive: true, force: true });
});

describe.each(['standard'])('alur layanan dengan modul kripto klien (%s)', (profileId) => {
  const profile = config.profiles[profileId];
  const tol = profile.tolerances.money_abs_tolerance;
  const userId = `client_${profileId}`;
  let ctx: CkksContext;
  let keys: KeySet;
  let codec: Codec;

  beforeAll(async () => {
    ctx = await createContext(profile);
    keys = generateKeys(ctx);
    codec = createCodec(ctx, keys);
  });
  afterAll(() => {
    codec.dispose();
    keys.dispose();
    ctx.dispose();
  });

  it('Activate dengan Enc(0) → saldo awal ≈ 0', async () => {
    const res = await post('/api/activate', {
      user_id: userId,
      profile_id: profileId,
      scale_bits: ctx.scaleBits,
      ...exportPublicArtifacts(ctx, keys),
      initial_balance_ciphertext_b64: codec.encryptScalar(0),
    });
    expect(res.status).toBe(201);
    expect(Math.abs(codec.decryptScalar(res.json.balance_ciphertext_b64))).toBeLessThanOrEqual(tol);
  });

  it('Topup 100000 → saldo ≈ 100000', async () => {
    const res = await post('/api/topup', {
      user_id: userId,
      amount_ciphertext_b64: codec.encryptScalar(ref.initial_balance as number),
    });
    expect(res.status).toBe(200);
    expect(Math.abs(codec.decryptScalar(res.json.balance_ciphertext_b64) - 100000)).toBeLessThanOrEqual(tol);
  });

  it('Transact acuan → tagihan ≈ 22000, saldo ≈ 78000', async () => {
    const quantity = ref.quantity as number;
    const res = await post('/api/transact', {
      user_id: userId,
      product_id: ref.product_id,
      discount_code: ref.discount_code,
      quantity_ciphertext_b64: codec.encryptScalar(quantity),
      metadata_ciphertext_b64: codec.encryptMetadata({
        productNumericId: ref.product_numeric_id as number,
        quantity,
        discountNumericId: ref.discount_numeric_id as number,
      }),
    });
    expect(res.status).toBe(201);
    expect(Math.abs(codec.decryptScalar(res.json.bill_ciphertext_b64) - (ref.expected_bill as number))).toBeLessThanOrEqual(tol);
    expect(
      Math.abs(codec.decryptScalar(res.json.balance_ciphertext_b64) - (ref.expected_final_balance as number)),
    ).toBeLessThanOrEqual(tol);
  });

  it('GetTransact → metadata dipulihkan menjadi PROD-001 / DISC-COMBO10', async () => {
    const res = await get(`/api/get-transact?user_id=${userId}`);
    expect(res.status).toBe(200);
    expect(res.json.transactions).toHaveLength(1);
    const [tx] = res.json.transactions;
    const meta = recoverMetadata(codec.decryptVector(tx.metadata_ciphertext_b64, 3), catalog, profile.tolerances.id_round_tolerance);
    expect(meta).toMatchObject({ valid: true, productId: ref.product_id, discountCode: ref.discount_code });
    expect(Math.abs(codec.decryptScalar(tx.bill_ciphertext_b64) - (ref.expected_bill as number))).toBeLessThanOrEqual(tol);
  });
});
