import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp, type App } from '../../server/src/app.js';
import { createMiniClient, type ProfileId } from '../helpers/miniClient.js';

const dir = mkdtempSync(join(tmpdir(), 'fhe-simd-'));
const dbPath = join(dir, 'test.db');
let app: App;
let base: string;

const post = (path: string, body: unknown, raw?: string) =>
  fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: raw ?? JSON.stringify(body) });
const get = (path: string) => fetch(base + path);
type Client = ReturnType<typeof createMiniClient>;
const near = (actual: number, expected: number, client: Client) => Math.abs(actual - expected) < client.tolerance;

/** Exact base-10 fixed-point reference (scale 10^4 per factor -> 10^12 product) with zero IEEE-754 float rounding. */
function parseScaled4(decimalStr: string): bigint {
  const [intPart, fracPart = ''] = decimalStr.split('.');
  return BigInt(intPart) * 10000n + BigInt(fracPart.padEnd(4, '0').slice(0, 4));
}

function exactDecimalBill(unitPrice: string, quantity: string, discountRate: string, fixedCut: string): number {
  const p = parseScaled4(unitPrice);
  const q = parseScaled4(quantity);
  const oneMinusD = 10000n - parseScaled4(discountRate);
  const k = parseScaled4(fixedCut) * 100_000_000n;
  const num = p * q * oneMinusD - k;
  return Number(num) / 1e12;
}

beforeAll(async () => {
  app = createApp({ dbPath });
  await new Promise<void>((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await app.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('POST /api/simd/transact-batch', () => {
  const alice = createMiniClient('standard');
  const hp = createMiniClient('high_precision');
  afterAll(() => {
    alice.dispose();
    hp.dispose();
  });

  it('evaluates packed batches of 2 and 8 heterogeneous items within tolerance of decimal reference and single-item Transact without mutating balance or history', async () => {
    expect((await post('/api/activate', alice.activatePayload('alice', 100000))).status).toBe(201);
    expect((await post('/api/activate', alice.activatePayload('alice_single_ref', 1_000_000))).status).toBe(201);

    // Seed one transaction on alice so non-empty history is also verified untouched
    expect(
      (
        await post('/api/transact', {
          user_id: 'alice',
          product_id: 'PROD-001',
          discount_code: 'NONE',
          quantity_ciphertext_b64: alice.encrypt(1),
          metadata_ciphertext_b64: alice.encryptVector([1, 1, 0]),
        })
      ).status,
    ).toBe(201);

    const balBefore = await (await get('/api/check-balance?user_id=alice')).json();
    const histBefore = await (await get('/api/get-transact?user_id=alice')).json();

    interface BatchCase {
      item: { product_id: string; discount_code?: string | null };
      qty: number;
      qtyStr: string;
      p: string;
      d: string;
      k: string;
      literal: number;
    }

    const verifyBatch = async (spec: BatchCase[]) => {
      const res = await post('/api/simd/transact-batch', {
        user_id: 'alice',
        items: spec.map((s) => s.item),
        quantities_ciphertext_b64: alice.encryptVector(spec.map((s) => s.qty)),
      });
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(Object.keys(body).sort()).toEqual(['batch_size', 'bills_ciphertext_b64', 'server_eval_ms', 'slot_capacity', 'user_id']);
      expect(body.user_id).toBe('alice');
      expect(body.batch_size).toBe(spec.length);
      expect(body.slot_capacity).toBe(4096);
      expect(typeof body.bills_ciphertext_b64).toBe('string');
      expect(typeof body.server_eval_ms).toBe('number');
      expect(Number.isFinite(body.server_eval_ms)).toBe(true);
      expect(body.server_eval_ms).toBeGreaterThan(0);

      const decoded = alice.decryptVector(body.bills_ciphertext_b64, spec.length + 4);
      for (let i = 0; i < spec.length; i++) {
        const s = spec[i];
        const decRef = exactDecimalBill(s.p, s.qtyStr, s.d, s.k);
        expect(decRef).toBe(s.literal);
        expect(near(decoded[i], decRef, alice)).toBe(true);

        const singleRes = await post('/api/transact', {
          user_id: 'alice_single_ref',
          ...s.item,
          quantity_ciphertext_b64: alice.encrypt(s.qty),
          metadata_ciphertext_b64: alice.encryptVector([1, s.qty, 0]),
        });
        expect(singleRes.status).toBe(201);
        const singleBill = alice.decrypt((await singleRes.json()).bill_ciphertext_b64);
        expect(near(decoded[i], singleBill, alice)).toBe(true);
      }
      // Unused zero-padded slots decrypt near 0.0
      for (let j = spec.length; j < spec.length + 4; j++) {
        expect(near(decoded[j], 0, alice)).toBe(true);
      }
    };

    // 1) Batch of 2 items
    await verifyBatch([
      { item: { product_id: 'PROD-001', discount_code: 'DISC-COMBO10' }, qty: 2, qtyStr: '2', p: '12500', d: '0.1', k: '500', literal: 22000 },
      { item: { product_id: 'PROD-003', discount_code: 'DISC-PCT15' }, qty: 3, qtyStr: '3', p: '25000', d: '0.15', k: '0', literal: 63750 },
    ]);

    // 2) Batch of 8 items across all discount types (NONE, percentage, fixed, combo, omitted, null, empty)
    await verifyBatch([
      { item: { product_id: 'PROD-001', discount_code: 'NONE' }, qty: 4, qtyStr: '4', p: '12500', d: '0', k: '0', literal: 50000 },
      { item: { product_id: 'PROD-002', discount_code: 'DISC-PCT15' }, qty: 2, qtyStr: '2', p: '8500', d: '0.15', k: '0', literal: 14450 },
      { item: { product_id: 'PROD-003', discount_code: 'DISC-FIX2000' }, qty: 1.5, qtyStr: '1.5', p: '25000', d: '0', k: '2000', literal: 35500 },
      { item: { product_id: 'PROD-004', discount_code: 'DISC-COMBO10' }, qty: 2, qtyStr: '2', p: '65000', d: '0.1', k: '500', literal: 116500 },
      { item: { product_id: 'PROD-005', discount_code: 'DISC-VIP20' }, qty: 2.5, qtyStr: '2.5', p: '42000', d: '0.2', k: '1500', literal: 82500 },
      { item: { product_id: 'PROD-002' }, qty: 3.25, qtyStr: '3.25', p: '8500', d: '0', k: '0', literal: 27625 },
      { item: { product_id: 'PROD-003', discount_code: null }, qty: 1, qtyStr: '1', p: '25000', d: '0', k: '0', literal: 25000 },
      { item: { product_id: 'PROD-005', discount_code: '' }, qty: 0.5, qtyStr: '0.5', p: '42000', d: '0', k: '0', literal: 21000 },
    ]);

    // Stored balance and transaction history on alice must remain byte-for-byte untouched
    expect(await (await get('/api/check-balance?user_id=alice')).json()).toEqual(balBefore);
    expect(await (await get('/api/get-transact?user_id=alice')).json()).toEqual(histBefore);
  });

  it('returns 404 ACCOUNT_NOT_FOUND for unactivated users, 400 BATCH_CAPACITY_EXCEEDED for 0 or > N/2 items, and 200 OK at exact N/2 capacity', async () => {
    const ghostRes = await post('/api/simd/transact-batch', {
      user_id: 'ghost_user',
      items: [{ product_id: 'PROD-001', discount_code: 'NONE' }],
      quantities_ciphertext_b64: alice.encryptVector([1]),
    });
    expect(ghostRes.status).toBe(404);
    expect((await ghostRes.json()).error.code).toBe('ACCOUNT_NOT_FOUND');

    const balBefore = await (await get('/api/check-balance?user_id=alice')).json();
    const histBefore = await (await get('/api/get-transact?user_id=alice')).json();

    const emptyRes = await post('/api/simd/transact-batch', {
      user_id: 'alice',
      items: [],
      quantities_ciphertext_b64: alice.encryptVector([0]),
    });
    expect(emptyRes.status).toBe(400);
    expect((await emptyRes.json()).error.code).toBe('BATCH_CAPACITY_EXCEEDED');

    const overRes = await post('/api/simd/transact-batch', {
      user_id: 'alice',
      items: Array.from({ length: alice.slotCount + 1 }, () => ({ product_id: 'PROD-001', discount_code: 'NONE' })),
      quantities_ciphertext_b64: alice.encryptVector([1]),
    });
    expect(overRes.status).toBe(400);
    expect((await overRes.json()).error.code).toBe('BATCH_CAPACITY_EXCEEDED');

    // Exact capacity N/2 = 4096 succeeds (keep average slot bill < q0/(2*2^45) ≈ 16384 on standard [60,45,45,60])
    const fullItems = Array.from({ length: alice.slotCount }, (_, idx) =>
      idx === alice.slotCount - 1
        ? { product_id: 'PROD-001', discount_code: 'DISC-COMBO10' }
        : { product_id: 'PROD-002', discount_code: 'DISC-PCT15' },
    );
    const fullQtys = Array.from({ length: alice.slotCount }, () => 1);
    const fullRes = await post('/api/simd/transact-batch', {
      user_id: 'alice',
      items: fullItems,
      quantities_ciphertext_b64: alice.encryptVector(fullQtys),
    });
    expect(fullRes.status).toBe(200);
    const fullBody = await fullRes.json();
    expect(fullBody.batch_size).toBe(alice.slotCount);
    expect(fullBody.slot_capacity).toBe(alice.slotCount);
    const fullDecoded = alice.decryptVector(fullBody.bills_ciphertext_b64, alice.slotCount);
    // Slots 0..4094: 8500 * 1 * 0.85 = 7225; Slot 4095: 12500 * 1 * 0.9 - 500 = 10750
    expect(near(fullDecoded[0], 7225, alice)).toBe(true);
    expect(near(fullDecoded[2047], 7225, alice)).toBe(true);
    expect(near(fullDecoded[alice.slotCount - 1], 10750, alice)).toBe(true);

    expect(await (await get('/api/check-balance?user_id=alice')).json()).toEqual(balBefore);
    expect(await (await get('/api/get-transact?user_id=alice')).json()).toEqual(histBefore);
  });

  it('rejects malformed payloads, query strings, secret fields, invalid catalog entries, corrupt Base64/SEAL objects, context/scale mismatches, and chainIndex < 2 without mutating state', async () => {
    const balBefore = await (await get('/api/check-balance?user_id=alice')).json();
    const histBefore = await (await get('/api/get-transact?user_id=alice')).json();

    const validReq = {
      user_id: 'alice',
      items: [
        { product_id: 'PROD-001', discount_code: 'DISC-COMBO10' },
        { product_id: 'PROD-003', discount_code: 'NONE' },
      ],
      quantities_ciphertext_b64: alice.encryptVector([2, 1]),
    };

    const code = async (res: Response) => {
      expect(res.status).toBe(400);
      const body = await res.json();
      expect(Object.keys(body)).toEqual(['error']);
      expect(Object.keys(body.error).sort()).toEqual(['code', 'message']);
      return body.error.code as string;
    };

    // Unexpected query parameter
    expect(await code(await post('/api/simd/transact-batch?extra=1', validReq))).toBe('VALIDATION_ERROR');

    // Malformed JSON, non-object body, missing/wrong-typed top-level fields, secret key fields
    expect(await code(await post('/api/simd/transact-batch', undefined, '{bad'))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/simd/transact-batch', []))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/simd/transact-batch', null))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, 'secret.key': 'AAAA' }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, secret_key_b64: 'AAAA' }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, user_id: 'bad id!' }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, items: 'not-array' }))).toBe('VALIDATION_ERROR');
    const { items: _omitItems, ...noItems } = validReq;
    expect(await code(await post('/api/simd/transact-batch', noItems))).toBe('VALIDATION_ERROR');
    const { quantities_ciphertext_b64: _omitQty, ...noQty } = validReq;
    expect(await code(await post('/api/simd/transact-batch', noQty))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, quantities_ciphertext_b64: 123 }))).toBe('VALIDATION_ERROR');

    // Invalid item shapes, field types, and secret fields inside items
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, items: [null] }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, items: [[]] }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, items: [{ product_id: 123 }] }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, items: [{ product_id: '' }] }))).toBe('VALIDATION_ERROR');
    expect(
      await code(await post('/api/simd/transact-batch', { ...validReq, items: [{ product_id: 'PROD-001', discount_code: false }] })),
    ).toBe('VALIDATION_ERROR');
    expect(
      await code(await post('/api/simd/transact-batch', { ...validReq, items: [{ product_id: 'PROD-001', secret_key: 'AAAA' }] })),
    ).toBe('VALIDATION_ERROR');
    // Syntactic validation precedes catalog lookup across all items
    expect(
      await code(
        await post('/api/simd/transact-batch', {
          ...validReq,
          items: [{ product_id: 'PROD-999' }, { product_id: 123 }],
        }),
      ),
    ).toBe('VALIDATION_ERROR');

    // Unknown product_id or discount_code on any item in the batch
    expect(
      await code(
        await post('/api/simd/transact-batch', {
          ...validReq,
          items: [{ product_id: 'PROD-001' }, { product_id: 'PROD-999' }],
        }),
      ),
    ).toBe('INVALID_PRODUCT');
    expect(
      await code(
        await post('/api/simd/transact-batch', {
          ...validReq,
          items: [{ product_id: 'PROD-001', discount_code: 'NONE' }, { product_id: 'PROD-002', discount_code: 'DISC-NOPE' }],
        }),
      ),
    ).toBe('INVALID_DISCOUNT');

    // Base64 validation
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, quantities_ciphertext_b64: 'not base64!!' }))).toBe(
      'INVALID_BASE64',
    );
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, quantities_ciphertext_b64: '' }))).toBe('INVALID_BASE64');

    // Invalid SEAL objects (garbage, truncated, transparent, non-relinearized size-3)
    const garbage = Buffer.from('not a valid seal ciphertext payload').toString('base64');
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, quantities_ciphertext_b64: garbage }))).toBe(
      'INVALID_SEAL_OBJECT',
    );
    expect(
      await code(await post('/api/simd/transact-batch', { ...validReq, quantities_ciphertext_b64: validReq.quantities_ciphertext_b64.slice(0, 40) })),
    ).toBe('INVALID_SEAL_OBJECT');
    expect(
      await code(await post('/api/simd/transact-batch', { ...validReq, quantities_ciphertext_b64: alice.transparentCiphertext() })),
    ).toBe('INVALID_SEAL_OBJECT');
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, quantities_ciphertext_b64: alice.size3Ciphertext() }))).toBe(
      'INVALID_SEAL_OBJECT',
    );

    // Context mismatch, scale mismatch, and insufficient multiplicative depth (chainIndex < 2)
    expect(await code(await post('/api/simd/transact-batch', { ...validReq, quantities_ciphertext_b64: hp.encryptVector([2, 1]) }))).toBe(
      'CONTEXT_MISMATCH',
    );
    expect(
      await code(await post('/api/simd/transact-batch', { ...validReq, quantities_ciphertext_b64: alice.encryptVector([2, 1], { scaleBits: 43 }) })),
    ).toBe('CONTEXT_MISMATCH');
    expect(
      await code(
        await post('/api/simd/transact-batch', {
          ...validReq,
          quantities_ciphertext_b64: alice.encryptVector([2, 1], { modSwitchSteps: 1 }),
        }),
      ),
    ).toBe('CONTEXT_MISMATCH');

    expect(await (await get('/api/check-balance?user_id=alice')).json()).toEqual(balBefore);
    expect(await (await get('/api/get-transact?user_id=alice')).json()).toEqual(histBefore);
  });

  it('supports high_precision (N=16384, slot_capacity=8192) including modulus-switched depth-2 quantities and frees all temporary SEAL objects', async () => {
    const { leakCount } = await import('../../server/src/seal.js');
    expect((await post('/api/activate', hp.activatePayload('carol_hp', 50000))).status).toBe(201);

    const leaksBefore = leakCount();

    const spec = [
      { item: { product_id: 'PROD-001', discount_code: 'NONE' }, qty: 3, expected: 37500 },
      { item: { product_id: 'PROD-002', discount_code: 'DISC-PCT15' }, qty: 4, expected: 28900 },
      { item: { product_id: 'PROD-003', discount_code: 'DISC-FIX2000' }, qty: 2, expected: 48000 },
      { item: { product_id: 'PROD-004', discount_code: 'DISC-COMBO10' }, qty: 1.5, expected: 87250 },
      { item: { product_id: 'PROD-005', discount_code: 'DISC-VIP20' }, qty: 1.25, expected: 40500 },
      { item: { product_id: 'PROD-001', discount_code: 'DISC-FIX2000' }, qty: 2.4, expected: 28000 },
      { item: { product_id: 'PROD-003' }, qty: 0.75, expected: 18750 },
      { item: { product_id: 'PROD-004', discount_code: 'DISC-PCT15' }, qty: 2, expected: 110500 },
    ];

    // Mod-switch once on high_precision (chainIndex 3 -> 2) so server exercises pIdx (3) > q.chainIndex (2) alignment
    const okRes = await post('/api/simd/transact-batch', {
      user_id: 'carol_hp',
      items: spec.map((s) => s.item),
      quantities_ciphertext_b64: hp.encryptVector(
        spec.map((s) => s.qty),
        { modSwitchSteps: 1 },
      ),
    });
    expect(okRes.status).toBe(200);
    const okBody = await okRes.json();
    expect(okBody.batch_size).toBe(8);
    expect(okBody.slot_capacity).toBe(8192);
    const decoded = hp.decryptVector(okBody.bills_ciphertext_b64, 10);
    for (let i = 0; i < spec.length; i++) {
      expect(near(decoded[i], spec[i].expected, hp)).toBe(true);
    }
    expect(near(decoded[8], 0, hp)).toBe(true);
    expect(near(decoded[9], 0, hp)).toBe(true);

    // Failure paths also leak zero WASM objects
    const depthFail = await post('/api/simd/transact-batch', {
      user_id: 'carol_hp',
      items: [{ product_id: 'PROD-001', discount_code: 'NONE' }],
      quantities_ciphertext_b64: hp.encryptVector([1], { modSwitchSteps: 2 }),
    });
    expect(depthFail.status).toBe(400);
    expect((await depthFail.json()).error.code).toBe('CONTEXT_MISMATCH');

    const capFail = await post('/api/simd/transact-batch', {
      user_id: 'carol_hp',
      items: Array.from({ length: hp.slotCount + 1 }, () => ({ product_id: 'PROD-001', discount_code: 'NONE' })),
      quantities_ciphertext_b64: hp.encryptVector([1]),
    });
    expect(capFail.status).toBe(400);
    expect((await capFail.json()).error.code).toBe('BATCH_CAPACITY_EXCEEDED');

    const sealFail = await post('/api/simd/transact-batch', {
      user_id: 'carol_hp',
      items: [{ product_id: 'PROD-001', discount_code: 'NONE' }],
      quantities_ciphertext_b64: Buffer.from('corrupt_seal').toString('base64'),
    });
    expect(sealFail.status).toBe(400);
    expect((await sealFail.json()).error.code).toBe('INVALID_SEAL_OBJECT');

    expect(leakCount()).toBe(leaksBefore);
  });
});
