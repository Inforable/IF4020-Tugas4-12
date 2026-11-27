import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp, type App } from '../../server/src/app.js';
import { getAccount, listTransactions, openDb, recordTransaction } from '../../server/src/db.js';
import { createMiniClient, type ProfileId } from '../helpers/miniClient.js';

const dir = mkdtempSync(join(tmpdir(), 'fhe-transact-'));
const dbPath = join(dir, 'test.db');
let app: App;
let base: string;

const post = (path: string, body: unknown, raw?: string) =>
  fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: raw ?? JSON.stringify(body) });
const get = (path: string) => fetch(base + path);
type Client = ReturnType<typeof createMiniClient>;
const checkBalanceRaw = async (userId: string) => (await (await get(`/api/check-balance?user_id=${userId}`)).json()).balance_ciphertext_b64 as string;
const balanceOf = async (userId: string, client: Client) => client.decrypt(await checkBalanceRaw(userId));
const near = (actual: number, expected: number, client: Client) => Math.abs(actual - expected) < client.tolerance;

beforeAll(async () => {
  app = createApp({ dbPath });
  await new Promise<void>((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await app.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('POST /api/transact & GET /api/get-transact', () => {
  const alice = createMiniClient('standard');
  const foreign = createMiniClient('high_precision');
  afterAll(() => {
    alice.dispose();
    foreign.dispose();
  });

  it('evaluates the reference vector via two-depth Ciphertext×Ciphertext and serves encrypted history', async () => {
    expect((await post('/api/activate', alice.activatePayload('alice', 0))).status).toBe(201);
    expect((await post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: alice.encrypt(100000) })).status).toBe(200);

    const metaCt = alice.encryptVector([1, 2, 1]);
    const res = await post('/api/transact', {
      user_id: 'alice',
      product_id: 'PROD-001',
      discount_code: 'DISC-COMBO10',
      quantity_ciphertext_b64: alice.encrypt(2),
      metadata_ciphertext_b64: metaCt,
    });

    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.tx_id).toMatch(/^tx_[A-Za-z0-9]+$/);
    expect(body.user_id).toBe('alice');
    expect(typeof body.created_at).toBe('string');
    expect(typeof body.server_eval_ms).toBe('number');
    expect(Number.isFinite(body.server_eval_ms)).toBe(true);
    expect(body.server_eval_ms).toBeGreaterThanOrEqual(0);

    // Reference vector: t = (12500 * 2 * (1 - 0.1)) - 500 = 22000; balance = 100000 - 22000 = 78000
    expect(near(alice.decrypt(body.bill_ciphertext_b64), 22000, alice)).toBe(true);
    expect(near(alice.decrypt(body.balance_ciphertext_b64), 78000, alice)).toBe(true);
    expect(near(await balanceOf('alice', alice), 78000, alice)).toBe(true);

    const histRes = await get('/api/get-transact?user_id=alice');
    expect(histRes.status).toBe(200);
    const hist = await histRes.json();
    expect(hist.user_id).toBe('alice');
    expect(hist.transactions).toHaveLength(1);

    const entry = hist.transactions[0];
    expect(Object.keys(entry).sort()).toEqual(['bill_ciphertext_b64', 'created_at', 'metadata_ciphertext_b64', 'tx_id']);
    expect(entry.tx_id).toBe(body.tx_id);
    expect(entry.created_at).toBe(body.created_at);
    expect(near(alice.decrypt(entry.bill_ciphertext_b64), 22000, alice)).toBe(true);

    const decodedMeta = alice.decryptVector(entry.metadata_ciphertext_b64, 3);
    expect(Math.abs(decodedMeta[0] - 1)).toBeLessThanOrEqual(alice.idTolerance);
    expect(near(decodedMeta[1], 2, alice)).toBe(true);
    expect(Math.abs(decodedMeta[2] - 1)).toBeLessThanOrEqual(alice.idTolerance);
  });

  it('returns 404 ACCOUNT_NOT_FOUND and 400 VALIDATION_ERROR on GetTransact and Transact for missing/unknown users', async () => {
    const gtGhost = await get('/api/get-transact?user_id=ghost');
    expect(gtGhost.status).toBe(404);
    expect((await gtGhost.json()).error.code).toBe('ACCOUNT_NOT_FOUND');

    const gtMissing = await get('/api/get-transact');
    expect(gtMissing.status).toBe(400);
    expect((await gtMissing.json()).error.code).toBe('VALIDATION_ERROR');

    const txGhost = await post('/api/transact', {
      user_id: 'ghost',
      product_id: 'PROD-001',
      discount_code: 'NONE',
      quantity_ciphertext_b64: alice.encrypt(1),
      metadata_ciphertext_b64: alice.encryptVector([1, 1, 0]),
    });
    expect(txGhost.status).toBe(404);
    expect((await txGhost.json()).error.code).toBe('ACCOUNT_NOT_FOUND');
  });

  it('rejects invalid products, discounts, Base64, SEAL objects, scale, and chainIndex < 2 without mutating balance or history', async () => {
    const balBefore = await checkBalanceRaw('alice');
    const histBefore = await (await get('/api/get-transact?user_id=alice')).json();
    const validReq = {
      user_id: 'alice',
      product_id: 'PROD-001',
      discount_code: 'NONE',
      quantity_ciphertext_b64: alice.encrypt(1),
      metadata_ciphertext_b64: alice.encryptVector([1, 1, 0]),
    };
    const code = async (res: Response) => {
      expect(res.status).toBe(400);
      return (await res.json()).error.code;
    };

    // Malformed JSON & wrong field types
    expect(await code(await post('/api/transact', undefined, '{bad'))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/transact', []))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/transact', { ...validReq, user_id: 'bad id!' }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/transact', { ...validReq, product_id: 123 }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/transact', { ...validReq, product_id: '' }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/transact', { ...validReq, discount_code: 99 }))).toBe('VALIDATION_ERROR');
    const { metadata_ciphertext_b64: _omitMeta, ...noMeta } = validReq;
    expect(await code(await post('/api/transact', noMeta))).toBe('VALIDATION_ERROR');

    // Catalog lookups
    expect(await code(await post('/api/transact', { ...validReq, product_id: 'PROD-999' }))).toBe('INVALID_PRODUCT');
    expect(await code(await post('/api/transact', { ...validReq, discount_code: 'DISC-NOPE' }))).toBe('INVALID_DISCOUNT');

    // Base64 validation
    expect(await code(await post('/api/transact', { ...validReq, quantity_ciphertext_b64: 'not base64!!' }))).toBe('INVALID_BASE64');
    expect(await code(await post('/api/transact', { ...validReq, metadata_ciphertext_b64: 'not base64!!' }))).toBe('INVALID_BASE64');

    // Corrupt / truncated / transparent / non-relinearized (size 3) SEAL ciphertexts
    const garbage = Buffer.from('not a valid seal ciphertext payload').toString('base64');
    expect(await code(await post('/api/transact', { ...validReq, quantity_ciphertext_b64: garbage }))).toBe('INVALID_SEAL_OBJECT');
    expect(await code(await post('/api/transact', { ...validReq, metadata_ciphertext_b64: garbage }))).toBe('INVALID_SEAL_OBJECT');
    expect(await code(await post('/api/transact', { ...validReq, metadata_ciphertext_b64: validReq.metadata_ciphertext_b64.slice(0, 40) }))).toBe(
      'INVALID_SEAL_OBJECT',
    );
    expect(await code(await post('/api/transact', { ...validReq, quantity_ciphertext_b64: alice.transparentCiphertext() }))).toBe(
      'INVALID_SEAL_OBJECT',
    );
    expect(await code(await post('/api/transact', { ...validReq, metadata_ciphertext_b64: alice.transparentCiphertext() }))).toBe(
      'INVALID_SEAL_OBJECT',
    );
    expect(await code(await post('/api/transact', { ...validReq, quantity_ciphertext_b64: alice.size3Ciphertext() }))).toBe('INVALID_SEAL_OBJECT');

    // Foreign CKKS context
    expect(await code(await post('/api/transact', { ...validReq, quantity_ciphertext_b64: foreign.encrypt(1) }))).toBe('CONTEXT_MISMATCH');
    expect(await code(await post('/api/transact', { ...validReq, metadata_ciphertext_b64: foreign.encryptVector([1, 1, 0]) }))).toBe(
      'CONTEXT_MISMATCH',
    );

    // Scale mismatch (>= 1 bit from scale_bits)
    expect(await code(await post('/api/transact', { ...validReq, quantity_ciphertext_b64: alice.encrypt(1, { scaleBits: 43 }) }))).toBe(
      'CONTEXT_MISMATCH',
    );
    expect(
      await code(await post('/api/transact', { ...validReq, metadata_ciphertext_b64: alice.encryptVector([1, 1, 0], { scaleBits: 43 }) })),
    ).toBe('CONTEXT_MISMATCH');

    // Insufficient multiplicative depth on quantity_ciphertext_b64 (chainIndex 1 < 2 on standard)
    expect(await code(await post('/api/transact', { ...validReq, quantity_ciphertext_b64: alice.encrypt(1, { modSwitchSteps: 1 }) }))).toBe(
      'CONTEXT_MISMATCH',
    );

    expect(await checkBalanceRaw('alice')).toBe(balBefore);
    expect(await (await get('/api/get-transact?user_id=alice')).json()).toEqual(histBefore);
  });

  it('U05: evaluates no-discount (omitted/null/empty/NONE), percentage-only (DISC-PCT15), and fixed-only (DISC-FIX2000) bills accurately', async () => {
    expect((await post('/api/activate', alice.activatePayload('u05_user', 200000))).status).toBe(201);
    expect(await (await get('/api/get-transact?user_id=u05_user')).json()).toEqual({ user_id: 'u05_user', transactions: [] });

    // 1) Omitted discount_code -> NONE: PROD-002 (8500) * 3 = 25500; balance = 174500
    const rOmitted = await post('/api/transact', {
      user_id: 'u05_user',
      product_id: 'PROD-002',
      quantity_ciphertext_b64: alice.encrypt(3),
      metadata_ciphertext_b64: alice.encryptVector([2, 3, 0]),
    });
    expect(rOmitted.status).toBe(201);
    const bOmitted = await rOmitted.json();
    expect(near(alice.decrypt(bOmitted.bill_ciphertext_b64), 25500, alice)).toBe(true);
    expect(near(alice.decrypt(bOmitted.balance_ciphertext_b64), 174500, alice)).toBe(true);

    // 2) null and "" discount_code -> NONE: PROD-001 (12500) * 1 = 12500 each; balance -> 162000 -> 149500
    const rNull = await post('/api/transact', {
      user_id: 'u05_user',
      product_id: 'PROD-001',
      discount_code: null,
      quantity_ciphertext_b64: alice.encrypt(1),
      metadata_ciphertext_b64: alice.encryptVector([1, 1, 0]),
    });
    expect(rNull.status).toBe(201);
    expect(near(alice.decrypt((await rNull.json()).bill_ciphertext_b64), 12500, alice)).toBe(true);

    const rEmpty = await post('/api/transact', {
      user_id: 'u05_user',
      product_id: 'PROD-001',
      discount_code: '',
      quantity_ciphertext_b64: alice.encrypt(1),
      metadata_ciphertext_b64: alice.encryptVector([1, 1, 0]),
    });
    expect(rEmpty.status).toBe(201);
    expect(near(alice.decrypt((await rEmpty.json()).balance_ciphertext_b64), 149500, alice)).toBe(true);

    // 3) Percentage-only DISC-PCT15 (d = 0.15, k = 0): PROD-003 (25000) * 2 * 0.85 = 42500; balance = 107000
    const rPct = await post('/api/transact', {
      user_id: 'u05_user',
      product_id: 'PROD-003',
      discount_code: 'DISC-PCT15',
      quantity_ciphertext_b64: alice.encrypt(2),
      metadata_ciphertext_b64: alice.encryptVector([3, 2, 2]),
    });
    expect(rPct.status).toBe(201);
    const bPct = await rPct.json();
    expect(near(alice.decrypt(bPct.bill_ciphertext_b64), 42500, alice)).toBe(true);
    expect(near(alice.decrypt(bPct.balance_ciphertext_b64), 107000, alice)).toBe(true);

    // 4) Fixed-only DISC-FIX2000 (d = 0, k = 2000): PROD-005 (42000) * 1 - 2000 = 40000; balance = 67000
    const rFix = await post('/api/transact', {
      user_id: 'u05_user',
      product_id: 'PROD-005',
      discount_code: 'DISC-FIX2000',
      quantity_ciphertext_b64: alice.encrypt(1),
      metadata_ciphertext_b64: alice.encryptVector([5, 1, 3]),
    });
    expect(rFix.status).toBe(201);
    const bFix = await rFix.json();
    expect(near(alice.decrypt(bFix.bill_ciphertext_b64), 40000, alice)).toBe(true);
    expect(near(alice.decrypt(bFix.balance_ciphertext_b64), 67000, alice)).toBe(true);
    expect(near(await balanceOf('u05_user', alice), 67000, alice)).toBe(true);

    // Verify chronological ASC ordering in GetTransact across all 5 purchases
    const hist = await (await get('/api/get-transact?user_id=u05_user')).json();
    expect(hist.transactions).toHaveLength(5);
    const expectedBills = [25500, 12500, 12500, 42500, 40000];
    const expectedMetaIds = [
      [2, 3, 0],
      [1, 1, 0],
      [1, 1, 0],
      [3, 2, 2],
      [5, 1, 3],
    ];
    for (let i = 0; i < 5; i++) {
      expect(near(alice.decrypt(hist.transactions[i].bill_ciphertext_b64), expectedBills[i], alice)).toBe(true);
      const meta = alice.decryptVector(hist.transactions[i].metadata_ciphertext_b64, 3);
      expect(Math.round(meta[0]) + 0).toBe(expectedMetaIds[i][0]);
      expect(Math.abs(meta[0] - expectedMetaIds[i][0])).toBeLessThanOrEqual(alice.idTolerance);
      expect(near(meta[1], expectedMetaIds[i][1], alice)).toBe(true);
      expect(Math.round(meta[2]) + 0).toBe(expectedMetaIds[i][2]);
      expect(Math.abs(meta[2] - expectedMetaIds[i][2])).toBeLessThanOrEqual(alice.idTolerance);
    }
  });

  it.each<ProfileId>(['standard', 'high_precision'])(
    'supports consecutive transactions and interleaved top-ups without exhausting multiplicative depth on %s',
    async (profile) => {
      const client = createMiniClient(profile);
      const userId = `seq_${profile}`;
      try {
        expect((await post('/api/activate', client.activatePayload(userId, 150000))).status).toBe(201);

        // Purchase 1: PROD-004 (65000) * 1 with DISC-VIP20 (d=0.2, k=1500) -> 65000*0.8 - 1500 = 50500; bal = 99500
        // On high_precision (top level 3), send quantity mod-switched once (chainIndex = 2) to exercise pIdx > qIdx & balIdx < billIdx later
        const qOpts = profile === 'high_precision' ? { modSwitchSteps: 1 } : undefined;
        const r1 = await post('/api/transact', {
          user_id: userId,
          product_id: 'PROD-004',
          discount_code: 'DISC-VIP20',
          quantity_ciphertext_b64: client.encrypt(1, qOpts),
          metadata_ciphertext_b64: client.encryptVector([4, 1, 4]),
        });
        expect(r1.status).toBe(201);
        expect(near(client.decrypt((await r1.json()).balance_ciphertext_b64), 99500, client)).toBe(true);

        // Purchase 2..4 with fresh top-level quantities (3 more consecutive purchases -> 4 total)
        // Each: PROD-001 (12500) * 2 with DISC-COMBO10 -> 22000; balances: 77500 -> 55500 -> 33500
        const expectedBalances = [77500, 55500, 33500];
        const txIds: string[] = [];
        for (const expectedBal of expectedBalances) {
          const res = await post('/api/transact', {
            user_id: userId,
            product_id: 'PROD-001',
            discount_code: 'DISC-COMBO10',
            quantity_ciphertext_b64: client.encrypt(2),
            metadata_ciphertext_b64: client.encryptVector([1, 2, 1]),
          });
          expect(res.status).toBe(201);
          const b = await res.json();
          txIds.push(b.tx_id);
          expect(near(client.decrypt(b.bill_ciphertext_b64), 22000, client)).toBe(true);
          expect(near(client.decrypt(b.balance_ciphertext_b64), expectedBal, client)).toBe(true);
        }

        // Topup after depth-0 balance still works seamlessly: 33500 + 16500 = 50000
        const topRes = await post('/api/topup', {
          user_id: userId,
          amount_ciphertext_b64: client.encrypt(16500),
        });
        expect(topRes.status).toBe(200);
        expect(near(await balanceOf(userId, client), 50000, client)).toBe(true);

        const hist = await (await get(`/api/get-transact?user_id=${userId}`)).json();
        expect(hist.transactions.slice(1).map((t: { tx_id: string }) => t.tx_id)).toEqual(txIds);
      } finally {
        client.dispose();
      }
    },
  );

  it('U06: allows insufficient-balance purchase without server decryption and yields a negative decrypted balance', async () => {
    expect((await post('/api/activate', alice.activatePayload('u06_user', 10000))).status).toBe(201);

    // Purchase PROD-004 (65000) * 1 with NONE -> bill = 65000, balance = 10000 - 65000 = -55000
    const res = await post('/api/transact', {
      user_id: 'u06_user',
      product_id: 'PROD-004',
      discount_code: 'NONE',
      quantity_ciphertext_b64: alice.encrypt(1),
      metadata_ciphertext_b64: alice.encryptVector([4, 1, 0]),
    });
    expect(res.status).toBe(201);
    const body = await res.json();
    const bill = alice.decrypt(body.bill_ciphertext_b64);
    const bal = alice.decrypt(body.balance_ciphertext_b64);

    expect(near(bill, 65000, alice)).toBe(true);
    expect(near(bal, -55000, alice)).toBe(true);
    expect(bal).toBeLessThan(alice.negativeThreshold);
    expect(near(await balanceOf('u06_user', alice), -55000, alice)).toBe(true);
  });

  it('rolls back balance update atomically if inserting into transactions fails inside recordTransaction', () => {
    const atomicDbPath = join(dir, 'atomic.db');
    const atomicDb = openDb(atomicDbPath);
    try {
      atomicDb
        .prepare(
          `INSERT INTO accounts (user_id, profile_id, scale_bits, ckks_params_b64, public_key_b64, relin_key_b64, balance_ciphertext_b64, activated_at)
           VALUES ('u1', 'standard', 45, 'AA==', 'AA==', 'AA==', 'INITIAL_BAL_B64=', '2026-11-26T00:00:00.000Z')`,
        )
        .run();

      recordTransaction(
        atomicDb,
        {
          tx_id: 'tx_dup',
          user_id: 'u1',
          metadata_ciphertext_b64: 'META_1==',
          bill_ciphertext_b64: 'BILL_1==',
          created_at: '2026-11-26T00:01:00.000Z',
        },
        'AFTER_FIRST_TX==',
      );
      expect(getAccount(atomicDb, 'u1')?.balance_ciphertext_b64).toBe('AFTER_FIRST_TX==');

      // Second call reuses tx_id 'tx_dup': updateBalance runs first, then INSERT INTO transactions throws UNIQUE error
      expect(() =>
        recordTransaction(
          atomicDb,
          {
            tx_id: 'tx_dup',
            user_id: 'u1',
            metadata_ciphertext_b64: 'META_2==',
            bill_ciphertext_b64: 'BILL_2==',
            created_at: '2026-11-26T00:02:00.000Z',
          },
          'CORRUPTED_PARTIAL_BAL===',
        ),
      ).toThrow();

      expect(getAccount(atomicDb, 'u1')?.balance_ciphertext_b64).toBe('AFTER_FIRST_TX==');
      expect(listTransactions(atomicDb, 'u1')).toHaveLength(1);
    } finally {
      atomicDb.close();
    }
  });

  it('frees every temporary SEAL object on both success and failure', async () => {
    const { leakCount } = await import('../../server/src/seal.js');
    const before = leakCount();
    const meta = alice.encryptVector([1, 1, 0]);

    await post('/api/transact', {
      user_id: 'alice',
      product_id: 'PROD-001',
      discount_code: 'DISC-COMBO10',
      quantity_ciphertext_b64: alice.encrypt(1),
      metadata_ciphertext_b64: meta,
    });
    await post('/api/transact', {
      user_id: 'alice',
      product_id: 'PROD-001',
      discount_code: 'NONE',
      quantity_ciphertext_b64: foreign.encrypt(1),
      metadata_ciphertext_b64: meta,
    });
    await post('/api/transact', {
      user_id: 'alice',
      product_id: 'PROD-001',
      discount_code: 'NONE',
      quantity_ciphertext_b64: alice.encrypt(1, { modSwitchSteps: 1 }),
      metadata_ciphertext_b64: meta,
    });
    await post('/api/transact', {
      user_id: 'alice',
      product_id: 'PROD-001',
      discount_code: 'NONE',
      quantity_ciphertext_b64: Buffer.from('garbage').toString('base64'),
      metadata_ciphertext_b64: meta,
    });

    expect(leakCount()).toBe(before);
  });
});
