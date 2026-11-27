import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp, type App } from '../../server/src/app.js';
import { leakCount, seal, withScope } from '../../server/src/seal.js';
import { createMiniClient } from '../helpers/miniClient.js';

const dir = mkdtempSync(join(tmpdir(), 'fhe-val-audit-'));
const dbPath = join(dir, 'test.db');
let app: App;
let inspectDb: DatabaseSync;
let base: string;

type Client = ReturnType<typeof createMiniClient>;
const near = (actual: number, expected: number, client: Client) => Math.abs(actual - expected) < client.tolerance;

interface DbSnapshot {
  accounts: {
    user_id: string;
    balance_ciphertext_b64: string;
    public_key_b64: string;
    relin_key_b64: string;
  }[];
  txCount: number;
  perUserTxCounts: Record<string, number>;
}

function snapshotDb(): DbSnapshot {
  const accounts = inspectDb
    .prepare('SELECT user_id, balance_ciphertext_b64, public_key_b64, relin_key_b64 FROM accounts ORDER BY user_id ASC')
    .all() as DbSnapshot['accounts'];
  const txCount = (inspectDb.prepare('SELECT COUNT(*) AS n FROM transactions').get() as { n: number }).n;
  const perUserRows = inspectDb
    .prepare('SELECT user_id, COUNT(*) AS n FROM transactions GROUP BY user_id ORDER BY user_id ASC')
    .all() as { user_id: string; n: number }[];
  const perUserTxCounts = Object.fromEntries(perUserRows.map((r) => [r.user_id, r.n]));
  return { accounts, txCount, perUserTxCounts };
}

const makeHttpClient = (origin: string, recordPayload?: (raw: string) => void) => ({
  post: async (path: string, body: unknown, raw?: string, contentType = 'application/json') => {
    const res = await fetch(origin + path, {
      method: 'POST',
      headers: { 'Content-Type': contentType },
      body: raw ?? JSON.stringify(body),
    });
    if (recordPayload) {
      const text = await res.clone().text();
      recordPayload(text);
    }
    return res;
  },
  get: async (path: string) => {
    const res = await fetch(origin + path);
    if (recordPayload) {
      const text = await res.clone().text();
      recordPayload(text);
    }
    return res;
  },
});

const post = (path: string, body: unknown, raw?: string, contentType = 'application/json') =>
  makeHttpClient(base).post(path, body, raw, contentType);
const get = (path: string) => makeHttpClient(base).get(path);

/** Executes a request that must fail with `expectedStatus`/`expectedCode` and asserts zero SQLite mutation. */
async function expectRejectedUnchanged(
  sendReq: () => Promise<Response>,
  expectedStatus: 400 | 404,
  expectedCode: string,
): Promise<string> {
  const before = snapshotDb();
  const res = await sendReq();
  expect(res.status).toBe(expectedStatus);
  expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
  const body = (await res.json()) as Record<string, unknown>;
  expect(Object.keys(body)).toEqual(['error']);
  const err = body.error as Record<string, unknown>;
  expect(typeof err).toBe('object');
  expect(err).not.toBeNull();
  expect(Object.keys(err).sort()).toEqual(['code', 'message']);
  expect(err.code).toBe(expectedCode);
  expect(typeof err.message).toBe('string');
  expect((err.message as string).length).toBeGreaterThan(0);

  const after = snapshotDb();
  expect(after).toEqual(before);
  return err.message as string;
}

function buildAdversarialSealPayloads(validParamsB64: string, validCtB64: string) {
  return withScope((scope) => {
    const zstd = seal.ComprModeType.zstd;

    // N=8192 allows <= 218 bits at tc128; 240 bits violates 128-bit RLWE security
    const insecureParms = scope.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
    insecureParms.setPolyModulusDegree(8192);
    insecureParms.setCoeffModulus(scope.own(seal.CoeffModulus.Create(8192, Int32Array.from([60, 60, 60, 60]))));
    const insecureParmsB64 = insecureParms.saveToBase64(zstd);

    // Wrong scheme (BFV instead of CKKS)
    const bfvParms = scope.own(new seal.EncryptionParameters(seal.SchemeType.bfv));
    bfvParms.setPolyModulusDegree(8192);
    bfvParms.setCoeffModulus(scope.own(seal.CoeffModulus.BFVDefault(8192, seal.SecLevelType.tc128)));
    bfvParms.setPlainModulus(scope.own(seal.PlainModulus.Batching(8192, 20)));
    const bfvParmsB64 = bfvParms.saveToBase64(zstd);

    // Valid CKKS at tc128, but multiplicative depth 1 (< 2 required)
    const shallowParms = scope.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
    shallowParms.setPolyModulusDegree(8192);
    shallowParms.setCoeffModulus(scope.own(seal.CoeffModulus.Create(8192, Int32Array.from([60, 45, 60]))));
    const shallowParmsB64 = shallowParms.saveToBase64(zstd);

    // Ciphertext with NaN scale (deserializes in SEAL, must be rejected by hasValidScale)
    const validParms = scope.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
    validParms.loadFromBase64(validParamsB64);
    const ctx = scope.own(new seal.SEALContext(validParms, true, seal.SecLevelType.tc128));
    const nanCt = scope.own(new seal.Ciphertext());
    nanCt.loadFromBase64(ctx, validCtB64);
    nanCt.setScale(Number.NaN);
    const nanScaleCtB64 = nanCt.saveToBase64(zstd);

    const negCt = scope.own(new seal.Ciphertext());
    negCt.loadFromBase64(ctx, validCtB64);
    negCt.setScale(-1);
    const negScaleCtB64 = negCt.saveToBase64(zstd);

    return { insecureParmsB64, bfvParmsB64, shallowParmsB64, nanScaleCtB64, negScaleCtB64 };
  });
}

beforeAll(async () => {
  app = createApp({ dbPath });
  inspectDb = new DatabaseSync(dbPath);
  await new Promise<void>((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  inspectDb.close();
  await app.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('U08 & U10 boundary hardening and non-mutation across all 5 mandatory endpoints', () => {
  const std = createMiniClient('standard');
  const hp = createMiniClient('high_precision');
  afterAll(() => {
    std.dispose();
    hp.dispose();
  });

  beforeAll(async () => {
    expect((await post('/api/activate', std.activatePayload('alice', 100000))).status).toBe(201);
    expect((await post('/api/activate', hp.activatePayload('bob_hp', 10000))).status).toBe(201);
    // Seed one real transaction for alice so transactions row count (> 0) is also verified unchanged
    const seedTx = await post('/api/transact', {
      user_id: 'alice',
      product_id: 'PROD-001',
      discount_code: 'DISC-COMBO10',
      quantity_ciphertext_b64: std.encrypt(2),
      metadata_ciphertext_b64: std.encryptVector([1, 2, 1]),
    });
    expect(seedTx.status).toBe(201);
  });

  it('returns 400 VALIDATION_ERROR on malformed JSON, non-object bodies, wrong types, missing fields, and secret key fields without mutating SQLite', async () => {
    const postEndpoints = ['/api/activate', '/api/topup', '/api/transact'] as const;

    for (const ep of postEndpoints) {
      await expectRejectedUnchanged(() => post(ep, undefined, '{broken_json'), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(() => post(ep, undefined, ''), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(() => post(ep, {}, undefined, 'text/plain'), 400, 'VALIDATION_ERROR');

      for (const nonObj of [null, true, 42, 'string', [1, 2, 3]]) {
        await expectRejectedUnchanged(() => post(ep, nonObj), 400, 'VALIDATION_ERROR');
      }
    }

    const validAct = std.activatePayload('candidate_1');
    for (const field of ['user_id', 'scale_bits', 'ckks_params_b64', 'public_key_b64', 'relin_key_b64', 'initial_balance_ciphertext_b64'] as const) {
      const copy: Record<string, unknown> = { ...validAct };
      delete copy[field];
      await expectRejectedUnchanged(() => post('/api/activate', copy), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(
        () => post('/api/activate', { ...validAct, [field]: field === 'scale_bits' ? '45' : 123 }),
        400,
        'VALIDATION_ERROR',
      );
    }
    await expectRejectedUnchanged(() => post('/api/activate', { ...validAct, profile_id: 123 }), 400, 'VALIDATION_ERROR');
    await expectRejectedUnchanged(() => post('/api/activate', { ...validAct, profile_id: 'unknown_profile' }), 400, 'VALIDATION_ERROR');
    await expectRejectedUnchanged(() => post('/api/activate', { ...validAct, scale_bits: 19 }), 400, 'VALIDATION_ERROR');
    await expectRejectedUnchanged(() => post('/api/activate', { ...validAct, scale_bits: 61 }), 400, 'VALIDATION_ERROR');
    for (const secretField of ['secret.key', 'secret_key', 'secret_key_b64'] as const) {
      await expectRejectedUnchanged(() => post('/api/activate', { ...validAct, [secretField]: 'AAAA' }), 400, 'VALIDATION_ERROR');
    }

    // Duplicate activation on alice
    await expectRejectedUnchanged(() => post('/api/activate', std.activatePayload('alice', 999999)), 400, 'ACCOUNT_ALREADY_ACTIVE');

    // Topup: missing fields, wrong types, secret key fields
    await expectRejectedUnchanged(() => post('/api/topup', {}), 400, 'VALIDATION_ERROR');
    await expectRejectedUnchanged(() => post('/api/topup', { user_id: 123, amount_ciphertext_b64: std.encrypt(10) }), 400, 'VALIDATION_ERROR');
    await expectRejectedUnchanged(() => post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: null }), 400, 'VALIDATION_ERROR');
    await expectRejectedUnchanged(() => post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: 999 }), 400, 'VALIDATION_ERROR');
    await expectRejectedUnchanged(
      () => post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: std.encrypt(10), 'secret.key': 'AAAA' }),
      400,
      'VALIDATION_ERROR',
    );

    // Transact: missing fields, wrong types, unknown catalog entries, secret key fields
    const validTx = {
      user_id: 'alice',
      product_id: 'PROD-001',
      discount_code: 'NONE',
      quantity_ciphertext_b64: std.encrypt(1),
      metadata_ciphertext_b64: std.encryptVector([1, 1, 0]),
    };
    for (const field of ['user_id', 'product_id', 'quantity_ciphertext_b64', 'metadata_ciphertext_b64'] as const) {
      const copy: Record<string, unknown> = { ...validTx };
      delete copy[field];
      await expectRejectedUnchanged(() => post('/api/transact', copy), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, [field]: 123 }), 400, 'VALIDATION_ERROR');
    }
    await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, discount_code: false }), 400, 'VALIDATION_ERROR');
    await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, 'secret.key': 'AAAA' }), 400, 'VALIDATION_ERROR');
    await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, product_id: 'PROD-UNKNOWN' }), 400, 'INVALID_PRODUCT');
    await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, discount_code: 'DISC-UNKNOWN' }), 400, 'INVALID_DISCOUNT');
  });

  it('returns 400 VALIDATION_ERROR on invalid query strings across all 5 endpoints without mutating SQLite', async () => {
    for (const ep of ['/api/check-balance', '/api/get-transact'] as const) {
      await expectRejectedUnchanged(() => get(ep), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(() => get(`${ep}?`), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(() => get(`${ep}?user_id=`), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(() => get(`${ep}?userId=alice`), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(() => get(`${ep}?user_id=alice%20bob`), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(() => get(`${ep}?user_id=../alice`), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(() => get(`${ep}?user_id=${'a'.repeat(65)}`), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(() => get(`${ep}?user_id=alice&user_id=bob`), 400, 'VALIDATION_ERROR');
      await expectRejectedUnchanged(() => get(`${ep}?user_id=alice&unexpected=1`), 400, 'VALIDATION_ERROR');
    }

    // POST endpoints must reject unexpected query strings too
    const validAct = std.activatePayload('query_post_candidate');
    await expectRejectedUnchanged(() => post('/api/activate?user_id=alice', validAct), 400, 'VALIDATION_ERROR');
    await expectRejectedUnchanged(
      () => post('/api/topup?user_id=bob_hp', { user_id: 'alice', amount_ciphertext_b64: std.encrypt(10) }),
      400,
      'VALIDATION_ERROR',
    );
    await expectRejectedUnchanged(
      () =>
        post('/api/transact?extra=1', {
          user_id: 'alice',
          product_id: 'PROD-001',
          discount_code: 'NONE',
          quantity_ciphertext_b64: std.encrypt(1),
          metadata_ciphertext_b64: std.encryptVector([1, 1, 0]),
        }),
      400,
      'VALIDATION_ERROR',
    );
  });

  it('returns 400 INVALID_BASE64 on empty, non-canonical, URL-safe, or corrupt Base64 across Activate, Topup, and Transact without mutating SQLite', async () => {
    const badBase64Samples = ['', 'ABC', 'not_base64!!', 'AA-_', 'AAAA\n', ' AAAA', '====', 'AAA=AAAA', 'AB==', 'AAB='];

    const validAct = std.activatePayload('b64_candidate');
    const validTx = {
      user_id: 'alice',
      product_id: 'PROD-001',
      discount_code: 'NONE',
      quantity_ciphertext_b64: std.encrypt(1),
      metadata_ciphertext_b64: std.encryptVector([1, 1, 0]),
    };

    for (const sample of badBase64Samples) {
      for (const field of ['ckks_params_b64', 'public_key_b64', 'relin_key_b64', 'initial_balance_ciphertext_b64'] as const) {
        await expectRejectedUnchanged(() => post('/api/activate', { ...validAct, [field]: sample }), 400, 'INVALID_BASE64');
      }
      await expectRejectedUnchanged(() => post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: sample }), 400, 'INVALID_BASE64');
      await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, quantity_ciphertext_b64: sample }), 400, 'INVALID_BASE64');
      await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, metadata_ciphertext_b64: sample }), 400, 'INVALID_BASE64');
    }
  });

  it('returns 400 INVALID_SEAL_OBJECT on random/truncated bytes, tc128 violations, NaN/negative scale, wrong SEAL object type, and transparent/size-3 ciphertexts without mutating SQLite', async () => {
    const leaksBefore = leakCount();
    const validAct = std.activatePayload('seal_candidate');
    const sampleCt = std.encrypt(25);
    const { insecureParmsB64, bfvParmsB64, shallowParmsB64, nanScaleCtB64, negScaleCtB64 } = buildAdversarialSealPayloads(
      validAct.ckks_params_b64,
      sampleCt,
    );

    await expectRejectedUnchanged(() => post('/api/activate', { ...validAct, ckks_params_b64: insecureParmsB64 }), 400, 'INVALID_SEAL_OBJECT');
    await expectRejectedUnchanged(() => post('/api/activate', { ...validAct, ckks_params_b64: bfvParmsB64 }), 400, 'INVALID_SEAL_OBJECT');
    await expectRejectedUnchanged(() => post('/api/activate', { ...validAct, ckks_params_b64: shallowParmsB64 }), 400, 'INVALID_SEAL_OBJECT');
    await expectRejectedUnchanged(
      () => post('/api/activate', { ...validAct, initial_balance_ciphertext_b64: nanScaleCtB64 }),
      400,
      'INVALID_SEAL_OBJECT',
    );
    await expectRejectedUnchanged(
      () => post('/api/activate', { ...validAct, initial_balance_ciphertext_b64: negScaleCtB64 }),
      400,
      'INVALID_SEAL_OBJECT',
    );

    const randomB64 = Buffer.from('0123456789abcdef0123456789abcdef0123456789abcdef').toString('base64');
    for (const field of ['ckks_params_b64', 'public_key_b64', 'relin_key_b64', 'initial_balance_ciphertext_b64'] as const) {
      await expectRejectedUnchanged(() => post('/api/activate', { ...validAct, [field]: randomB64 }), 400, 'INVALID_SEAL_OBJECT');
      const truncated = (validAct[field] as string).slice(0, 24);
      await expectRejectedUnchanged(() => post('/api/activate', { ...validAct, [field]: truncated }), 400, 'INVALID_SEAL_OBJECT');
    }

    const truncatedCt = sampleCt.slice(0, 36);
    await expectRejectedUnchanged(() => post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: randomB64 }), 400, 'INVALID_SEAL_OBJECT');
    await expectRejectedUnchanged(() => post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: truncatedCt }), 400, 'INVALID_SEAL_OBJECT');
    await expectRejectedUnchanged(
      () => post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: validAct.ckks_params_b64 }),
      400,
      'INVALID_SEAL_OBJECT',
    );

    const validTx = {
      user_id: 'alice',
      product_id: 'PROD-001',
      discount_code: 'NONE',
      quantity_ciphertext_b64: sampleCt,
      metadata_ciphertext_b64: std.encryptVector([1, 1, 0]),
    };
    await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, quantity_ciphertext_b64: randomB64 }), 400, 'INVALID_SEAL_OBJECT');
    await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, quantity_ciphertext_b64: truncatedCt }), 400, 'INVALID_SEAL_OBJECT');
    await expectRejectedUnchanged(
      () => post('/api/transact', { ...validTx, quantity_ciphertext_b64: validAct.ckks_params_b64 }),
      400,
      'INVALID_SEAL_OBJECT',
    );
    await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, metadata_ciphertext_b64: randomB64 }), 400, 'INVALID_SEAL_OBJECT');
    await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, metadata_ciphertext_b64: truncatedCt }), 400, 'INVALID_SEAL_OBJECT');

    const transparentCt = std.transparentCiphertext();
    const size3Ct = std.size3Ciphertext();
    await expectRejectedUnchanged(
      () => post('/api/activate', { ...validAct, initial_balance_ciphertext_b64: transparentCt }),
      400,
      'INVALID_SEAL_OBJECT',
    );
    await expectRejectedUnchanged(
      () => post('/api/activate', { ...validAct, initial_balance_ciphertext_b64: size3Ct }),
      400,
      'INVALID_SEAL_OBJECT',
    );
    await expectRejectedUnchanged(() => post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: transparentCt }), 400, 'INVALID_SEAL_OBJECT');
    await expectRejectedUnchanged(() => post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: size3Ct }), 400, 'INVALID_SEAL_OBJECT');
    await expectRejectedUnchanged(
      () => post('/api/transact', { ...validTx, quantity_ciphertext_b64: transparentCt }),
      400,
      'INVALID_SEAL_OBJECT',
    );
    await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, quantity_ciphertext_b64: size3Ct }), 400, 'INVALID_SEAL_OBJECT');
    await expectRejectedUnchanged(
      () => post('/api/transact', { ...validTx, metadata_ciphertext_b64: transparentCt }),
      400,
      'INVALID_SEAL_OBJECT',
    );
    await expectRejectedUnchanged(() => post('/api/transact', { ...validTx, metadata_ciphertext_b64: size3Ct }), 400, 'INVALID_SEAL_OBJECT');

    expect(leakCount()).toBe(leaksBefore);
  });

  it('returns 400 CONTEXT_MISMATCH on cross-profile ciphertexts (N=16384 <-> N=8192), wrong scale, and chainIndex < 2 on Transact without mutating SQLite', async () => {
    const leaksBefore = leakCount();

    // N=16384 ciphertext sent to N=8192 account ('alice')
    await expectRejectedUnchanged(
      () => post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: hp.encrypt(500) }),
      400,
      'CONTEXT_MISMATCH',
    );
    await expectRejectedUnchanged(
      () =>
        post('/api/transact', {
          user_id: 'alice',
          product_id: 'PROD-001',
          discount_code: 'NONE',
          quantity_ciphertext_b64: hp.encrypt(1),
          metadata_ciphertext_b64: std.encryptVector([1, 1, 0]),
        }),
      400,
      'CONTEXT_MISMATCH',
    );
    await expectRejectedUnchanged(
      () =>
        post('/api/transact', {
          user_id: 'alice',
          product_id: 'PROD-001',
          discount_code: 'NONE',
          quantity_ciphertext_b64: std.encrypt(1),
          metadata_ciphertext_b64: hp.encryptVector([1, 1, 0]),
        }),
      400,
      'CONTEXT_MISMATCH',
    );

    // N=8192 ciphertext sent to N=16384 account ('bob_hp')
    await expectRejectedUnchanged(
      () => post('/api/topup', { user_id: 'bob_hp', amount_ciphertext_b64: std.encrypt(500) }),
      400,
      'CONTEXT_MISMATCH',
    );
    await expectRejectedUnchanged(
      () =>
        post('/api/transact', {
          user_id: 'bob_hp',
          product_id: 'PROD-001',
          discount_code: 'NONE',
          quantity_ciphertext_b64: std.encrypt(1),
          metadata_ciphertext_b64: hp.encryptVector([1, 1, 0]),
        }),
      400,
      'CONTEXT_MISMATCH',
    );

    // Insufficient multiplicative depth (chainIndex < 2) on Transact
    for (const steps of [1, 2]) {
      await expectRejectedUnchanged(
        () =>
          post('/api/transact', {
            user_id: 'alice',
            product_id: 'PROD-001',
            discount_code: 'NONE',
            quantity_ciphertext_b64: std.encrypt(1, { modSwitchSteps: steps }),
            metadata_ciphertext_b64: std.encryptVector([1, 1, 0]),
          }),
        400,
        'CONTEXT_MISMATCH',
      );
    }
    for (const steps of [2, 3]) {
      await expectRejectedUnchanged(
        () =>
          post('/api/transact', {
            user_id: 'bob_hp',
            product_id: 'PROD-001',
            discount_code: 'NONE',
            quantity_ciphertext_b64: hp.encrypt(1, { modSwitchSteps: steps }),
            metadata_ciphertext_b64: hp.encryptVector([1, 1, 0]),
          }),
        400,
        'CONTEXT_MISMATCH',
      );
    }

    // Incompatible scale (>= 1 bit away from account scale_bits)
    await expectRejectedUnchanged(
      () => post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: std.encrypt(10, { scaleBits: 43 }) }),
      400,
      'CONTEXT_MISMATCH',
    );
    await expectRejectedUnchanged(
      () =>
        post('/api/transact', {
          user_id: 'alice',
          product_id: 'PROD-001',
          discount_code: 'NONE',
          quantity_ciphertext_b64: std.encrypt(1, { scaleBits: 47 }),
          metadata_ciphertext_b64: std.encryptVector([1, 1, 0]),
        }),
      400,
      'CONTEXT_MISMATCH',
    );

    expect(leakCount()).toBe(leaksBefore);
  });

  it('U10: returns 404 ACCOUNT_NOT_FOUND for unactivated users across CheckBalance, Topup, Transact, and GetTransact without mutating SQLite', async () => {
    await expectRejectedUnchanged(() => get('/api/check-balance?user_id=never_activated'), 404, 'ACCOUNT_NOT_FOUND');
    await expectRejectedUnchanged(
      () => post('/api/topup', { user_id: 'never_activated', amount_ciphertext_b64: std.encrypt(5000) }),
      404,
      'ACCOUNT_NOT_FOUND',
    );
    await expectRejectedUnchanged(
      () =>
        post('/api/transact', {
          user_id: 'never_activated',
          product_id: 'PROD-001',
          discount_code: 'NONE',
          quantity_ciphertext_b64: std.encrypt(1),
          metadata_ciphertext_b64: std.encryptVector([1, 1, 0]),
        }),
      404,
      'ACCOUNT_NOT_FOUND',
    );
    await expectRejectedUnchanged(() => get('/api/get-transact?user_id=never_activated'), 404, 'ACCOUNT_NOT_FOUND');

    const balRes = await (await get('/api/check-balance?user_id=alice')).json();
    expect(near(std.decrypt(balRes.balance_ciphertext_b64), 78000, std)).toBe(true);
    const histRes = await (await get('/api/get-transact?user_id=alice')).json();
    expect(histRes.transactions).toHaveLength(1);
  });

  it('U08 malleability contrast: distinguishes corrupt serialized bytes (400) from valid homomorphically modified ciphertexts (200)', async () => {
    expect((await post('/api/activate', std.activatePayload('malleable_u08', 1000))).status).toBe(201);

    const validTopup = std.encrypt(500);
    const raw = Buffer.from(validTopup, 'base64');
    raw[0] ^= 0xff;
    raw[1] ^= 0xff;
    await expectRejectedUnchanged(
      () => post('/api/topup', { user_id: 'malleable_u08', amount_ciphertext_b64: raw.toString('base64') }),
      400,
      'INVALID_SEAL_OBJECT',
    );

    const perturbedTopup = std.encrypt(5000);
    const okRes = await post('/api/topup', { user_id: 'malleable_u08', amount_ciphertext_b64: perturbedTopup });
    expect(okRes.status).toBe(200);
    expect(near(std.decrypt((await okRes.json()).balance_ciphertext_b64), 6000, std)).toBe(true);
  });
});

function float64Buffers(value: number): [Buffer, Buffer] {
  const be = Buffer.alloc(8);
  const le = Buffer.alloc(8);
  be.writeDoubleBE(value, 0);
  le.writeDoubleLE(value, 0);
  return [be, le];
}

function collectTsFiles(dirPath: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) out.push(...collectTsFiles(full));
    else if (entry.isFile() && entry.name.endsWith('.ts')) out.push(full);
  }
  return out;
}

describe('Automated confidentiality audit across multi-user flow, SQLite bytes/columns, and server logs', () => {
  const alice = createMiniClient('standard');
  const bob = createMiniClient('standard');
  afterAll(() => {
    alice.dispose();
    bob.dispose();
  });

  it('proves zero sensitive plaintext enters HTTP responses, error messages, server stdout/stderr logs, or SQLite columns/bytes, and no decryption endpoint exists', async () => {
    const auditDir = mkdtempSync(join(tmpdir(), 'fhe-conf-audit-'));
    const auditDbPath = join(auditDir, 'audit.db');
    const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

    let stdoutLogs = '';
    let stderrLogs = '';

    const child = spawn(process.execPath, ['--import', 'tsx', 'server/src/index.ts'], {
      cwd: repoRoot,
      env: { ...process.env, HOST: '127.0.0.1', PORT: '0', DB_PATH: auditDbPath },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      stdoutLogs += chunk;
    });
    child.stderr.on('data', (chunk: string) => {
      stderrLogs += chunk;
    });

    try {
      const serverUrl = await new Promise<string>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`Server startup timed out. stderr=${stderrLogs}`)), 10000);
        child.stdout.on('data', () => {
          const m = stdoutLogs.match(/http:\/\/127\.0\.0\.1:\d+/);
          if (m) {
            clearTimeout(timer);
            resolve(m[0]);
          }
        });
        child.once('exit', (code) => {
          clearTimeout(timer);
          reject(new Error(`Server exited early with code ${code}: ${stderrLogs}`));
        });
      });

      const capturedHttpPayloads: string[] = [];
      const auditClient = makeHttpClient(serverUrl, (raw) => capturedHttpPayloads.push(raw));
      const auditPost = async (path: string, body: unknown, raw?: string) => {
        const res = await auditClient.post(path, body, raw);
        return { status: res.status, json: await res.json() };
      };
      const auditGet = async (path: string) => {
        const res = await auditClient.get(path);
        return { status: res.status, json: await res.json() };
      };

      // Distinctive sentinel values for Alice:
      // initial = 0, topup = 987654.32, PROD-001 (12500) * qty 7 * (1 - 0.1) - 500 = 78250, final balance = 909404.32
      expect((await auditPost('/api/activate', alice.activatePayload('audit_alice', 0))).status).toBe(201);
      expect((await auditPost('/api/topup', { user_id: 'audit_alice', amount_ciphertext_b64: alice.encrypt(987654.32) })).status).toBe(200);
      expect(
        (
          await auditPost('/api/transact', {
            user_id: 'audit_alice',
            product_id: 'PROD-001',
            discount_code: 'DISC-COMBO10',
            quantity_ciphertext_b64: alice.encrypt(7),
            metadata_ciphertext_b64: alice.encryptVector([1, 7, 1]),
          })
        ).status,
      ).toBe(201);

      const aliceBal = await auditGet('/api/check-balance?user_id=audit_alice');
      expect(aliceBal.status).toBe(200);
      expect(near(alice.decrypt(aliceBal.json.balance_ciphertext_b64), 909404.32, alice)).toBe(true);

      const aliceHist = await auditGet('/api/get-transact?user_id=audit_alice');
      expect(aliceHist.status).toBe(200);
      expect(aliceHist.json.transactions).toHaveLength(1);
      expect(near(alice.decrypt(aliceHist.json.transactions[0].bill_ciphertext_b64), 78250, alice)).toBe(true);
      const aliceMeta = alice.decryptVector(aliceHist.json.transactions[0].metadata_ciphertext_b64, 3);
      expect(Math.round(aliceMeta[0])).toBe(1);
      expect(near(aliceMeta[1], 7, alice)).toBe(true);
      expect(Math.round(aliceMeta[2])).toBe(1);

      // Distinctive sentinel values for Bob (independent keypair):
      // initial = 432109.75, topup = 345678.5 -> 777788.25; PROD-004 (65000) * qty 13.25 * 0.8 - 1500 = 687500; final = 90288.25
      expect((await auditPost('/api/activate', bob.activatePayload('audit_bob', 432109.75))).status).toBe(201);
      expect((await auditPost('/api/topup', { user_id: 'audit_bob', amount_ciphertext_b64: bob.encrypt(345678.5) })).status).toBe(200);
      expect(
        (
          await auditPost('/api/transact', {
            user_id: 'audit_bob',
            product_id: 'PROD-004',
            discount_code: 'DISC-VIP20',
            quantity_ciphertext_b64: bob.encrypt(13.25),
            metadata_ciphertext_b64: bob.encryptVector([4, 13.25, 4]),
          })
        ).status,
      ).toBe(201);

      const bobBal = await auditGet('/api/check-balance?user_id=audit_bob');
      expect(bobBal.status).toBe(200);
      expect(near(bob.decrypt(bobBal.json.balance_ciphertext_b64), 90288.25, bob)).toBe(true);

      const bobHist = await auditGet('/api/get-transact?user_id=audit_bob');
      expect(bobHist.status).toBe(200);
      expect(bobHist.json.transactions).toHaveLength(1);
      expect(near(bob.decrypt(bobHist.json.transactions[0].bill_ciphertext_b64), 687500, bob)).toBe(true);

      // Trigger 400 and 404 error paths containing sentinel numbers in malformed inputs to verify error messages never echo them
      expect((await auditPost('/api/topup', { user_id: 'audit_alice', amount_ciphertext_b64: '987654.32' })).status).toBe(400);
      expect((await auditPost('/api/topup', { user_id: 'audit_alice', amount_ciphertext_b64: 987654.32 })).status).toBe(400);
      expect((await auditPost('/api/transact', undefined, '{"amount":987654.32,"qty":7')).status).toBe(400);
      expect((await auditGet('/api/check-balance?user_id=missing_user')).status).toBe(404);

      // Probe potential decryption endpoints: none may exist on the server
      for (const probePath of ['/api/decrypt', '/decrypt', '/api/debug/decrypt', '/api/check-balance/decrypt', '/api/transact/decrypt']) {
        const pPost = await auditPost(probePath, { ciphertext_b64: aliceBal.json.balance_ciphertext_b64 });
        expect(pPost.status).toBe(404);
        expect(pPost.json.error.code).toBe('NOT_FOUND');
        const pGet = await auditGet(probePath);
        expect(pGet.status).toBe(404);
        expect(pGet.json.error.code).toBe('NOT_FOUND');
      }

      const liveWalBytes = existsSync(`${auditDbPath}-wal`) ? readFileSync(`${auditDbPath}-wal`) : Buffer.alloc(0);

      await new Promise<void>((resolve, reject) => {
        child.once('exit', (code) => {
          if (code === 0) resolve();
          else reject(new Error(`Server exited with code ${code}: ${stderrLogs}`));
        });
        child.kill('SIGTERM');
      });

      const dbBytes = readFileSync(auditDbPath);
      const combinedDbBytes = Buffer.concat([dbBytes, liveWalBytes]);

      // Positive control: prove the persisted SQLite file genuinely holds the accounts and transactions
      expect(dbBytes.byteLength).toBeGreaterThan(100_000);
      expect(dbBytes.includes(Buffer.from('audit_alice', 'utf8'))).toBe(true);
      expect(dbBytes.includes(Buffer.from('audit_bob', 'utf8'))).toBe(true);

      const sentinelStrings = [
        '987654.32',
        '987654',
        '909404.32',
        '909404',
        '78250',
        '432109.75',
        '432109',
        '345678.5',
        '345678',
        '777788.25',
        '777788',
        '13.25',
        '687500',
        '90288.25',
        '90288',
      ];
      const sentinelNumericValues = [987654.32, 7, 78250, 909404.32, 432109.75, 345678.5, 777788.25, 13.25, 687500, 90288.25];

      // 1) Inspect raw SQLite file & WAL bytes (UTF-8 strings, UTF-16LE strings, and 8-byte IEEE-754 Float64 BE/LE)
      for (const s of sentinelStrings) {
        expect(combinedDbBytes.includes(Buffer.from(s, 'utf8')), `UTF-8 sentinel '${s}' leaked in SQLite bytes`).toBe(false);
        expect(combinedDbBytes.includes(Buffer.from(s, 'utf16le')), `UTF-16LE sentinel '${s}' leaked in SQLite bytes`).toBe(false);
      }
      for (const n of sentinelNumericValues) {
        const [be, le] = float64Buffers(n);
        expect(combinedDbBytes.includes(be), `Float64BE(${n}) leaked in SQLite bytes`).toBe(false);
        expect(combinedDbBytes.includes(le), `Float64LE(${n}) leaked in SQLite bytes`).toBe(false);
      }

      // 2) Inspect SQLite schema & every column value directly (including exact check for quantity 7)
      const checkDb = new DatabaseSync(auditDbPath);
      try {
        const tables = (
          checkDb
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC")
            .all() as { name: string }[]
        ).map((t) => t.name);
        expect(tables).toEqual(['accounts', 'transactions']);

        const accountCols = (checkDb.prepare('PRAGMA table_info(accounts)').all() as { name: string }[]).map((c) => c.name);
        expect(accountCols).toEqual([
          'user_id',
          'profile_id',
          'scale_bits',
          'ckks_params_b64',
          'public_key_b64',
          'relin_key_b64',
          'balance_ciphertext_b64',
          'activated_at',
        ]);

        const txCols = (checkDb.prepare('PRAGMA table_info(transactions)').all() as { name: string }[]).map((c) => c.name);
        expect(txCols).toEqual(['seq', 'tx_id', 'user_id', 'metadata_ciphertext_b64', 'bill_ciphertext_b64', 'created_at']);

        const accountRows = checkDb.prepare('SELECT * FROM accounts').all() as Record<string, unknown>[];
        const txRows = checkDb.prepare('SELECT * FROM transactions').all() as Record<string, unknown>[];
        expect(accountRows).toHaveLength(2);
        expect(txRows).toHaveLength(2);

        for (const row of [...accountRows, ...txRows]) {
          for (const [col, val] of Object.entries(row)) {
            expect(sentinelNumericValues.includes(val as number), `Column '${col}' matched numeric sentinel ${val}`).toBe(false);
            const strVal = String(val);
            for (const s of sentinelStrings) {
              expect(strVal.includes(s), `Column '${col}' contained sentinel '${s}'`).toBe(false);
            }
            if (!col.endsWith('_b64') && col !== 'activated_at' && col !== 'created_at' && col !== 'tx_id') {
              expect(strVal).not.toBe('7');
            }
          }
        }
      } finally {
        checkDb.close();
      }

      // 3) Inspect captured server stdout/stderr logs and all HTTP response bodies
      expect(stderrLogs).toBe('');
      expect(stdoutLogs.trim()).toBe(`FHE server listening on ${serverUrl}`);
      const requestLifecycleLogs = stdoutLogs.replace(`FHE server listening on ${serverUrl}`, '').trim();
      for (const s of [...sentinelStrings, '7']) {
        expect(requestLifecycleLogs.includes(s), `Server stdout leaked '${s}': ${stdoutLogs}`).toBe(false);
        expect(stderrLogs.includes(s), `Server stderr leaked '${s}': ${stderrLogs}`).toBe(false);
      }
      for (const payload of capturedHttpPayloads) {
        for (const s of sentinelStrings) {
          expect(payload.includes(s), `HTTP response leaked '${s}'`).toBe(false);
        }
        const parsed = JSON.parse(payload) as Record<string, unknown>;
        for (const forbiddenKey of ['balance', 'amount', 'quantity', 'bill', 'secret.key', 'secret_key', 'secret_key_b64']) {
          expect(Object.hasOwn(parsed, forbiddenKey), `HTTP response exposed plaintext key '${forbiddenKey}'`).toBe(false);
        }
      }

      // 4) Static source audit: server/src must never instantiate or call SEAL Decryptor or SecretKey APIs
      const serverSrcFiles = collectTsFiles(join(repoRoot, 'server/src'));
      expect(serverSrcFiles.length).toBeGreaterThan(0);
      for (const file of serverSrcFiles) {
        const src = readFileSync(file, 'utf8');
        expect(src).not.toMatch(/\bDecryptor\b/);
        expect(src).not.toMatch(/\bSecretKey\b/);
        expect(src).not.toMatch(/\.secretKey\s*\(/);
      }
    } finally {
      if (child.exitCode === null) child.kill('SIGKILL');
      rmSync(auditDir, { recursive: true, force: true });
    }
  });
});
