import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp, type App } from '../../server/src/app.js';
import { createMiniClient, type ProfileId } from '../helpers/miniClient.js';

const dir = mkdtempSync(join(tmpdir(), 'fhe-topup-'));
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

describe('POST /api/topup', () => {
  const alice = createMiniClient('standard');
  const foreign = createMiniClient('high_precision');
  afterAll(() => {
    alice.dispose();
    foreign.dispose();
  });

  it('returns 404 ACCOUNT_NOT_FOUND for an unactivated user', async () => {
    const res = await post('/api/topup', {
      user_id: 'ghost',
      amount_ciphertext_b64: alice.encrypt(1000),
    });
    expect(res.status).toBe(404);
    expect((await res.json()).error.code).toBe('ACCOUNT_NOT_FOUND');
  });

  it('adds encrypted top-up amount to balance and persists it', async () => {
    expect((await post('/api/activate', alice.activatePayload('alice', 0))).status).toBe(201);

    const res = await post('/api/topup', {
      user_id: 'alice',
      amount_ciphertext_b64: alice.encrypt(100000),
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.user_id).toBe('alice');
    expect(typeof body.balance_ciphertext_b64).toBe('string');
    expect(typeof body.server_eval_ms).toBe('number');
    expect(Number.isFinite(body.server_eval_ms)).toBe(true);
    expect(body.server_eval_ms).toBeGreaterThanOrEqual(0);

    expect(near(alice.decrypt(body.balance_ciphertext_b64), 100000, alice)).toBe(true);
    expect(near(await balanceOf('alice', alice), 100000, alice)).toBe(true);
  });

  it('rejects invalid payloads, Base64, SEAL objects, and context/scale mismatches without modifying balance', async () => {
    const before = await checkBalanceRaw('alice');
    const code = async (res: Response) => {
      expect(res.status).toBe(400);
      return (await res.json()).error.code;
    };

    expect(await code(await post('/api/topup', undefined, '{bad'))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/topup', []))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/topup', { user_id: 'bad id!', amount_ciphertext_b64: alice.encrypt(10) }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/topup', { user_id: 'alice' }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: 'not base64!!' }))).toBe('INVALID_BASE64');

    const garbage = Buffer.from('not a valid seal ciphertext payload').toString('base64');
    expect(await code(await post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: garbage }))).toBe('INVALID_SEAL_OBJECT');

    const truncated = alice.encrypt(10).slice(0, 40);
    expect(await code(await post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: truncated }))).toBe('INVALID_SEAL_OBJECT');

    // Ciphertext from a different CKKS context
    expect(await code(await post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: foreign.encrypt(10) }))).toBe('CONTEXT_MISMATCH');

    // Ciphertext in same context but scale differs by >= 1 bit
    expect(
      await code(await post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: alice.encrypt(10, { scaleBits: 43 }) })),
    ).toBe('CONTEXT_MISMATCH');

    expect(await checkBalanceRaw('alice')).toBe(before);
  });

  it('aligns modulus chain levels in both directions and minor scale drift within 1 bit', async () => {
    expect((await post('/api/activate', alice.activatePayload('level_user', 1000))).status).toBe(201);
    const topLevel = alice.chainIndexOf(await checkBalanceRaw('level_user'));
    expect(topLevel).toBe(2);

    // 1) Incoming c_amount at lower level (chainIndex 1) than stored c_balance (chainIndex 2)
    const r1 = await post('/api/topup', {
      user_id: 'level_user',
      amount_ciphertext_b64: alice.encrypt(500.25, { modSwitchSteps: 1 }),
    });
    expect(r1.status).toBe(200);
    const b1 = await r1.json();
    expect(alice.chainIndexOf(b1.balance_ciphertext_b64)).toBe(1);
    expect(near(alice.decrypt(b1.balance_ciphertext_b64), 1500.25, alice)).toBe(true);

    // 2) Fresh top-up (chainIndex 2) onto modulus-switched lower-level stored balance (chainIndex 1)
    const r2 = await post('/api/topup', {
      user_id: 'level_user',
      amount_ciphertext_b64: alice.encrypt(249.75),
    });
    expect(r2.status).toBe(200);
    const b2 = await r2.json();
    expect(alice.chainIndexOf(b2.balance_ciphertext_b64)).toBe(1);
    expect(near(alice.decrypt(b2.balance_ciphertext_b64), 1750, alice)).toBe(true);

    // 3) Slightly drifted scale (< 1 bit from 2^45) still aligns and adds accurately
    const r3 = await post('/api/topup', {
      user_id: 'level_user',
      amount_ciphertext_b64: alice.encrypt(250, { scaleBits: alice.scaleBits + 0.0001 }),
    });
    expect(r3.status).toBe(200);
    expect(near(await balanceOf('level_user', alice), 2000, alice)).toBe(true);
  });

  it.each<ProfileId>(['standard', 'high_precision'])(
    'U04: repeated integer and decimal top-ups stay within tolerance on %s',
    async (profile) => {
      const client = createMiniClient(profile);
      const userId = `u04_${profile}`;
      try {
        expect((await post('/api/activate', client.activatePayload(userId, 0))).status).toBe(201);

        const amounts = [10000, 2500.5, 1234.75, 0.25, 50000];
        let expected = 0;
        for (const amount of amounts) {
          expected += amount;
          const res = await post('/api/topup', {
            user_id: userId,
            amount_ciphertext_b64: client.encrypt(amount),
          });
          expect(res.status).toBe(200);
          const body = await res.json();
          expect(near(client.decrypt(body.balance_ciphertext_b64), expected, client)).toBe(true);
        }

        // Also verify top-up onto a lower-level balance on this profile
        const dropRes = await post('/api/topup', {
          user_id: userId,
          amount_ciphertext_b64: client.encrypt(100.5, { modSwitchSteps: 1 }),
        });
        expect(dropRes.status).toBe(200);
        expected += 100.5;

        const afterDropRes = await post('/api/topup', {
          user_id: userId,
          amount_ciphertext_b64: client.encrypt(49.5),
        });
        expect(afterDropRes.status).toBe(200);
        expected += 49.5;

        expect(near(await balanceOf(userId, client), expected, client)).toBe(true);
      } finally {
        client.dispose();
      }
    },
  );

  it('frees every temporary SEAL object on both success and failure', async () => {
    const { leakCount } = await import('../../server/src/seal.js');
    const before = leakCount();

    await post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: alice.encrypt(10) });
    await post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: foreign.encrypt(10) });
    await post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: alice.encrypt(10, { scaleBits: 40 }) });
    await post('/api/topup', { user_id: 'alice', amount_ciphertext_b64: Buffer.from('garbage').toString('base64') });

    expect(leakCount()).toBe(before);
  });
});
