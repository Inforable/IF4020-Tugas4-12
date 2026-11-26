import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp, type App } from '../../server/src/app.js';
import { createMiniClient } from '../helpers/miniClient.js';

const dir = mkdtempSync(join(tmpdir(), 'fhe-'));
const dbPath = join(dir, 'test.db');
let app: App;
let base: string;

async function start() {
  app = createApp({ dbPath });
  await new Promise<void>((r) => app.server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
}
async function stop() {
  await app.close();
}
const post = (path: string, body: unknown, raw?: string) =>
  fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: raw ?? JSON.stringify(body) });
const get = (path: string) => fetch(base + path);
type Client = ReturnType<typeof createMiniClient>;
/** Fetch the user's balance ciphertext via the API and decrypt it with `client`'s key. */
const balanceOf = async (userId: string, client: Client) =>
  client.decrypt((await (await get(`/api/check-balance?user_id=${userId}`)).json()).balance_ciphertext_b64);
const near = (actual: number, expected: number, client: Client) => Math.abs(actual - expected) < client.tolerance;

beforeAll(start);
afterAll(async () => {
  await stop();
  rmSync(dir, { recursive: true, force: true });
});

describe('health & catalog', () => {
  it('GET /api/health returns ok with CORS', async () => {
    const res = await get('/api/health');
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ status: 'ok' });
    expect(res.headers.get('access-control-allow-origin')).toBe('*');
    expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
  });
  it('GET /api/catalog returns the shared catalog', async () => {
    const res = await get('/api/catalog');
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual(JSON.parse(readFileSync(new URL('../../data/catalog.json', import.meta.url), 'utf8')));
  });
  it('answers CORS preflight', async () => {
    const res = await fetch(base + '/api/activate', { method: 'OPTIONS' });
    expect(res.status).toBe(204);
    expect(res.headers.get('access-control-allow-methods')).toContain('POST');
  });
});

describe('activate & check-balance', () => {
  const alice = createMiniClient();
  const bob = createMiniClient();
  afterAll(() => {
    alice.dispose();
    bob.dispose();
  });

  it('U01: activates and CheckBalance decrypts to ~0', async () => {
    const res = await post('/api/activate', alice.activatePayload('alice'));
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body).toMatchObject({ status: 'activated', user_id: 'alice', profile_id: 'standard', scale_bits: 45 });
    expect(typeof body.activated_at).toBe('string');
    expect((await (await get('/api/check-balance?user_id=alice')).json()).scale_bits).toBe(45);
    expect(near(await balanceOf('alice', alice), 0, alice)).toBe(true);
  });

  it('rejects re-activation without overwriting', async () => {
    const before = await (await get('/api/check-balance?user_id=alice')).json();
    const res = await post('/api/activate', alice.activatePayload('alice', 999));
    expect(res.status).toBe(400);
    expect((await res.json()).error.code).toBe('ACCOUNT_ALREADY_ACTIVE');
    const after = await (await get('/api/check-balance?user_id=alice')).json();
    expect(after).toEqual(before);
  });

  it('returns 404 for unknown user and 400 for missing user_id', async () => {
    const res = await get('/api/check-balance?user_id=ghost');
    expect(res.status).toBe(404);
    expect((await res.json()).error.code).toBe('ACCOUNT_NOT_FOUND');
    expect((await get('/api/check-balance')).status).toBe(400);
  });

  it('U03: users are isolated by key', async () => {
    expect((await post('/api/activate', bob.activatePayload('bob', 5000))).status).toBe(201);
    expect(near(await balanceOf('bob', bob), 5000, bob)).toBe(true);
    expect(near(await balanceOf('alice', alice), 0, alice)).toBe(true);
    // bob's key cannot read alice's ~0 balance: it throws or yields noise
    const aliceCt = (await (await get('/api/check-balance?user_id=alice')).json()).balance_ciphertext_b64;
    let seen: number;
    try {
      seen = bob.decrypt(aliceCt);
    } catch {
      return;
    }
    expect(near(seen, 0, bob)).toBe(false);
  });

  it('U02: accounts and balances survive a server restart', async () => {
    await stop();
    await start();
    expect(near(await balanceOf('bob', bob), 5000, bob)).toBe(true);
    expect(near(await balanceOf('alice', alice), 0, alice)).toBe(true);
  });

  it('accepts a body near 32 MiB', async () => {
    const pad = 'x'.repeat(32 * 1024 * 1024);
    const res = await post('/api/activate', { ...alice.activatePayload('bigbody'), pad });
    expect(res.status).toBe(201);
  });

  it('activates a high_precision (N=16384) account with a large body', async () => {
    const hp = createMiniClient('high_precision');
    try {
      const res = await post('/api/activate', hp.activatePayload('carol', 10));
      expect(res.status).toBe(201);
    } finally {
      hp.dispose();
    }
  });
});

describe('activate validation', () => {
  const c = createMiniClient();
  const other = createMiniClient('high_precision');
  afterAll(() => {
    c.dispose();
    other.dispose();
  });
  const code = async (res: Response) => (await res.json()).error.code;

  it('rejects bad user_id, scale_bits and missing fields', async () => {
    const ok = c.activatePayload('v1');
    expect(await code(await post('/api/activate', { ...ok, user_id: 'bad id!' }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/activate', { ...ok, scale_bits: 10 }))).toBe('VALIDATION_ERROR');
    expect(await code(await post('/api/activate', { ...ok, scale_bits: 1.5 }))).toBe('VALIDATION_ERROR');
    const { public_key_b64: _omit, ...missing } = ok;
    expect(await code(await post('/api/activate', missing))).toBe('VALIDATION_ERROR');
  });
  it('rejects non-canonical Base64', async () => {
    const ok = c.activatePayload('v2');
    const res = await post('/api/activate', { ...ok, public_key_b64: 'not base64!!' });
    expect(res.status).toBe(400);
    expect(await code(res)).toBe('INVALID_BASE64');
    expect(await code(await post('/api/activate', { ...ok, ckks_params_b64: 'AAA=' + 'A'.repeat(4) }))).toBeOneOf([
      'INVALID_BASE64',
      'INVALID_SEAL_OBJECT',
    ]);
  });
  it('rejects garbage SEAL objects and mismatched context/scale', async () => {
    const ok = c.activatePayload('v3');
    const garbage = Buffer.from('hello world, definitely not seal').toString('base64');
    expect(await code(await post('/api/activate', { ...ok, ckks_params_b64: garbage }))).toBe('INVALID_SEAL_OBJECT');
    expect(await code(await post('/api/activate', { ...ok, relin_key_b64: garbage }))).toBe('INVALID_SEAL_OBJECT');
    // ciphertext from a different context
    const foreign = other.activatePayload('v3').initial_balance_ciphertext_b64;
    expect(await code(await post('/api/activate', { ...ok, initial_balance_ciphertext_b64: foreign }))).toBe('INVALID_SEAL_OBJECT');
    // declared scale_bits does not match ciphertext scale
    expect(await code(await post('/api/activate', { ...ok, scale_bits: 40 }))).toBe('INVALID_SEAL_OBJECT');
  });
  it('rejects malformed JSON and wrong Content-Type', async () => {
    const bad = await post('/api/activate', undefined, '{oops');
    expect(bad.status).toBe(400);
    expect((await bad.json()).error.code).toBe('VALIDATION_ERROR');
    const wrong = await fetch(base + '/api/activate', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: '{}' });
    expect(wrong.status).toBe(400);
  });
  it('returns 404 for unknown routes', async () => {
    expect((await get('/api/nope')).status).toBe(404);
  });
});

describe('resource cleanup', () => {
  it('frees every temporary SEAL object it creates', async () => {
    const c = createMiniClient();
    try {
      const { leakCount } = await import('../../server/src/seal.js');
      const before = leakCount();
      await post('/api/activate', c.activatePayload('leakcheck'));
      await post('/api/activate', { ...c.activatePayload('leakcheck2'), relin_key_b64: Buffer.from('xxxxxxxxxxxxxxxx').toString('base64') });
      expect(leakCount()).toBe(before);
    } finally {
      c.dispose();
    }
  });
});
