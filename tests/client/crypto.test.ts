import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createCodec,
  createContext,
  exportPublicArtifacts,
  generateKeys,
  isNegativeBalance,
  recoverInteger,
  recoverMetadata,
  type CatalogIdMaps,
  type CkksContext,
  type CkksProfile,
  type Codec,
  type KeySet,
} from '../../client/src/crypto/index.js';

const readJson = (rel: string) => JSON.parse(readFileSync(new URL(rel, import.meta.url), 'utf8'));
const config = readJson('../../config/ckks-profiles.json') as { profiles: Record<string, CkksProfile> };
const catalog = readJson('../../data/catalog.json') as CatalogIdMaps;
const standard = config.profiles.standard;
const highPrecision = config.profiles.high_precision;

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

interface Account {
  ctx: CkksContext;
  keys: KeySet;
  codec: Codec;
  dispose(): void;
}

async function createAccount(profile: CkksProfile): Promise<Account> {
  const ctx = await createContext(profile);
  const keys = generateKeys(ctx);
  const codec = createCodec(ctx, keys);
  return {
    ctx,
    keys,
    codec,
    dispose() {
      codec.dispose();
      keys.dispose();
      ctx.dispose();
    },
  };
}

describe('createContext (A-02)', () => {
  it.each([
    [standard, 4096, 2],
    [highPrecision, 8192, 3],
  ])('membangun konteks profil $profile_id dengan tc128, NTT, dan kedalaman cukup', async (profile, slots, depth) => {
    const ctx = await createContext(profile);
    try {
      expect(ctx.context.parametersSet()).toBe(true);
      expect(ctx.slotCount).toBe(slots);
      expect(ctx.maxChainIndex).toBe(depth);
      expect(ctx.scale).toBe(2 ** profile.scale_bits);
    } finally {
      ctx.dispose();
    }
  });

  it('menolak parameter yang melampaui batas keamanan 128-bit', async () => {
    const insecure = { ...standard, profile_id: 'insecure', coeff_modulus_bits: [60, 60, 60, 60] };
    await expect(createContext(insecure)).rejects.toThrow();
  });

  it('menolak profil yang tidak mendukung dua perkalian beruntun', async () => {
    const shallow = { ...standard, profile_id: 'shallow', coeff_modulus_bits: [60, 40, 60] };
    await expect(createContext(shallow)).rejects.toThrow(/minimal 2/);
  });
});

describe('generateKeys & exportPublicArtifacts (A-02)', () => {
  let acc: Account;
  beforeAll(async () => {
    acc = await createAccount(standard);
  });
  afterAll(() => acc.dispose());

  it('menghasilkan params, pk, rk dalam Base64 standar', () => {
    const artifacts = exportPublicArtifacts(acc.ctx, acc.keys);
    expect(Object.keys(artifacts).sort()).toEqual(['ckks_params_b64', 'public_key_b64', 'relin_key_b64']);
    for (const value of Object.values(artifacts)) {
      expect(value.length % 4).toBe(0);
      expect(value).toMatch(BASE64);
    }
  });

  it('params yang diserialisasi identik dengan parms_b64_zstd di config bersama', () => {
    expect(exportPublicArtifacts(acc.ctx, acc.keys).ckks_params_b64).toBe(standard.parms_b64_zstd);
  });

  it('artefak publik tidak memuat secret key', () => {
    const skB64 = acc.keys.secretKey.saveToBase64(acc.ctx.seal.ComprModeType.zstd);
    const artifacts = Object.values(exportPublicArtifacts(acc.ctx, acc.keys));
    expect(artifacts).not.toContain(skB64);
    expect(artifacts.some((a) => a.includes(skB64.slice(16, 80)))).toBe(false);
  });

  it('dua kali keygen menghasilkan pasangan kunci berbeda', async () => {
    const other = await createAccount(standard);
    try {
      expect(exportPublicArtifacts(other.ctx, other.keys).public_key_b64).not.toBe(
        exportPublicArtifacts(acc.ctx, acc.keys).public_key_b64,
      );
    } finally {
      other.dispose();
    }
  });
});

describe('codec encrypt/decrypt (A-03)', () => {
  let alice: Account;
  let bob: Account;
  beforeAll(async () => {
    alice = await createAccount(standard);
    bob = await createAccount(standard);
  });
  afterAll(() => {
    alice.dispose();
    bob.dispose();
  });

  it.each([0, 100000, 2500.75, 0.25, -55000, 78000])('skalar %d kembali dalam toleransi uang', (value) => {
    const ct = alice.codec.encryptScalar(value);
    expect(ct).toMatch(BASE64);
    const decrypted = alice.codec.decryptScalar(ct);
    expect(Math.abs(decrypted - value)).toBeLessThanOrEqual(standard.tolerances.money_abs_tolerance);
  });

  it('nilai ditempatkan di slot 0 dan slot lain bernilai ≈ 0', () => {
    const [slot0, slot1, slot2] = alice.codec.decryptVector(alice.codec.encryptScalar(12500), 3);
    expect(slot0).toBeCloseTo(12500, 3);
    expect(Math.abs(slot1)).toBeLessThan(1e-3);
    expect(Math.abs(slot2)).toBeLessThan(1e-3);
  });

  it('metadata acuan [1, 2, 1] dipulihkan menjadi PROD-001, qty 2, DISC-COMBO10', () => {
    const ct = alice.codec.encryptMetadata({ productNumericId: 1, quantity: 2, discountNumericId: 1 });
    const meta = recoverMetadata(alice.codec.decryptVector(ct, 3), catalog, standard.tolerances.id_round_tolerance);
    expect(meta.valid).toBe(true);
    expect(meta.productId).toBe('PROD-001');
    expect(meta.discountCode).toBe('DISC-COMBO10');
    expect(meta.quantity).toBeCloseTo(2, 5);
  });

  it('metadata tanpa diskon dipulihkan menjadi NONE', () => {
    const ct = alice.codec.encryptMetadata({ productNumericId: 4, quantity: 1.5, discountNumericId: 0 });
    const meta = recoverMetadata(alice.codec.decryptVector(ct, 3), catalog, standard.tolerances.id_round_tolerance);
    expect(meta).toMatchObject({ valid: true, productId: 'PROD-004', discountCode: 'NONE' });
  });

  it('kunci akun lain tidak memulihkan nilai (isolasi, dasar U03)', () => {
    const ct = alice.codec.encryptScalar(100000);
    const wrong = bob.codec.decryptScalar(ct);
    expect(Math.abs(wrong - 100000)).toBeGreaterThan(1000);

    const metaCt = alice.codec.encryptMetadata({ productNumericId: 1, quantity: 2, discountNumericId: 1 });
    const meta = recoverMetadata(bob.codec.decryptVector(metaCt, 3), catalog, standard.tolerances.id_round_tolerance);
    expect(meta.valid).toBe(false);
  });

  it('ciphertext dari profil berbeda ditolak saat dimuat', async () => {
    const hp = await createAccount(highPrecision);
    try {
      const ct = hp.codec.encryptScalar(1);
      expect(() => alice.codec.decryptScalar(ct)).toThrow();
    } finally {
      hp.dispose();
    }
  });

  it('menolak input tidak valid', () => {
    expect(() => alice.codec.encryptVector([])).toThrow(RangeError);
    expect(() => alice.codec.encryptScalar(Number.NaN)).toThrow(RangeError);
    expect(() => alice.codec.encryptScalar(Number.POSITIVE_INFINITY)).toThrow(RangeError);
    expect(() => alice.codec.encryptVector(new Array(alice.ctx.slotCount + 1).fill(1))).toThrow(RangeError);
    expect(() => alice.codec.decryptVector(alice.codec.encryptScalar(1), 0)).toThrow(RangeError);
  });
});

describe('recover helpers (A-03)', () => {
  it('recoverInteger menerima selisih dalam toleransi dan menolak di luar toleransi', () => {
    expect(recoverInteger(2.0000001, 0.25).value).toBe(2);
    expect(recoverInteger(1.76, 0.25).value).toBe(2);
    expect(recoverInteger(1.7, 0.25).value).toBeNull();
    expect(recoverInteger(Number.NaN, 0.25).value).toBeNull();
  });

  it('recoverMetadata melaporkan ID yang tidak ada di katalog', () => {
    const meta = recoverMetadata([99, 1, 0], catalog, 0.25);
    expect(meta.valid).toBe(false);
    expect(meta.productId).toBeNull();
    expect(meta.issues.join()).toMatch(/tidak ada di katalog/);
  });

  it('isNegativeBalance memakai ambang profil, bukan < 0', () => {
    expect(isNegativeBalance(-1e-9, standard.tolerances)).toBe(false);
    expect(isNegativeBalance(-0.4, standard.tolerances)).toBe(false);
    expect(isNegativeBalance(-55000, standard.tolerances)).toBe(true);
    expect(isNegativeBalance(-0.02, highPrecision.tolerances)).toBe(true);
  });
});
