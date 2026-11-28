import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  bundleToFiles,
  createCodec,
  createContext,
  exportKeyBundle,
  filesToBundle,
  generateKeys,
  KEY_FILE_NAMES,
  openKeyBundle,
  type AccountKeyBundle,
  type CkksProfile,
} from '../../client/src/crypto/index.js';
import { createZip, readZip } from '../../client/src/storage/zip.js';

const config = JSON.parse(readFileSync(new URL('../../config/ckks-profiles.json', import.meta.url), 'utf8')) as {
  profiles: Record<string, CkksProfile>;
};
const { profiles } = config;
const tol = profiles.standard.tolerances.money_abs_tolerance;

async function makeBundle(userId: string, profile: CkksProfile = profiles.standard) {
  const ctx = await createContext(profile);
  const keys = generateKeys(ctx);
  const codec = createCodec(ctx, keys);
  const bundle = exportKeyBundle(ctx, keys, userId);
  return {
    bundle,
    codec,
    dispose() {
      codec.dispose();
      keys.dispose();
      ctx.dispose();
    },
  };
}

const enc = (text: string) => new TextEncoder().encode(text);

describe('zip', () => {
  const entries = [
    { name: 'a.txt', data: enc('halo') },
    { name: 'b.bin', data: Uint8Array.from({ length: 5000 }, (_, i) => i % 251) },
    { name: 'kosong', data: new Uint8Array() },
  ];

  it.each(['store', 'deflate'] as const)('round-trip metode %s', async (method) => {
    const files = await readZip(await createZip(entries, method));
    expect([...files.keys()]).toEqual(['a.txt', 'b.bin', 'kosong']);
    for (const e of entries) expect(files.get(e.name)).toEqual(e.data);
  });

  it('menolak berkas bukan zip', async () => {
    await expect(readZip(enc('bukan zip sama sekali'))).rejects.toThrow(/bukan ZIP/);
  });

  it('mendeteksi isi yang rusak lewat CRC', async () => {
    const zip = await createZip([{ name: 'a.txt', data: enc('halo dunia') }]);
    zip[30 + 'a.txt'.length + 2] ^= 0xff;
    await expect(readZip(zip)).rejects.toThrow(/CRC/);
  });
});

describe('ekspor & impor berkas kunci (A-04)', () => {
  let alice: Awaited<ReturnType<typeof makeBundle>>;
  let bob: Awaited<ReturnType<typeof makeBundle>>;
  beforeAll(async () => {
    alice = await makeBundle('alice');
    bob = await makeBundle('bob');
  });
  afterAll(() => {
    alice.dispose();
    bob.dispose();
  });

  it('menghasilkan lima berkas sesuai kontrak §4.2', () => {
    const files = bundleToFiles(alice.bundle);
    expect([...files.keys()].sort()).toEqual(Object.values(KEY_FILE_NAMES).sort());
    expect(JSON.parse(new TextDecoder().decode(files.get('account.meta.json')))).toEqual({
      user_id: 'alice',
      profile_id: 'standard',
      scale_bits: 45,
    });
  });

  it('impor dari zip memulihkan kunci yang sama tanpa keygen baru (dasar U02)', async () => {
    const savedBalance = alice.codec.encryptScalar(78000);
    const zip = await createZip([...bundleToFiles(alice.bundle)].map(([name, data]) => ({ name, data })));

    const opened = await openKeyBundle(filesToBundle(await readZip(zip)), profiles);
    const codec = createCodec(opened.ctx, opened.keys);
    try {
      expect(Math.abs(codec.decryptScalar(savedBalance) - 78000)).toBeLessThanOrEqual(tol);
      expect(Math.abs(alice.codec.decryptScalar(codec.encryptScalar(500)) - 500)).toBeLessThanOrEqual(tol);
      expect(opened.meta.user_id).toBe('alice');
    } finally {
      codec.dispose();
      opened.dispose();
    }
  });

  it('profil high_precision juga bisa diekspor dan diimpor', async () => {
    const hp = await makeBundle('carol', profiles.high_precision);
    try {
      const saved = hp.codec.encryptScalar(12345.67);
      const opened = await openKeyBundle(filesToBundle(bundleToFiles(hp.bundle)), profiles);
      const codec = createCodec(opened.ctx, opened.keys);
      try {
        expect(Math.abs(codec.decryptScalar(saved) - 12345.67)).toBeLessThanOrEqual(
          profiles.high_precision.tolerances.money_abs_tolerance,
        );
      } finally {
        codec.dispose();
        opened.dispose();
      }
    } finally {
      hp.dispose();
    }
  });

  it('menolak berkas yang tidak lengkap', () => {
    const files = bundleToFiles(alice.bundle);
    files.delete('relin.key');
    expect(() => filesToBundle(files)).toThrow(/relin\.key/);
  });

  it('menolak account.meta.json yang tidak valid', () => {
    const files = bundleToFiles(alice.bundle);
    files.set('account.meta.json', enc('{bukan json'));
    expect(() => filesToBundle(files)).toThrow(/JSON/);
    files.set('account.meta.json', enc(JSON.stringify({ user_id: 'a b', profile_id: 'standard', scale_bits: 45 })));
    expect(() => filesToBundle(files)).toThrow(/user_id/);
    files.set('account.meta.json', enc(JSON.stringify({ user_id: 'alice' })));
    expect(() => filesToBundle(files)).toThrow(/scale_bits/);
  });

  const tamper = (patch: Partial<AccountKeyBundle>) => ({ ...alice.bundle, ...patch });

  it('menolak profil tidak dikenal dan scale_bits yang tidak sesuai', async () => {
    await expect(openKeyBundle(tamper({ meta: { ...alice.bundle.meta, profile_id: 'x' } }), profiles)).rejects.toThrow(
      /tidak dikenal/,
    );
    await expect(openKeyBundle(tamper({ meta: { ...alice.bundle.meta, scale_bits: 40 } }), profiles)).rejects.toThrow(
      /scale_bits/,
    );
  });

  it('menolak params.bin yang tidak cocok dengan profil di meta', async () => {
    const hp = await makeBundle('dave', profiles.high_precision);
    try {
      await expect(openKeyBundle(tamper({ params: hp.bundle.params }), profiles)).rejects.toThrow(/tidak cocok/);
      await expect(openKeyBundle(tamper({ params: enc('rusak') }), profiles)).rejects.toThrow(/params\.bin/);
    } finally {
      hp.dispose();
    }
  });

  it('menolak secret key dari akun lain', async () => {
    await expect(openKeyBundle(tamper({ secretKey: bob.bundle.secretKey }), profiles)).rejects.toThrow(
      /bukan pasangan kunci/,
    );
  });

  it('menolak relin key dari akun lain', async () => {
    await expect(openKeyBundle(tamper({ relinKeys: bob.bundle.relinKeys }), profiles)).rejects.toThrow(/relin\.key/);
  });

  it('menolak secret key yang bagian datanya dirusak', async () => {
    const broken = alice.bundle.secretKey.slice();
    broken[Math.floor(broken.length / 2)] ^= 0xff;
    await expect(openKeyBundle(tamper({ secretKey: broken }), profiles)).rejects.toThrow(/secret\.key/);
  });

  it('menolak berkas yang tertukar (public key sebagai secret key)', async () => {
    await expect(openKeyBundle(tamper({ secretKey: alice.bundle.publicKey }), profiles)).rejects.toThrow(
      /secret\.key tidak dapat dimuat/,
    );
  });
});
