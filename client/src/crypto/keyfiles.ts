import { createContextFromParams, type CkksContext } from './context.js';
import type { KeySet } from './keys.js';
import { withScope } from './scope.js';
import type { CkksProfile } from './types.js';

export const KEY_FILE_NAMES = {
  params: 'params.bin',
  secretKey: 'secret.key',
  publicKey: 'public.key',
  relinKeys: 'relin.key',
  meta: 'account.meta.json',
} as const;

export const USER_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export interface AccountMeta {
  user_id: string;
  profile_id: string;
  scale_bits: number;
}

export interface AccountKeyBundle {
  meta: AccountMeta;
  params: Uint8Array;
  secretKey: Uint8Array;
  publicKey: Uint8Array;
  relinKeys: Uint8Array;
}

export interface OpenedAccount {
  meta: AccountMeta;
  ctx: CkksContext;
  keys: KeySet;
  dispose(): void;
}

const VERIFY_VALUE = 3;
const VERIFY_TOLERANCE = 1e-3;

export function validateUserId(userId: string): string {
  if (!USER_ID_PATTERN.test(userId)) {
    throw new Error('user_id harus 1 sampai 64 karakter: huruf, angka, "_" atau "-".');
  }
  return userId;
}

export function exportKeyBundle(ctx: CkksContext, keys: KeySet, userId: string): AccountKeyBundle {
  const zstd = ctx.seal.ComprModeType.zstd;
  return {
    meta: { user_id: validateUserId(userId), profile_id: ctx.profile.profile_id, scale_bits: ctx.scaleBits },
    params: ctx.parms.saveToArray(zstd) as Uint8Array,
    secretKey: keys.secretKey.saveToArray(zstd) as Uint8Array,
    publicKey: keys.publicKey.saveToArray(zstd) as Uint8Array,
    relinKeys: keys.relinKeys.saveToArray(zstd) as Uint8Array,
  };
}

export function bundleToFiles(bundle: AccountKeyBundle): Map<string, Uint8Array> {
  return new Map([
    [KEY_FILE_NAMES.params, bundle.params],
    [KEY_FILE_NAMES.secretKey, bundle.secretKey],
    [KEY_FILE_NAMES.publicKey, bundle.publicKey],
    [KEY_FILE_NAMES.relinKeys, bundle.relinKeys],
    [KEY_FILE_NAMES.meta, new TextEncoder().encode(JSON.stringify(bundle.meta, null, 2))],
  ]);
}

export function filesToBundle(files: ReadonlyMap<string, Uint8Array>): AccountKeyBundle {
  const missing = Object.values(KEY_FILE_NAMES).filter((name) => !files.has(name));
  if (missing.length > 0) throw new Error(`Berkas kunci tidak lengkap, tidak ditemukan: ${missing.join(', ')}.`);
  return {
    meta: parseMeta(files.get(KEY_FILE_NAMES.meta)!),
    params: files.get(KEY_FILE_NAMES.params)!,
    secretKey: files.get(KEY_FILE_NAMES.secretKey)!,
    publicKey: files.get(KEY_FILE_NAMES.publicKey)!,
    relinKeys: files.get(KEY_FILE_NAMES.relinKeys)!,
  };
}

export function parseMeta(bytes: Uint8Array): AccountMeta {
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new Error(`${KEY_FILE_NAMES.meta} bukan JSON yang valid.`);
  }
  const meta = raw as Partial<AccountMeta> | null;
  if (
    !meta ||
    typeof meta.user_id !== 'string' ||
    typeof meta.profile_id !== 'string' ||
    !Number.isInteger(meta.scale_bits)
  ) {
    throw new Error(`${KEY_FILE_NAMES.meta} harus berisi user_id, profile_id, dan scale_bits.`);
  }
  return { user_id: validateUserId(meta.user_id), profile_id: meta.profile_id, scale_bits: meta.scale_bits! };
}

export async function openKeyBundle(
  bundle: AccountKeyBundle,
  profiles: Readonly<Record<string, CkksProfile>>,
): Promise<OpenedAccount> {
  const { meta } = bundle;
  const profile = profiles[meta.profile_id];
  if (!profile) throw new Error(`Profil "${meta.profile_id}" tidak dikenal.`);
  if (meta.scale_bits !== profile.scale_bits) {
    throw new Error(`scale_bits ${meta.scale_bits} tidak sesuai profil "${profile.profile_id}" (${profile.scale_bits}).`);
  }

  const ctx = await createContextFromParams(bundle.params, profile);
  try {
    const keys = loadKeys(ctx, bundle);
    try {
      verifyKeySet(ctx, keys);
    } catch (e) {
      keys.dispose();
      throw e;
    }
    return {
      meta,
      ctx,
      keys,
      dispose() {
        keys.dispose();
        ctx.dispose();
      },
    };
  } catch (e) {
    ctx.dispose();
    throw e;
  }
}

function loadKeys(ctx: CkksContext, bundle: AccountKeyBundle): KeySet {
  const { seal, context } = ctx;
  const secretKey = new seal.SecretKey();
  const publicKey = new seal.PublicKey();
  const relinKeys = new seal.RelinKeys();
  const keys: KeySet = {
    secretKey,
    publicKey,
    relinKeys,
    dispose() {
      relinKeys.delete();
      publicKey.delete();
      secretKey.delete();
    },
  };
  const load = (name: string, fn: () => void) => {
    try {
      fn();
    } catch {
      keys.dispose();
      throw new Error(`${name} tidak dapat dimuat pada parameter akun ini.`);
    }
  };
  load(KEY_FILE_NAMES.secretKey, () => secretKey.loadFromArray(context, bundle.secretKey));
  load(KEY_FILE_NAMES.publicKey, () => publicKey.loadFromArray(context, bundle.publicKey));
  load(KEY_FILE_NAMES.relinKeys, () => relinKeys.loadFromArray(context, bundle.relinKeys));
  return keys;
}

export function verifyKeySet(ctx: CkksContext, keys: KeySet): void {
  const { seal, context, scale } = ctx;
  withScope((s) => {
    const encoder = s.own(new seal.CKKSEncoder(context));
    const encryptor = s.own(new seal.Encryptor(context, keys.publicKey));
    const decryptor = s.own(new seal.Decryptor(context, keys.secretKey));
    const evaluator = s.own(new seal.Evaluator(context));
    const pt = s.own(new seal.Plaintext());
    const ct = s.own(new seal.Ciphertext());
    const product = s.own(new seal.Ciphertext());
    const out = s.own(new seal.Plaintext());

    encoder.encode(Float64Array.from([VERIFY_VALUE]), scale, pt);
    encryptor.encrypt(pt, ct);

    decryptor.decrypt(ct, out);
    const roundTrip = (encoder.decodeFloat64(out) as Float64Array)[0];
    if (!(Math.abs(roundTrip - VERIFY_VALUE) < VERIFY_TOLERANCE)) {
      throw new Error(`${KEY_FILE_NAMES.secretKey} dan ${KEY_FILE_NAMES.publicKey} bukan pasangan kunci yang sama.`);
    }

    evaluator.multiply(ct, ct, product);
    evaluator.relinearizeInplace(product, keys.relinKeys);
    evaluator.rescaleToNextInplace(product);
    decryptor.decrypt(product, out);
    const squared = (encoder.decodeFloat64(out) as Float64Array)[0];
    if (!(Math.abs(squared - VERIFY_VALUE ** 2) < VERIFY_TOLERANCE)) {
      throw new Error(`${KEY_FILE_NAMES.relinKeys} tidak berasal dari pasangan kunci yang sama.`);
    }
  });
}
