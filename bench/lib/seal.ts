import SEAL from 'node-seal';
import type { CkksProfile } from './config.js';

export const seal = await SEAL();
export const ZSTD = seal.ComprModeType.zstd;

export type EncryptionParameters = InstanceType<typeof seal.EncryptionParameters>;
export type SEALContext = InstanceType<typeof seal.SEALContext>;
export type Ciphertext = InstanceType<typeof seal.Ciphertext>;
export type Plaintext = InstanceType<typeof seal.Plaintext>;
export type PublicKey = InstanceType<typeof seal.PublicKey>;
export type SecretKey = InstanceType<typeof seal.SecretKey>;
export type RelinKeys = InstanceType<typeof seal.RelinKeys>;
export type CKKSEncoder = InstanceType<typeof seal.CKKSEncoder>;
export type Encryptor = InstanceType<typeof seal.Encryptor>;
export type Decryptor = InstanceType<typeof seal.Decryptor>;
export type Evaluator = InstanceType<typeof seal.Evaluator>;

/** Tracks WASM objects and frees them in LIFO order to prevent heap leaks in benchmark loops. */
export class Scope {
  private objs: { delete(): void }[] = [];

  own<T extends { delete(): void }>(obj: T): T {
    this.objs.push(obj);
    return obj;
  }

  dispose(): void {
    for (let i = this.objs.length - 1; i >= 0; i--) {
      this.objs[i].delete();
    }
    this.objs = [];
  }
}

export function withScope<T>(fn: (scope: Scope) => T): T {
  const scope = new Scope();
  try {
    return fn(scope);
  } finally {
    scope.dispose();
  }
}

export async function withScopeAsync<T>(fn: (scope: Scope) => Promise<T>): Promise<T> {
  const scope = new Scope();
  try {
    return await fn(scope);
  } finally {
    scope.dispose();
  }
}

/** Builds CKKS EncryptionParameters + SEALContext (tc128) and verifies NTT is active. */
export function createProfileContext(
  scope: Scope,
  profile: CkksProfile,
): { parms: EncryptionParameters; context: SEALContext } {
  const parms = scope.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
  parms.setPolyModulusDegree(profile.poly_modulus_degree);
  const coeffMod = scope.own(
    seal.CoeffModulus.Create(profile.poly_modulus_degree, Int32Array.from(profile.coeff_modulus_bits)),
  );
  parms.setCoeffModulus(coeffMod);

  const context = scope.own(new seal.SEALContext(parms, true, seal.SecLevelType.tc128));
  if (!context.parametersSet()) {
    throw new Error(`Invalid CKKS parameters for profile '${profile.profile_id}' under tc128.`);
  }
  const firstData = scope.own(context.firstContextData());
  const qualifiers = scope.own(firstData.qualifiers());
  if (!qualifiers.usingNTT) {
    throw new Error(`Expected NTT to be enabled for profile '${profile.profile_id}'.`);
  }
  return { parms, context };
}

export function chainIndexOf(scope: Scope, context: SEALContext, ct: Ciphertext): number {
  const pid = scope.own(ct.parmsId());
  const data = scope.own(context.getContextData(pid));
  return data.chainIndex();
}

export function hasValidScale(scale: number, scaleBits: number): boolean {
  return Number.isFinite(scale) && scale > 0 && Math.abs(Math.log2(scale) - scaleBits) < 1.0;
}

/** Mod-switches the higher-level ciphertext down to match the lower-level one, then aligns scales. */
export function alignForAddSub(
  scope: Scope,
  context: SEALContext,
  evaluator: Evaluator,
  a: Ciphertext,
  b: Ciphertext,
  scaleBits: number,
): void {
  const aPid = scope.own(a.parmsId());
  const bPid = scope.own(b.parmsId());
  const aIdx = scope.own(context.getContextData(aPid)).chainIndex();
  const bIdx = scope.own(context.getContextData(bPid)).chainIndex();

  if (aIdx > bIdx) {
    evaluator.cipherModSwitchToInplace(a, bPid);
  } else if (bIdx > aIdx) {
    evaluator.cipherModSwitchToInplace(b, aPid);
  }

  if (!hasValidScale(a.scale(), scaleBits) || !hasValidScale(b.scale(), scaleBits)) {
    throw new Error(`Ciphertext scale drifted outside 1-bit tolerance of 2^${scaleBits}.`);
  }
  const targetScale = 2 ** scaleBits;
  a.setScale(targetScale);
  b.setScale(targetScale);
}

export interface ArtifactSize {
  binaryBytes: number;
  base64Bytes: number;
  binaryKiB: number;
  base64KiB: number;
}

/** Measures serialized binary (zstd) and Base64 UTF-8 sizes per docs/kontrak.md Section 1. */
export function measureArtifactSize(obj: {
  saveToArray(mode: typeof ZSTD): Uint8Array;
  saveToBase64(mode: typeof ZSTD): string;
}): ArtifactSize {
  const bin = obj.saveToArray(ZSTD);
  const b64 = obj.saveToBase64(ZSTD);
  const binaryBytes = bin.byteLength;
  const base64Bytes = Buffer.byteLength(b64, 'utf8');
  return {
    binaryBytes,
    base64Bytes,
    binaryKiB: Number((binaryBytes / 1024).toFixed(2)),
    base64KiB: Number((base64Bytes / 1024).toFixed(2)),
  };
}
