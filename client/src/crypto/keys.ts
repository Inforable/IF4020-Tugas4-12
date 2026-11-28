import { serializeParams, type CkksContext } from './context.js';
import type { Seal } from './seal.js';

export type SecretKey = InstanceType<Seal['SecretKey']>;
export type PublicKey = InstanceType<Seal['PublicKey']>;
export type RelinKeys = InstanceType<Seal['RelinKeys']>;

export interface KeySet {
  readonly secretKey: SecretKey;
  readonly publicKey: PublicKey;
  readonly relinKeys: RelinKeys;
  dispose(): void;
}

export interface PublicArtifacts {
  ckks_params_b64: string;
  public_key_b64: string;
  relin_key_b64: string;
}

export function generateKeys(ctx: CkksContext): KeySet {
  const keygen = new ctx.seal.KeyGenerator(ctx.context);
  const created: { delete(): void }[] = [];
  try {
    const secretKey = keygen.secretKey();
    created.push(secretKey);
    const publicKey = keygen.createPublicKey();
    created.push(publicKey);
    const relinKeys = keygen.createRelinKeys();
    created.push(relinKeys);
    return {
      secretKey,
      publicKey,
      relinKeys,
      dispose() {
        relinKeys.delete();
        publicKey.delete();
        secretKey.delete();
      },
    };
  } catch (e) {
    for (const o of created.reverse()) o.delete();
    throw e;
  } finally {
    keygen.delete();
  }
}

export function exportPublicArtifacts(ctx: CkksContext, keys: KeySet): PublicArtifacts {
  const zstd = ctx.seal.ComprModeType.zstd;
  return {
    ckks_params_b64: serializeParams(ctx),
    public_key_b64: keys.publicKey.saveToBase64(zstd),
    relin_key_b64: keys.relinKeys.saveToBase64(zstd),
  };
}
