import type { CkksContext } from './context.js';
import type { KeySet } from './keys.js';
import { withScope } from './scope.js';

export interface MetadataInput {
  productNumericId: number;
  quantity: number;
  discountNumericId: number;
}

export interface Codec {
  encryptVector(values: readonly number[]): string;
  encryptScalar(value: number): string;
  encryptMetadata(meta: MetadataInput): string;
  decryptVector(ciphertextB64: string, length: number): number[];
  decryptScalar(ciphertextB64: string): number;
  dispose(): void;
}

export function createCodec(ctx: CkksContext, keys: KeySet): Codec {
  const { seal, context, scale, slotCount } = ctx;
  const zstd = seal.ComprModeType.zstd;
  const encoder = new seal.CKKSEncoder(context);
  const encryptor = new seal.Encryptor(context, keys.publicKey);
  const decryptor = new seal.Decryptor(context, keys.secretKey);

  const encryptVector = (values: readonly number[]): string => {
    if (values.length === 0 || values.length > slotCount) {
      throw new RangeError(`Jumlah nilai harus 1..${slotCount}, diterima ${values.length}.`);
    }
    values.forEach((v, i) => {
      if (!Number.isFinite(v)) throw new RangeError(`Nilai slot ${i} tidak valid: ${v}`);
    });
    return withScope((s) => {
      const pt = s.own(new seal.Plaintext());
      const ct = s.own(new seal.Ciphertext());
      encoder.encode(Float64Array.from(values), scale, pt);
      encryptor.encrypt(pt, ct);
      return ct.saveToBase64(zstd);
    });
  };

  const decryptVector = (ciphertextB64: string, length: number): number[] => {
    if (!Number.isInteger(length) || length < 1 || length > slotCount) {
      throw new RangeError(`Panjang dekripsi harus 1..${slotCount}, diterima ${length}.`);
    }
    return withScope((s) => {
      const ct = s.own(new seal.Ciphertext());
      ct.loadFromBase64(context, ciphertextB64);
      const pt = s.own(new seal.Plaintext());
      decryptor.decrypt(ct, pt);
      return Array.from(encoder.decodeFloat64(pt) as Float64Array).slice(0, length);
    });
  };

  return {
    encryptVector,
    encryptScalar: (value) => encryptVector([value]),
    encryptMetadata: ({ productNumericId, quantity, discountNumericId }) =>
      encryptVector([productNumericId, quantity, discountNumericId]),
    decryptVector,
    decryptScalar: (ciphertextB64) => decryptVector(ciphertextB64, 1)[0],
    dispose() {
      decryptor.delete();
      encryptor.delete();
      encoder.delete();
    },
  };
}
