import SEAL from 'node-seal';
import { ApiError, badRequest } from './errors.js';

export const seal = await SEAL();

let live = 0;
/** Number of tracked SEAL objects not yet deleted (for leak tests). */
export const leakCount = () => live;

/** Collects WASM objects and frees them all on dispose. */
export class Scope {
  private objs: { delete(): void }[] = [];
  own<T extends { delete(): void }>(obj: T): T {
    this.objs.push(obj);
    live++;
    return obj;
  }
  dispose(): void {
    for (const o of this.objs.reverse()) {
      o.delete();
      live--;
    }
    this.objs = [];
  }
}

export function withScope<T>(fn: (s: Scope) => T): T {
  const s = new Scope();
  try {
    return fn(s);
  } finally {
    s.dispose();
  }
}

export type SEALContext = InstanceType<typeof seal.SEALContext>;
export type Ciphertext = InstanceType<typeof seal.Ciphertext>;
export type ParmsIdType = ReturnType<Ciphertext['parmsId']>;

// Encrypted RLWE ciphertexts (even compressed) are tens of KiB; tiny buffers are non-ciphertext SEAL objects.
const MIN_CIPHERTEXT_BYTES = 1024;

function isContextMismatchError(e: unknown, b64: string): boolean {
  if (Buffer.byteLength(b64, 'base64') < MIN_CIPHERTEXT_BYTES) return false;
  const msg = e && typeof e === 'object' && 'message' in e ? (e as { message: unknown }).message : e;
  const text = Array.isArray(msg) ? msg.join(' ') : String(msg);
  return text.includes('ciphertext data is invalid');
}

export const hasValidScale = (scale: number, scaleBits: number): boolean =>
  Number.isFinite(scale) && scale > 0 && Math.abs(Math.log2(scale) - scaleBits) < 1.0;

export const isValidCiphertextShape = (ct: Ciphertext): boolean => !ct.isTransparent() && ct.size() === 2;

export function loadAccountCiphertext(
  scope: Scope,
  context: SEALContext,
  scaleBits: number,
  b64: string,
  field: string,
): { ct: Ciphertext; parmsId: ParmsIdType; chainIndex: number } {
  const ct = scope.own(new seal.Ciphertext());
  try {
    ct.loadFromBase64(context, b64);
  } catch (e) {
    if (isContextMismatchError(e, b64)) {
      throw badRequest('CONTEXT_MISMATCH', `'${field}' does not match the account CKKS context.`);
    }
    throw badRequest('INVALID_SEAL_OBJECT', `Invalid '${field}': failed to deserialize SEAL ciphertext.`);
  }
  if (!isValidCiphertextShape(ct)) {
    throw badRequest('INVALID_SEAL_OBJECT', `Invalid '${field}': expected non-transparent size-2 ciphertext.`);
  }
  const parmsId = scope.own(ct.parmsId());
  const data = context.getContextData(parmsId);
  if (data) scope.own(data);
  if (!data) {
    throw badRequest('CONTEXT_MISMATCH', `'${field}' parmsId is not valid for the account CKKS context.`);
  }
  if (!hasValidScale(ct.scale(), scaleBits)) {
    throw badRequest('CONTEXT_MISMATCH', `'${field}' scale does not match account 'scale_bits'.`);
  }
  return { ct, parmsId, chainIndex: data.chainIndex() };
}

export function withEvalGuard<T>(message: string, fn: () => T): T {
  try {
    return fn();
  } catch (e) {
    if (e instanceof ApiError) throw e;
    throw badRequest('CONTEXT_MISMATCH', message);
  }
}
