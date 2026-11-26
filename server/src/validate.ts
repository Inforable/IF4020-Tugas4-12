import { badRequest } from './errors.js';

// Equivalent to the contract's RFC 4648 regex, but linear: the grouped form overflows the stack on multi-MB input.
const B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const PROFILES = new Set(['standard', 'high_precision', 'custom']);
const MIN_SCALE_BITS = 20;
const MAX_SCALE_BITS = 60;
const USER_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

export function asObject(body: unknown): Record<string, unknown> {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw badRequest('VALIDATION_ERROR', 'Request body must be a JSON object.');
  }
  return body as Record<string, unknown>;
}

export function userIdOf(v: unknown): string {
  if (typeof v !== 'string' || !USER_ID_RE.test(v)) {
    throw badRequest('VALIDATION_ERROR', "Invalid 'user_id': expected 1..64 chars of [A-Za-z0-9_-].");
  }
  return v;
}

export function base64Of(v: unknown, field: string): string {
  if (typeof v !== 'string' || v.length === 0) {
    throw badRequest('VALIDATION_ERROR', `Missing or invalid '${field}': expected Base64 string.`);
  }
  if (v.length % 4 !== 0 || !B64_RE.test(v) || Buffer.from(v, 'base64').toString('base64') !== v) {
    throw badRequest('INVALID_BASE64', `'${field}' is not canonical RFC 4648 Base64.`);
  }
  return v;
}

export function profileIdOf(v: unknown): string | null {
  if (v === undefined) return null;
  if (typeof v !== 'string' || !PROFILES.has(v)) throw badRequest('VALIDATION_ERROR', "Invalid 'profile_id'.");
  return v;
}

export function scaleBitsOf(v: unknown): number {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < MIN_SCALE_BITS || v > MAX_SCALE_BITS) {
    throw badRequest('VALIDATION_ERROR', `Invalid 'scale_bits': expected integer in [${MIN_SCALE_BITS}, ${MAX_SCALE_BITS}].`);
  }
  return v;
}

export function productIdOf(v: unknown): string {
  if (typeof v !== 'string' || v.length === 0) {
    throw badRequest('VALIDATION_ERROR', "Missing or invalid 'product_id': expected non-empty string.");
  }
  return v;
}

export function discountCodeOf(v: unknown): string {
  if (v === undefined || v === null || v === '') return 'NONE';
  if (typeof v !== 'string') {
    throw badRequest('VALIDATION_ERROR', "Invalid 'discount_code': expected string or null.");
  }
  return v;
}
