import type { CatalogIdMaps, CkksTolerances } from './types.js';

export interface RecoveredId {
  raw: number;
  value: number | null;
  deviation: number;
}

export function recoverInteger(raw: number, tolerance: number): RecoveredId {
  if (!Number.isFinite(raw)) return { raw, value: null, deviation: Number.POSITIVE_INFINITY };
  const rounded = Math.round(raw);
  const deviation = Math.abs(raw - rounded);
  return { raw, value: deviation <= tolerance ? rounded : null, deviation };
}

export interface RecoveredMetadata {
  productId: string | null;
  discountCode: string | null;
  quantity: number;
  productSlot: RecoveredId;
  discountSlot: RecoveredId;
  valid: boolean;
  issues: string[];
}

export function recoverMetadata(
  decoded: readonly number[],
  catalog: CatalogIdMaps,
  tolerance: number,
): RecoveredMetadata {
  const [productRaw = Number.NaN, quantity = Number.NaN, discountRaw = Number.NaN] = decoded;
  const productSlot = recoverInteger(productRaw, tolerance);
  const discountSlot = recoverInteger(discountRaw, tolerance);
  const issues: string[] = [];

  let productId: string | null = null;
  if (productSlot.value === null) {
    issues.push(`ID produk ${productRaw} di luar toleransi pembulatan ±${tolerance}`);
  } else {
    productId = catalog.products.find((p) => p.numeric_id === productSlot.value)?.product_id ?? null;
    if (productId === null) issues.push(`ID produk ${productSlot.value} tidak ada di katalog`);
  }

  let discountCode: string | null = null;
  if (discountSlot.value === null) {
    issues.push(`ID diskon ${discountRaw} di luar toleransi pembulatan ±${tolerance}`);
  } else {
    discountCode = catalog.discounts.find((d) => d.numeric_id === discountSlot.value)?.discount_code ?? null;
    if (discountCode === null) issues.push(`ID diskon ${discountSlot.value} tidak ada di katalog`);
  }

  if (!Number.isFinite(quantity) || quantity <= 0) issues.push(`Kuantitas tidak valid: ${quantity}`);

  return { productId, discountCode, quantity, productSlot, discountSlot, valid: issues.length === 0, issues };
}

export function isNegativeBalance(balance: number, tolerances: Pick<CkksTolerances, 'negative_balance_threshold'>): boolean {
  return balance < tolerances.negative_balance_threshold;
}
