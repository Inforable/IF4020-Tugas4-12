import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { badRequest } from './errors.js';

export interface Product {
  product_id: string;
  numeric_id: number;
  name: string;
  unit_price: number;
  description: string;
}

export interface Discount {
  discount_code: string;
  numeric_id: number;
  rate: number;
  fixed_cut: number;
  description: string;
}

export const CATALOG = JSON.parse(
  readFileSync(fileURLToPath(new URL('../../data/catalog.json', import.meta.url)), 'utf8'),
) as {
  schema_version: string;
  currency: string;
  metadata_vector_layout: string[];
  products: Product[];
  discounts: Discount[];
};

const PRODUCTS = new Map(CATALOG.products.map((p) => [p.product_id, p]));
const DISCOUNTS = new Map(CATALOG.discounts.map((d) => [d.discount_code, d]));

export function requireProduct(productId: string): Product {
  const product = PRODUCTS.get(productId);
  if (!product) throw badRequest('INVALID_PRODUCT', "Unknown 'product_id'.");
  return product;
}

export function requireDiscount(discountCode: string): Discount {
  const discount = DISCOUNTS.get(discountCode);
  if (!discount) throw badRequest('INVALID_DISCOUNT', "Unknown 'discount_code'.");
  return discount;
}
