import { readFileSync } from 'node:fs';

export type ProfileId = 'standard' | 'high_precision';

export interface ProfileTolerances {
  money_abs_tolerance: number;
  id_round_tolerance: number;
  negative_balance_threshold: number;
}

export interface CkksProfile {
  profile_id: ProfileId;
  description: string;
  poly_modulus_degree: number;
  slot_count: number;
  coeff_modulus_bits: number[];
  total_coeff_modulus_bits: number;
  max_allowed_bits_tc128: number;
  scale_bits: number;
  max_mult_depth: number;
  tolerances: ProfileTolerances;
  parms_b64_zstd: string;
}

export interface ReferenceVector {
  description: string;
  initial_balance: number;
  product_id: string;
  product_numeric_id: number;
  unit_price: number;
  quantity: number;
  discount_code: string;
  discount_numeric_id: number;
  discount_rate: number;
  fixed_cut: number;
  expected_bill: number;
  expected_final_balance: number;
  expected_metadata_vector: [number, number, number];
}

export interface CkksConfig {
  schema_version: string;
  library: {
    name: string;
    version: string;
    upstream_seal_version: string;
    import_variant: string;
    scheme: string;
    security_level_bits: number;
    compression_mode: string;
  };
  default_profile: ProfileId;
  profiles: Record<ProfileId, CkksProfile>;
  reference_vector: ReferenceVector;
}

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

export interface Catalog {
  schema_version: string;
  currency: string;
  metadata_vector_layout: string[];
  products: Product[];
  discounts: Discount[];
}

export const CKKS_CONFIG: CkksConfig = JSON.parse(
  readFileSync(new URL('../../config/ckks-profiles.json', import.meta.url), 'utf8'),
);

export const CATALOG: Catalog = JSON.parse(
  readFileSync(new URL('../../data/catalog.json', import.meta.url), 'utf8'),
);

export const PROFILE_IDS: ProfileId[] = ['standard', 'high_precision'];

export function getProfile(profileId: ProfileId): CkksProfile {
  return CKKS_CONFIG.profiles[profileId];
}

export function getProduct(productId: string): Product {
  const found = CATALOG.products.find((p) => p.product_id === productId);
  if (!found) throw new Error(`Unknown product_id: ${productId}`);
  return found;
}

export function getDiscount(discountCode: string): Discount {
  const normalized = discountCode || 'NONE';
  const found = CATALOG.discounts.find((d) => d.discount_code === normalized);
  if (!found) throw new Error(`Unknown discount_code: ${discountCode}`);
  return found;
}
