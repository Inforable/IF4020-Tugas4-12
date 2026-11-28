export interface CkksTolerances {
  money_abs_tolerance: number;
  id_round_tolerance: number;
  negative_balance_threshold: number;
}

export interface CkksProfile {
  profile_id: string;
  description: string;
  poly_modulus_degree: number;
  slot_count: number;
  coeff_modulus_bits: number[];
  total_coeff_modulus_bits: number;
  max_allowed_bits_tc128: number;
  scale_bits: number;
  max_mult_depth: number;
  tolerances: CkksTolerances;
  parms_b64_zstd: string;
}

export interface CatalogIdMaps {
  products: { product_id: string; numeric_id: number }[];
  discounts: { discount_code: string; numeric_id: number }[];
}

export interface Disposable {
  delete(): void;
}
