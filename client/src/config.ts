import profilesJson from '../../config/ckks-profiles.json';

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

export interface CkksProfilesConfig {
  schema_version: string;
  library: { name: string; version: string; upstream_seal_version: string; [k: string]: unknown };
  default_profile: string;
  profiles: Record<string, CkksProfile>;
}

export const CKKS_CONFIG = profilesJson as CkksProfilesConfig;

export const PROFILE_IDS = Object.keys(CKKS_CONFIG.profiles);

export function getProfile(profileId: string = CKKS_CONFIG.default_profile): CkksProfile {
  const profile = CKKS_CONFIG.profiles[profileId];
  if (!profile) throw new Error(`Profil CKKS tidak dikenal: ${profileId}`);
  return profile;
}
