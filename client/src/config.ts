import profilesJson from '../../config/ckks-profiles.json';
import type { CkksProfile } from './crypto/types.js';

export type { CkksProfile, CkksTolerances } from './crypto/types.js';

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
