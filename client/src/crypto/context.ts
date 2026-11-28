import { Scope, withScope } from './scope.js';
import { loadSeal, type Seal } from './seal.js';
import type { CkksProfile } from './types.js';

export const REQUIRED_MULT_DEPTH = 2;

export type SealContext = InstanceType<Seal['SEALContext']>;
export type EncryptionParameters = InstanceType<Seal['EncryptionParameters']>;

export interface CkksContext {
  readonly seal: Seal;
  readonly profile: CkksProfile;
  readonly parms: EncryptionParameters;
  readonly context: SealContext;
  readonly scaleBits: number;
  readonly scale: number;
  readonly slotCount: number;
  readonly maxChainIndex: number;
  dispose(): void;
}

export async function createContext(profile: CkksProfile): Promise<CkksContext> {
  const seal = await loadSeal();
  return buildContext(seal, profile, (owned) => {
    const parms = owned.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
    parms.setPolyModulusDegree(profile.poly_modulus_degree);
    const coeffModulus = owned.own(
      seal.CoeffModulus.Create(profile.poly_modulus_degree, Int32Array.from(profile.coeff_modulus_bits)),
    );
    parms.setCoeffModulus(coeffModulus);
    return parms;
  });
}

export async function createContextFromParams(paramsBytes: Uint8Array, profile: CkksProfile): Promise<CkksContext> {
  const seal = await loadSeal();
  return buildContext(seal, profile, (owned) => {
    const parms = owned.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
    try {
      parms.loadFromArray(paramsBytes);
    } catch {
      throw new Error('params.bin bukan EncryptionParameters SEAL yang valid.');
    }
    if (parms.scheme() !== seal.SchemeType.ckks) throw new Error('params.bin bukan parameter skema CKKS.');
    if (parms.saveToBase64(seal.ComprModeType.zstd) !== profile.parms_b64_zstd) {
      throw new Error(`params.bin tidak cocok dengan profil "${profile.profile_id}".`);
    }
    return parms;
  });
}

function buildContext(
  seal: Seal,
  profile: CkksProfile,
  makeParms: (owned: Scope) => EncryptionParameters,
): CkksContext {
  const owned = new Scope();
  try {
    const parms = makeParms(owned);
    const context = owned.own(new seal.SEALContext(parms, true, seal.SecLevelType.tc128));
    const maxChainIndex = verifyContext(context, profile.profile_id);

    const encoder = new seal.CKKSEncoder(context);
    const slotCount = encoder.slotCount();
    encoder.delete();

    return {
      seal,
      profile,
      parms,
      context,
      scaleBits: profile.scale_bits,
      scale: 2 ** profile.scale_bits,
      slotCount,
      maxChainIndex,
      dispose: () => owned.dispose(),
    };
  } catch (e) {
    owned.dispose();
    throw e;
  }
}

function verifyContext(context: SealContext, profileId: string): number {
  if (!context.parametersSet()) {
    throw new Error(`Parameter CKKS profil "${profileId}" ditolak SEAL (tidak memenuhi tc128).`);
  }
  return withScope((s) => {
    const first = s.own(context.firstContextData());
    const qualifiers = s.own(first.qualifiers());
    if (!qualifiers.usingNTT) throw new Error(`NTT tidak aktif pada profil "${profileId}".`);
    const chainIndex = first.chainIndex();
    if (chainIndex < REQUIRED_MULT_DEPTH) {
      throw new Error(
        `Profil "${profileId}" hanya mendukung ${chainIndex} perkalian, minimal ${REQUIRED_MULT_DEPTH}.`,
      );
    }
    return chainIndex;
  });
}

export function serializeParams(ctx: CkksContext): string {
  return ctx.parms.saveToBase64(ctx.seal.ComprModeType.zstd);
}
