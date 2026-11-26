import { readFileSync } from 'node:fs';
import SEAL from 'node-seal';

const profiles = JSON.parse(readFileSync(new URL('../../config/ckks-profiles.json', import.meta.url), 'utf8'));
export type ProfileId = 'standard' | 'high_precision';

const seal = await SEAL();

/** Local mini-client: holds the secret key, never sends it to the server. */
export function createMiniClient(profileId: ProfileId = 'standard') {
  const p = profiles.profiles[profileId];
  const parms = new seal.EncryptionParameters(seal.SchemeType.ckks);
  parms.setPolyModulusDegree(p.poly_modulus_degree);
  parms.setCoeffModulus(seal.CoeffModulus.Create(p.poly_modulus_degree, Int32Array.from(p.coeff_modulus_bits)));
  const context = new seal.SEALContext(parms, true, seal.SecLevelType.tc128);
  const keygen = new seal.KeyGenerator(context);
  const secretKey = keygen.secretKey();
  const publicKey = keygen.createPublicKey();
  const relinKeys = keygen.createRelinKeys();
  const encoder = new seal.CKKSEncoder(context);
  const encryptor = new seal.Encryptor(context, publicKey);
  const decryptor = new seal.Decryptor(context, secretKey);
  const scaleBits: number = p.scale_bits;
  const zstd = seal.ComprModeType.zstd;

  const encrypt = (value: number): string => {
    const pt = new seal.Plaintext();
    const ct = new seal.Ciphertext();
    try {
      encoder.encode(Float64Array.from([value]), 2 ** scaleBits, pt);
      encryptor.encrypt(pt, ct);
      return ct.saveToBase64(zstd);
    } finally {
      pt.delete();
      ct.delete();
    }
  };

  const decrypt = (b64: string): number => {
    const ct = new seal.Ciphertext();
    const pt = new seal.Plaintext();
    try {
      ct.loadFromBase64(context, b64);
      decryptor.decrypt(ct, pt);
      return encoder.decodeFloat64(pt)[0];
    } finally {
      ct.delete();
      pt.delete();
    }
  };

  const activatePayload = (userId: string, initialBalance = 0) => ({
    user_id: userId,
    profile_id: profileId,
    scale_bits: scaleBits,
    ckks_params_b64: parms.saveToBase64(zstd),
    public_key_b64: publicKey.saveToBase64(zstd),
    relin_key_b64: relinKeys.saveToBase64(zstd),
    initial_balance_ciphertext_b64: encrypt(initialBalance),
  });

  return {
    tolerance: p.tolerances.money_abs_tolerance as number,
    scaleBits,
    encrypt,
    decrypt,
    activatePayload,
    dispose() {
      for (const o of [decryptor, encryptor, encoder, relinKeys, publicKey, secretKey, keygen, context, parms]) o.delete();
    },
  };
}
