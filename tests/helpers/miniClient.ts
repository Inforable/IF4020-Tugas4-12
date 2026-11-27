import { readFileSync } from 'node:fs';
import SEAL from 'node-seal';

const profiles = JSON.parse(readFileSync(new URL('../../config/ckks-profiles.json', import.meta.url), 'utf8'));
export type ProfileId = 'standard' | 'high_precision';

const seal = await SEAL();

/** Local mini-client: holds the secret key, never sends it to the server. */
export function createMiniClient(profileId: ProfileId = 'standard') {
  const p = profiles.profiles[profileId];
  const owned: { delete(): void }[] = [];
  const keep = <T extends { delete(): void }>(obj: T): T => {
    owned.push(obj);
    return obj;
  };

  let parms!: InstanceType<typeof seal.EncryptionParameters>;
  let context!: InstanceType<typeof seal.SEALContext>;
  let publicKey!: InstanceType<typeof seal.PublicKey>;
  let relinKeys!: InstanceType<typeof seal.RelinKeys>;
  let encoder!: InstanceType<typeof seal.CKKSEncoder>;
  let encryptor!: InstanceType<typeof seal.Encryptor>;
  let decryptor!: InstanceType<typeof seal.Decryptor>;
  let evaluator!: InstanceType<typeof seal.Evaluator>;
  try {
    parms = keep(new seal.EncryptionParameters(seal.SchemeType.ckks));
    parms.setPolyModulusDegree(p.poly_modulus_degree);
    const coeffMod = keep(seal.CoeffModulus.Create(p.poly_modulus_degree, Int32Array.from(p.coeff_modulus_bits)));
    parms.setCoeffModulus(coeffMod);
    context = keep(new seal.SEALContext(parms, true, seal.SecLevelType.tc128));
    const keygen = keep(new seal.KeyGenerator(context));
    const secretKey = keep(keygen.secretKey());
    publicKey = keep(keygen.createPublicKey());
    relinKeys = keep(keygen.createRelinKeys());
    encoder = keep(new seal.CKKSEncoder(context));
    encryptor = keep(new seal.Encryptor(context, publicKey));
    decryptor = keep(new seal.Decryptor(context, secretKey));
    evaluator = keep(new seal.Evaluator(context));
  } catch (e) {
    for (const o of owned.reverse()) o.delete();
    throw e;
  }
  const scaleBits: number = p.scale_bits;
  const zstd = seal.ComprModeType.zstd;

  const encryptVector = (values: number[], opts?: { scaleBits?: number; modSwitchSteps?: number }): string => {
    const pt = new seal.Plaintext();
    const ct = new seal.Ciphertext();
    try {
      encoder.encode(Float64Array.from(values), 2 ** (opts?.scaleBits ?? scaleBits), pt);
      encryptor.encrypt(pt, ct);
      for (let i = 0; i < (opts?.modSwitchSteps ?? 0); i++) {
        const temp: { delete(): void }[] = [];
        const own = <T extends { delete(): void }>(o: T): T => (temp.push(o), o);
        try {
          const pid = own(ct.parmsId());
          const cur = own(context.getContextData(pid));
          const next = own(cur.nextContextData());
          const nextPid = own(next.parmsId());
          evaluator.cipherModSwitchToInplace(ct, nextPid);
        } finally {
          for (const o of temp.reverse()) o.delete();
        }
      }
      return ct.saveToBase64(zstd);
    } finally {
      pt.delete();
      ct.delete();
    }
  };

  const encrypt = (value: number, opts?: { scaleBits?: number; modSwitchSteps?: number }): string =>
    encryptVector([value], opts);

  const chainIndexOf = (b64: string): number => {
    const temp: { delete(): void }[] = [];
    const own = <T extends { delete(): void }>(o: T): T => (temp.push(o), o);
    try {
      const ct = own(new seal.Ciphertext());
      ct.loadFromBase64(context, b64);
      const pid = own(ct.parmsId());
      const cd = own(context.getContextData(pid));
      return cd.chainIndex();
    } finally {
      for (const o of temp.reverse()) o.delete();
    }
  };

  const decryptVector = (b64: string, length: number): number[] => {
    const ct = new seal.Ciphertext();
    const pt = new seal.Plaintext();
    try {
      ct.loadFromBase64(context, b64);
      decryptor.decrypt(ct, pt);
      return Array.from(encoder.decodeFloat64(pt).slice(0, length));
    } finally {
      ct.delete();
      pt.delete();
    }
  };

  const decrypt = (b64: string): number => decryptVector(b64, 1)[0];

  const activatePayload = (userId: string, initialBalance = 0) => ({
    user_id: userId,
    profile_id: profileId,
    scale_bits: scaleBits,
    ckks_params_b64: parms.saveToBase64(zstd),
    public_key_b64: publicKey.saveToBase64(zstd),
    relin_key_b64: relinKeys.saveToBase64(zstd),
    initial_balance_ciphertext_b64: encrypt(initialBalance),
  });

  const transparentCiphertext = (): string => {
    const ct = new seal.Ciphertext(context);
    try {
      ct.setScale(2 ** scaleBits);
      return ct.saveToBase64(zstd);
    } finally {
      ct.delete();
    }
  };

  const size3Ciphertext = (): string => {
    const pt = new seal.Plaintext();
    const c1 = new seal.Ciphertext();
    const c2 = new seal.Ciphertext();
    const c3 = new seal.Ciphertext();
    try {
      encoder.encode(Float64Array.from([2]), 2 ** scaleBits, pt);
      encryptor.encrypt(pt, c1);
      encryptor.encrypt(pt, c2);
      evaluator.multiply(c1, c2, c3);
      c3.setScale(2 ** scaleBits);
      return c3.saveToBase64(zstd);
    } finally {
      c3.delete();
      c2.delete();
      c1.delete();
      pt.delete();
    }
  };

  return {
    slotCount: p.slot_count as number,
    tolerance: p.tolerances.money_abs_tolerance as number,
    idTolerance: p.tolerances.id_round_tolerance as number,
    negativeThreshold: p.tolerances.negative_balance_threshold as number,
    scaleBits,
    encrypt,
    encryptVector,
    decrypt,
    decryptVector,
    chainIndexOf,
    transparentCiphertext,
    size3Ciphertext,
    activatePayload,
    dispose() {
      for (const o of owned.reverse()) o.delete();
      owned.length = 0;
    },
  };
}
