import { Decimal } from 'decimal.js';
import path from 'node:path';
import { getProfile, PROFILE_IDS, type ProfileId } from './lib/config.js';
import { getMachineMetadata, RESULTS_DIR, writeCsv, writeJson } from './lib/io.js';
import { chainIndexOf, createProfileContext, seal, withScope } from './lib/seal.js';

Decimal.set({ precision: 50 });

interface U07StepRow {
  profile_id: ProfileId;
  mode: 'with_rescale' | 'forced_no_rescale_at_level0';
  depth: number;
  chain_index_before: number;
  chain_index_after: number | null;
  log2_scale_after: number | null;
  ref_value: string;
  decrypted_raw: number | null;
  e_abs: string;
  within_tolerance: boolean;
  status: 'OK' | 'SEAL_ERROR' | 'OUT_OF_TOLERANCE';
  error_message: string;
}

interface U09Row {
  profile_id: ProfileId;
  case_name: 'control_matching_rkA' | 'u09_mismatched_rkB';
  ref_value: string;
  decrypted_raw: number | null;
  e_abs: string;
  e_rel: string;
  within_tolerance: boolean;
  threw_error: boolean;
  error_message: string;
  observed_behavior: string;
}

function errorToString(e: unknown): string {
  if (e instanceof Error) return e.message;
  if (typeof e === 'object' && e !== null && 'message' in e) {
    const m = (e as { message: unknown }).message;
    return Array.isArray(m) ? m.join(' ') : String(m);
  }
  return String(e);
}

function runU07ForProfile(profileId: ProfileId, out: U07StepRow[]): void {
  const profile = getProfile(profileId);
  const scaleBits = profile.scale_bits;
  const targetScale = 2 ** scaleBits;
  const tol = new Decimal(profile.tolerances.money_abs_tolerance);
  const baseVal = new Decimal('1.5');

  withScope((scope) => {
    const { context } = createProfileContext(scope, profile);
    const keygen = scope.own(new seal.KeyGenerator(context));
    const secretKey = scope.own(keygen.secretKey());
    const publicKey = scope.own(keygen.createPublicKey());
    const relinKeys = scope.own(keygen.createRelinKeys());
    const encoder = scope.own(new seal.CKKSEncoder(context));
    const encryptor = scope.own(new seal.Encryptor(context, publicKey));
    const decryptor = scope.own(new seal.Decryptor(context, secretKey));
    const evaluator = scope.own(new seal.Evaluator(context));

    const encryptScalar = (s: typeof scope, val: number) => {
      const pt = s.own(new seal.Plaintext());
      const ct = s.own(new seal.Ciphertext());
      encoder.encode(Float64Array.from([val]), targetScale, pt);
      encryptor.encrypt(pt, ct);
      return ct;
    };

    const decryptScalar = (ct: InstanceType<typeof seal.Ciphertext>): number =>
      withScope((s) => {
        const pt = s.own(new seal.Plaintext());
        decryptor.decrypt(ct, pt);
        return encoder.decodeFloat64(pt)[0];
      });

    // Depth 0
    const acc = encryptScalar(scope, baseVal.toNumber());
    const initialIdx = chainIndexOf(scope, context, acc);
    const initialDec = decryptScalar(acc);
    const initialErr = baseVal.minus(new Decimal(initialDec)).abs();
    out.push({
      profile_id: profileId,
      mode: 'with_rescale',
      depth: 0,
      chain_index_before: initialIdx,
      chain_index_after: initialIdx,
      log2_scale_after: Number(Math.log2(acc.scale()).toFixed(4)),
      ref_value: baseVal.toFixed(),
      decrypted_raw: initialDec,
      e_abs: initialErr.toExponential(6),
      within_tolerance: initialErr.lte(tol),
      status: initialErr.lte(tol) ? 'OK' : 'OUT_OF_TOLERANCE',
      error_message: '',
    });

    let refVal = baseVal;
    const maxAttempts = profile.max_mult_depth + 1;

    for (let depth = 1; depth <= maxAttempts; depth++) {
      refVal = refVal.times(baseVal);
      const idxBefore = chainIndexOf(scope, context, acc);

      try {
        withScope((s) => {
          const factor = encryptScalar(s, baseVal.toNumber());
          const accPid = s.own(acc.parmsId());
          const factorIdx = chainIndexOf(s, context, factor);
          if (factorIdx > idxBefore) {
            evaluator.cipherModSwitchToInplace(factor, accPid);
          }
          evaluator.multiplyInplace(acc, factor);
          evaluator.relinearizeInplace(acc, relinKeys);
          evaluator.rescaleToNextInplace(acc);
        });

        const idxAfter = chainIndexOf(scope, context, acc);
        const log2Scale = Number(Math.log2(acc.scale()).toFixed(4));
        const dec = decryptScalar(acc);
        const err = refVal.minus(new Decimal(dec)).abs();
        const ok = err.lte(tol);
        out.push({
          profile_id: profileId,
          mode: 'with_rescale',
          depth,
          chain_index_before: idxBefore,
          chain_index_after: idxAfter,
          log2_scale_after: log2Scale,
          ref_value: refVal.toFixed(),
          decrypted_raw: dec,
          e_abs: err.toExponential(6),
          within_tolerance: ok,
          status: ok ? 'OK' : 'OUT_OF_TOLERANCE',
          error_message: '',
        });
      } catch (e) {
        out.push({
          profile_id: profileId,
          mode: 'with_rescale',
          depth,
          chain_index_before: idxBefore,
          chain_index_after: null,
          log2_scale_after: Number(Math.log2(acc.scale()).toFixed(4)),
          ref_value: refVal.toFixed(),
          decrypted_raw: null,
          e_abs: 'N/A',
          within_tolerance: false,
          status: 'SEAL_ERROR',
          error_message: errorToString(e),
        });
      }
    }

    // Sub-experiment: reach chainIndex=0, then force one more multiply WITHOUT rescale (scale overflow)
    withScope((s) => {
      const ct = encryptScalar(s, baseVal.toNumber());
      let refNoRescale = baseVal;
      for (let d = 1; d <= profile.max_mult_depth; d++) {
        const factor = encryptScalar(s, baseVal.toNumber());
        const ctPid = s.own(ct.parmsId());
        const ctIdx = chainIndexOf(s, context, ct);
        if (chainIndexOf(s, context, factor) > ctIdx) {
          evaluator.cipherModSwitchToInplace(factor, ctPid);
        }
        evaluator.multiplyInplace(ct, factor);
        evaluator.relinearizeInplace(ct, relinKeys);
        evaluator.rescaleToNextInplace(ct);
        refNoRescale = refNoRescale.times(baseVal);
      }

      const idxBefore = chainIndexOf(s, context, ct);
      refNoRescale = refNoRescale.times(baseVal);
      try {
        const factor = encryptScalar(s, baseVal.toNumber());
        evaluator.cipherModSwitchToInplace(factor, s.own(ct.parmsId()));
        evaluator.multiplyInplace(ct, factor);
        evaluator.relinearizeInplace(ct, relinKeys);
        // Intentionally skip rescaleToNextInplace at level 0
        const idxAfter = chainIndexOf(s, context, ct);
        const log2Scale = Number(Math.log2(ct.scale()).toFixed(4));
        const dec = decryptScalar(ct);
        const isFiniteNum = Number.isFinite(dec);
        const err = isFiniteNum ? refNoRescale.minus(new Decimal(dec)).abs() : null;
        const ok = err !== null && err.lte(tol);
        out.push({
          profile_id: profileId,
          mode: 'forced_no_rescale_at_level0',
          depth: profile.max_mult_depth + 1,
          chain_index_before: idxBefore,
          chain_index_after: idxAfter,
          log2_scale_after: log2Scale,
          ref_value: refNoRescale.toFixed(),
          decrypted_raw: isFiniteNum ? dec : null,
          e_abs: err ? err.toExponential(6) : 'NaN/Inf',
          within_tolerance: ok,
          status: ok ? 'OK' : 'OUT_OF_TOLERANCE',
          error_message: 'Scale exceeded remaining 60-bit prime modulus without rescaling',
        });
      } catch (e) {
        out.push({
          profile_id: profileId,
          mode: 'forced_no_rescale_at_level0',
          depth: profile.max_mult_depth + 1,
          chain_index_before: idxBefore,
          chain_index_after: null,
          log2_scale_after: Number(Math.log2(ct.scale()).toFixed(4)),
          ref_value: refNoRescale.toFixed(),
          decrypted_raw: null,
          e_abs: 'N/A',
          within_tolerance: false,
          status: 'SEAL_ERROR',
          error_message: errorToString(e),
        });
      }
    });
  });
}

function runU09ForProfile(profileId: ProfileId, out: U09Row[]): void {
  const profile = getProfile(profileId);
  const scaleBits = profile.scale_bits;
  const targetScale = 2 ** scaleBits;
  const tol = new Decimal(profile.tolerances.money_abs_tolerance);
  const aVal = 12500;
  const bVal = 2;
  const refVal = new Decimal(aVal).times(bVal);

  withScope((scope) => {
    const { context } = createProfileContext(scope, profile);
    const kgA = scope.own(new seal.KeyGenerator(context));
    const skA = scope.own(kgA.secretKey());
    const pkA = scope.own(kgA.createPublicKey());
    const rkA = scope.own(kgA.createRelinKeys());

    const kgB = scope.own(new seal.KeyGenerator(context));
    scope.own(kgB.secretKey());
    const rkB = scope.own(kgB.createRelinKeys());

    const encoder = scope.own(new seal.CKKSEncoder(context));
    const encryptorA = scope.own(new seal.Encryptor(context, pkA));
    const decryptorA = scope.own(new seal.Decryptor(context, skA));
    const evaluator = scope.own(new seal.Evaluator(context));

    const encryptA = (s: typeof scope, v: number) => {
      const pt = s.own(new seal.Plaintext());
      const ct = s.own(new seal.Ciphertext());
      encoder.encode(Float64Array.from([v]), targetScale, pt);
      encryptorA.encrypt(pt, ct);
      return ct;
    };

    const runCase = (
      caseName: U09Row['case_name'],
      relinKeys: InstanceType<typeof seal.RelinKeys>,
    ) => {
      try {
        const dec = withScope((s) => {
          const cA = encryptA(s, aVal);
          const cB = encryptA(s, bVal);
          const dst = s.own(new seal.Ciphertext());
          evaluator.multiply(cA, cB, dst);
          evaluator.relinearizeInplace(dst, relinKeys);
          evaluator.rescaleToNextInplace(dst);
          const pt = s.own(new seal.Plaintext());
          decryptorA.decrypt(dst, pt);
          return encoder.decodeFloat64(pt)[0];
        });
        const isFiniteNum = Number.isFinite(dec);
        const eAbs = isFiniteNum ? refVal.minus(new Decimal(dec)).abs() : null;
        const eRel = eAbs ? eAbs.div(refVal.abs()) : null;
        const ok = eAbs !== null && eAbs.lte(tol);
        out.push({
          profile_id: profileId,
          case_name: caseName,
          ref_value: refVal.toFixed(),
          decrypted_raw: isFiniteNum ? dec : null,
          e_abs: eAbs ? eAbs.toExponential(6) : 'NaN/Inf',
          e_rel: eRel ? eRel.toExponential(6) : 'NaN/Inf',
          within_tolerance: ok,
          threw_error: false,
          error_message: '',
          observed_behavior: ok
            ? 'Decryption matches reference value within tolerance.'
            : 'No exception thrown; relinearization with mismatched key silently corrupted ciphertext so decrypted value diverges drastically from reference.',
        });
      } catch (e) {
        out.push({
          profile_id: profileId,
          case_name: caseName,
          ref_value: refVal.toFixed(),
          decrypted_raw: null,
          e_abs: 'N/A',
          e_rel: 'N/A',
          within_tolerance: false,
          threw_error: true,
          error_message: errorToString(e),
          observed_behavior: 'Library rejected evaluation with an exception.',
        });
      }
    };

    runCase('control_matching_rkA', rkA);
    runCase('u09_mismatched_rkB', rkB);
  });
}

function main(): void {
  const metadata = getMachineMetadata();
  const u07Rows: U07StepRow[] = [];
  const u09Rows: U09Row[] = [];

  for (const profileId of PROFILE_IDS) {
    runU07ForProfile(profileId, u07Rows);
    runU09ForProfile(profileId, u09Rows);
  }

  writeCsv(
    path.join(RESULTS_DIR, 'limits-u07.csv'),
    [
      'profile_id',
      'mode',
      'depth',
      'chain_index_before',
      'chain_index_after',
      'log2_scale_after',
      'ref_value',
      'decrypted_raw',
      'e_abs',
      'within_tolerance',
      'status',
      'error_message',
    ],
    u07Rows.map((r) => [
      r.profile_id,
      r.mode,
      r.depth,
      r.chain_index_before,
      r.chain_index_after ?? '',
      r.log2_scale_after ?? '',
      r.ref_value,
      r.decrypted_raw ?? '',
      r.e_abs,
      r.within_tolerance,
      r.status,
      r.error_message,
    ]),
  );

  writeCsv(
    path.join(RESULTS_DIR, 'limits-u09.csv'),
    [
      'profile_id',
      'case_name',
      'ref_value',
      'decrypted_raw',
      'e_abs',
      'e_rel',
      'within_tolerance',
      'threw_error',
      'error_message',
      'observed_behavior',
    ],
    u09Rows.map((r) => [
      r.profile_id,
      r.case_name,
      r.ref_value,
      r.decrypted_raw ?? '',
      r.e_abs,
      r.e_rel,
      r.within_tolerance,
      r.threw_error,
      r.error_message,
      r.observed_behavior,
    ]),
  );

  writeJson(path.join(RESULTS_DIR, 'limits-summary.json'), {
    metadata,
    u07_multiplicative_depth: u07Rows,
    u09_mismatched_relin_key: u09Rows,
  });

  console.log('U07 — Multiplicative Depth Limit:');
  for (const r of u07Rows) {
    console.log(
      `  [${r.profile_id}] (${r.mode}) depth=${r.depth} idx=${r.chain_index_before}->${r.chain_index_after ?? 'ERR'} log2(scale)=${r.log2_scale_after} ref=${r.ref_value} dec=${r.decrypted_raw ?? 'N/A'} e_abs=${r.e_abs} status=${r.status}${r.error_message ? ` (${r.error_message})` : ''}`,
    );
  }

  console.log('\nU09 — Mismatched Relinearization Key:');
  for (const r of u09Rows) {
    console.log(
      `  [${r.profile_id}] ${r.case_name}: ref=${r.ref_value} dec=${r.decrypted_raw ?? 'N/A'} e_abs=${r.e_abs} ok=${r.within_tolerance} threw=${r.threw_error}`,
    );
  }
}

main();
