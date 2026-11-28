import path from 'node:path';
import { CKKS_CONFIG, getProfile, PROFILE_IDS, type ProfileId } from './lib/config.js';
import { getMachineMetadata, RESULTS_DIR, writeCsv, writeJson } from './lib/io.js';
import {
  alignForAddSub,
  chainIndexOf,
  createProfileContext,
  hasValidScale,
  measureArtifactSize,
  Scope,
  seal,
  withScope,
  ZSTD,
  type ArtifactSize,
} from './lib/seal.js';
import { measureRuns, measureRunsWithSetup, type RunStats } from './lib/stats.js';

const WARMUP = Number(process.env.BENCH_WARMUP ?? 5);
const RUNS = Number(process.env.BENCH_RUNS ?? 30);

interface PerfSummaryRow {
  profile_id: ProfileId;
  category: 'keygen' | 'client_crypto' | 'server_eval';
  metric: string;
  stats: RunStats;
}

interface ArtifactRow {
  profile_id: ProfileId;
  artifact: string;
  chain_index: number | null;
  size: ArtifactSize;
}

function roundMs(v: number): number {
  return Number(v.toFixed(4));
}

function benchProfile(
  profileId: ProfileId,
  rawRows: unknown[][],
  summaryRows: PerfSummaryRow[],
  artifactRows: ArtifactRow[],
): void {
  const profile = getProfile(profileId);
  const ref = CKKS_CONFIG.reference_vector;
  const scaleBits = profile.scale_bits;
  const targetScale = 2 ** scaleBits;

  const record = (
    category: PerfSummaryRow['category'],
    metric: string,
    fn: () => void,
  ): RunStats => {
    const { samples, stats } = measureRuns(fn, { warmup: WARMUP, runs: RUNS });
    samples.forEach((ms, idx) => {
      rawRows.push([profileId, category, metric, idx + 1, roundMs(ms)]);
    });
    summaryRows.push({
      profile_id: profileId,
      category,
      metric,
      stats: {
        n: stats.n,
        min: roundMs(stats.min),
        median: roundMs(stats.median),
        p95: roundMs(stats.p95),
        max: roundMs(stats.max),
        mean: roundMs(stats.mean),
      },
    });
    return stats;
  };

  // 1. Keygen (separated from service operations)
  record('keygen', 'keygen_total', () => {
    withScope((scope) => {
      const { context } = createProfileContext(scope, profile);
      const keygen = scope.own(new seal.KeyGenerator(context));
      scope.own(keygen.secretKey());
      scope.own(keygen.createPublicKey());
      scope.own(keygen.createRelinKeys());
    });
  });

  // Shared context & keys for client crypto, server eval, and artifact size measurements
  withScope((scope) => {
    const { parms, context } = createProfileContext(scope, profile);
    const keygen = scope.own(new seal.KeyGenerator(context));
    const secretKey = scope.own(keygen.secretKey());
    const publicKey = scope.own(keygen.createPublicKey());
    const relinKeys = scope.own(keygen.createRelinKeys());

    const encoder = scope.own(new seal.CKKSEncoder(context));
    const encryptor = scope.own(new seal.Encryptor(context, publicKey));
    const decryptor = scope.own(new seal.Decryptor(context, secretKey));
    const evaluator = scope.own(new seal.Evaluator(context));

    const encryptVec = (s: typeof scope, values: number[]) => {
      const pt = s.own(new seal.Plaintext());
      const ct = s.own(new seal.Ciphertext());
      encoder.encode(Float64Array.from(values), targetScale, pt);
      encryptor.encrypt(pt, ct);
      return ct;
    };

    const ctBalanceFresh = encryptVec(scope, [ref.initial_balance]);
    const ctTopupAmount = encryptVec(scope, [50000]);
    const ctQuantity = encryptVec(scope, [ref.quantity]);
    const ctMetadata = encryptVec(scope, [...ref.expected_metadata_vector]);

    // 2. Client Cryptography (no network)
    record('client_crypto', 'encode_encrypt_scalar', () => {
      withScope((s) => {
        encryptVec(s, [ref.quantity]);
      });
    });

    record('client_crypto', 'encode_encrypt_metadata', () => {
      withScope((s) => {
        encryptVec(s, [...ref.expected_metadata_vector]);
      });
    });

    record('client_crypto', 'decrypt_decode_scalar', () => {
      withScope((s) => {
        const pt = s.own(new seal.Plaintext());
        decryptor.decrypt(ctBalanceFresh, pt);
        encoder.decodeFloat64(pt);
      });
    });

    record('client_crypto', 'decrypt_decode_metadata', () => {
      withScope((s) => {
        const pt = s.own(new seal.Plaintext());
        decryptor.decrypt(ctMetadata, pt);
        encoder.decodeFloat64(pt);
      });
    });

    // 3. Server Evaluation (standalone, no network / no DB)
    const ctBalanceFreshB64 = ctBalanceFresh.saveToBase64(ZSTD);
    const ctTopupB64 = ctTopupAmount.saveToBase64(ZSTD);
    const ctQuantityB64 = ctQuantity.saveToBase64(ZSTD);

    const loadCt = (s: typeof scope, b64: string) => {
      const ct = s.own(new seal.Ciphertext());
      ct.loadFromBase64(context, b64);
      return ct;
    };

    // Precompute intermediate ciphertexts once for granular step timing
    const ctPriceFixture = encryptVec(scope, [ref.unit_price]);
    const ctOneMinusDFixture = encryptVec(scope, [1 - ref.discount_rate]);
    const ctFixedCutFixture = encryptVec(scope, [ref.fixed_cut]);

    const ctC1Fixture = scope.own(new seal.Ciphertext());
    evaluator.multiply(ctPriceFixture, ctQuantity, ctC1Fixture);
    evaluator.relinearizeInplace(ctC1Fixture, relinKeys);
    evaluator.rescaleToNextInplace(ctC1Fixture);

    const ctOneMinusDAtC1 = scope.own(new seal.Ciphertext());
    ctOneMinusDAtC1.loadFromBase64(context, ctOneMinusDFixture.saveToBase64(ZSTD));
    evaluator.cipherModSwitchToInplace(ctOneMinusDAtC1, scope.own(ctC1Fixture.parmsId()));

    const ctC2Fixture = scope.own(new seal.Ciphertext());
    evaluator.multiply(ctC1Fixture, ctOneMinusDAtC1, ctC2Fixture);
    evaluator.relinearizeInplace(ctC2Fixture, relinKeys);
    evaluator.rescaleToNextInplace(ctC2Fixture);

    const ctBillFixture = scope.own(new seal.Ciphertext());
    {
      const ctKCopy = scope.own(new seal.Ciphertext());
      ctKCopy.loadFromBase64(context, ctFixedCutFixture.saveToBase64(ZSTD));
      const ctC2Copy = scope.own(new seal.Ciphertext());
      ctC2Copy.loadFromBase64(context, ctC2Fixture.saveToBase64(ZSTD));
      alignForAddSub(scope, context, evaluator, ctC2Copy, ctKCopy, scaleBits);
      evaluator.sub(ctC2Copy, ctKCopy, ctBillFixture);
    }

    const ctBalanceAfterTransact = scope.own(new seal.Ciphertext());
    {
      const balCopy = loadCt(scope, ctBalanceFreshB64);
      const billCopy = loadCt(scope, ctBillFixture.saveToBase64(ZSTD));
      alignForAddSub(scope, context, evaluator, balCopy, billCopy, scaleBits);
      evaluator.sub(balCopy, billCopy, ctBalanceAfterTransact);
    }

    const recordWithSetup = <T>(
      category: PerfSummaryRow['category'],
      metric: string,
      setup: () => T,
      fn: (state: T) => void,
      teardown: (state: T) => void,
    ): RunStats => {
      const { samples, stats } = measureRunsWithSetup(setup, fn, teardown, { warmup: WARMUP, runs: RUNS });
      samples.forEach((ms, idx) => {
        rawRows.push([profileId, category, metric, idx + 1, roundMs(ms)]);
      });
      summaryRows.push({
        profile_id: profileId,
        category,
        metric,
        stats: {
          n: stats.n,
          min: roundMs(stats.min),
          median: roundMs(stats.median),
          p95: roundMs(stats.p95),
          max: roundMs(stats.max),
          mean: roundMs(stats.mean),
        },
      });
      return stats;
    };

    // 3a. Topup (align + add, excluding Base64/zstd deserialization)
    recordWithSetup(
      'server_eval',
      'topup_add',
      () => {
        const s = new Scope();
        return { s, bal: loadCt(s, ctBalanceFreshB64), amt: loadCt(s, ctTopupB64), dst: s.own(new seal.Ciphertext()) };
      },
      ({ s, bal, amt, dst }) => {
        alignForAddSub(s, context, evaluator, bal, amt, scaleBits);
        evaluator.add(bal, amt, dst);
      },
      ({ s }) => s.dispose(),
    );

    // 3b. Transact sub-steps
    record('server_eval', 'transact_encrypt_catalog_3x', () => {
      withScope((s) => {
        encryptVec(s, [ref.unit_price]);
        encryptVec(s, [1 - ref.discount_rate]);
        encryptVec(s, [ref.fixed_cut]);
      });
    });

    record('server_eval', 'transact_mult1_relin_rescale', () => {
      withScope((s) => {
        const dst = s.own(new seal.Ciphertext());
        evaluator.multiply(ctPriceFixture, ctQuantity, dst);
        evaluator.relinearizeInplace(dst, relinKeys);
        evaluator.rescaleToNextInplace(dst);
      });
    });

    const ctOneMinusDB64 = ctOneMinusDFixture.saveToBase64(ZSTD);
    recordWithSetup(
      'server_eval',
      'transact_mult2_relin_rescale',
      () => {
        const s = new Scope();
        return { s, dCopy: loadCt(s, ctOneMinusDB64), dst: s.own(new seal.Ciphertext()) };
      },
      ({ s, dCopy, dst }) => {
        const c1Pid = s.own(ctC1Fixture.parmsId());
        evaluator.cipherModSwitchToInplace(dCopy, c1Pid);
        evaluator.multiply(ctC1Fixture, dCopy, dst);
        evaluator.relinearizeInplace(dst, relinKeys);
        evaluator.rescaleToNextInplace(dst);
      },
      ({ s }) => s.dispose(),
    );

    const ctC2B64 = ctC2Fixture.saveToBase64(ZSTD);
    const ctKB64 = ctFixedCutFixture.saveToBase64(ZSTD);
    const ctBillB64 = ctBillFixture.saveToBase64(ZSTD);

    recordWithSetup(
      'server_eval',
      'transact_sub_fixed_cut',
      () => {
        const s = new Scope();
        return { s, c2: loadCt(s, ctC2B64), cK: loadCt(s, ctKB64), dst: s.own(new seal.Ciphertext()) };
      },
      ({ s, c2, cK, dst }) => {
        alignForAddSub(s, context, evaluator, c2, cK, scaleBits);
        evaluator.sub(c2, cK, dst);
      },
      ({ s }) => s.dispose(),
    );

    recordWithSetup(
      'server_eval',
      'transact_sub_balance',
      () => {
        const s = new Scope();
        return { s, bal: loadCt(s, ctBalanceFreshB64), bill: loadCt(s, ctBillB64), dst: s.own(new seal.Ciphertext()) };
      },
      ({ s, bal, bill, dst }) => {
        alignForAddSub(s, context, evaluator, bal, bill, scaleBits);
        evaluator.sub(bal, bill, dst);
      },
      ({ s }) => s.dispose(),
    );

    // 3c. Full Transact Algorithm 1 (matches server/src/routes/transact.ts timing scope)
    recordWithSetup(
      'server_eval',
      'transact_total',
      () => {
        const s = new Scope();
        return { s, cBal: loadCt(s, ctBalanceFreshB64), cQ: loadCt(s, ctQuantityB64) };
      },
      ({ s, cBal, cQ }) => {
        const cP = encryptVec(s, [ref.unit_price]);
        const cOneMinusD = encryptVec(s, [1 - ref.discount_rate]);
        const cK = encryptVec(s, [ref.fixed_cut]);

        const c1 = s.own(new seal.Ciphertext());
        evaluator.multiply(cP, cQ, c1);
        evaluator.relinearizeInplace(c1, relinKeys);
        evaluator.rescaleToNextInplace(c1);

        evaluator.cipherModSwitchToInplace(cOneMinusD, s.own(c1.parmsId()));
        const c2 = s.own(new seal.Ciphertext());
        evaluator.multiply(c1, cOneMinusD, c2);
        evaluator.relinearizeInplace(c2, relinKeys);
        evaluator.rescaleToNextInplace(c2);

        if (!hasValidScale(c2.scale(), scaleBits)) {
          throw new Error('Scale drifted outside tolerance during transact_total.');
        }
        const cBill = s.own(new seal.Ciphertext());
        alignForAddSub(s, context, evaluator, c2, cK, scaleBits);
        evaluator.sub(c2, cK, cBill);

        const cBalNew = s.own(new seal.Ciphertext());
        alignForAddSub(s, context, evaluator, cBal, cBill, scaleBits);
        evaluator.sub(cBal, cBill, cBalNew);
      },
      ({ s }) => s.dispose(),
    );

    // 4. Artifact Sizes (binary zstd vs Base64 UTF-8)
    const addArtifact = (
      artifact: string,
      obj: { saveToArray(m: typeof ZSTD): Uint8Array; saveToBase64(m: typeof ZSTD): string },
      chainIndex: number | null,
    ) => {
      artifactRows.push({
        profile_id: profileId,
        artifact,
        chain_index: chainIndex,
        size: measureArtifactSize(obj),
      });
    };

    addArtifact('params', parms, null);
    addArtifact('secret_key', secretKey, null);
    addArtifact('public_key', publicKey, null);
    addArtifact('relin_keys', relinKeys, null);
    addArtifact('ciphertext_balance_initial', ctBalanceFresh, chainIndexOf(scope, context, ctBalanceFresh));
    addArtifact(
      'ciphertext_balance_after_transact',
      ctBalanceAfterTransact,
      chainIndexOf(scope, context, ctBalanceAfterTransact),
    );
    addArtifact('ciphertext_topup_amount', ctTopupAmount, chainIndexOf(scope, context, ctTopupAmount));
    addArtifact('ciphertext_transact_quantity', ctQuantity, chainIndexOf(scope, context, ctQuantity));
    addArtifact('ciphertext_transact_metadata', ctMetadata, chainIndexOf(scope, context, ctMetadata));
    addArtifact('ciphertext_transact_bill', ctBillFixture, chainIndexOf(scope, context, ctBillFixture));
  });
}

function main(): void {
  const metadata = getMachineMetadata();
  const rawRows: unknown[][] = [];
  const summaryRows: PerfSummaryRow[] = [];
  const artifactRows: ArtifactRow[] = [];

  for (const profileId of PROFILE_IDS) {
    console.log(`Benchmarking profile '${profileId}' (warmup=${WARMUP}, runs=${RUNS})...`);
    benchProfile(profileId, rawRows, summaryRows, artifactRows);
  }

  writeCsv(
    path.join(RESULTS_DIR, 'perf-raw.csv'),
    ['profile_id', 'category', 'metric', 'run_index', 'duration_ms'],
    rawRows,
  );

  writeCsv(
    path.join(RESULTS_DIR, 'artifact-sizes.csv'),
    ['profile_id', 'artifact', 'chain_index', 'binary_bytes', 'binary_kib', 'base64_bytes', 'base64_kib'],
    artifactRows.map((r) => [
      r.profile_id,
      r.artifact,
      r.chain_index ?? '',
      r.size.binaryBytes,
      r.size.binaryKiB,
      r.size.base64Bytes,
      r.size.base64KiB,
    ]),
  );

  writeJson(path.join(RESULTS_DIR, 'perf-summary.json'), {
    metadata,
    config: { warmup: WARMUP, runs: RUNS },
    performance: summaryRows,
    artifact_sizes: artifactRows,
  });

  console.log('\nPerformance Summary (ms):');
  for (const row of summaryRows) {
    console.log(
      `  [${row.profile_id}] ${row.metric}: median=${row.stats.median} ms, p95=${row.stats.p95} ms (min=${row.stats.min}, max=${row.stats.max})`,
    );
  }

  console.log('\nArtifact Sizes (binary zstd vs Base64):');
  for (const row of artifactRows) {
    const lvl = row.chain_index === null ? '-' : `level=${row.chain_index}`;
    console.log(
      `  [${row.profile_id}] ${row.artifact} (${lvl}): bin=${row.size.binaryKiB} KiB (${row.size.binaryBytes} B), b64=${row.size.base64KiB} KiB (${row.size.base64Bytes} B)`,
    );
  }
}

main();
