import { Decimal } from 'decimal.js';
import { mkdtempSync, rmSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server/src/app.js';
import { getDiscount, getProduct, getProfile, PROFILE_IDS, type ProfileId } from './lib/config.js';
import { getMachineMetadata, RESULTS_DIR, writeCsv, writeJson } from './lib/io.js';
import {
  chainIndexOf,
  createProfileContext,
  hasValidScale,
  measureArtifactSize,
  Scope,
  seal,
  withScope,
  ZSTD,
  type Ciphertext,
} from './lib/seal.js';
import { measureRunsAsync, measureRunsWithSetup, type RunStats } from './lib/stats.js';

Decimal.set({ precision: 50 });

const WARMUP = Number(process.env.BENCH_WARMUP ?? 5);
const RUNS = Number(process.env.BENCH_RUNS ?? 30);

interface BatchItemSpec {
  product_id: string;
  discount_code: string;
  quantity: string;
}

interface BatchSpec {
  batch_size: number;
  items: BatchItemSpec[];
}

const BATCH_SPECS: BatchSpec[] = [
  {
    batch_size: 2,
    items: [
      { product_id: 'PROD-001', discount_code: 'DISC-COMBO10', quantity: '2' },
      { product_id: 'PROD-003', discount_code: 'DISC-PCT15', quantity: '3' },
    ],
  },
  {
    batch_size: 8,
    items: [
      { product_id: 'PROD-001', discount_code: 'NONE', quantity: '4' },
      { product_id: 'PROD-002', discount_code: 'DISC-PCT15', quantity: '2' },
      { product_id: 'PROD-003', discount_code: 'DISC-FIX2000', quantity: '1.5' },
      { product_id: 'PROD-004', discount_code: 'DISC-COMBO10', quantity: '2' },
      { product_id: 'PROD-005', discount_code: 'DISC-VIP20', quantity: '2.5' },
      { product_id: 'PROD-002', discount_code: 'NONE', quantity: '3.25' },
      { product_id: 'PROD-003', discount_code: 'DISC-COMBO10', quantity: '1' },
      { product_id: 'PROD-005', discount_code: 'DISC-FIX2000', quantity: '0.5' },
    ],
  },
];

interface CorrectnessRow {
  profile_id: ProfileId;
  batch_size: number;
  slot_index: number;
  slot_kind: 'item' | 'zero_padding';
  product_id: string;
  discount_code: string;
  quantity: string;
  ref_bill: string;
  decrypted_raw: number;
  e_abs: string;
  e_rel: string;
  within_tolerance: boolean;
}

interface CapacityCheck {
  profile_id: ProfileId;
  slot_capacity: number;
  empty_batch_status: number;
  empty_batch_code: string;
  overflow_batch_status: number;
  overflow_batch_code: string;
  passed: boolean;
}

interface PerfComparisonRow {
  profile_id: ProfileId;
  batch_size: number;
  layer: 'server_eval' | 'e2e_http';
  simd: RunStats;
  sequential: RunStats;
  speedup_median: number;
  speedup_p95: number;
}

interface SizeComparisonRow {
  profile_id: ProfileId;
  batch_size: number;
  simd_req_bin_bytes: number;
  simd_res_bin_bytes: number;
  simd_total_bin_bytes: number;
  simd_total_b64_bytes: number;
  simd_http_json_bytes: number;
  seq_req_bin_bytes: number;
  seq_res_bin_bytes: number;
  seq_total_bin_bytes: number;
  seq_total_b64_bytes: number;
  seq_http_json_bytes: number;
  bin_ratio_seq_over_simd: number;
  bin_savings_pct: number;
  b64_ratio_seq_over_simd: number;
  b64_savings_pct: number;
}

function roundNum(v: number, digits = 4): number {
  return Number(v.toFixed(digits));
}

function roundStats(s: RunStats): RunStats {
  return {
    n: s.n,
    min: roundNum(s.min),
    median: roundNum(s.median),
    p95: roundNum(s.p95),
    max: roundNum(s.max),
    mean: roundNum(s.mean),
  };
}

function previewB64(b64: string, maxLen = 48): string {
  return b64.length <= maxLen ? b64 : `${b64.slice(0, maxLen)}... (${b64.length} chars)`;
}

function calcRefBill(item: BatchItemSpec): Decimal {
  const prod = getProduct(item.product_id);
  const disc = getDiscount(item.discount_code);
  return new Decimal(prod.unit_price)
    .times(new Decimal(item.quantity))
    .times(new Decimal(1).minus(disc.rate))
    .minus(disc.fixed_cut);
}

interface SimdClient {
  profileId: ProfileId;
  slotCount: number;
  scaleBits: number;
  tolerance: number;
  encryptVector(values: number[]): string;
  encryptVectorWithSize(values: number[]): { b64: string; binaryBytes: number; base64Bytes: number };
  decryptVector(b64: string, len: number): number[];
  activatePayload(userId: string, initialBalance?: number): Record<string, unknown>;
  dispose(): void;
}

function createSimdClient(profileId: ProfileId): SimdClient {
  const profile = getProfile(profileId);
  const scope = new Scope();
  const { parms, context } = createProfileContext(scope, profile);
  const keygen = scope.own(new seal.KeyGenerator(context));
  const secretKey = scope.own(keygen.secretKey());
  const publicKey = scope.own(keygen.createPublicKey());
  const relinKeys = scope.own(keygen.createRelinKeys());
  const encoder = scope.own(new seal.CKKSEncoder(context));
  const encryptor = scope.own(new seal.Encryptor(context, publicKey));
  const decryptor = scope.own(new seal.Decryptor(context, secretKey));
  const targetScale = 2 ** profile.scale_bits;

  const encryptVectorWithSize = (values: number[]) =>
    withScope((s) => {
      const pt = s.own(new seal.Plaintext());
      const ct = s.own(new seal.Ciphertext());
      encoder.encode(Float64Array.from(values), targetScale, pt);
      encryptor.encrypt(pt, ct);
      const sz = measureArtifactSize(ct);
      return { b64: ct.saveToBase64(ZSTD), binaryBytes: sz.binaryBytes, base64Bytes: sz.base64Bytes };
    });

  const encryptVector = (values: number[]) => encryptVectorWithSize(values).b64;

  const decryptVector = (b64: string, len: number): number[] =>
    withScope((s) => {
      const ct = s.own(new seal.Ciphertext());
      const pt = s.own(new seal.Plaintext());
      ct.loadFromBase64(context, b64);
      decryptor.decrypt(ct, pt);
      return Array.from(encoder.decodeFloat64(pt).slice(0, len));
    });

  return {
    profileId,
    slotCount: encoder.slotCount(),
    scaleBits: profile.scale_bits,
    tolerance: profile.tolerances.money_abs_tolerance,
    encryptVector,
    encryptVectorWithSize,
    decryptVector,
    activatePayload(userId: string, initialBalance = 0) {
      return {
        user_id: userId,
        profile_id: profileId,
        scale_bits: profile.scale_bits,
        ckks_params_b64: parms.saveToBase64(ZSTD),
        public_key_b64: publicKey.saveToBase64(ZSTD),
        relin_key_b64: relinKeys.saveToBase64(ZSTD),
        initial_balance_ciphertext_b64: encryptVector([initialBalance]),
      };
    },
    dispose: () => scope.dispose(),
  };
}

async function startServer(dbPath: string): Promise<{ baseUrl: string; close: () => Promise<void> }> {
  const app = createApp({ dbPath });
  await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const addr = app.server.address() as AddressInfo;
  return { baseUrl: `http://127.0.0.1:${addr.port}`, close: app.close };
}

async function httpPost(
  baseUrl: string,
  urlPath: string,
  body: unknown,
): Promise<{ status: number; json: Record<string, unknown>; reqBytes: number; resBytes: number }> {
  const reqStr = JSON.stringify(body);
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
    body: reqStr,
  });
  const resText = await res.text();
  return {
    status: res.status,
    json: JSON.parse(resText) as Record<string, unknown>,
    reqBytes: Buffer.byteLength(reqStr, 'utf8'),
    resBytes: Buffer.byteLength(resText, 'utf8'),
  };
}

/** Standalone pure server-eval benchmark (no HTTP, no SQLite, no Base64 reload). */
function benchStandaloneEval(
  profileId: ProfileId,
  batch: BatchSpec,
  rawPerfRows: unknown[][],
  perfSummaries: PerfComparisonRow[],
): void {
  const profile = getProfile(profileId);
  const scaleBits = profile.scale_bits;
  const targetScale = 2 ** scaleBits;

  withScope((scope) => {
    const { context } = createProfileContext(scope, profile);
    const keygen = scope.own(new seal.KeyGenerator(context));
    scope.own(keygen.secretKey());
    const publicKey = scope.own(keygen.createPublicKey());
    const relinKeys = scope.own(keygen.createRelinKeys());
    const encoder = scope.own(new seal.CKKSEncoder(context));
    const encryptor = scope.own(new seal.Encryptor(context, publicKey));
    const evaluator = scope.own(new seal.Evaluator(context));
    const slotCapacity = encoder.slotCount();

    const encryptArr = (s: Scope, values: Float64Array): Ciphertext => {
      const pt = s.own(new seal.Plaintext());
      const ct = s.own(new seal.Ciphertext());
      encoder.encode(values, targetScale, pt);
      encryptor.encrypt(pt, ct);
      return ct;
    };

    const loadCt = (s: Scope, b64: string): Ciphertext => {
      const ct = s.own(new seal.Ciphertext());
      ct.loadFromBase64(context, b64);
      return ct;
    };

    const evalOneBill = (
      s: Scope,
      qCt: Ciphertext,
      vecP: Float64Array,
      vecOneMinusD: Float64Array,
      vecK: Float64Array,
    ): void => {
      const cP = encryptArr(s, vecP);
      const cOneMinusD = encryptArr(s, vecOneMinusD);
      const cK = encryptArr(s, vecK);

      const qIdx = chainIndexOf(s, context, qCt);
      const pIdx = chainIndexOf(s, context, cP);
      if (pIdx > qIdx) {
        evaluator.cipherModSwitchToInplace(cP, s.own(qCt.parmsId()));
      }

      const c1 = s.own(new seal.Ciphertext());
      evaluator.multiply(cP, qCt, c1);
      evaluator.relinearizeInplace(c1, relinKeys);
      evaluator.rescaleToNextInplace(c1);

      evaluator.cipherModSwitchToInplace(cOneMinusD, s.own(c1.parmsId()));
      const c2 = s.own(new seal.Ciphertext());
      evaluator.multiply(c1, cOneMinusD, c2);
      evaluator.relinearizeInplace(c2, relinKeys);
      evaluator.rescaleToNextInplace(c2);

      evaluator.cipherModSwitchToInplace(cK, s.own(c2.parmsId()));
      if (!hasValidScale(c2.scale(), scaleBits)) {
        throw new Error('Scale drifted outside 1-bit tolerance in SIMD eval.');
      }
      c2.setScale(targetScale);
      cK.setScale(targetScale);
      const cBill = s.own(new seal.Ciphertext());
      evaluator.sub(c2, cK, cBill);
    };

    // Prepare packed vectors for SIMD
    const vecQPacked = new Float64Array(slotCapacity);
    const vecPPacked = new Float64Array(slotCapacity);
    const vecDPacked = new Float64Array(slotCapacity);
    const vecKPacked = new Float64Array(slotCapacity);
    const seqInputs = batch.items.map((item, idx) => {
      const prod = getProduct(item.product_id);
      const disc = getDiscount(item.discount_code);
      const qty = Number(item.quantity);
      vecQPacked[idx] = qty;
      vecPPacked[idx] = prod.unit_price;
      vecDPacked[idx] = 1 - disc.rate;
      vecKPacked[idx] = disc.fixed_cut;
      const qCt = encryptArr(scope, Float64Array.from([qty]));
      return {
        qB64: qCt.saveToBase64(ZSTD),
        pArr: Float64Array.from([prod.unit_price]),
        dArr: Float64Array.from([1 - disc.rate]),
        kArr: Float64Array.from([disc.fixed_cut]),
      };
    });

    const packedQB64 = encryptArr(scope, vecQPacked).saveToBase64(ZSTD);

    const simdRes = measureRunsWithSetup(
      () => {
        const s = new Scope();
        return { s, qCt: loadCt(s, packedQB64) };
      },
      ({ s, qCt }) => {
        evalOneBill(s, qCt, vecPPacked, vecDPacked, vecKPacked);
      },
      ({ s }) => s.dispose(),
      { warmup: WARMUP, runs: RUNS },
    );

    const seqRes = measureRunsWithSetup(
      () => {
        const s = new Scope();
        return { s, qCts: seqInputs.map((inp) => loadCt(s, inp.qB64)) };
      },
      ({ s, qCts }) => {
        for (let i = 0; i < seqInputs.length; i++) {
          evalOneBill(s, qCts[i], seqInputs[i].pArr, seqInputs[i].dArr, seqInputs[i].kArr);
        }
      },
      ({ s }) => s.dispose(),
      { warmup: WARMUP, runs: RUNS },
    );

    simdRes.samples.forEach((ms, i) => {
      rawPerfRows.push([profileId, batch.batch_size, 'server_eval', 'simd', i + 1, roundNum(ms)]);
    });
    seqRes.samples.forEach((ms, i) => {
      rawPerfRows.push([profileId, batch.batch_size, 'server_eval', 'sequential', i + 1, roundNum(ms)]);
    });

    perfSummaries.push({
      profile_id: profileId,
      batch_size: batch.batch_size,
      layer: 'server_eval',
      simd: roundStats(simdRes.stats),
      sequential: roundStats(seqRes.stats),
      speedup_median: roundNum(seqRes.stats.median / simdRes.stats.median, 2),
      speedup_p95: roundNum(seqRes.stats.p95 / simdRes.stats.p95, 2),
    });
  });
}

async function runProfile(
  profileId: ProfileId,
  tmpDir: string,
  correctnessRows: CorrectnessRow[],
  capacityChecks: CapacityCheck[],
  rawPerfRows: unknown[][],
  perfSummaries: PerfComparisonRow[],
  sizeRows: SizeComparisonRow[],
  samplePayloads: Record<string, unknown>,
): Promise<void> {
  const dbPath = path.join(tmpDir, `simd-${profileId}.sqlite`);
  const srv = await startServer(dbPath);
  const client = createSimdClient(profileId);
  const simdUser = `simd_${profileId}`;
  const seqUser = `seq_${profileId}`;

  try {
    const act1 = await httpPost(srv.baseUrl, '/api/activate', client.activatePayload(simdUser, 10_000_000));
    const act2 = await httpPost(srv.baseUrl, '/api/activate', client.activatePayload(seqUser, 10_000_000));
    if (act1.status !== 201 || act2.status !== 201) {
      throw new Error(`Activation failed for profile ${profileId}`);
    }

    // Capacity boundary checks (0 items and slot_capacity + 1 items)
    const emptyRes = await httpPost(srv.baseUrl, '/api/simd/transact-batch', {
      user_id: simdUser,
      items: [],
      quantities_ciphertext_b64: client.encryptVector([0]),
    });
    const overflowItems = Array.from({ length: client.slotCount + 1 }, () => ({
      product_id: 'PROD-001',
      discount_code: 'NONE',
    }));
    const overflowRes = await httpPost(srv.baseUrl, '/api/simd/transact-batch', {
      user_id: simdUser,
      items: overflowItems,
      quantities_ciphertext_b64: client.encryptVector([1]),
    });
    const emptyCode = String((emptyRes.json.error as Record<string, unknown> | undefined)?.code ?? '');
    const overflowCode = String((overflowRes.json.error as Record<string, unknown> | undefined)?.code ?? '');
    capacityChecks.push({
      profile_id: profileId,
      slot_capacity: client.slotCount,
      empty_batch_status: emptyRes.status,
      empty_batch_code: emptyCode,
      overflow_batch_status: overflowRes.status,
      overflow_batch_code: overflowCode,
      passed:
        emptyRes.status === 400 &&
        emptyCode === 'BATCH_CAPACITY_EXCEEDED' &&
        overflowRes.status === 400 &&
        overflowCode === 'BATCH_CAPACITY_EXCEEDED',
    });

    for (const batch of BATCH_SPECS) {
      console.log(`  [${profileId}] batch=${batch.batch_size}: correctness, sizes, standalone eval, E2E HTTP...`);
      const qtys = batch.items.map((it) => Number(it.quantity));
      const reqItems = batch.items.map((it) => ({
        product_id: it.product_id,
        discount_code: it.discount_code,
      }));

      // 1. Correctness + zero-padding + size measurement (1 packed SIMD vs m sequential)
      const packedQty = client.encryptVectorWithSize(qtys);
      const simdReqBody = {
        user_id: simdUser,
        items: reqItems,
        quantities_ciphertext_b64: packedQty.b64,
      };
      const simdRes = await httpPost(srv.baseUrl, '/api/simd/transact-batch', simdReqBody);
      if (simdRes.status !== 200) {
        throw new Error(`SIMD batch failed (${profileId}, m=${batch.batch_size}): HTTP ${simdRes.status}`);
      }
      const billsB64 = String(simdRes.json.bills_ciphertext_b64);
      const simdResBinBytes = Buffer.from(billsB64, 'base64').byteLength;
      const simdResB64Bytes = Buffer.byteLength(billsB64, 'utf8');

      if (profileId === 'standard' && batch.batch_size === 8) {
        samplePayloads.simd_batch_8_standard = {
          request: {
            user_id: simdUser,
            items: reqItems,
            quantities_ciphertext_b64: previewB64(packedQty.b64),
          },
          response_status: simdRes.status,
          response: {
            ...simdRes.json,
            bills_ciphertext_b64: previewB64(billsB64),
          },
        };
      }

      const decoded = client.decryptVector(billsB64, batch.batch_size + 4);
      const tol = new Decimal(client.tolerance);
      for (let i = 0; i < batch.batch_size; i++) {
        const item = batch.items[i];
        const ref = calcRefBill(item);
        const eAbs = ref.minus(new Decimal(decoded[i])).abs();
        const eRel = ref.isZero() ? null : eAbs.div(ref.abs());
        correctnessRows.push({
          profile_id: profileId,
          batch_size: batch.batch_size,
          slot_index: i,
          slot_kind: 'item',
          product_id: item.product_id,
          discount_code: item.discount_code,
          quantity: item.quantity,
          ref_bill: ref.toFixed(),
          decrypted_raw: decoded[i],
          e_abs: eAbs.toExponential(6),
          e_rel: eRel ? eRel.toExponential(6) : 'undefined',
          within_tolerance: eAbs.lte(tol),
        });
      }
      for (let j = batch.batch_size; j < batch.batch_size + 4; j++) {
        const eAbs = new Decimal(decoded[j]).abs();
        correctnessRows.push({
          profile_id: profileId,
          batch_size: batch.batch_size,
          slot_index: j,
          slot_kind: 'zero_padding',
          product_id: '',
          discount_code: '',
          quantity: '0',
          ref_bill: '0',
          decrypted_raw: decoded[j],
          e_abs: eAbs.toExponential(6),
          e_rel: 'undefined',
          within_tolerance: eAbs.lte(tol),
        });
      }

      // Measure sequential data size (m separate POST /api/transact calls)
      let seqReqBinBytes = 0;
      let seqResBinBytes = 0;
      let seqTotalB64Bytes = 0;
      let seqHttpJsonBytes = 0;
      for (const item of batch.items) {
        const prod = getProduct(item.product_id);
        const disc = getDiscount(item.discount_code);
        const qtyVal = Number(item.quantity);
        const qEnc = client.encryptVectorWithSize([qtyVal]);
        const metaEnc = client.encryptVectorWithSize([prod.numeric_id, qtyVal, disc.numeric_id]);
        const r = await httpPost(srv.baseUrl, '/api/transact', {
          user_id: seqUser,
          product_id: item.product_id,
          discount_code: item.discount_code,
          quantity_ciphertext_b64: qEnc.b64,
          metadata_ciphertext_b64: metaEnc.b64,
        });
        if (r.status !== 201) throw new Error(`Sequential transact failed: HTTP ${r.status}`);
        const billB64 = String(r.json.bill_ciphertext_b64);
        seqReqBinBytes += qEnc.binaryBytes;
        seqResBinBytes += Buffer.from(billB64, 'base64').byteLength;
        seqTotalB64Bytes += qEnc.base64Bytes + Buffer.byteLength(billB64, 'utf8');
        seqHttpJsonBytes += r.reqBytes + r.resBytes;
      }

      const simdTotalBin = packedQty.binaryBytes + simdResBinBytes;
      const simdTotalB64 = packedQty.base64Bytes + simdResB64Bytes;
      const seqTotalBin = seqReqBinBytes + seqResBinBytes;
      sizeRows.push({
        profile_id: profileId,
        batch_size: batch.batch_size,
        simd_req_bin_bytes: packedQty.binaryBytes,
        simd_res_bin_bytes: simdResBinBytes,
        simd_total_bin_bytes: simdTotalBin,
        simd_total_b64_bytes: simdTotalB64,
        simd_http_json_bytes: simdRes.reqBytes + simdRes.resBytes,
        seq_req_bin_bytes: seqReqBinBytes,
        seq_res_bin_bytes: seqResBinBytes,
        seq_total_bin_bytes: seqTotalBin,
        seq_total_b64_bytes: seqTotalB64Bytes,
        seq_http_json_bytes: seqHttpJsonBytes,
        bin_ratio_seq_over_simd: roundNum(seqTotalBin / simdTotalBin, 2),
        bin_savings_pct: roundNum((1 - simdTotalBin / seqTotalBin) * 100, 2),
        b64_ratio_seq_over_simd: roundNum(seqTotalB64Bytes / simdTotalB64, 2),
        b64_savings_pct: roundNum((1 - simdTotalB64 / seqTotalB64Bytes) * 100, 2),
      });

      // 2. Standalone Server Eval Benchmark (SIMD vs Sequential)
      benchStandaloneEval(profileId, batch, rawPerfRows, perfSummaries);

      // 3. E2E HTTP Benchmark (1 SIMD batch request vs m sequential POST /api/transact requests)
      const simdE2e = await measureRunsAsync(
        async () => {
          const qB64 = client.encryptVector(qtys);
          const r = await httpPost(srv.baseUrl, '/api/simd/transact-batch', {
            user_id: simdUser,
            items: reqItems,
            quantities_ciphertext_b64: qB64,
          });
          if (r.status !== 200) throw new Error(`SIMD E2E failed: HTTP ${r.status}`);
          client.decryptVector(String(r.json.bills_ciphertext_b64), batch.batch_size);
        },
        { warmup: WARMUP, runs: RUNS },
      );

      const seqItemMeta = batch.items.map((item) => {
        const prod = getProduct(item.product_id);
        const disc = getDiscount(item.discount_code);
        const qtyVal = Number(item.quantity);
        return {
          product_id: item.product_id,
          discount_code: item.discount_code,
          qtyVal,
          metaVec: [prod.numeric_id, qtyVal, disc.numeric_id],
        };
      });

      const seqE2e = await measureRunsAsync(
        async () => {
          for (const it of seqItemMeta) {
            const qB64 = client.encryptVector([it.qtyVal]);
            const mB64 = client.encryptVector(it.metaVec);
            const r = await httpPost(srv.baseUrl, '/api/transact', {
              user_id: seqUser,
              product_id: it.product_id,
              discount_code: it.discount_code,
              quantity_ciphertext_b64: qB64,
              metadata_ciphertext_b64: mB64,
            });
            if (r.status !== 201) throw new Error(`Sequential E2E failed: HTTP ${r.status}`);
            client.decryptVector(String(r.json.bill_ciphertext_b64), 1);
            client.decryptVector(String(r.json.balance_ciphertext_b64), 1);
          }
        },
        { warmup: WARMUP, runs: RUNS },
      );

      simdE2e.samples.forEach((ms, i) => {
        rawPerfRows.push([profileId, batch.batch_size, 'e2e_http', 'simd', i + 1, roundNum(ms)]);
      });
      seqE2e.samples.forEach((ms, i) => {
        rawPerfRows.push([profileId, batch.batch_size, 'e2e_http', 'sequential', i + 1, roundNum(ms)]);
      });

      perfSummaries.push({
        profile_id: profileId,
        batch_size: batch.batch_size,
        layer: 'e2e_http',
        simd: roundStats(simdE2e.stats),
        sequential: roundStats(seqE2e.stats),
        speedup_median: roundNum(seqE2e.stats.median / simdE2e.stats.median, 2),
        speedup_p95: roundNum(seqE2e.stats.p95 / simdE2e.stats.p95, 2),
      });
    }
  } finally {
    client.dispose();
    await srv.close();
  }
}

async function main(): Promise<void> {
  const metadata = getMachineMetadata();
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'ckks-simd-bench-'));
  const correctnessRows: CorrectnessRow[] = [];
  const capacityChecks: CapacityCheck[] = [];
  const rawPerfRows: unknown[][] = [];
  const perfSummaries: PerfComparisonRow[] = [];
  const sizeRows: SizeComparisonRow[] = [];
  const samplePayloads: Record<string, unknown> = {};

  try {
    console.log(`Running SIMD batching verification & benchmarks (warmup=${WARMUP}, runs=${RUNS})...`);
    for (const profileId of PROFILE_IDS) {
      await runProfile(
        profileId,
        tmpDir,
        correctnessRows,
        capacityChecks,
        rawPerfRows,
        perfSummaries,
        sizeRows,
        samplePayloads,
      );
    }

    writeCsv(
      path.join(RESULTS_DIR, 'simd-correctness.csv'),
      [
        'profile_id',
        'batch_size',
        'slot_index',
        'slot_kind',
        'product_id',
        'discount_code',
        'quantity',
        'ref_bill',
        'decrypted_raw',
        'e_abs',
        'e_rel',
        'within_tolerance',
      ],
      correctnessRows.map((r) => [
        r.profile_id,
        r.batch_size,
        r.slot_index,
        r.slot_kind,
        r.product_id,
        r.discount_code,
        r.quantity,
        r.ref_bill,
        r.decrypted_raw,
        r.e_abs,
        r.e_rel,
        r.within_tolerance,
      ]),
    );

    writeCsv(
      path.join(RESULTS_DIR, 'simd-perf-raw.csv'),
      ['profile_id', 'batch_size', 'layer', 'mode', 'run_index', 'duration_ms'],
      rawPerfRows,
    );

    writeCsv(
      path.join(RESULTS_DIR, 'simd-size-comparison.csv'),
      [
        'profile_id',
        'batch_size',
        'simd_req_bin_bytes',
        'simd_res_bin_bytes',
        'simd_total_bin_bytes',
        'simd_total_b64_bytes',
        'simd_http_json_bytes',
        'seq_req_bin_bytes',
        'seq_res_bin_bytes',
        'seq_total_bin_bytes',
        'seq_total_b64_bytes',
        'seq_http_json_bytes',
        'bin_ratio_seq_over_simd',
        'bin_savings_pct',
        'b64_ratio_seq_over_simd',
        'b64_savings_pct',
      ],
      sizeRows.map((r) => [
        r.profile_id,
        r.batch_size,
        r.simd_req_bin_bytes,
        r.simd_res_bin_bytes,
        r.simd_total_bin_bytes,
        r.simd_total_b64_bytes,
        r.simd_http_json_bytes,
        r.seq_req_bin_bytes,
        r.seq_res_bin_bytes,
        r.seq_total_bin_bytes,
        r.seq_total_b64_bytes,
        r.seq_http_json_bytes,
        r.bin_ratio_seq_over_simd,
        r.bin_savings_pct,
        r.b64_ratio_seq_over_simd,
        r.b64_savings_pct,
      ]),
    );

    const allSlotsOk = correctnessRows.every((r) => r.within_tolerance);
    const allCapOk = capacityChecks.every((c) => c.passed);

    writeJson(path.join(RESULTS_DIR, 'simd-summary.json'), {
      metadata,
      config: { warmup: WARMUP, runs: RUNS, batch_sizes: BATCH_SPECS.map((b) => b.batch_size) },
      note: 'SIMD packs all m quantities into 1 ciphertext (slots 0..m-1, remaining slots zero-padded). Sequential E2E calls POST /api/transact m times (which also persists metadata & updates balance in SQLite), while standalone server_eval compares pure bill evaluation directly.',
      all_slots_within_tolerance: allSlotsOk,
      all_capacity_checks_passed: allCapOk,
      capacity_checks: capacityChecks,
      performance_comparison: perfSummaries,
      size_comparison: sizeRows,
      correctness: correctnessRows,
      samples: samplePayloads,
    });

    console.log(`\nCorrectness: all_slots_ok=${allSlotsOk}, all_capacity_checks_ok=${allCapOk}`);
    console.log('\nPerformance Comparison (SIMD vs Sequential, ms):');
    for (const p of perfSummaries) {
      console.log(
        `  [${p.profile_id}] m=${p.batch_size} (${p.layer}): simd_med=${p.simd.median} ms (p95=${p.simd.p95}) vs seq_med=${p.sequential.median} ms (p95=${p.sequential.p95}) => speedup=${p.speedup_median}x`,
      );
    }
    console.log('\nCiphertext Size Comparison (quantity + bill, binary zstd vs Base64):');
    for (const s of sizeRows) {
      console.log(
        `  [${s.profile_id}] m=${s.batch_size}: simd_bin=${s.simd_total_bin_bytes} B vs seq_bin=${s.seq_total_bin_bytes} B (${s.bin_ratio_seq_over_simd}x smaller, -${s.bin_savings_pct}%) | simd_b64=${s.simd_total_b64_bytes} B vs seq_b64=${s.seq_total_b64_bytes} B (-${s.b64_savings_pct}%)`,
      );
    }

    if (!allSlotsOk || !allCapOk) {
      process.exitCode = 1;
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

await main();
