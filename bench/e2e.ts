import { Decimal } from 'decimal.js';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server/src/app.js';
import { CKKS_CONFIG, getDiscount, getProduct, getProfile, PROFILE_IDS, type ProfileId } from './lib/config.js';
import { getMachineMetadata, RESULTS_DIR, writeCsv, writeJson } from './lib/io.js';
import { createProfileContext, Scope, seal, withScope, ZSTD } from './lib/seal.js';
import { measureRunsAsync, type RunStats } from './lib/stats.js';

Decimal.set({ precision: 50 });

const WARMUP = Number(process.env.BENCH_WARMUP ?? 5);
const RUNS = Number(process.env.BENCH_RUNS ?? 30);

interface ScenarioResult {
  id: string;
  category: string;
  input: string;
  steps: string;
  expected: string;
  actual: string;
  passed: boolean;
}

interface E2ePerfSummary {
  profile_id: ProfileId;
  operation: 'topup_e2e' | 'transact_e2e';
  stats: RunStats;
}

function roundMs(v: number): number {
  return Number(v.toFixed(4));
}

function previewB64(b64: string, maxLen = 48): string {
  if (b64.length <= maxLen) return b64;
  return `${b64.slice(0, maxLen)}... (${b64.length} chars)`;
}

function truncatePayloadForReport(obj: unknown): unknown {
  if (typeof obj === 'string') {
    return obj.length > 80 ? previewB64(obj, 48) : obj;
  }
  if (Array.isArray(obj)) return obj.map(truncatePayloadForReport);
  if (obj && typeof obj === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      out[k] = truncatePayloadForReport(v);
    }
    return out;
  }
  return obj;
}

interface ClientHandle {
  profileId: ProfileId;
  scaleBits: number;
  tolerance: number;
  idTolerance: number;
  negativeThreshold: number;
  encryptVector(values: number[]): string;
  encrypt(value: number): string;
  decryptVector(b64: string, len: number): number[];
  decrypt(b64: string): number;
  activatePayload(userId: string, initialBalance?: number): Record<string, unknown>;
  exportKeysToDir(dir: string, userId: string): void;
  dispose(): void;
}

function createClient(profileId: ProfileId): ClientHandle {
  const profile = getProfile(profileId);
  const scope = new Scope();
  const { parms, context } = createProfileContext(scope, profile);
  const keygen = scope.own(new seal.KeyGenerator(context));
  const secretKey = scope.own(keygen.secretKey());
  const publicKey = scope.own(keygen.createPublicKey());
  const relinKeys = scope.own(keygen.createRelinKeys());
  return buildClientHandle(profileId, profile.scale_bits, scope, parms, context, secretKey, publicKey, relinKeys);
}

function importClientFromDir(dir: string): { userId: string; client: ClientHandle } {
  const meta = JSON.parse(readFileSync(path.join(dir, 'account.meta.json'), 'utf8')) as {
    user_id: string;
    profile_id: ProfileId;
    scale_bits: number;
  };
  const scope = new Scope();
  const parms = scope.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
  parms.loadFromArray(new Uint8Array(readFileSync(path.join(dir, 'params.bin'))));
  const context = scope.own(new seal.SEALContext(parms, true, seal.SecLevelType.tc128));
  const secretKey = scope.own(new seal.SecretKey());
  secretKey.loadFromArray(context, new Uint8Array(readFileSync(path.join(dir, 'secret.key'))));
  const publicKey = scope.own(new seal.PublicKey());
  publicKey.loadFromArray(context, new Uint8Array(readFileSync(path.join(dir, 'public.key'))));
  const relinKeys = scope.own(new seal.RelinKeys());
  relinKeys.loadFromArray(context, new Uint8Array(readFileSync(path.join(dir, 'relin.key'))));
  return {
    userId: meta.user_id,
    client: buildClientHandle(meta.profile_id, meta.scale_bits, scope, parms, context, secretKey, publicKey, relinKeys),
  };
}

function buildClientHandle(
  profileId: ProfileId,
  scaleBits: number,
  scope: Scope,
  parms: InstanceType<typeof seal.EncryptionParameters>,
  context: InstanceType<typeof seal.SEALContext>,
  secretKey: InstanceType<typeof seal.SecretKey>,
  publicKey: InstanceType<typeof seal.PublicKey>,
  relinKeys: InstanceType<typeof seal.RelinKeys>,
): ClientHandle {
  const profile = getProfile(profileId);
  const encoder = scope.own(new seal.CKKSEncoder(context));
  const encryptor = scope.own(new seal.Encryptor(context, publicKey));
  const decryptor = scope.own(new seal.Decryptor(context, secretKey));
  const targetScale = 2 ** scaleBits;

  const encryptVector = (values: number[]): string =>
    withScope((s) => {
      const pt = s.own(new seal.Plaintext());
      const ct = s.own(new seal.Ciphertext());
      encoder.encode(Float64Array.from(values), targetScale, pt);
      encryptor.encrypt(pt, ct);
      return ct.saveToBase64(ZSTD);
    });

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
    scaleBits,
    tolerance: profile.tolerances.money_abs_tolerance,
    idTolerance: profile.tolerances.id_round_tolerance,
    negativeThreshold: profile.tolerances.negative_balance_threshold,
    encryptVector,
    encrypt: (v: number) => encryptVector([v]),
    decryptVector,
    decrypt: (b64: string) => decryptVector(b64, 1)[0],
    activatePayload(userId: string, initialBalance = 0) {
      return {
        user_id: userId,
        profile_id: profileId,
        scale_bits: scaleBits,
        ckks_params_b64: parms.saveToBase64(ZSTD),
        public_key_b64: publicKey.saveToBase64(ZSTD),
        relin_key_b64: relinKeys.saveToBase64(ZSTD),
        initial_balance_ciphertext_b64: encryptVector([initialBalance]),
      };
    },
    exportKeysToDir(dir: string, userId: string) {
      writeFileSync(path.join(dir, 'params.bin'), parms.saveToArray(ZSTD));
      writeFileSync(path.join(dir, 'secret.key'), secretKey.saveToArray(ZSTD));
      writeFileSync(path.join(dir, 'public.key'), publicKey.saveToArray(ZSTD));
      writeFileSync(path.join(dir, 'relin.key'), relinKeys.saveToArray(ZSTD));
      writeFileSync(
        path.join(dir, 'account.meta.json'),
        JSON.stringify({ user_id: userId, profile_id: profileId, scale_bits: scaleBits }, null, 2),
      );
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

async function httpJson(
  baseUrl: string,
  method: 'GET' | 'POST',
  urlPath: string,
  body?: unknown,
  rawBody?: string,
): Promise<{ status: number; json: Record<string, unknown> }> {
  const init: RequestInit = { method, headers: {} };
  if (rawBody !== undefined) {
    init.headers = { 'Content-Type': 'application/json; charset=utf-8' };
    init.body = rawBody;
  } else if (body !== undefined) {
    init.headers = { 'Content-Type': 'application/json; charset=utf-8' };
    init.body = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${urlPath}`, init);
  const json = (await res.json()) as Record<string, unknown>;
  return { status: res.status, json };
}

async function runScenarios(tmpDir: string): Promise<{
  scenarios: ScenarioResult[];
  samples: Record<string, unknown>;
}> {
  const dbPath = path.join(tmpDir, 'scenarios.sqlite');
  const keyDir = path.join(tmpDir, 'alice-keys');
  const scenarios: ScenarioResult[] = [];
  const samples: Record<string, unknown> = {};

  let srv = await startServer(dbPath);
  const alice = createClient('standard');
  const bob = createClient('standard');

  try {
    // U01 — Activate & initial balance = 0
    const actPayload = alice.activatePayload('alice', 0);
    const actRes = await httpJson(srv.baseUrl, 'POST', '/api/activate', actPayload);
    const chkRes = await httpJson(srv.baseUrl, 'GET', '/api/check-balance?user_id=alice');
    const bal0 = alice.decrypt(String(chkRes.json.balance_ciphertext_b64));
    const u01Err = Math.abs(bal0);
    const u01Pass = actRes.status === 201 && chkRes.status === 200 && u01Err <= alice.tolerance;
    samples.activate = {
      request: truncatePayloadForReport(actPayload),
      response_status: actRes.status,
      response: truncatePayloadForReport(actRes.json),
    };
    samples.check_balance = {
      request: 'GET /api/check-balance?user_id=alice',
      response_status: chkRes.status,
      response: truncatePayloadForReport(chkRes.json),
    };
    scenarios.push({
      id: 'U01',
      category: 'Aktivasi dan saldo awal',
      input: 'user_id=alice, profile=standard, initial_balance=Enc(0)',
      steps: 'POST /api/activate -> GET /api/check-balance?user_id=alice -> decrypt di klien',
      expected: `HTTP 201 & 200; |decrypted - 0| <= ${alice.tolerance}`,
      actual: `HTTP ${actRes.status} & ${chkRes.status}; decrypted=${bal0.toExponential(6)} (e_abs=${u01Err.toExponential(4)})`,
      passed: u01Pass,
    });

    // U04 — Topup berulang (bulat & desimal)
    const top1Req = { user_id: 'alice', amount_ciphertext_b64: alice.encrypt(100000) };
    const top1Res = await httpJson(srv.baseUrl, 'POST', '/api/topup', top1Req);
    const top2Req = { user_id: 'alice', amount_ciphertext_b64: alice.encrypt(12500.75) };
    const top2Res = await httpJson(srv.baseUrl, 'POST', '/api/topup', top2Req);
    const balAfterTopup = alice.decrypt(String(top2Res.json.balance_ciphertext_b64));
    const refTopup = new Decimal('100000').plus('12500.75');
    const u04Err = refTopup.minus(balAfterTopup).abs();
    const u04Pass = top1Res.status === 200 && top2Res.status === 200 && u04Err.lte(alice.tolerance);
    samples.topup = {
      request: truncatePayloadForReport(top1Req),
      response_status: top1Res.status,
      response: truncatePayloadForReport(top1Res.json),
    };
    scenarios.push({
      id: 'U04',
      category: 'Topup berulang (bulat & desimal)',
      input: 'user_id=alice, topup1=100000, topup2=12500.75',
      steps: 'POST /api/topup (100000) -> POST /api/topup (12500.75) -> decrypt saldo',
      expected: `HTTP 200; ref=${refTopup.toFixed()}, e_abs <= ${alice.tolerance}`,
      actual: `HTTP ${top1Res.status} & ${top2Res.status}; decrypted=${balAfterTopup.toFixed(6)} (e_abs=${u04Err.toExponential(4)})`,
      passed: u04Pass,
    });

    // U05 — Transaksi (diskon kombinasi, persentase, potongan tetap) & GetTransact
    const txCases = [
      { product_id: 'PROD-001', qty: 2, discount_code: 'DISC-COMBO10' }, // 22000
      { product_id: 'PROD-003', qty: 1, discount_code: 'DISC-PCT15' },   // 21250
      { product_id: 'PROD-002', qty: 2, discount_code: 'DISC-FIX2000' }, // 15000
    ];
    let runningRef = refTopup;
    let maxBillErr = new Decimal(0);
    let lastBal = 0;
    let allTx201 = true;

    for (let i = 0; i < txCases.length; i++) {
      const tc = txCases[i];
      const prod = getProduct(tc.product_id);
      const disc = getDiscount(tc.discount_code);
      const req = {
        user_id: 'alice',
        product_id: tc.product_id,
        discount_code: tc.discount_code,
        quantity_ciphertext_b64: alice.encrypt(tc.qty),
        metadata_ciphertext_b64: alice.encryptVector([prod.numeric_id, tc.qty, disc.numeric_id]),
      };
      const res = await httpJson(srv.baseUrl, 'POST', '/api/transact', req);
      if (i === 0) {
        samples.transact = {
          request: truncatePayloadForReport(req),
          response_status: res.status,
          response: truncatePayloadForReport(res.json),
        };
      }
      if (res.status !== 201) allTx201 = false;
      const expectedBill = new Decimal(prod.unit_price)
        .times(tc.qty)
        .times(new Decimal(1).minus(disc.rate))
        .minus(disc.fixed_cut);
      runningRef = runningRef.minus(expectedBill);
      const decBill = alice.decrypt(String(res.json.bill_ciphertext_b64));
      lastBal = alice.decrypt(String(res.json.balance_ciphertext_b64));
      const bErr = expectedBill.minus(decBill).abs();
      if (bErr.gt(maxBillErr)) maxBillErr = bErr;
    }

    const histRes = await httpJson(srv.baseUrl, 'GET', '/api/get-transact?user_id=alice');
    samples.get_transact = {
      request: 'GET /api/get-transact?user_id=alice',
      response_status: histRes.status,
      response: truncatePayloadForReport(histRes.json),
    };
    const txs = (histRes.json.transactions as Array<Record<string, unknown>>) ?? [];
    let metaOk = txs.length === txCases.length;
    txs.forEach((tx, idx) => {
      const meta = alice.decryptVector(String(tx.metadata_ciphertext_b64), 3);
      const expProd = getProduct(txCases[idx].product_id).numeric_id;
      const expDisc = getDiscount(txCases[idx].discount_code).numeric_id;
      if (
        Math.round(meta[0]) !== expProd ||
        Math.abs(meta[0] - expProd) > alice.idTolerance ||
        Math.round(meta[2]) !== expDisc ||
        Math.abs(meta[2] - expDisc) > alice.idTolerance
      ) {
        metaOk = false;
      }
    });
    const u05BalErr = runningRef.minus(lastBal).abs();
    const u05Pass =
      allTx201 &&
      histRes.status === 200 &&
      metaOk &&
      maxBillErr.lte(alice.tolerance) &&
      u05BalErr.lte(alice.tolerance);
    scenarios.push({
      id: 'U05',
      category: 'Transaksi dan riwayat',
      input: '3 transaksi: DISC-COMBO10 (22000), DISC-PCT15 (21250), DISC-FIX2000 (15000)',
      steps: '3x POST /api/transact -> GET /api/get-transact -> decrypt tagihan, saldo, metadata',
      expected: `HTTP 201 & 200; 3 riwayat pulih; ref_bal=${runningRef.toFixed()}, e_abs <= ${alice.tolerance}`,
      actual: `tx_count=${txs.length}, meta_ok=${metaOk}, max_bill_e_abs=${maxBillErr.toExponential(4)}, final_bal=${lastBal.toFixed(6)} (e_abs=${u05BalErr.toExponential(4)})`,
      passed: u05Pass,
    });

    // U02 — Persistensi kunci dan sesi (export keys, restart server, import keys, decrypt)
    const fsDir = path.join(keyDir);
    writeFileSync(path.join(tmpDir, '.marker'), 'ok');
    const { mkdirSync } = await import('node:fs');
    mkdirSync(fsDir, { recursive: true });
    alice.exportKeysToDir(fsDir, 'alice');
    await srv.close();

    srv = await startServer(dbPath);
    const { client: aliceReloaded } = importClientFromDir(fsDir);
    try {
      const balAfterRestart = await httpJson(srv.baseUrl, 'GET', '/api/check-balance?user_id=alice');
      const histAfterRestart = await httpJson(srv.baseUrl, 'GET', '/api/get-transact?user_id=alice');
      const decRestartBal = aliceReloaded.decrypt(String(balAfterRestart.json.balance_ciphertext_b64));
      const restartTxs = (histAfterRestart.json.transactions as Array<Record<string, unknown>>) ?? [];
      const u02Err = runningRef.minus(decRestartBal).abs();
      const u02Pass =
        balAfterRestart.status === 200 &&
        histAfterRestart.status === 200 &&
        restartTxs.length === 3 &&
        u02Err.lte(aliceReloaded.tolerance);
      scenarios.push({
        id: 'U02',
        category: 'Persistensi kunci dan sesi',
        input: 'Ekspor params.bin, secret.key, public.key, relin.key; restart server SQLite',
        steps: 'Export kunci -> close server -> start server baru di DB sama -> impor kunci -> CheckBalance & GetTransact',
        expected: `Saldo (${runningRef.toFixed()}) & 3 riwayat tetap bisa didekripsi tanpa keygen baru`,
        actual: `HTTP ${balAfterRestart.status}/${histAfterRestart.status}; decrypted=${decRestartBal.toFixed(6)} (e_abs=${u02Err.toExponential(4)}), tx_count=${restartTxs.length}`,
        passed: u02Pass,
      });
    } finally {
      aliceReloaded.dispose();
    }

    // U03 — Isolasi antarpengguna (alice vs bob)
    const bobAct = await httpJson(srv.baseUrl, 'POST', '/api/activate', bob.activatePayload('bob', 0));
    const bobTop = await httpJson(srv.baseUrl, 'POST', '/api/topup', {
      user_id: 'bob',
      amount_ciphertext_b64: bob.encrypt(50000),
    });
    const aliceBalRes = await httpJson(srv.baseUrl, 'GET', '/api/check-balance?user_id=alice');
    const bobBalDec = bob.decrypt(String(bobTop.json.balance_ciphertext_b64));
    const bobDecryptsAlice = bob.decrypt(String(aliceBalRes.json.balance_ciphertext_b64));
    const wrongKeyErr = runningRef.minus(bobDecryptsAlice).abs();
    const u03Pass =
      bobAct.status === 201 &&
      bobTop.status === 200 &&
      Math.abs(bobBalDec - 50000) <= bob.tolerance &&
      wrongKeyErr.gt(bob.tolerance);
    scenarios.push({
      id: 'U03',
      category: 'Isolasi antarpengguna',
      input: '2 akun berbeda (alice & bob) dengan pasangan kunci masing-masing',
      steps: 'Activate & Topup bob=50000 -> coba dekripsi ciphertext saldo alice memakai sk_bob',
      expected: `Saldo bob ~50000; dekripsi ciphertext alice dengan sk_bob tidak memulihkan ${runningRef.toFixed()}`,
      actual: `bob_bal=${bobBalDec.toFixed(4)}; bob_decrypt(alice_ct)=${bobDecryptsAlice.toExponential(4)} (e_abs=${wrongKeyErr.toExponential(4)})`,
      passed: u03Pass,
    });

    // U06 — Saldo tidak mencukupi (negatif)
    const bigProd = getProduct('PROD-004'); // 65000
    const u06Req = {
      user_id: 'bob',
      product_id: 'PROD-004',
      discount_code: 'NONE',
      quantity_ciphertext_b64: bob.encrypt(2), // bill = 130000 > 50000 -> -80000
      metadata_ciphertext_b64: bob.encryptVector([bigProd.numeric_id, 2, 0]),
    };
    const u06Res = await httpJson(srv.baseUrl, 'POST', '/api/transact', u06Req);
    const bobNegBal = bob.decrypt(String(u06Res.json.balance_ciphertext_b64));
    const u06Err = new Decimal(-80000).minus(bobNegBal).abs();
    const negDetected = bobNegBal < bob.negativeThreshold;
    const u06Pass = u06Res.status === 201 && negDetected && u06Err.lte(bob.tolerance);
    scenarios.push({
      id: 'U06',
      category: 'Saldo tidak mencukupi',
      input: 'user_id=bob (saldo 50000), beli PROD-004 x2 (tagihan 130000)',
      steps: 'POST /api/transact -> decrypt saldo -> cek ambang saldo negatif di klien',
      expected: `HTTP 201; saldo ~ -80000; terdeteksi negatif (< ${bob.negativeThreshold})`,
      actual: `HTTP ${u06Res.status}; decrypted=${bobNegBal.toFixed(6)} (e_abs=${u06Err.toExponential(4)}), negative_detected=${negDetected}`,
      passed: u06Pass,
    });

    // U08 — Muatan & ciphertext tidak valid + malleability contrast
    const beforeBalB64 = String((await httpJson(srv.baseUrl, 'GET', '/api/check-balance?user_id=alice')).json.balance_ciphertext_b64);
    const badJsonRes = await httpJson(srv.baseUrl, 'POST', '/api/topup', undefined, '{invalid-json');
    const badB64Res = await httpJson(srv.baseUrl, 'POST', '/api/topup', {
      user_id: 'alice',
      amount_ciphertext_b64: '!!!not-valid-base64!!!',
    });
    const badSealRes = await httpJson(srv.baseUrl, 'POST', '/api/topup', {
      user_id: 'alice',
      amount_ciphertext_b64: Buffer.from('not-a-seal-ciphertext-payload').toString('base64'),
    });
    const afterInvalidBalB64 = String((await httpJson(srv.baseUrl, 'GET', '/api/check-balance?user_id=alice')).json.balance_ciphertext_b64);
    const unchanged = beforeBalB64 === afterInvalidBalB64;

    // Validly loadable substituted ciphertext (proving CKKS lacks built-in integrity/authentication)
    const substitutedCt = alice.encrypt(777);
    const malleableRes = await httpJson(srv.baseUrl, 'POST', '/api/topup', {
      user_id: 'alice',
      amount_ciphertext_b64: substitutedCt,
    });
    const balAfterMalleable = alice.decrypt(String(malleableRes.json.balance_ciphertext_b64));
    const expectedAfterMalleable = runningRef.plus(777);
    const malleableAccepted =
      malleableRes.status === 200 && expectedAfterMalleable.minus(balAfterMalleable).abs().lte(alice.tolerance);

    const u08Pass =
      badJsonRes.status === 400 &&
      badB64Res.status === 400 &&
      badSealRes.status === 400 &&
      unchanged &&
      malleableAccepted;
    scenarios.push({
      id: 'U08',
      category: 'Muatan dan ciphertext tidak valid',
      input: 'JSON rusak, Base64 invalid, biner non-SEAL; lalu ciphertext valid tersubstitusi Enc(777)',
      steps: 'Kirim 3 payload invalid -> verifikasi DB tak berubah -> kirim ciphertext valid pengganti',
      expected: '3 payload invalid -> HTTP 400 & saldo tidak berubah; ciphertext valid pengganti diterima (200) karena CKKS tanpa autentikasi',
      actual: `status=[${badJsonRes.status},${badB64Res.status},${badSealRes.status}], db_unchanged=${unchanged}; substituted_ct status=${malleableRes.status} (bal=${balAfterMalleable.toFixed(4)})`,
      passed: u08Pass,
    });

    // U10 — Akun belum aktif
    const u10Chk = await httpJson(srv.baseUrl, 'GET', '/api/check-balance?user_id=ghost_user');
    const u10Top = await httpJson(srv.baseUrl, 'POST', '/api/topup', {
      user_id: 'ghost_user',
      amount_ciphertext_b64: alice.encrypt(1000),
    });
    const u10Tx = await httpJson(srv.baseUrl, 'POST', '/api/transact', {
      user_id: 'ghost_user',
      product_id: 'PROD-001',
      discount_code: 'NONE',
      quantity_ciphertext_b64: alice.encrypt(1),
      metadata_ciphertext_b64: alice.encryptVector([1, 1, 0]),
    });
    const u10Pass = u10Chk.status === 404 && u10Top.status === 404 && u10Tx.status === 404;
    scenarios.push({
      id: 'U10',
      category: 'Akun belum aktif',
      input: 'user_id=ghost_user (belum pernah Activate)',
      steps: 'Panggil CheckBalance, Topup, dan Transact untuk ghost_user',
      expected: 'Ketiga layanan mengembalikan HTTP 404 ACCOUNT_NOT_FOUND',
      actual: `status CheckBalance=${u10Chk.status}, Topup=${u10Top.status}, Transact=${u10Tx.status}`,
      passed: u10Pass,
    });
  } finally {
    alice.dispose();
    bob.dispose();
    await srv.close();
  }

  return { scenarios, samples };
}

async function runE2ePerf(
  tmpDir: string,
  rawRows: unknown[][],
  summaries: E2ePerfSummary[],
): Promise<void> {
  const ref = CKKS_CONFIG.reference_vector;
  const prod = getProduct(ref.product_id);
  const disc = getDiscount(ref.discount_code);

  for (const profileId of PROFILE_IDS) {
    const dbPath = path.join(tmpDir, `e2e-perf-${profileId}.sqlite`);
    const srv = await startServer(dbPath);
    const client = createClient(profileId);
    const userId = `bench_${profileId}`;

    try {
      const act = await httpJson(srv.baseUrl, 'POST', '/api/activate', client.activatePayload(userId, 100000));
      if (act.status !== 201) throw new Error(`Failed to activate ${userId}: ${act.status}`);

      // Topup E2E (client encrypt -> HTTP -> server eval + SQLite -> HTTP -> client decrypt)
      const topup = await measureRunsAsync(
        async () => {
          const amountB64 = client.encrypt(1000);
          const res = await httpJson(srv.baseUrl, 'POST', '/api/topup', {
            user_id: userId,
            amount_ciphertext_b64: amountB64,
          });
          if (res.status !== 200) throw new Error(`Topup failed: ${res.status}`);
          client.decrypt(String(res.json.balance_ciphertext_b64));
        },
        { warmup: WARMUP, runs: RUNS },
      );

      topup.samples.forEach((ms, idx) => {
        rawRows.push([profileId, 'topup_e2e', idx + 1, roundMs(ms)]);
      });
      summaries.push({
        profile_id: profileId,
        operation: 'topup_e2e',
        stats: {
          n: topup.stats.n,
          min: roundMs(topup.stats.min),
          median: roundMs(topup.stats.median),
          p95: roundMs(topup.stats.p95),
          max: roundMs(topup.stats.max),
          mean: roundMs(topup.stats.mean),
        },
      });

      // Transact E2E (client encrypt qty+metadata -> HTTP -> server eval + SQLite -> HTTP -> client decrypt bill+balance)
      const transact = await measureRunsAsync(
        async () => {
          const qtyB64 = client.encrypt(ref.quantity);
          const metaB64 = client.encryptVector([prod.numeric_id, ref.quantity, disc.numeric_id]);
          const res = await httpJson(srv.baseUrl, 'POST', '/api/transact', {
            user_id: userId,
            product_id: ref.product_id,
            discount_code: ref.discount_code,
            quantity_ciphertext_b64: qtyB64,
            metadata_ciphertext_b64: metaB64,
          });
          if (res.status !== 201) throw new Error(`Transact failed: ${res.status}`);
          client.decrypt(String(res.json.bill_ciphertext_b64));
          client.decrypt(String(res.json.balance_ciphertext_b64));
        },
        { warmup: WARMUP, runs: RUNS },
      );

      transact.samples.forEach((ms, idx) => {
        rawRows.push([profileId, 'transact_e2e', idx + 1, roundMs(ms)]);
      });
      summaries.push({
        profile_id: profileId,
        operation: 'transact_e2e',
        stats: {
          n: transact.stats.n,
          min: roundMs(transact.stats.min),
          median: roundMs(transact.stats.median),
          p95: roundMs(transact.stats.p95),
          max: roundMs(transact.stats.max),
          mean: roundMs(transact.stats.mean),
        },
      });
    } finally {
      client.dispose();
      await srv.close();
    }
  }
}

async function main(): Promise<void> {
  const metadata = getMachineMetadata();
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'ckks-e2e-'));

  try {
    console.log('Running API scenarios U01-U06, U08, U10 against live HTTP + SQLite server...');
    const { scenarios, samples } = await runScenarios(tmpDir);

    console.log(`Running E2E latency benchmarks (warmup=${WARMUP}, runs=${RUNS}) for both profiles...`);
    const rawRows: unknown[][] = [];
    const e2eSummaries: E2ePerfSummary[] = [];
    await runE2ePerf(tmpDir, rawRows, e2eSummaries);

    writeCsv(
      path.join(RESULTS_DIR, 'e2e-scenarios.csv'),
      ['id', 'category', 'input', 'steps', 'expected', 'actual', 'passed'],
      scenarios.map((s) => [s.id, s.category, s.input, s.steps, s.expected, s.actual, s.passed]),
    );

    writeJson(path.join(RESULTS_DIR, 'e2e-scenarios.json'), {
      metadata,
      note: 'U07 and U09 are standalone cryptographic limit tests recorded in limits-summary.json.',
      scenarios,
    });

    writeJson(path.join(RESULTS_DIR, 'sample-json-payloads.json'), {
      metadata,
      note: 'Base64 ciphertext strings are truncated for readability in report tables; actual byte lengths are shown in parentheses.',
      samples,
    });

    writeCsv(
      path.join(RESULTS_DIR, 'e2e-perf-raw.csv'),
      ['profile_id', 'operation', 'run_index', 'duration_ms'],
      rawRows,
    );

    writeJson(path.join(RESULTS_DIR, 'e2e-perf-summary.json'), {
      metadata,
      config: { warmup: WARMUP, runs: RUNS },
      e2e_performance: e2eSummaries,
    });

    console.log('\nAPI Scenarios:');
    for (const s of scenarios) {
      console.log(`  [${s.passed ? 'PASS' : 'FAIL'}] ${s.id} (${s.category}): ${s.actual}`);
    }

    console.log('\nE2E Latency Summary (ms):');
    for (const row of e2eSummaries) {
      console.log(
        `  [${row.profile_id}] ${row.operation}: median=${row.stats.median} ms, p95=${row.stats.p95} ms (min=${row.stats.min}, max=${row.stats.max})`,
      );
    }

    if (scenarios.some((s) => !s.passed)) {
      process.exitCode = 1;
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

await main();
