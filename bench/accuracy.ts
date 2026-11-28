import { Decimal } from 'decimal.js';
import path from 'node:path';
import { getDiscount, getProduct, getProfile, PROFILE_IDS, type ProfileId } from './lib/config.js';
import { getMachineMetadata, RESULTS_DIR, writeCsv, writeJson } from './lib/io.js';
import {
  alignForAddSub,
  chainIndexOf,
  createProfileContext,
  hasValidScale,
  seal,
  withScope,
  type Ciphertext,
} from './lib/seal.js';

Decimal.set({ precision: 50 });

type ChainOp =
  | { kind: 'activate' }
  | { kind: 'topup'; amount: string }
  | { kind: 'transact'; product_id: string; quantity: string; discount_code: string };

interface ChainSpec {
  chain_id: string;
  name: string;
  ops: ChainOp[];
}

const CHAINS: ChainSpec[] = [
  {
    chain_id: 'S1',
    name: 'Acuan dan transaksi tanpa diskon',
    ops: [
      { kind: 'activate' },
      { kind: 'topup', amount: '100000' },
      { kind: 'transact', product_id: 'PROD-001', quantity: '2', discount_code: 'DISC-COMBO10' },
      { kind: 'transact', product_id: 'PROD-002', quantity: '3', discount_code: 'NONE' },
      { kind: 'transact', product_id: 'PROD-003', quantity: '1', discount_code: 'NONE' },
    ],
  },
  {
    chain_id: 'S2',
    name: 'Topup desimal dan diskon persentase',
    ops: [
      { kind: 'activate' },
      { kind: 'topup', amount: '50000.75' },
      { kind: 'topup', amount: '12500.25' },
      { kind: 'transact', product_id: 'PROD-003', quantity: '1', discount_code: 'DISC-PCT15' },
      { kind: 'topup', amount: '3333.33' },
      { kind: 'transact', product_id: 'PROD-005', quantity: '1', discount_code: 'DISC-PCT15' },
    ],
  },
  {
    chain_id: 'S3',
    name: 'Rangkaian panjang 10 operasi campuran',
    ops: [
      { kind: 'activate' },
      { kind: 'topup', amount: '250000' },
      { kind: 'transact', product_id: 'PROD-004', quantity: '1', discount_code: 'DISC-VIP20' },
      { kind: 'transact', product_id: 'PROD-001', quantity: '4', discount_code: 'DISC-FIX2000' },
      { kind: 'transact', product_id: 'PROD-002', quantity: '2', discount_code: 'NONE' },
      { kind: 'topup', amount: '75000.5' },
      { kind: 'transact', product_id: 'PROD-005', quantity: '2', discount_code: 'DISC-COMBO10' },
      { kind: 'transact', product_id: 'PROD-003', quantity: '3', discount_code: 'DISC-PCT15' },
      { kind: 'transact', product_id: 'PROD-001', quantity: '1', discount_code: 'DISC-FIX2000' },
      { kind: 'topup', amount: '10000' },
    ],
  },
  {
    chain_id: 'S4',
    name: 'Kuantitas pecahan dan kombinasi diskon',
    ops: [
      { kind: 'activate' },
      { kind: 'topup', amount: '120000' },
      { kind: 'transact', product_id: 'PROD-001', quantity: '1.5', discount_code: 'NONE' },
      { kind: 'transact', product_id: 'PROD-004', quantity: '0.5', discount_code: 'DISC-COMBO10' },
      { kind: 'transact', product_id: 'PROD-005', quantity: '1.25', discount_code: 'DISC-VIP20' },
      { kind: 'transact', product_id: 'PROD-002', quantity: '2.5', discount_code: 'DISC-FIX2000' },
    ],
  },
  {
    chain_id: 'S5',
    name: 'Saldo nol, saldo negatif, dan pemulihan topup',
    ops: [
      { kind: 'activate' },
      { kind: 'topup', amount: '22000' },
      { kind: 'transact', product_id: 'PROD-001', quantity: '2', discount_code: 'DISC-COMBO10' },
      { kind: 'transact', product_id: 'PROD-003', quantity: '2', discount_code: 'NONE' },
      { kind: 'transact', product_id: 'PROD-002', quantity: '1', discount_code: 'DISC-FIX2000' },
      { kind: 'topup', amount: '100000' },
    ],
  },
];

interface StepRecord {
  profile_id: ProfileId;
  chain_id: string;
  step_index: number;
  operation: string;
  detail: string;
  balance_chain_index: number;
  ref_balance: string;
  decrypted_balance_raw: number;
  balance_e_abs: string;
  balance_e_rel: string;
  balance_within_tol: boolean;
  negative_detected: boolean;
  ref_bill: string;
  decrypted_bill_raw: number | null;
  bill_e_abs: string;
  bill_e_rel: string;
  bill_within_tol: boolean | null;
  metadata_recovered: boolean | null;
}

interface ChainSummary {
  profile_id: ProfileId;
  chain_id: string;
  name: string;
  op_count: number;
  money_abs_tolerance: number;
  max_balance_e_abs: string;
  max_balance_e_rel: string;
  max_bill_e_abs: string;
  all_within_tolerance: boolean;
  metadata_all_recovered: boolean;
}

function calcError(ref: Decimal, decrypted: number): { eAbs: Decimal; eRel: Decimal | null } {
  const eAbs = ref.minus(new Decimal(decrypted)).abs();
  const eRel = ref.isZero() ? null : eAbs.div(ref.abs());
  return { eAbs, eRel };
}

function runProfile(
  profileId: ProfileId,
  allSteps: StepRecord[],
  chainSummaries: ChainSummary[],
): void {
  const profile = getProfile(profileId);
  const scaleBits = profile.scale_bits;
  const targetScale = 2 ** scaleBits;
  const moneyTol = new Decimal(profile.tolerances.money_abs_tolerance);
  const idTol = profile.tolerances.id_round_tolerance;
  const negThreshold = profile.tolerances.negative_balance_threshold;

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

    const encryptVec = (s: typeof scope, values: number[]): Ciphertext => {
      const pt = s.own(new seal.Plaintext());
      const ct = s.own(new seal.Ciphertext());
      encoder.encode(Float64Array.from(values), targetScale, pt);
      encryptor.encrypt(pt, ct);
      return ct;
    };

    const decryptVec = (ct: Ciphertext, len: number): number[] =>
      withScope((s) => {
        const pt = s.own(new seal.Plaintext());
        decryptor.decrypt(ct, pt);
        return Array.from(encoder.decodeFloat64(pt).slice(0, len));
      });

    for (const chain of CHAINS) {
      let maxBalAbs = new Decimal(0);
      let maxBalRel = new Decimal(0);
      let hasBalRel = false;
      let maxBillAbs = new Decimal(0);
      let allWithinTol = true;
      let metaAllOk = true;

      withScope((chainScope) => {
        let refBalance = new Decimal(0);
        let cBalance: Ciphertext | null = null;

        chain.ops.forEach((op, idx) => {
          const stepIndex = idx + 1;

          if (op.kind === 'activate') {
            refBalance = new Decimal(0);
            cBalance = encryptVec(chainScope, [0]);
            const rawBal = decryptVec(cBalance, 1)[0];
            const { eAbs, eRel } = calcError(refBalance, rawBal);
            const ok = eAbs.lte(moneyTol);
            if (eAbs.gt(maxBalAbs)) maxBalAbs = eAbs;
            if (!ok) allWithinTol = false;

            allSteps.push({
              profile_id: profileId,
              chain_id: chain.chain_id,
              step_index: stepIndex,
              operation: 'Activate',
              detail: 'initial_balance=0',
              balance_chain_index: chainIndexOf(chainScope, context, cBalance),
              ref_balance: refBalance.toFixed(),
              decrypted_balance_raw: rawBal,
              balance_e_abs: eAbs.toExponential(6),
              balance_e_rel: eRel ? eRel.toExponential(6) : 'undefined',
              balance_within_tol: ok,
              negative_detected: rawBal < negThreshold,
              ref_bill: '',
              decrypted_bill_raw: null,
              bill_e_abs: '',
              bill_e_rel: '',
              bill_within_tol: null,
              metadata_recovered: null,
            });
            return;
          }

          if (!cBalance) throw new Error('Chain must start with activate.');

          if (op.kind === 'topup') {
            const amtDec = new Decimal(op.amount);
            refBalance = refBalance.plus(amtDec);

            const nextBal = chainScope.own(new seal.Ciphertext());
            withScope((s) => {
              const cAmt = encryptVec(s, [amtDec.toNumber()]);
              alignForAddSub(s, context, evaluator, cBalance!, cAmt, scaleBits);
              evaluator.add(cBalance!, cAmt, nextBal);
            });
            cBalance = nextBal;

            const rawBal = decryptVec(cBalance, 1)[0];
            const { eAbs, eRel } = calcError(refBalance, rawBal);
            const ok = eAbs.lte(moneyTol);
            if (eAbs.gt(maxBalAbs)) maxBalAbs = eAbs;
            if (eRel) {
              hasBalRel = true;
              if (eRel.gt(maxBalRel)) maxBalRel = eRel;
            }
            if (!ok) allWithinTol = false;

            allSteps.push({
              profile_id: profileId,
              chain_id: chain.chain_id,
              step_index: stepIndex,
              operation: 'Topup',
              detail: `amount=${op.amount}`,
              balance_chain_index: chainIndexOf(chainScope, context, cBalance),
              ref_balance: refBalance.toFixed(),
              decrypted_balance_raw: rawBal,
              balance_e_abs: eAbs.toExponential(6),
              balance_e_rel: eRel ? eRel.toExponential(6) : 'undefined',
              balance_within_tol: ok,
              negative_detected: rawBal < negThreshold,
              ref_bill: '',
              decrypted_bill_raw: null,
              bill_e_abs: '',
              bill_e_rel: '',
              bill_within_tol: null,
              metadata_recovered: null,
            });
            return;
          }

          // Transact
          const product = getProduct(op.product_id);
          const discount = getDiscount(op.discount_code);
          const qDec = new Decimal(op.quantity);
          const pDec = new Decimal(product.unit_price);
          const oneMinusD = new Decimal(1).minus(discount.rate);
          const kDec = new Decimal(discount.fixed_cut);

          const refBill = pDec.times(qDec).times(oneMinusD).minus(kDec);
          refBalance = refBalance.minus(refBill);

          let rawBill = 0;
          let metaOk = false;
          const nextBal = chainScope.own(new seal.Ciphertext());

          withScope((s) => {
            const cQ = encryptVec(s, [qDec.toNumber()]);
            const cMeta = encryptVec(s, [product.numeric_id, qDec.toNumber(), discount.numeric_id]);
            const cP = encryptVec(s, [product.unit_price]);
            const cOneMinusD = encryptVec(s, [oneMinusD.toNumber()]);
            const cK = encryptVec(s, [discount.fixed_cut]);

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
              throw new Error('Scale drifted outside 1-bit tolerance in accuracy transact.');
            }
            const cBill = s.own(new seal.Ciphertext());
            alignForAddSub(s, context, evaluator, c2, cK, scaleBits);
            evaluator.sub(c2, cK, cBill);

            rawBill = decryptVec(cBill, 1)[0];

            alignForAddSub(s, context, evaluator, cBalance!, cBill, scaleBits);
            evaluator.sub(cBalance!, cBill, nextBal);

            const decodedMeta = decryptVec(cMeta, 3);
            const recProd = Math.round(decodedMeta[0]);
            const recDisc = Math.round(decodedMeta[2]);
            metaOk =
              recProd === product.numeric_id &&
              Math.abs(decodedMeta[0] - recProd) <= idTol &&
              recDisc === discount.numeric_id &&
              Math.abs(decodedMeta[2] - recDisc) <= idTol &&
              Math.abs(decodedMeta[1] - qDec.toNumber()) <= idTol;
          });

          cBalance = nextBal;
          const rawBal = decryptVec(cBalance, 1)[0];
          const balErr = calcError(refBalance, rawBal);
          const billErr = calcError(refBill, rawBill);
          const balOk = balErr.eAbs.lte(moneyTol);
          const billOk = billErr.eAbs.lte(moneyTol);

          if (balErr.eAbs.gt(maxBalAbs)) maxBalAbs = balErr.eAbs;
          if (balErr.eRel) {
            hasBalRel = true;
            if (balErr.eRel.gt(maxBalRel)) maxBalRel = balErr.eRel;
          }
          if (billErr.eAbs.gt(maxBillAbs)) maxBillAbs = billErr.eAbs;
          if (!balOk || !billOk) allWithinTol = false;
          if (!metaOk) metaAllOk = false;

          allSteps.push({
            profile_id: profileId,
            chain_id: chain.chain_id,
            step_index: stepIndex,
            operation: 'Transact',
            detail: `${op.product_id} x${op.quantity} (${op.discount_code})`,
            balance_chain_index: chainIndexOf(chainScope, context, cBalance),
            ref_balance: refBalance.toFixed(),
            decrypted_balance_raw: rawBal,
            balance_e_abs: balErr.eAbs.toExponential(6),
            balance_e_rel: balErr.eRel ? balErr.eRel.toExponential(6) : 'undefined',
            balance_within_tol: balOk,
            negative_detected: rawBal < negThreshold,
            ref_bill: refBill.toFixed(),
            decrypted_bill_raw: rawBill,
            bill_e_abs: billErr.eAbs.toExponential(6),
            bill_e_rel: billErr.eRel ? billErr.eRel.toExponential(6) : 'undefined',
            bill_within_tol: billOk,
            metadata_recovered: metaOk,
          });
        });
      });

      chainSummaries.push({
        profile_id: profileId,
        chain_id: chain.chain_id,
        name: chain.name,
        op_count: chain.ops.length,
        money_abs_tolerance: profile.tolerances.money_abs_tolerance,
        max_balance_e_abs: maxBalAbs.toExponential(6),
        max_balance_e_rel: hasBalRel ? maxBalRel.toExponential(6) : 'undefined',
        max_bill_e_abs: maxBillAbs.toExponential(6),
        all_within_tolerance: allWithinTol,
        metadata_all_recovered: metaAllOk,
      });
    }
  });
}

function main(): void {
  const metadata = getMachineMetadata();
  const allSteps: StepRecord[] = [];
  const chainSummaries: ChainSummary[] = [];

  for (const profileId of PROFILE_IDS) {
    runProfile(profileId, allSteps, chainSummaries);
  }

  writeCsv(
    path.join(RESULTS_DIR, 'accuracy-raw.csv'),
    [
      'profile_id',
      'chain_id',
      'step_index',
      'operation',
      'detail',
      'balance_chain_index',
      'ref_balance',
      'decrypted_balance_raw',
      'balance_e_abs',
      'balance_e_rel',
      'balance_within_tol',
      'negative_detected',
      'ref_bill',
      'decrypted_bill_raw',
      'bill_e_abs',
      'bill_e_rel',
      'bill_within_tol',
      'metadata_recovered',
    ],
    allSteps.map((s) => [
      s.profile_id,
      s.chain_id,
      s.step_index,
      s.operation,
      s.detail,
      s.balance_chain_index,
      s.ref_balance,
      s.decrypted_balance_raw,
      s.balance_e_abs,
      s.balance_e_rel,
      s.balance_within_tol,
      s.negative_detected,
      s.ref_bill,
      s.decrypted_bill_raw ?? '',
      s.bill_e_abs,
      s.bill_e_rel,
      s.bill_within_tol ?? '',
      s.metadata_recovered ?? '',
    ]),
  );

  writeJson(path.join(RESULTS_DIR, 'accuracy-summary.json'), {
    metadata,
    reference_precision: 'decimal.js (precision=50)',
    chains: chainSummaries,
    steps: allSteps,
  });

  console.log('Accuracy Summary (5 chains x 2 profiles):');
  for (const c of chainSummaries) {
    console.log(
      `  [${c.profile_id}] ${c.chain_id} (${c.op_count} ops): max_bal_e_abs=${c.max_balance_e_abs}, max_bal_e_rel=${c.max_balance_e_rel}, max_bill_e_abs=${c.max_bill_e_abs}, pass=${c.all_within_tolerance}, meta_ok=${c.metadata_all_recovered}`,
    );
  }
}

main();
